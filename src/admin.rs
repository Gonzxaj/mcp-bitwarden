//! Admin channel: Unix socket (0600, in tmpfs), JSON-lines, one request per connection.
//! Peer uid checked with SO_PEERCRED to equal our uid. Owner: agent 2A (unlock/lock/status),
//! phase 3 (approve/reject).
//!
//! Requests: {"op":"unlock","password":..,"second_factor":..} | {"op":"lock"} | {"op":"status"}
//!           | {"op":"show_plan","plan_id":..} | {"op":"approve","plan_id":..,"code":..,"password":..}
//!           | {"op":"reject","plan_id":..} | {"op":"health"}
//! Secrets in requests are `Zeroizing<String>`; requests are never logged.

use crate::error::{Error, PublicError, Result};
use std::time::Duration;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};
use zeroize::Zeroizing;

const LIMIT: usize = 64 * 1024;

fn check_peer(stream: &UnixStream) -> Result<()> {
    // A local socket pair exposes our own effective UID without libc or /proc.
    let (local, _peer) = UnixStream::pair().map_err(|_| Error::Io)?;
    let uid = |socket: &UnixStream| {
        socket
            .peer_cred()
            .map(|cred| cred.uid())
            .map_err(|_| Error::Io)
    };
    if uid(stream)? != uid(&local)? {
        return Err(PublicError::Unauthorized.into());
    }
    Ok(())
}

async fn line(stream: &mut UnixStream) -> Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(Vec::new());
    BufReader::new(stream.take(LIMIT as u64))
        .read_until(b'\n', &mut data)
        .await
        .map_err(|_| Error::Io)?;
    if data.pop() != Some(b'\n') {
        return Err(PublicError::InvalidParameter.into());
    }
    Ok(data)
}

pub mod server {
    use super::*;
    use crate::{
        bw::{
            api::{AccessToken, BwApi, LoginOutcome, LoginRequest, SecondFactor},
            model::secret,
            vault::{VaultKeys, snapshot},
        },
        ids::IdCodec,
        session::{Session, Unlocked},
    };
    use bitwarden_crypto::{HashPurpose, MasterKey, generate_random_bytes};
    use std::{os::unix::fs::PermissionsExt, path::Path, time::Instant};
    use tokio::net::UnixListener;

    #[derive(serde::Deserialize)]
    #[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
    enum Request {
        Lock,
        Health,
        Status,
        Unlock {
            #[serde(deserialize_with = "secret")]
            password: Zeroizing<String>,
            second_factor: Option<Factor>,
        },
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Factor {
        Totp(#[serde(deserialize_with = "secret")] Zeroizing<String>),
        NewDeviceOtp(#[serde(deserialize_with = "secret")] Zeroizing<String>),
    }

    async fn unlock(
        session: &Session,
        password: Zeroizing<String>,
        factor: Option<Factor>,
    ) -> Result<&'static str> {
        // TODO phase 3: receive these settings from Config.
        let env = |name| std::env::var(name).map_err(|_| Error::Config(name));
        let email = env("VAULTMCP_EMAIL")?.trim().to_lowercase();
        let base = env("VAULTMCP_SERVER_URL")?
            .parse()
            .map_err(|_| Error::Config("server URL"))?;
        let api = BwApi::new(
            base,
            env("VAULTMCP_DEVICE_ID").unwrap_or_else(|_| "vaultmcp".into()),
        )?;
        let kdf = api.prelogin(&email).await?;
        let (master, password, email) = tokio::task::spawn_blocking(move || {
            let master = MasterKey::derive(&password, &email, &kdf).map_err(|_| Error::Crypto)?;
            Ok::<_, Error>((master, password, email))
        })
        .await
        .map_err(|_| Error::Io)??;
        let second_factor = factor.map(|f| match f {
            Factor::Totp(v) => SecondFactor::Totp(v),
            Factor::NewDeviceOtp(v) => SecondFactor::NewDeviceOtp(v),
        });
        let hash = Zeroizing::new(
            master
                .derive_master_key_hash(password.as_bytes(), HashPurpose::ServerAuthorization)
                .to_string(),
        );
        let outcome = api
            .login(LoginRequest {
                email: &email,
                master_password_hash: &hash,
                second_factor,
            })
            .await?;
        drop(hash);
        let mut token = match outcome {
            LoginOutcome::NeedsSecondFactor {
                new_device_otp: true,
                ..
            } => return Ok("new_device_otp"),
            LoginOutcome::NeedsSecondFactor {
                totp_available: true,
                ..
            } => return Ok("totp"),
            LoginOutcome::NeedsSecondFactor { .. } => return Err(Error::SecondFactorRequired),
            LoginOutcome::Ok(t) => t,
        };
        let access = AccessToken(std::mem::take(&mut token.access_token));
        let sync = api.sync(&access).await?;
        let unlocked = tokio::task::spawn_blocking(move || {
            let keys = VaultKeys::unlock(&master, password.as_bytes(), &token, &sync)?;
            drop(password);
            drop(master);
            let dup_key_secret = generate_random_bytes();
            let snapshot = snapshot(&keys, &sync, &dup_key_secret)?;
            let created = Instant::now();
            Ok::<_, Error>(Unlocked {
                keys,
                token: access,
                snapshot,
                ids: IdCodec::new(*generate_random_bytes()),
                dup_key_secret,
                draft: Default::default(),
                plans: Default::default(),
                created,
                last_used: created,
            })
        })
        .await
        .map_err(|_| Error::Io)??;
        session.set_unlocked(unlocked).await;
        Ok("unlocked")
    }

    async fn dispatch(session: &Session, request: Request) -> Result<&'static str> {
        match request {
            Request::Health => Ok("ok"),
            Request::Lock => {
                session.lock().await;
                Ok("locked")
            }
            Request::Status => match session.with(|_| Ok("unlocked")).await {
                Err(Error::Public(PublicError::VaultLocked)) => Ok("locked"),
                r => r,
            },
            Request::Unlock {
                password,
                second_factor,
            } => {
                let result = unlock(session, password, second_factor).await;
                if matches!(&result, Err(e) if e.public() == PublicError::Unauthorized) {
                    session.lock().await;
                }
                result
            }
        }
    }

    async fn handle(
        mut stream: UnixStream,
        session: Session,
        gate: std::sync::Arc<tokio::sync::Mutex<()>>,
    ) -> Result<()> {
        check_peer(&stream)?;
        let result = async {
            let bytes = tokio::time::timeout(Duration::from_secs(5), line(&mut stream))
                .await
                .map_err(|_| Error::Io)??;
            let request =
                serde_json::from_slice(&bytes).map_err(|_| PublicError::InvalidParameter)?;
            drop(bytes);
            // Serialize state changes so that lock cannot race a pending unlock.
            let _guard = if matches!(request, Request::Unlock { .. } | Request::Lock) {
                Some(gate.lock().await)
            } else {
                None
            };
            dispatch(&session, request).await
        }
        .await;
        let response = match result {
            Ok(status) => serde_json::json!({"status":status}),
            Err(e) => serde_json::json!({"error":e.public().code()}),
        };
        stream
            .write_all(format!("{response}\n").as_bytes())
            .await
            .map_err(|_| Error::Io)
    }

    fn bind(path: &Path) -> Result<UnixListener> {
        let listener = UnixListener::bind(path).map_err(|_| Error::Io)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| Error::Io)?;
        Ok(listener)
    }

    pub async fn run(path: &Path, session: Session) -> Result<()> {
        let listener = bind(path)?;
        let gate = std::sync::Arc::new(tokio::sync::Mutex::new(()));
        let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(16));
        loop {
            let permit = slots.clone().acquire_owned().await.map_err(|_| Error::Io)?;
            let (stream, _) = listener.accept().await.map_err(|_| Error::Io)?;
            let task = handle(stream, session.clone(), gate.clone());
            tokio::spawn(async move {
                let _permit = permit;
                let _ = task.await;
            });
        }
    }

    #[test]
    fn escaped_password_and_factors() {
        let password = "CANARY-MASTER-\"\n";
        for kind in ["totp", "new_device_otp"] {
            let bytes = super::client::unlock_request(password, Some((kind, "012345"))).unwrap();
            assert!(!bytes.contains(&b'\n'));
            let Request::Unlock {
                password: decoded,
                second_factor: Some(factor),
            } = serde_json::from_slice(&bytes).unwrap()
            else {
                panic!("unlock expected")
            };
            assert!(decoded.as_str() == password);
            match factor {
                Factor::Totp(code) => assert!(kind == "totp" && code.as_str() == "012345"),
                Factor::NewDeviceOtp(code) => {
                    assert!(kind == "new_device_otp" && code.as_str() == "012345")
                }
            }
        }
    }

    #[tokio::test]
    async fn socket_permissions() {
        let nonce = bitwarden_crypto::generate_random_bytes::<[u8; 8]>();
        let path =
            std::env::temp_dir().join(format!("vaultmcp-{}.sock", u64::from_ne_bytes(*nonce)));
        let listener = bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        let stream = UnixStream::connect(&path).await.unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(mode & 0o777, 0o600);
        check_peer(&stream).unwrap();
        check_peer(&peer).unwrap();
    }

    #[tokio::test]
    async fn protocol() {
        let session = Session::new(Duration::from_secs(60), Duration::from_secs(30));
        for (request, expected) in [
            ("health", "ok"),
            ("lock", "locked"),
            ("CANARY-MASTER-x", "invalid_parameter"),
        ] {
            let (mut client, server) = UnixStream::pair().unwrap();
            let task = tokio::spawn(handle(server, session.clone(), Default::default()));
            client
                .write_all(format!("{{\"op\":\"{request}\"}}\n{{\"op\":\"status\"}}\n").as_bytes())
                .await
                .unwrap();
            let data = line(&mut client).await.unwrap();
            let value: serde_json::Value = serde_json::from_slice(&data).unwrap();
            assert!(value["status"] == expected || value["error"] == expected);
            assert!(!value.to_string().contains("CANARY"));
            task.await.unwrap().unwrap();
        }
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let long = vec![b'x'; LIMIT];
        let (_, result) = tokio::join!(a.write_all(&long), line(&mut b));
        assert!(result.is_err());
    }
}

pub mod client {
    use super::*;
    use std::io::IsTerminal;

    async fn send(mut data: Zeroizing<Vec<u8>>) -> Result<String> {
        data.push(b'\n');
        if data.len() > LIMIT {
            return Err(PublicError::InvalidParameter.into());
        }
        let path = std::env::var_os("VAULTMCP_ADMIN_SOCKET")
            .unwrap_or_else(|| "/run/vaultmcp/admin.sock".into());
        let mut stream = UnixStream::connect(path).await.map_err(|_| Error::Io)?;
        check_peer(&stream)?;
        stream.write_all(&data).await.map_err(|_| Error::Io)?;
        drop(data);
        let reply: serde_json::Value =
            serde_json::from_slice(&line(&mut stream).await?).map_err(|_| Error::Io)?;
        if let Some(status) = reply["status"].as_str() {
            return Ok(status.to_owned());
        }
        for error in [
            PublicError::VaultLocked,
            PublicError::InvalidParameter,
            PublicError::NotFound,
            PublicError::PlanExpired,
            PublicError::Conflict,
            PublicError::UpstreamUnavailable,
            PublicError::Unauthorized,
            PublicError::Internal,
        ] {
            if reply["error"] == error.code() {
                return Err(error.into());
            }
        }
        Err(Error::Io)
    }
    async fn command(op: &str) -> Result<String> {
        send(Zeroizing::new(format!("{{\"op\":\"{op}\"}}").into_bytes())).await
    }
    fn prompt(label: &str) -> Result<Zeroizing<String>> {
        rpassword::prompt_password(label)
            .map(Zeroizing::new)
            .map_err(|_| Error::Io)
    }
    pub(super) fn unlock_request(
        password: &str,
        factor: Option<(&str, &str)>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        // Write borrowed secrets directly to the zeroizing buffer.
        let mut data = Zeroizing::new(Vec::new());
        data.extend_from_slice(br#"{"op":"unlock","password":"#);
        serde_json::to_writer(&mut *data, password).map_err(|_| Error::Io)?;
        if let Some((kind, code)) = factor {
            data.extend_from_slice(br#","second_factor":{"#);
            serde_json::to_writer(&mut *data, kind).map_err(|_| Error::Io)?;
            data.push(b':');
            serde_json::to_writer(&mut *data, code).map_err(|_| Error::Io)?;
            data.push(b'}');
        }
        data.push(b'}');
        Ok(data)
    }

    pub async fn unlock() -> Result<()> {
        if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
            return Err(PublicError::Unauthorized.into());
        }
        let password = prompt("Contraseña maestra: ")?;
        let mut factor: Option<(&str, Zeroizing<String>)> = None;
        loop {
            let data = unlock_request(
                &password,
                factor.as_ref().map(|(kind, code)| (*kind, code.as_str())),
            )?;
            match send(data).await?.as_str() {
                "unlocked" => return Ok(()),
                "totp" if factor.is_none() => factor = Some(("totp", prompt("TOTP: ")?)),
                "new_device_otp" if factor.is_none() => {
                    factor = Some(("new_device_otp", prompt("Código de dispositivo: ")?))
                }
                _ => return Err(PublicError::Unauthorized.into()),
            }
        }
    }
    pub async fn lock() -> Result<()> {
        match command("lock").await?.as_str() {
            "locked" => Ok(()),
            _ => Err(Error::Io),
        }
    }
    pub async fn status() -> Result<()> {
        match command("status").await?.as_str() {
            "locked" => println!("locked"),
            "unlocked" => println!("unlocked"),
            _ => return Err(Error::Io),
        }
        Ok(())
    }
    pub async fn approve(plan_id: &str) -> Result<()> {
        todo!("phase 3")
    }
    pub async fn reject(plan_id: &str) -> Result<()> {
        todo!("phase 3")
    }
    pub async fn healthcheck() -> Result<()> {
        match command("health").await?.as_str() {
            "ok" => Ok(()),
            _ => Err(Error::Io),
        }
    }
}
