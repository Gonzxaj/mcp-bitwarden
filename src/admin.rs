//! Admin channel: Unix socket (0600, in tmpfs), JSON-lines, one request per connection.
//! Peer uid checked with SO_PEERCRED to equal our uid.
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
            CipherId, FolderId,
            api::{AccessToken, BwApi, LoginOutcome, LoginRequest, SecondFactor},
            model::secret,
            vault::{VaultKeys, snapshot},
        },
        config::Config,
        domain::primary,
        ids::{IdCodec, Kind},
        mcp::sanitize_untrusted,
        plan::{self, Conflict, Op, Status, Target},
        session::{Session, Unlocked},
    };
    use bitwarden_crypto::{EncString, HashPurpose, MasterKey, generate_random_bytes};
    use serde_json::{Value, json};
    use std::{
        collections::HashMap, os::unix::fs::PermissionsExt, path::Path, sync::Arc, time::Instant,
    };
    use subtle::ConstantTimeEq;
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
        ShowPlan {
            plan_id: String,
        },
        Approve {
            plan_id: String,
            code: String,
            #[serde(deserialize_with = "secret")]
            password: Zeroizing<String>,
        },
        Reject {
            plan_id: String,
        },
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Factor {
        Totp(#[serde(deserialize_with = "secret")] Zeroizing<String>),
        NewDeviceOtp(#[serde(deserialize_with = "secret")] Zeroizing<String>),
    }

    #[derive(Clone)]
    struct Ctx {
        session: Session,
        cfg: Arc<Config>,
    }

    impl Ctx {
        fn api(&self) -> Result<BwApi> {
            BwApi::new(self.cfg.server_url.clone(), self.cfg.device_id.clone())
        }
        /// KDF salt: Bitwarden normalizes the account email.
        fn email(&self) -> String {
            self.cfg.email.trim().to_lowercase()
        }
    }

    fn status(s: &str) -> Value {
        json!({ "status": s })
    }

    async fn derive(
        email: String,
        password: Zeroizing<String>,
        kdf: bitwarden_crypto::Kdf,
    ) -> Result<(MasterKey, Zeroizing<String>)> {
        tokio::task::spawn_blocking(move || {
            let master = MasterKey::derive(&password, &email, &kdf).map_err(|_| Error::Crypto)?;
            Ok::<_, Error>((master, password))
        })
        .await
        .map_err(|_| Error::Io)?
    }

    async fn unlock(
        ctx: &Ctx,
        password: Zeroizing<String>,
        factor: Option<Factor>,
    ) -> Result<Value> {
        let api = ctx.api()?;
        let email = ctx.email();
        let kdf = api.prelogin(&email).await?;
        let (master, password) = derive(email.clone(), password, kdf.clone()).await?;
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
            } => return Ok(status("new_device_otp")),
            LoginOutcome::NeedsSecondFactor {
                totp_available: true,
                ..
            } => return Ok(status("totp")),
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
                kdf,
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
        ctx.session.set_unlocked(unlocked).await;
        tracing::info!("vault unlocked");
        Ok(status("unlocked"))
    }

    fn plan_id(id: &str) -> Result<&str> {
        if IdCodec::is_well_formed(Kind::Plan, id) {
            Ok(id)
        } else {
            Err(PublicError::NotFound.into())
        }
    }

    fn status_name(s: &Status) -> &'static str {
        match s {
            Status::Pending => "pending",
            Status::Applied => "applied",
            Status::Rejected => "rejected",
            Status::Failed(_) => "failed",
            Status::Expired => "expired",
        }
    }

    fn conflict_name(c: &Conflict) -> &'static str {
        match c {
            Conflict::FolderNameExists => "folder_name_exists",
            Conflict::UnknownFolder => "unknown_folder",
            Conflict::UnknownItem => "unknown_item",
            Conflict::ItemAlreadyInTarget => "item_already_in_target",
            Conflict::ItemChanged => "item_changed",
        }
    }

    /// Only "already in target" is harmless: those items are skipped when applying.
    fn blocking(conflicts: &[Conflict]) -> bool {
        conflicts
            .iter()
            .any(|c| !matches!(c, Conflict::ItemAlreadyInTarget))
    }

    const ITEMS_SHOWN: usize = 20;

    /// Human-readable plan. Every vault string is sanitized; the CLI escapes again before printing.
    fn view(u: &Unlocked, plan: &plan::Plan) -> Vec<String> {
        let folder = |id: &FolderId| {
            u.snapshot
                .folders
                .iter()
                .find(|f| &f.id == id)
                .map(|f| format!("«{}»", sanitize_untrusted(&f.name)))
                .unwrap_or_else(|| "(carpeta desconocida)".into())
        };
        let logins: HashMap<_, _> = u.snapshot.logins.iter().map(|l| (&l.id, l)).collect();
        let new_names: Vec<_> = plan
            .ops
            .iter()
            .filter_map(|op| match op {
                Op::CreateFolder { name } => Some(sanitize_untrusted(name)),
                _ => None,
            })
            .collect();
        let mut lines = vec![];
        for op in &plan.ops {
            match op {
                Op::CreateFolder { name } => {
                    lines.push(format!("Crear carpeta «{}»", sanitize_untrusted(name)))
                }
                Op::RenameFolder { id, name } => lines.push(format!(
                    "Renombrar carpeta {} a «{}»",
                    folder(id),
                    sanitize_untrusted(name)
                )),
                Op::Move { ids, target } => {
                    let dest = match target {
                        Target::Existing(id) => folder(id),
                        Target::New(i) => format!(
                            "«{}» (nueva)",
                            new_names.get(*i).map(String::as_str).unwrap_or("?")
                        ),
                        Target::NoFolder => "(sin carpeta)".into(),
                    };
                    lines.push(format!("Mover {} ítem(s) a {dest}", ids.len()));
                    for id in ids.iter().take(ITEMS_SHOWN) {
                        let l = logins.get(id);
                        let domain = l
                            .and_then(|l| primary(&l.hosts))
                            .map(sanitize_untrusted)
                            .unwrap_or_else(|| "(sin dominio)".into());
                        let from = match l.and_then(|l| l.folder_id.as_ref()) {
                            Some(f) => folder(f),
                            None => "(sin carpeta)".into(),
                        };
                        lines.push(format!("    · {domain}  desde {from}"));
                    }
                    if ids.len() > ITEMS_SHOWN {
                        lines.push(format!("    … y {} más", ids.len() - ITEMS_SHOWN));
                    }
                }
            }
        }
        lines
    }

    async fn show_plan(ctx: &Ctx, id: &str) -> Result<Value> {
        let id = plan_id(id)?;
        ctx.session
            .with(|u| {
                let plan = u.plans.get(id).ok_or(PublicError::NotFound)?;
                let conflicts: Vec<_> = match plan.status {
                    Status::Pending => plan::validate_against(plan, &u.snapshot)
                        .err()
                        .unwrap_or_default(),
                    _ => vec![],
                };
                Ok(json!({
                    "status": status_name(&plan.status),
                    "lines": view(u, plan),
                    "conflicts": conflicts.iter().map(conflict_name).collect::<Vec<_>>(),
                    "blocking": blocking(&conflicts),
                }))
            })
            .await
    }

    async fn reject(ctx: &Ctx, id: &str) -> Result<Value> {
        let id = plan_id(id)?;
        ctx.session
            .with(|u| {
                let plan = u.plans.get_mut(id).ok_or(PublicError::NotFound)?;
                if !matches!(plan.status, Status::Pending) {
                    return Err(PublicError::PlanExpired.into());
                }
                plan.status = Status::Rejected;
                Ok(status("rejected"))
            })
            .await
    }

    /// Folder each move op sends its items to, and the items actually needing a move.
    struct Move {
        ids: Vec<CipherId>,
        target: Target,
    }

    async fn approve(
        ctx: &Ctx,
        id: &str,
        code: &str,
        password: Zeroizing<String>,
    ) -> Result<Value> {
        let id = plan_id(id)?;
        // 1. Plan pending and code correct; nothing expensive before this.
        let kdf = ctx
            .session
            .with(|u| {
                let plan = u.plans.get(id).ok_or(PublicError::NotFound)?;
                if !matches!(plan.status, Status::Pending) {
                    return Err(PublicError::PlanExpired.into());
                }
                let typed = code.trim().to_uppercase();
                if !bool::from(plan.approval_code.as_bytes().ct_eq(typed.as_bytes())) {
                    return Err(PublicError::Unauthorized.into());
                }
                Ok(u.kdf.clone())
            })
            .await?;
        // 2. Master password re-entered by the human, verified locally.
        let (master, password) = derive(ctx.email(), password, kdf).await?;
        let (token, ops) = ctx
            .session
            .with(|u| {
                if !u.keys.verify_password(&master, password.as_bytes()) {
                    return Err(PublicError::Unauthorized.into());
                }
                let plan = u.plans.get(id).ok_or(PublicError::NotFound)?;
                Ok((AccessToken(u.token.0.clone()), plan.ops.clone()))
            })
            .await?;
        drop((master, password));
        // 3. Fresh sync: abort if anything the plan relies on changed since it was frozen.
        let api = ctx.api()?;
        let sync = api.sync(&token).await?;
        let (mut names, moves) = ctx
            .session
            .with(|u| {
                let fresh = snapshot(&u.keys, &sync, &u.dup_key_secret)?;
                let plan = u.plans.get_mut(id).ok_or(PublicError::NotFound)?;
                if let Err(conflicts) = plan::validate_against(plan, &fresh)
                    && blocking(&conflicts)
                {
                    plan.status = Status::Failed(PublicError::Conflict);
                    u.snapshot = fresh;
                    return Err(PublicError::Conflict.into());
                }
                let names = ops
                    .iter()
                    .filter_map(|op| match op {
                        Op::CreateFolder { name } | Op::RenameFolder { name, .. } => {
                            Some(u.keys.encrypt_folder_name(name))
                        }
                        Op::Move { .. } => None,
                    })
                    .collect::<Result<Vec<EncString>>>()?;
                let current: HashMap<_, _> = fresh
                    .logins
                    .iter()
                    .map(|l| (&l.id, l.folder_id.as_ref()))
                    .collect();
                let moves = ops
                    .iter()
                    .filter_map(|op| match op {
                        Op::Move { ids, target } => Some(Move {
                            // Skip items already in an existing target folder or already folderless.
                            ids: ids
                                .iter()
                                .filter(|i| match target {
                                    Target::Existing(f) => current.get(i) != Some(&Some(f)),
                                    Target::NoFolder => current.get(i) != Some(&None),
                                    Target::New(_) => true,
                                })
                                .cloned()
                                .collect(),
                            target: target.clone(),
                        }),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                u.snapshot = fresh;
                Ok((names.into_iter(), moves))
            })
            .await?;
        // 4. Apply: folders first, then moves. Only /api/ciphers/move touches items.
        let mut created: Vec<FolderId> = vec![];
        let mut done: Vec<(&[CipherId], Option<FolderId>)> = vec![];
        let applied: Result<()> = async {
            for op in &ops {
                match op {
                    Op::CreateFolder { .. } => {
                        let name = names.next().ok_or(Error::Crypto)?;
                        created.push(api.create_folder(&token, name).await?);
                    }
                    Op::RenameFolder { id, .. } => {
                        let name = names.next().ok_or(Error::Crypto)?;
                        api.rename_folder(&token, id, name).await?;
                    }
                    Op::Move { .. } => {}
                }
            }
            for m in &moves {
                let folder = match &m.target {
                    Target::Existing(f) => Some(f.clone()),
                    Target::New(i) => Some(created.get(*i).ok_or(Error::Crypto)?.clone()),
                    Target::NoFolder => None,
                };
                if !m.ids.is_empty() {
                    api.move_ciphers(&token, &m.ids, folder.as_ref()).await?;
                }
                done.push((&m.ids, folder));
            }
            Ok(())
        }
        .await;
        // 5. Verify against a new sync; refresh the snapshot the agent sees.
        let after = api.sync(&token).await;
        let moved: usize = done.iter().map(|(ids, _)| ids.len()).sum();
        let verified = ctx
            .session
            .with(|u| {
                let ok = match &after {
                    Ok(sync) => {
                        let fresh = snapshot(&u.keys, sync, &u.dup_key_secret)?;
                        let now: HashMap<_, _> = fresh
                            .logins
                            .iter()
                            .map(|l| (&l.id, l.folder_id.as_ref()))
                            .collect();
                        let ok = done.iter().all(|(ids, folder)| {
                            ids.iter().all(|i| now.get(i) == Some(&folder.as_ref()))
                        });
                        u.snapshot = fresh;
                        ok
                    }
                    Err(_) => false,
                };
                let plan = u.plans.get_mut(id).ok_or(PublicError::NotFound)?;
                plan.status = match (&applied, ok) {
                    (Ok(()), true) => Status::Applied,
                    (Err(e), _) => Status::Failed(e.public()),
                    (Ok(()), false) => Status::Failed(PublicError::Conflict),
                };
                Ok(ok)
            })
            .await?;
        applied?;
        if !verified {
            tracing::warn!("plan applied but verification failed");
            return Err(PublicError::Conflict.into());
        }
        tracing::info!(
            folders_created = created.len(),
            items_moved = moved,
            "plan applied"
        );
        Ok(json!({
            "status": "applied",
            "folders_created": created.len(),
            "items_moved": moved,
        }))
    }

    async fn dispatch(ctx: &Ctx, request: Request) -> Result<Value> {
        match request {
            Request::Health => Ok(status("ok")),
            Request::Lock => {
                ctx.session.lock().await;
                tracing::info!("vault locked");
                Ok(status("locked"))
            }
            Request::Status => Ok(status(if ctx.session.is_unlocked().await {
                "unlocked"
            } else {
                "locked"
            })),
            Request::Unlock {
                password,
                second_factor,
            } => {
                let result = unlock(ctx, password, second_factor).await;
                if matches!(&result, Err(e) if e.public() == PublicError::Unauthorized) {
                    ctx.session.lock().await;
                }
                result
            }
            Request::ShowPlan { plan_id } => show_plan(ctx, &plan_id).await,
            Request::Approve {
                plan_id,
                code,
                password,
            } => approve(ctx, &plan_id, &code, password).await,
            Request::Reject { plan_id } => reject(ctx, &plan_id).await,
        }
    }

    async fn handle(
        mut stream: UnixStream,
        ctx: Ctx,
        gate: Arc<tokio::sync::Mutex<()>>,
    ) -> Result<()> {
        check_peer(&stream)?;
        let result = async {
            let bytes = tokio::time::timeout(Duration::from_secs(5), line(&mut stream))
                .await
                .map_err(|_| Error::Io)??;
            let request =
                serde_json::from_slice(&bytes).map_err(|_| PublicError::InvalidParameter)?;
            drop(bytes);
            // Serialize state changes: lock cannot race a pending unlock or approve.
            let _guard = if matches!(
                request,
                Request::Unlock { .. }
                    | Request::Lock
                    | Request::Approve { .. }
                    | Request::Reject { .. }
            ) {
                Some(gate.lock().await)
            } else {
                None
            };
            dispatch(&ctx, request).await
        }
        .await;
        let response = match result {
            Ok(v) => v,
            Err(e) => json!({ "error": e.public().code() }),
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

    pub async fn run(cfg: Arc<Config>, session: Session) -> Result<()> {
        let listener = bind(&cfg.admin_socket)?;
        let ctx = Ctx { session, cfg };
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        let slots = Arc::new(tokio::sync::Semaphore::new(16));
        loop {
            let permit = slots.clone().acquire_owned().await.map_err(|_| Error::Io)?;
            let (stream, _) = listener.accept().await.map_err(|_| Error::Io)?;
            let task = handle(stream, ctx.clone(), gate.clone());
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
        let ctx = Ctx {
            session: Session::new(Duration::from_secs(60), Duration::from_secs(30)),
            cfg: Arc::new(Config::for_tests()),
        };
        for (request, expected) in [
            ("health", "ok"),
            ("lock", "locked"),
            ("CANARY-MASTER-x", "invalid_parameter"),
        ] {
            let (mut client, server) = UnixStream::pair().unwrap();
            let task = tokio::spawn(handle(server, ctx.clone(), Default::default()));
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
    use serde_json::Value;
    use std::io::{IsTerminal, Write};

    async fn send(mut data: Zeroizing<Vec<u8>>) -> Result<Value> {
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
        let reply: Value =
            serde_json::from_slice(&line(&mut stream).await?).map_err(|_| Error::Io)?;
        if reply["status"].is_string() {
            return Ok(reply);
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
        let reply = send(Zeroizing::new(format!("{{\"op\":\"{op}\"}}").into_bytes())).await?;
        Ok(reply["status"].as_str().unwrap_or_default().to_owned())
    }
    fn require_tty() -> Result<()> {
        if std::io::stdin().is_terminal() && std::io::stderr().is_terminal() {
            Ok(())
        } else {
            Err(PublicError::Unauthorized.into())
        }
    }
    fn prompt(label: &str) -> Result<Zeroizing<String>> {
        rpassword::prompt_password(label)
            .map(Zeroizing::new)
            .map_err(|_| Error::Io)
    }
    fn prompt_visible(label: &str) -> Result<String> {
        eprint!("{label}");
        std::io::stderr().flush().map_err(|_| Error::Io)?;
        let mut s = String::new();
        std::io::stdin().read_line(&mut s).map_err(|_| Error::Io)?;
        Ok(s.trim().to_owned())
    }
    /// Defense in depth against terminal escape injection: the server already sanitized.
    pub(super) fn printable(s: &str) -> String {
        s.chars()
            .map(|c| if crate::plan::control(c) { '?' } else { c })
            .collect()
    }
    fn plan_request(op: &str, plan_id: &str) -> Result<Zeroizing<Vec<u8>>> {
        serde_json::to_vec(&serde_json::json!({ "op": op, "plan_id": plan_id }))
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
    fn approve_request(plan_id: &str, code: &str, password: &str) -> Result<Zeroizing<Vec<u8>>> {
        let mut data = Zeroizing::new(Vec::new());
        serde_json::to_writer(
            &mut *data,
            &serde_json::json!({ "op": "approve", "plan_id": plan_id, "code": code }),
        )
        .map_err(|_| Error::Io)?;
        data.pop(); // reopen the object to append the password without an intermediate String
        data.extend_from_slice(br#","password":"#);
        serde_json::to_writer(&mut *data, password).map_err(|_| Error::Io)?;
        data.push(b'}');
        Ok(data)
    }

    pub async fn unlock() -> Result<()> {
        require_tty()?;
        let password = prompt("Contraseña maestra: ")?;
        let mut factor: Option<(&str, Zeroizing<String>)> = None;
        loop {
            let data = unlock_request(
                &password,
                factor.as_ref().map(|(kind, code)| (*kind, code.as_str())),
            )?;
            match send(data).await?["status"].as_str().unwrap_or_default() {
                "unlocked" => {
                    eprintln!("Bóveda desbloqueada.");
                    return Ok(());
                }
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
        require_tty()?;
        let plan = send(plan_request("show_plan", plan_id)?).await?;
        eprintln!("Plan {}:", printable(plan_id));
        for line in plan["lines"].as_array().into_iter().flatten() {
            eprintln!("  {}", printable(line.as_str().unwrap_or_default()));
        }
        for c in plan["conflicts"].as_array().into_iter().flatten() {
            eprintln!("  conflicto: {}", printable(c.as_str().unwrap_or_default()));
        }
        if plan["status"] != "pending" {
            eprintln!(
                "El plan no está pendiente ({}).",
                printable(plan["status"].as_str().unwrap_or_default())
            );
            return Err(PublicError::PlanExpired.into());
        }
        if plan["blocking"] == true {
            eprintln!("El plan tiene conflictos: pedile al agente uno nuevo.");
            return Err(PublicError::Conflict.into());
        }
        let code = prompt_visible("Código de aprobación (lo muestra el agente): ")?;
        let password = prompt("Contraseña maestra para aprobar: ")?;
        let reply = send(approve_request(plan_id, &code, &password)?).await?;
        drop(password);
        eprintln!(
            "Aplicado: {} carpeta(s) creada(s), {} ítem(s) movido(s).",
            reply["folders_created"], reply["items_moved"]
        );
        Ok(())
    }
    pub async fn reject(plan_id: &str) -> Result<()> {
        require_tty()?;
        send(plan_request("reject", plan_id)?).await?;
        eprintln!("Plan rechazado.");
        Ok(())
    }
    pub async fn healthcheck() -> Result<()> {
        match command("health").await?.as_str() {
            "ok" => Ok(()),
            _ => Err(Error::Io),
        }
    }

    #[test]
    fn approve_request_and_escaping() {
        let bytes = approve_request("p_x", "ABC", "CANARY-MASTER-\"x").unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(v["op"] == "approve" && v["code"] == "ABC" && v["password"] == "CANARY-MASTER-\"x");
        assert_eq!(printable("a\u{1b}[31mb\u{202e}c"), "a?[31mb?c");
    }
}
