//! Configuration: non-secret values from env, secrets only from files.

use std::{net::SocketAddr, path::PathBuf, time::Duration};

pub struct Config {
    /// `VAULTMCP_LISTEN`, default `0.0.0.0:8787` (container-internal; Compose publishes on 127.0.0.1).
    pub listen: SocketAddr,
    /// `VAULTMCP_ALLOWED_ORIGINS`, comma-separated; empty = reject any request carrying `Origin`.
    pub allowed_origins: Vec<String>,
    /// `VAULTMCP_TOKEN_FILE`, default `/run/secrets/vaultmcp_token`. Must exist, ≥32 bytes, not world-readable.
    pub token_file: PathBuf,
    /// `VAULTMCP_ADMIN_SOCKET`, default `/run/vaultmcp/admin.sock`.
    pub admin_socket: PathBuf,
    /// `VAULTMCP_SERVER_URL`, e.g. `https://vault.example.com` or `http://vaultwarden:80`.
    pub server_url: url::Url,
    /// `VAULTMCP_EMAIL`: account email (not secret; also the default KDF salt).
    pub email: String,
    /// `VAULTMCP_DEVICE_ID`: stable UUID so the server does not see a new device each unlock.
    pub device_id: String,
    /// `VAULTMCP_SESSION_TTL` seconds, default 1800.
    pub session_ttl: Duration,
    /// `VAULTMCP_IDLE_TIMEOUT` seconds, default 600.
    pub idle_timeout: Duration,
    /// `VAULTMCP_PLAN_TTL` seconds, default 900.
    pub plan_ttl: Duration,
}

impl Config {
    pub fn from_env() -> crate::error::Result<Self> {
        Self::load(|key| match std::env::var(key) {
            Ok(v) => Ok(Some(v)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(_) => Err(Error::Config("invalid environment")),
        })
    }
    fn load(env: impl Fn(&str) -> Result<Option<String>>) -> Result<Self> {
        let get = |key: &str, default: &str| -> Result<String> {
            let v = env(key)?.unwrap_or_else(|| default.into());
            if v.trim().is_empty() || v.chars().any(char::is_control) {
                return Err(Error::Config("invalid or missing setting"));
            }
            Ok(v)
        };
        let seconds = |key: &str, default: &str| -> Result<Duration> {
            get(key, default)?
                .parse::<u64>()
                .ok()
                .filter(|s| *s > 0)
                .map(Duration::from_secs)
                .ok_or(Error::Config("invalid timeout"))
        };
        let url = |v: &str| -> Result<url::Url> {
            url::Url::parse(v)
                .ok()
                .filter(|u| {
                    matches!(u.scheme(), "http" | "https")
                        && u.has_host()
                        && u.username().is_empty()
                        && u.password().is_none()
                        && u.query().is_none()
                        && u.fragment().is_none()
                })
                .ok_or(Error::Config("invalid URL"))
        };
        let mut allowed_origins = vec![];
        if let Some(value) = env("VAULTMCP_ALLOWED_ORIGINS")?
            && !value.trim().is_empty()
        {
            for origin in value.split(',').map(str::trim) {
                let u = url(origin)?;
                if u.path() != "/" {
                    return Err(Error::Config("invalid origin"));
                }
                allowed_origins.push(u.origin().ascii_serialization());
            }
        }
        let email = get("VAULTMCP_EMAIL", "")?;
        if email.chars().any(char::is_whitespace)
            || !email
                .split_once('@')
                .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains('@'))
        {
            return Err(Error::Config("invalid email"));
        }
        let device_id = get("VAULTMCP_DEVICE_ID", "")?;
        if uuid::Uuid::try_parse(&device_id).is_err() || device_id.len() != 36 {
            return Err(Error::Config("invalid device id"));
        }
        Ok(Self {
            listen: get("VAULTMCP_LISTEN", "0.0.0.0:8787")?
                .parse()
                .map_err(|_| Error::Config("invalid listen address"))?,
            allowed_origins,
            token_file: get("VAULTMCP_TOKEN_FILE", "/run/secrets/vaultmcp_token")?.into(),
            admin_socket: get("VAULTMCP_ADMIN_SOCKET", "/run/vaultmcp/admin.sock")?.into(),
            server_url: url(&get("VAULTMCP_SERVER_URL", "")?)?,
            email,
            device_id,
            // Capped at 1h: the session must not outlive the Bitwarden access token.
            session_ttl: seconds("VAULTMCP_SESSION_TTL", "1800")?.min(Duration::from_secs(3600)),
            idle_timeout: seconds("VAULTMCP_IDLE_TIMEOUT", "600")?,
            plan_ttl: seconds("VAULTMCP_PLAN_TTL", "900")?,
        })
    }
    pub fn read_token(&self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        use std::{io::Read, os::unix::fs::PermissionsExt};
        let mut file = std::fs::File::open(&self.token_file).map_err(|_| Error::Io)?;
        let meta = file.metadata().map_err(|_| Error::Io)?;
        if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
            return Err(Error::Config("insecure token file"));
        }
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        file.read_to_end(&mut bytes).map_err(|_| Error::Io)?;
        if bytes.last() == Some(&b'\n') {
            bytes.pop();
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
        }
        if bytes.len() < 32 || !bytes.iter().all(u8::is_ascii_graphic) {
            return Err(Error::Config("invalid bearer token"));
        }
        Ok(bytes)
    }
}
use crate::error::{Error, Result};

#[cfg(test)]
impl Config {
    pub fn for_tests() -> Self {
        Self::load(|key| {
            Ok(match key {
                "VAULTMCP_SERVER_URL" => Some("http://localhost:9".into()),
                "VAULTMCP_EMAIL" => Some("test@example.org".into()),
                "VAULTMCP_DEVICE_ID" => Some("12345678-1234-4567-8123-123456789abc".into()),
                _ => None,
            })
        })
        .expect("test config")
    }
}

#[test]
fn settings_and_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let load = |ttl: &str| {
        Config::load(|key| {
            Ok(Some(
                match key {
                    "VAULTMCP_SERVER_URL" => "http://vaultwarden:80",
                    "VAULTMCP_EMAIL" => "test@example.org",
                    "VAULTMCP_DEVICE_ID" => "12345678-1234-4567-8123-123456789abc",
                    "VAULTMCP_SESSION_TTL" => ttl,
                    _ => return Ok(None),
                }
                .into(),
            ))
        })
    };
    assert!(load("0").is_err());
    let mut c = load("30").unwrap();
    assert_eq!(c.idle_timeout.as_secs(), 600);
    c.token_file = std::env::temp_dir().join(format!("token-{}", rand::random::<u64>()));
    assert!(c.read_token().is_err());
    let f = std::fs::File::create_new(&c.token_file).unwrap();
    for (mode, len, ok) in [
        (0o600, 31, false),
        (0o640, 32, false),
        (0o604, 32, false),
        (0o600, 32, true),
    ] {
        f.set_permissions(std::fs::Permissions::from_mode(mode))
            .unwrap();
        std::fs::write(&c.token_file, format!("{}\r\n", "x".repeat(len))).unwrap();
        assert_eq!(c.read_token().map(|v| v.len()).ok(), ok.then_some(32));
    }
    std::fs::remove_file(&c.token_file).unwrap();
}
