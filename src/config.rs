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
        todo!("phase 3")
    }

    /// Reads the MCP bearer token file; rejects missing, short or group/world-readable files.
    pub fn read_token(&self) -> crate::error::Result<zeroize::Zeroizing<Vec<u8>>> {
        todo!("phase 2B")
    }
}
