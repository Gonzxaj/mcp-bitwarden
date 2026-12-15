//! axum middleware for the MCP route. Owner: agent 2B.
//! - `Authorization: Bearer <token>` compared in constant time (`subtle`); else 401, empty body.
//! - `Origin` present and not in allowlist → 403.
//! - Body limit 256 KiB → 413; concurrency limit; request timeout.

pub struct AuthConfig {
    pub token: zeroize::Zeroizing<Vec<u8>>,
    pub allowed_origins: Vec<String>,
}

pub fn layer(router: axum::Router, cfg: AuthConfig) -> axum::Router {
    todo!("phase 2B")
}
