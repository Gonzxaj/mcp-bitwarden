//! Admin channel: Unix socket (0600, in tmpfs), JSON-lines, one request per connection.
//! Peer uid checked with SO_PEERCRED to equal our uid. Owner: agent 2A (unlock/lock/status),
//! phase 3 (approve/reject).
//!
//! Requests: {"op":"unlock","password":..,"second_factor":..} | {"op":"lock"} | {"op":"status"}
//!           | {"op":"show_plan","plan_id":..} | {"op":"approve","plan_id":..,"code":..,"password":..}
//!           | {"op":"reject","plan_id":..} | {"op":"health"}
//! Secrets in requests are `Zeroizing<String>`; requests are never logged.

pub mod server {
    pub async fn run(
        path: &std::path::Path,
        session: crate::session::Session,
    ) -> crate::error::Result<()> {
        todo!("phase 2A")
    }
}

pub mod client {
    use crate::error::Result;
    /// Requires a TTY; reads password without echo; prompts for 2FA if the server asks.
    pub async fn unlock() -> Result<()> {
        todo!("phase 2A")
    }
    pub async fn lock() -> Result<()> {
        todo!("phase 2A")
    }
    pub async fn status() -> Result<()> {
        todo!("phase 2A")
    }
    /// Requires a TTY; shows the plan with every untrusted string escaped; asks code + password.
    pub async fn approve(plan_id: &str) -> Result<()> {
        todo!("phase 3")
    }
    pub async fn reject(plan_id: &str) -> Result<()> {
        todo!("phase 3")
    }
    pub async fn healthcheck() -> Result<()> {
        todo!("phase 2A")
    }
}
