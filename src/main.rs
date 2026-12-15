//! VaultMCP: MCP server to organize a Bitwarden/Vaultwarden vault without exposing secrets.
// shortcut: allow unused while phase 1 skeleton has todo!() bodies, remove at end of phase 3.
#![allow(dead_code, unused_variables)]
#![forbid(unsafe_code)]

mod admin;
mod auth;
mod bw;
mod config;
mod domain;
mod dupes;
mod error;
mod ids;
mod mcp;
mod plan;
mod session;

// Note: bitwarden-crypto installs a zeroizing #[global_allocator]; freed heap memory is wiped.

/// Subcommands. `serve` is the container entrypoint; the rest are run by a human via
/// `docker exec -it` and talk to `serve` over the admin Unix socket.
enum Command {
    Serve,
    Unlock,
    Lock,
    Status,
    Approve(String),
    Reject(String),
    Healthcheck,
}

fn parse_args() -> Option<Command> {
    let mut args = std::env::args().skip(1);
    let cmd = match args.next()?.as_str() {
        "serve" => Command::Serve,
        "unlock" => Command::Unlock,
        "lock" => Command::Lock,
        "status" => Command::Status,
        "approve" => Command::Approve(args.next()?),
        "reject" => Command::Reject(args.next()?),
        "healthcheck" => Command::Healthcheck,
        _ => return None,
    };
    args.next().is_none().then_some(cmd)
}

fn main() -> std::process::ExitCode {
    let Some(cmd) = parse_args() else {
        eprintln!(
            "usage: vaultmcp serve|unlock|lock|status|approve <plan_id>|reject <plan_id>|healthcheck"
        );
        return std::process::ExitCode::from(2);
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let result = rt.block_on(async {
        match cmd {
            Command::Serve => serve().await,
            Command::Unlock => admin::client::unlock().await,
            Command::Lock => admin::client::lock().await,
            Command::Status => admin::client::status().await,
            Command::Approve(id) => admin::client::approve(&id).await,
            Command::Reject(id) => admin::client::reject(&id).await,
            Command::Healthcheck => admin::client::healthcheck().await,
        }
    });
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            // Only the public code: internal details never reach stdout/stderr.
            eprintln!("error: {}", e.public().code());
            std::process::ExitCode::FAILURE
        }
    }
}

/// Starts the admin socket and the MCP HTTP server; on SIGTERM/SIGINT locks the session and exits.
async fn serve() -> Result<(), error::Error> {
    todo!("phase 3: wire config, session, admin::server, mcp::router, graceful shutdown")
}
