//! VaultMCP: MCP server to organize a Bitwarden/Vaultwarden vault without exposing secrets.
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
        Err(error::Error::Config(what)) => {
            // Static text written by us: safe and needed by the operator.
            eprintln!("error: config: {what}");
            std::process::ExitCode::FAILURE
        }
        Err(e) => {
            // Only the public code: internal details never reach stdout/stderr.
            eprintln!("error: {}", e.public().code());
            std::process::ExitCode::FAILURE
        }
    }
}

/// Starts the admin socket and the MCP HTTP server; on SIGTERM/SIGINT locks the session and exits.
async fn serve() -> Result<(), error::Error> {
    use error::Error;
    use std::sync::Arc;
    // No core dumps and no same-uid ptrace/proc-mem reads of key material.
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|_| Error::Config("prctl(PR_SET_DUMPABLE) failed"))?;
    // Plain text: `docker logs` is not a terminal, and ANSI codes would end up in log files.
    tracing_subscriber::fmt()
        .with_target(false)
        .with_ansi(false)
        .init();
    let cfg = Arc::new(config::Config::from_env()?);
    let token = cfg.read_token()?;
    let session =
        session::Session::new(cfg.session_ttl, cfg.idle_timeout).with_plan_ttl(cfg.plan_ttl);
    let expiry = session.spawn_expiry();
    // A previous run may have left the socket behind if the tmpfs was not recreated.
    let _ = std::fs::remove_file(&cfg.admin_socket);
    let admin = tokio::spawn(admin::server::run(cfg.clone(), session.clone()));
    let app = auth::layer(
        mcp::router(session.clone()),
        auth::AuthConfig {
            token,
            allowed_origins: cfg.allowed_origins.clone(),
        },
    );
    let listener = tokio::net::TcpListener::bind(cfg.listen)
        .await
        .map_err(|_| Error::Config("cannot bind listen address"))?;
    tracing::info!(addr = %cfg.listen, "listening");
    let served = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await;
    session.lock().await;
    admin.abort();
    expiry.abort();
    let _ = std::fs::remove_file(&cfg.admin_socket);
    tracing::info!("stopped, session locked");
    served.map_err(|_| Error::Io)
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        return;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}
