//! End-to-end: the real `vaultmcp serve` binary against a disposable Vaultwarden (TESTING.md §3).
//! Run with `cargo test --test e2e -- --ignored` (requires Docker).
//!
//! The admin CLI requires a TTY, so this test speaks the admin socket protocol directly; the
//! interactive prompts are checked manually (see TESTING.md).
#![forbid(unsafe_code)]
mod common;

use common::{EMAIL, PASSWORD, Vault, strip};
use serde_json::{Value, json};
use std::{
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const TOKEN: &str = "CANARY-MCPTOKEN-0123456789abcdefghijklmnop";

struct Server {
    child: Child,
    socket: PathBuf,
    url: String,
}

impl Server {
    fn start(dir: &Path, vault: &Vault) -> Self {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let socket = dir.join("admin.sock");
        let child = Command::new(env!("CARGO_BIN_EXE_vaultmcp"))
            .arg("serve")
            .env_clear()
            .env("VAULTMCP_LISTEN", format!("127.0.0.1:{port}"))
            .env("VAULTMCP_SERVER_URL", &vault.base)
            .env("VAULTMCP_EMAIL", EMAIL)
            .env("VAULTMCP_DEVICE_ID", common::DEVICE_ID)
            .env("VAULTMCP_TOKEN_FILE", dir.join("token"))
            .env("VAULTMCP_ADMIN_SOCKET", &socket)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            child,
            socket,
            url: format!("http://127.0.0.1:{port}/mcp"),
        }
    }

    async fn admin(&self, request: Value) -> Value {
        let mut stream = tokio::net::UnixStream::connect(&self.socket).await.unwrap();
        stream
            .write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).await.unwrap();
        serde_json::from_str(&line).unwrap()
    }

    async fn wait_ready(&self) {
        for _ in 0..100 {
            if tokio::net::UnixStream::connect(&self.socket).await.is_ok()
                && reqwest::get(&self.url).await.is_ok()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("server did not start");
    }

    /// Sends SIGTERM and returns (exit success, captured logs).
    fn stop(mut self) -> (bool, String) {
        Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap();
        let status = self.child.wait().unwrap();
        let mut logs = String::new();
        self.child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut logs)
            .unwrap();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut logs)
            .unwrap();
        (status.success(), logs)
    }
}

struct Mcp {
    http: reqwest::Client,
    url: String,
    bodies: Vec<String>,
}

impl Mcp {
    async fn call(&mut self, name: &str, args: Value) -> Value {
        let msg = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}});
        let body = self
            .http
            .post(&self.url)
            .bearer_auth(TOKEN)
            .header("accept", "application/json, text/event-stream")
            .json(&msg)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        self.bodies.push(body.clone());
        let v: Value = serde_json::from_str(&body).unwrap();
        v["result"]["structuredContent"].clone()
    }
}

#[tokio::test]
#[ignore = "requires Docker"]
async fn full_flow() {
    let vault = Vault::start().await;
    let (canary_login, note) = vault.seed_canaries().await;
    let g1 = vault
        .seed_login("https://mail.google.com/mail/u/0", "CANARY-USER-a")
        .await;
    let g2 = vault
        .seed_login("accounts.google.com", "CANARY-USER-b")
        .await;
    let gh = vault
        .seed_login(
            "https://github.com/login?return=CANARY-URL",
            "CANARY-USER-c",
        )
        .await;
    let router = vault.seed_login("http://192.168.0.1", "admin").await;
    let before = vault.ciphers().await;

    let dir = std::env::temp_dir().join(format!("vaultmcp-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(dir.join("token"), format!("{TOKEN}\n")).unwrap();
    std::fs::set_permissions(dir.join("token"), std::fs::Permissions::from_mode(0o600)).unwrap();

    let server = Server::start(&dir, &vault);
    server.wait_ready().await;
    let http = reqwest::Client::new();
    let mut mcp = Mcp {
        http: http.clone(),
        url: server.url.clone(),
        bodies: vec![],
    };

    // Unauthenticated access is rejected.
    let r = http
        .post(&server.url)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    // Locked vault: tools answer vault_locked.
    assert_eq!(
        mcp.call("get_stats", json!({})).await["error"],
        "vault_locked"
    );

    // 1-2. Authentication and unlock (wrong password first).
    let bad = server
        .admin(json!({"op":"unlock","password":"wrong"}))
        .await;
    assert_eq!(bad["error"], "unauthorized");
    let ok = server
        .admin(json!({"op":"unlock","password":PASSWORD}))
        .await;
    assert_eq!(ok["status"], "unlocked", "{ok}");
    assert_eq!(
        server.admin(json!({"op":"status"})).await["status"],
        "unlocked"
    );

    // 3. Domains: public registrable only, private IPs excluded by default.
    let page = mcp.call("list_domains", json!({})).await;
    let items = page["items"].as_array().unwrap();
    let domains: Vec<_> = items.iter().filter_map(|i| i["domain"].as_str()).collect();
    assert_eq!(items.len(), 4, "{page}"); // canary login + 2 google + github; router excluded
    assert!(domains.contains(&"example.com") && domains.contains(&"github.com"));
    assert_eq!(domains.iter().filter(|d| **d == "google.com").count(), 2);
    let stats = mcp.call("get_stats", json!({})).await;
    assert_eq!(stats["total_items"], 6, "{stats}");
    assert_eq!(stats["login_items"], 5);
    let google: Vec<_> = items
        .iter()
        .filter(|i| i["domain"] == "google.com")
        .map(|i| i["id"].clone())
        .collect();

    // 4-5. Draft: new folder + move, then freeze into a plan.
    let draft = mcp.call("create_folder", json!({"name":"Google"})).await;
    assert!(draft["error"].is_null(), "{draft}");
    let draft = mcp
        .call("move_items", json!({"item_ids":google,"folder_id":"new_0"}))
        .await;
    assert_eq!(draft["affected_items"], 2, "{draft}");
    let plan = mcp.call("preview_changes", json!({})).await;
    assert_eq!(plan["status"], "pending", "{plan}");
    let plan_id = plan["plan_id"].as_str().unwrap().to_owned();
    let code = plan["approval_code"].as_str().unwrap().to_owned();

    // Approval: wrong code and wrong password do not apply anything.
    let shown = server
        .admin(json!({"op":"show_plan","plan_id":plan_id}))
        .await;
    assert_eq!(shown["status"], "pending");
    assert!(shown["lines"].to_string().contains("google.com"), "{shown}");
    let r = server
        .admin(json!({"op":"approve","plan_id":plan_id,"code":"AAAAAA","password":PASSWORD}))
        .await;
    assert_eq!(r["error"], "unauthorized");
    let r = server
        .admin(json!({"op":"approve","plan_id":plan_id,"code":code,"password":"wrong"}))
        .await;
    assert_eq!(r["error"], "unauthorized");
    assert_eq!(
        vault.ciphers().await,
        before,
        "nothing may change without approval"
    );

    // 6-7. Approve and apply.
    let r = server
        .admin(json!({"op":"approve","plan_id":plan_id,"code":code.to_lowercase(),"password":PASSWORD}))
        .await;
    assert_eq!(r["status"], "applied", "{r}");
    assert_eq!(r["items_moved"], 2);
    let r = server
        .admin(json!({"op":"approve","plan_id":plan_id,"code":code,"password":PASSWORD}))
        .await;
    assert_eq!(r["error"], "plan_expired", "a plan applies once");

    // 8. Integrity: only the folder of the two google items changed.
    let after = vault.ciphers().await;
    assert_eq!(after.len(), before.len());
    let folder = after[&g1]["folderId"].as_str().unwrap().to_owned();
    assert_eq!(after[&g2]["folderId"].as_str(), Some(folder.as_str()));
    for id in [&canary_login, &note, &gh, &router] {
        assert!(after[id]["folderId"].is_null());
    }
    for (id, c) in &after {
        assert_eq!(
            strip(c.clone()),
            strip(before[id].clone()),
            "cipher {id} altered"
        );
    }
    let folders = mcp.call("list_folders", json!({})).await;
    assert_eq!(folders["folders"][0]["name"], "Google", "{folders}");
    assert_eq!(folders["folders"][0]["item_count"], 2);
    assert_eq!(
        mcp.call("preview_changes", json!({"plan_id":plan_id}))
            .await["status"],
        "applied"
    );

    // 9. Lock.
    assert_eq!(server.admin(json!({"op":"lock"})).await["status"], "locked");
    assert_eq!(
        mcp.call("list_domains", json!({})).await["error"],
        "vault_locked"
    );

    // 10. SIGTERM: clean exit; a restart starts locked.
    let (clean, mut logs) = server.stop();
    assert!(clean, "serve must exit 0 on SIGTERM");
    assert!(!dir.join("admin.sock").exists());
    let server = Server::start(&dir, &vault);
    server.wait_ready().await;
    assert_eq!(
        server.admin(json!({"op":"status"})).await["status"],
        "locked"
    );
    let (_, more) = server.stop();
    logs.push_str(&more);

    // No secret, URL, username or vault metadata in responses or logs.
    let leaks = [
        "CANARY",
        "canary",
        "google",
        "github",
        "192.168",
        "example.com",
        PASSWORD,
    ];
    for body in &mcp.bodies {
        assert!(!body.contains("CANARY"), "secret in MCP response: {body}");
    }
    for needle in leaks {
        assert!(!logs.contains(needle), "{needle} in logs: {logs}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
