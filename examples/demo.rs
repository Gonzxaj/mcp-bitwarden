//! Demo local: Vaultwarden efímero con una bóveda de ejemplo realista (datos ficticios).
//! Imprime `base email device_id` y mantiene el contenedor vivo hasta cerrar stdin.
#![forbid(unsafe_code)]
#[path = "../tests/common/mod.rs"]
mod common;

use serde_json::json;
use std::io::{self, Write};

#[tokio::main]
async fn main() {
    let vault = common::Vault::start().await;
    let work = vault.seed_folder("Trabajo").await;
    let logins = [
        ("https://mail.google.com/mail/u/0", "ana@example.org"),
        ("https://accounts.google.com", "ana@example.org"),
        ("https://drive.google.com", "ana.trabajo@example.org"),
        ("https://github.com/login", "ana-dev"),
        ("https://gitlab.com/users/sign_in", "ana-dev"),
        ("https://www.amazon.com", "ana@example.org"),
        ("https://www.mercadolibre.com.ar", "ana@example.org"),
        ("https://homebanking.bancoejemplo.com.ar/login", "12345678"),
        ("https://www.netflix.com/login", "ana@example.org"),
        ("https://open.spotify.com", "ana@example.org"),
        ("https://twitter.com", "ana_x"),
        ("https://x.com", "ana_x"),
        ("https://aws.amazon.com/console", "ana-admin"),
        ("http://192.168.0.1", "admin"),
        ("https://nas.lan:5001", "admin"),
        ("android://com.ejemplo.app", "ana"),
    ];
    for (uri, user) in logins {
        vault.seed_login(uri, user).await;
    }
    vault
        .post_cipher(json!({
            "type": 1, "folderId": work, "name": vault.enc("jira"),
            "login": {"username": vault.enc("ana"), "uris": [{"uri": vault.enc("https://ejemplo.atlassian.net")}]}
        }))
        .await;
    vault
        .post_cipher(json!({
            "type": 2, "name": vault.enc("nota"), "notes": vault.enc("CANARY-NOTE-x"),
            "secureNote": {"type": 0}
        }))
        .await;
    println!("{} {} {}", vault.base, common::EMAIL, common::DEVICE_ID);
    io::stdout().flush().unwrap();
    for _ in io::stdin().lines() {}
}
