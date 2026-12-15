//! Fixture local. Mantiene Vaultwarden vivo hasta cerrar stdin.
#![forbid(unsafe_code)]
#[path = "../tests/common/mod.rs"]
mod common;

use std::io::{self, Write};

#[tokio::main]
async fn main() {
    let vault = common::Vault::start().await;
    let mut count = 0;
    for line in io::stdin().lines() {
        let total: usize = line.unwrap().parse().unwrap();
        assert!(matches!(total, 100 | 1000 | 10000) && total > count);
        for i in count..total {
            vault
                .seed_login(&format!("https://site{i}.com"), "CANARY-USER-bench")
                .await;
        }
        count = total;
        println!("{} {} {}", vault.base, common::EMAIL, common::DEVICE_ID);
        io::stdout().flush().unwrap();
    }
}
