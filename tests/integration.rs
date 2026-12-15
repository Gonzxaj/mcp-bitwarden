//! Bitwarden API client against a disposable Vaultwarden. Run with
//! `cargo test --test integration -- --ignored` (requires Docker).
#![allow(dead_code, unused_variables)]
#![forbid(unsafe_code)]
#[path = "../src/bw/mod.rs"]
mod bw;
mod common;
#[path = "../src/domain.rs"]
mod domain;
#[path = "../src/error.rs"]
mod error;

use bitwarden_crypto::{HashPurpose, MasterKey};
use bw::{
    CipherId,
    api::{AccessToken, BwApi, LoginOutcome, LoginRequest},
    vault::VaultKeys,
};
use common::{EMAIL, PASSWORD, Vault, strip};
use zeroize::Zeroizing;

#[tokio::test]
#[ignore = "requires Docker"]
async fn move_preserves_cipher_json() {
    let v = Vault::start().await;
    v.seed_canaries().await;
    let api = BwApi::new(v.base.parse().unwrap(), common::DEVICE_ID.into()).unwrap();
    let master = MasterKey::derive(PASSWORD, EMAIL, &api.prelogin(EMAIL).await.unwrap()).unwrap();
    let hash = Zeroizing::new(
        master
            .derive_master_key_hash(PASSWORD.as_bytes(), HashPurpose::ServerAuthorization)
            .to_string(),
    );
    let LoginOutcome::Ok(mut token) = api
        .login(LoginRequest {
            email: EMAIL,
            master_password_hash: &hash,
            second_factor: None,
        })
        .await
        .unwrap()
    else {
        panic!("unexpected challenge")
    };
    let t = AccessToken(std::mem::take(&mut token.access_token));
    let sync = api.sync(&t).await.unwrap();
    let keys = VaultKeys::unlock(&master, PASSWORD.as_bytes(), &token, &sync).unwrap();
    let ids: Vec<_> = sync
        .ciphers
        .iter()
        .map(|c| CipherId(c.id.clone()))
        .collect();
    let before = v.ciphers().await;
    let folder = api
        .create_folder(&t, keys.encrypt_folder_name("test").unwrap())
        .await
        .unwrap();
    api.rename_folder(&t, &folder, keys.encrypt_folder_name("renamed").unwrap())
        .await
        .unwrap();
    api.move_ciphers(&t, &ids, Some(&folder)).await.unwrap();
    let moved = v.ciphers().await;
    assert_eq!(moved.len(), 2);
    for (id, c) in &moved {
        assert_eq!(c["folderId"].as_str(), Some(folder.0.as_str()));
        assert_eq!(
            strip(c.clone()),
            strip(before[id].clone()),
            "cipher changed by move"
        );
    }
    api.move_ciphers(&t, &ids, None).await.unwrap();
    for (id, c) in v.ciphers().await {
        assert!(c["folderId"].is_null());
        assert_eq!(strip(c), strip(before[&id].clone()));
    }
}
