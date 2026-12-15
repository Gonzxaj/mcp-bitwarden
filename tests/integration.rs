//! Only the disposable Docker fixture may register accounts and seed encrypted ciphers.
#![allow(dead_code, unused_variables)]
#![forbid(unsafe_code)]
#[path = "../src/bw/mod.rs"]
mod bw;
#[path = "../src/domain.rs"]
mod domain;
#[path = "../src/error.rs"]
mod error;

use bitwarden_crypto::{EncString, HashPurpose, Kdf, KeyEncryptable, MasterKey};
use bw::{
    CipherId,
    api::{AccessToken, BwApi, LoginOutcome, LoginRequest},
    vault::VaultKeys,
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, process::Command, time::Duration};
use zeroize::Zeroizing;

const IMAGE: &str = "vaultwarden/server:1.34.3@sha256:84fd8a47f58d79a1ad824c27be0a9492750c0fa5216b35c749863093bfa3c3d7";
const EMAIL: &str = "vaultmcp@example.com";

struct Container(String);
impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-f", &self.0]).output();
    }
}
fn docker(args: &[&str]) -> String {
    let out = Command::new("docker").args(args).output().expect("docker");
    assert!(out.status.success(), "Docker command failed");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}
async fn raw(
    http: &reqwest::Client,
    base: &str,
    t: &AccessToken,
    folder: Option<&str>,
) -> BTreeMap<String, Value> {
    let data: Value = http
        .get(format!("{base}/api/sync?excludeDomains=true"))
        .bearer_auth(t.0.as_str())
        .send()
        .await
        .ok()
        .unwrap()
        .json()
        .await
        .ok()
        .unwrap();
    let mut result = BTreeMap::new();
    for mut item in data["ciphers"].as_array().unwrap().clone() {
        assert!(item["folderId"].as_str() == folder);
        if item["type"] == 1 {
            assert!(
                item["login"]["fido2Credentials"][0]["keyValue"].is_string()
                    && item["passwordHistory"][0]["password"].is_string()
                    && item["fields"][0]["value"].is_string()
                    && item["login"]["totp"].is_string()
            );
        }
        for field in ["folderId", "revisionDate", "object", "edit", "viewPassword"] {
            item.as_object_mut().unwrap().remove(field);
        }
        result.insert(item["id"].as_str().unwrap().to_owned(), item);
    }
    assert_eq!(result.len(), 2);
    result
}

#[tokio::test]
#[ignore = "requires Docker"]
async fn move_preserves_cipher_json() {
    let container = Container(docker(&[
        "run",
        "--rm",
        "-d",
        "--tmpfs",
        "/data",
        "-e",
        "SIGNUPS_ALLOWED=true",
        "-p",
        "127.0.0.1::80",
        IMAGE,
    ]));
    let addr = docker(&["port", &container.0, "80/tcp"]);
    assert!(addr.starts_with("127.0.0.1:"));
    let base = format!("http://{addr}");
    let api = BwApi::new(base.parse().unwrap(), "vaultmcp".into()).unwrap();
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap();
    let pw = Zeroizing::new("CANARY-MASTER-7f3a".to_owned());
    let master = MasterKey::derive(
        &pw,
        EMAIL,
        &Kdf::PBKDF2 {
            iterations: 100000.try_into().unwrap(),
        },
    )
    .unwrap();
    let (user, key) = master.make_user_key().unwrap();
    let pair = user.make_key_pair().unwrap();
    let hash = |m: &MasterKey| {
        Zeroizing::new(
            m.derive_master_key_hash(pw.as_bytes(), HashPurpose::ServerAuthorization)
                .to_string(),
        )
    };
    for _ in 0..60 {
        if api.prelogin(EMAIL).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let reg = json!({
        "email": EMAIL, "masterPasswordHash": hash(&master).as_str(),
        "kdf": 0, "kdfIterations": 100000, "key": key,
        "keys": {"publicKey": pair.public.to_string(), "encryptedPrivateKey": pair.private}
    });
    let status = http
        .post(format!("{base}/api/accounts/register"))
        .json(&reg)
        .send()
        .await
        .ok()
        .unwrap()
        .status();
    assert!(status.is_success(), "register {status}");
    let master = MasterKey::derive(&pw, EMAIL, &api.prelogin(EMAIL).await.unwrap()).unwrap();
    let LoginOutcome::Ok(mut token) = api
        .login(LoginRequest {
            email: EMAIL,
            master_password_hash: &hash(&master),
            second_factor: None,
        })
        .await
        .unwrap()
    else {
        panic!("unexpected challenge")
    };
    let t = AccessToken(std::mem::take(&mut token.access_token));
    let enc = |s: &str| -> EncString { s.encrypt_with_key(&user.0).unwrap() };
    let login = json!({
        "type": 1, "name": enc("login"),
        "login": {
            "username": enc("CANARY-USER-x"),
            "password": enc("CANARY-PW-7f3a"),
            "totp": enc("CANARY-TOTP-x"),
            "uris": [
                {"uri": enc("https://example.com/canary-secret-path/CANARY-URL")},
                {"uri": enc("https://printer.lan")},
                {"uri": enc("https://192.168.1.5")}
            ],
            "fido2Credentials": [{"credentialId": enc("fake"), "keyValue": enc("CANARY-FIDO-x")}]
        },
        "fields": [{"type": 0, "name": enc("name"), "value": enc("CANARY-FIELD-x")}],
        "passwordHistory": [{"password": enc("old"), "lastUsedDate": "2025-01-01T00:00:00Z"}]
    });
    let note =
        json!({"type":2,"name":enc("note"),"notes":enc("CANARY-NOTE-x"),"secureNote":{"type":0}});
    for obj in [login, note] {
        let status = http
            .post(format!("{base}/api/ciphers"))
            .bearer_auth(t.0.as_str())
            .json(&obj)
            .send()
            .await
            .ok()
            .unwrap()
            .status();
        assert!(status.is_success(), "seed {status}");
    }
    let sync = api.sync(&t).await.unwrap();
    let keys = VaultKeys::unlock(&master, pw.as_bytes(), &token, &sync).unwrap();
    let ids: Vec<_> = sync
        .ciphers
        .iter()
        .map(|c| CipherId(c.id.clone()))
        .collect();
    let before = raw(&http, &base, &t, None).await;
    let folder = api
        .create_folder(&t, keys.encrypt_folder_name("test").unwrap())
        .await
        .unwrap();
    api.rename_folder(&t, &folder, keys.encrypt_folder_name("renamed").unwrap())
        .await
        .unwrap();
    api.move_ciphers(&t, &ids, Some(&folder)).await.unwrap();
    let after = api.sync(&t).await.unwrap();
    assert!(
        after.ciphers.len() == 2
            && after
                .ciphers
                .iter()
                .all(|c| c.folder_id.as_ref() == Some(&folder.0))
    );
    assert!(before == raw(&http, &base, &t, Some(&folder.0)).await);
    api.move_ciphers(&t, &ids, None).await.unwrap();
    assert!(before == raw(&http, &base, &t, None).await);
}
