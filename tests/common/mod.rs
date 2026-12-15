//! Disposable Vaultwarden fixture shared by integration tests. Talks raw HTTP and uses only
//! bitwarden-crypto, so it does not depend on the code under test. Never point it at a real vault.
#![allow(dead_code)]

use base64::prelude::*;
use bitwarden_crypto::{EncString, HashPurpose, Kdf, KeyEncryptable, MasterKey, UserKey};
use serde_json::{Value, json};
use std::{collections::BTreeMap, process::Command, time::Duration};

pub const IMAGE: &str = "vaultwarden/server:1.34.3@sha256:84fd8a47f58d79a1ad824c27be0a9492750c0fa5216b35c749863093bfa3c3d7";
pub const EMAIL: &str = "vaultmcp@example.com";
pub const PASSWORD: &str = "CANARY-MASTER-7f3a";
pub const DEVICE_ID: &str = "4f1c2b0e-6a8d-4c3e-9b7a-2d5e8f1a0c3b";

pub struct Container(pub String);
impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-f", &self.0]).output();
    }
}

pub fn docker(args: &[&str]) -> String {
    let out = Command::new("docker").args(args).output().expect("docker");
    assert!(out.status.success(), "Docker command failed");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

pub struct Vault {
    _container: Container,
    pub base: String,
    pub http: reqwest::Client,
    pub token: String,
    pub user: UserKey,
}

impl Vault {
    /// Starts Vaultwarden with data in tmpfs, registers the test account and logs in.
    pub async fn start() -> Self {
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
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .no_proxy()
            .build()
            .unwrap();
        for _ in 0..60 {
            let ready = http
                .post(format!("{base}/identity/accounts/prelogin"))
                .json(&json!({ "email": EMAIL }))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success());
            if ready {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let kdf = Kdf::PBKDF2 {
            iterations: 600_000.try_into().unwrap(),
        };
        let master = MasterKey::derive(PASSWORD, EMAIL, &kdf).unwrap();
        let (user, key) = master.make_user_key().unwrap();
        let pair = user.make_key_pair().unwrap();
        let hash = master
            .derive_master_key_hash(PASSWORD.as_bytes(), HashPurpose::ServerAuthorization)
            .to_string();
        let reg = json!({
            "email": EMAIL, "masterPasswordHash": hash, "kdf": 0, "kdfIterations": 600_000,
            "key": key,
            "keys": { "publicKey": pair.public.to_string(), "encryptedPrivateKey": pair.private }
        });
        let status = http
            .post(format!("{base}/api/accounts/register"))
            .json(&reg)
            .send()
            .await
            .unwrap()
            .status();
        assert!(status.is_success(), "register {status}");
        let form = [
            ("grant_type", "password"),
            ("scope", "api offline_access"),
            ("client_id", "cli"),
            ("deviceType", "8"),
            ("deviceIdentifier", "5b9d1e2a-0c4f-4a7b-8e3d-1f6a2c9b7e40"),
            ("deviceName", "fixture"),
            ("username", EMAIL),
            ("password", hash.as_str()),
        ];
        let token: Value = http
            .post(format!("{base}/identity/connect/token"))
            .header("Auth-Email", BASE64_URL_SAFE_NO_PAD.encode(EMAIL))
            .form(&form)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let token = token["access_token"]
            .as_str()
            .expect("fixture login")
            .to_owned();
        Self {
            _container: container,
            base,
            http,
            token,
            user,
        }
    }

    pub fn enc(&self, s: &str) -> EncString {
        s.encrypt_with_key(&self.user.0).unwrap()
    }

    pub async fn post_cipher(&self, cipher: Value) -> String {
        let r = self
            .http
            .post(format!("{}/api/ciphers", self.base))
            .bearer_auth(&self.token)
            .json(&cipher)
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "seed {}", r.status());
        r.json::<Value>().await.unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// A login full of canary secrets (TOTP, passkey, fields, history) plus a secure note.
    pub async fn seed_canaries(&self) -> (String, String) {
        let login = json!({
            "type": 1, "name": self.enc("login"),
            "login": {
                "username": self.enc("CANARY-USER-x"),
                "password": self.enc("CANARY-PW-7f3a"),
                "totp": self.enc("CANARY-TOTP-x"),
                "uris": [
                    {"uri": self.enc("https://sub.example.com/canary-secret-path/CANARY-URL")},
                    {"uri": self.enc("https://printer.lan")},
                    {"uri": self.enc("https://192.168.1.5")}
                ],
                "fido2Credentials": [{"credentialId": self.enc("fake"), "keyValue": self.enc("CANARY-FIDO-x")}]
            },
            "fields": [{"type": 0, "name": self.enc("name"), "value": self.enc("CANARY-FIELD-x")}],
            "passwordHistory": [{"password": self.enc("CANARY-OLDPW-x"), "lastUsedDate": "2025-01-01T00:00:00Z"}]
        });
        let note = json!({
            "type": 2, "name": self.enc("note"), "notes": self.enc("CANARY-NOTE-x"),
            "secureNote": {"type": 0}
        });
        (self.post_cipher(login).await, self.post_cipher(note).await)
    }

    /// A plain login with one URI and a canary username.
    pub async fn seed_login(&self, uri: &str, username: &str) -> String {
        self.post_cipher(json!({
            "type": 1, "name": self.enc("item"),
            "login": {
                "username": self.enc(username),
                "password": self.enc("CANARY-PW-7f3a"),
                "uris": [{"uri": self.enc(uri)}]
            }
        }))
        .await
    }

    /// Raw sync ciphers by id, without fields a folder move legitimately changes.
    pub async fn ciphers(&self) -> BTreeMap<String, Value> {
        let data: Value = self
            .http
            .get(format!("{}/api/sync?excludeDomains=true", self.base))
            .bearer_auth(&self.token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        data["ciphers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| (c["id"].as_str().unwrap().to_owned(), c.clone()))
            .collect()
    }
}

/// Removes the fields a move may change: folder, revision and per-request view flags.
pub fn strip(mut c: Value) -> Value {
    for f in ["folderId", "revisionDate", "object", "edit", "viewPassword"] {
        c.as_object_mut().unwrap().remove(f);
    }
    c
}

impl Vault {
    pub async fn seed_folder(&self, name: &str) -> String {
        self.http
            .post(format!("{}/api/folders", self.base))
            .bearer_auth(&self.token)
            .json(&json!({"name":self.enc(name)}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// Vaultwarden 1.34.3, core/ciphers.rs: post_attachment_v2 returns an API-relative URL.
    pub async fn seed_attachment(&self, id: &str, bytes: &[u8]) {
        let path = format!("/ciphers/{id}/attachment");
        let metadata = json!({
            "fileName": self.enc("CANARY-file"),
            "key": self.enc("CANARY-key"),
            "fileSize": bytes.len()
        });
        let upload = self
            .http
            .post(format!("{}/api{path}/v2", self.base))
            .bearer_auth(&self.token)
            .json(&metadata)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        assert_eq!(upload["fileUploadType"], 0);
        let url = upload["url"].as_str().unwrap();
        assert!(url == format!("{path}/{}", upload["attachmentId"].as_str().unwrap()));
        // reqwest is built without its multipart feature.
        let mut body = b"--vault-boundary\r\nContent-Disposition: form-data; name=\"data\"; filename=\"fixture.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n".to_vec();
        body.extend_from_slice(bytes);
        body.extend_from_slice(b"\r\n--vault-boundary--\r\n");
        self.http
            .post(format!("{}/api{url}", self.base))
            .bearer_auth(&self.token)
            .header(
                "content-type",
                "multipart/form-data; boundary=vault-boundary",
            )
            .body(body)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
}
