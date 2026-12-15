//! HTTP client for a closed allowlist of endpoints. No other endpoint may be called.
//!
//! - POST /identity/accounts/prelogin
//! - POST /identity/connect/token        (grant_type=password, with optional 2FA / new-device OTP)
//! - GET  /api/sync?excludeDomains=true
//! - POST /api/folders
//! - PUT  /api/folders/{id}
//! - PUT  /api/ciphers/move               (batches of ≤500; never send a cipher object)
//!
//! Timeouts on every request, response bodies capped (e.g. 64 MiB for sync), errors mapped to
//! `crate::error::Error` without external text.

use crate::error::{Error, PublicError};
use base64::prelude::*;
use reqwest::{RequestBuilder, StatusCode};
use serde::Deserialize;
use std::{num::NonZeroU32, time::Duration};

use super::{CipherId, FolderId, model};
use crate::error::Result;
use bitwarden_crypto::{EncString, Kdf};
use zeroize::Zeroizing;

pub struct BwApi {
    http: reqwest::Client,
    base: url::Url,
    device_id: String,
}

pub struct AccessToken(pub Zeroizing<String>);
super::redacted_debug!(AccessToken);

pub enum SecondFactor {
    Totp(Zeroizing<String>),
    /// Bitwarden cloud new-device verification code sent by email.
    NewDeviceOtp(Zeroizing<String>),
}

pub struct LoginRequest<'a> {
    pub email: &'a str,
    /// Base64 master password hash (`HashPurpose::ServerAuthorization`).
    pub master_password_hash: &'a str,
    pub second_factor: Option<SecondFactor>,
}

pub enum LoginOutcome {
    Ok(model::TokenResponse),
    /// The server requires a second factor; `totp_available` tells the CLI what to prompt.
    NeedsSecondFactor {
        totp_available: bool,
        new_device_otp: bool,
    },
}

super::redacted_debug!(BwApi, SecondFactor, LoginRequest<'_>, LoginOutcome);

const MIB: usize = 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Params {
    #[serde(alias = "Kdf")]
    kdf: u8,
    #[serde(alias = "KdfIterations")]
    kdf_iterations: NonZeroU32,
    #[serde(alias = "KdfMemory")]
    kdf_memory: Option<NonZeroU32>,
    #[serde(alias = "KdfParallelism")]
    kdf_parallelism: Option<NonZeroU32>,
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|_| Error::UpstreamMalformed)
}

async fn receive(req: RequestBuilder, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    Ok(read_body(req, limit, false).await?.1)
}
async fn read_body(
    req: RequestBuilder,
    limit: usize,
    login: bool,
) -> Result<(StatusCode, Zeroizing<Vec<u8>>)> {
    let mut res = req.send().await.map_err(|_| Error::UpstreamTransport)?;
    let status = res.status();
    let challenge = login && status == StatusCode::BAD_REQUEST;
    if !status.is_success() && !challenge {
        return Err(Error::UpstreamStatus(status.as_u16()));
    }
    if res.content_length().is_some_and(|n| n > limit as u64) {
        return Err(Error::UpstreamMalformed);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = res.chunk().await.map_err(|_| Error::UpstreamTransport)? {
        if chunk.len() > limit - bytes.len() {
            return Err(Error::UpstreamMalformed);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok((status, bytes))
}

fn challenge(bytes: &[u8]) -> Result<LoginOutcome> {
    let v: serde_json::Value = decode(bytes)?;
    let list = v
        .get("TwoFactorProviders")
        .or_else(|| v.get("twoFactorProviders"))
        .and_then(|p| p.as_array());
    let map = v
        .get("TwoFactorProviders2")
        .or_else(|| v.get("twoFactorProviders2"))
        .and_then(|p| p.as_object());
    let totp_available = list.is_some_and(|l| l.iter().any(|p| p == 0 || p == "0"))
        || map.is_some_and(|m| m.contains_key("0"));
    let new_device_otp = [
        "NewDeviceOtp",
        "newDeviceOtp",
        "NewDeviceVerificationRequired",
        "newDeviceVerificationRequired",
    ]
    .iter()
    .any(|k| v[*k] == true)
        || v["ErrorModel"]["Message"] == "new device verification required"
        || v["error_description"] == "New device verification required.";
    if list.is_none() && map.is_none() && !new_device_otp {
        return Err(PublicError::Unauthorized.into());
    }
    Ok(LoginOutcome::NeedsSecondFactor {
        totp_available,
        new_device_otp,
    })
}

impl BwApi {
    pub fn new(mut base: url::Url, device_id: String) -> Result<Self> {
        // The Compose service name is also supported by Config.
        let local = match base.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            Some(url::Host::Domain("localhost" | "vaultwarden")) => true,
            _ => false,
        };
        if !(base.scheme() == "https" || local && base.scheme() == "http")
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(Error::Config("server URL"));
        }
        if !base.path().ends_with('/') {
            base.path_segments_mut()
                .map_err(|_| Error::Config("server URL"))?
                .push("");
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .no_proxy()
            .build()
            .map_err(|_| Error::UpstreamTransport)?;
        Ok(Self {
            http,
            base,
            device_id,
        })
    }
    fn endpoint(&self, path: &str) -> Result<url::Url> {
        self.base
            .join(path)
            .map_err(|_| Error::Config("server URL"))
    }
    pub async fn prelogin(&self, email: &str) -> Result<Kdf> {
        let req = self
            .http
            .post(self.endpoint("identity/accounts/prelogin")?)
            .json(&serde_json::json!({"email":email}));
        let p: Params = decode(&receive(req, MIB).await?)?;
        let iterations = p.kdf_iterations;
        match (p.kdf, p.kdf_memory, p.kdf_parallelism) {
            (0, _, _) if iterations.get() <= 2_000_000 => Ok(Kdf::PBKDF2 { iterations }),
            (1, Some(memory), Some(parallelism))
                if iterations.get() <= 10 && memory.get() <= 1024 && parallelism.get() <= 16 =>
            {
                Ok(Kdf::Argon2id {
                    iterations,
                    memory,
                    parallelism,
                })
            }
            _ => Err(Error::UpstreamMalformed),
        }
    }
    pub async fn login(&self, req: LoginRequest<'_>) -> Result<LoginOutcome> {
        let body = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.extend_pairs([
                ("grant_type", "password"),
                ("scope", "api offline_access"),
                ("client_id", "cli"),
                ("deviceType", "8"),
                ("deviceIdentifier", &self.device_id),
                ("deviceName", "vaultmcp"),
                ("username", req.email),
                ("password", req.master_password_hash),
            ]);
            match &req.second_factor {
                Some(SecondFactor::Totp(code)) => {
                    form.append_pair("twoFactorToken", code)
                        .append_pair("twoFactorProvider", "0");
                }
                Some(SecondFactor::NewDeviceOtp(code)) => {
                    form.append_pair("newDeviceOtp", code);
                }
                None => {}
            }
            form.finish()
        };
        let post = self
            .http
            .post(self.endpoint("identity/connect/token")?)
            .header("Auth-Email", BASE64_URL_SAFE_NO_PAD.encode(req.email))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body);
        let (status, body) = read_body(post, MIB, true).await?;
        if status == StatusCode::BAD_REQUEST {
            challenge(&body)
        } else {
            decode(&body).map(LoginOutcome::Ok)
        }
    }
    pub async fn sync(&self, t: &AccessToken) -> Result<model::Sync> {
        let req = self
            .http
            .get(self.endpoint("api/sync?excludeDomains=true")?)
            .bearer_auth(t.0.as_str());
        decode(&receive(req, 64 * MIB).await?)
    }
    pub async fn create_folder(&self, t: &AccessToken, name: EncString) -> Result<FolderId> {
        #[derive(Deserialize)]
        struct Created {
            id: String,
        }
        let req = self
            .http
            .post(self.endpoint("api/folders")?)
            .bearer_auth(t.0.as_str())
            .json(&serde_json::json!({"name":name}));
        Ok(FolderId(decode::<Created>(&receive(req, MIB).await?)?.id))
    }
    pub async fn rename_folder(
        &self,
        t: &AccessToken,
        id: &FolderId,
        name: EncString,
    ) -> Result<()> {
        if id.0.is_empty() || !id.0.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
            return Err(Error::UpstreamMalformed);
        }
        let req = self
            .http
            .put(self.endpoint(&format!("api/folders/{}", id.0))?)
            .bearer_auth(t.0.as_str())
            .json(&serde_json::json!({"name":name}));
        receive(req, MIB).await?;
        Ok(())
    }
    pub async fn move_ciphers(
        &self,
        t: &AccessToken,
        ids: &[CipherId],
        folder: Option<&FolderId>,
    ) -> Result<()> {
        for batch in ids.chunks(500) {
            let ids: Vec<_> = batch.iter().map(|id| &id.0).collect();
            let req = self
                .http
                .put(self.endpoint("api/ciphers/move")?)
                .bearer_auth(t.0.as_str())
                .json(&serde_json::json!({"ids":ids,"folderId":folder.map(|id|&id.0)}));
            receive(req, MIB).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Json, Router,
        routing::{get, post, put},
    };
    use serde_json::{Value, json};

    async fn mock(app: Router) -> BwApi {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        BwApi::new(base.parse().unwrap(), "vaultmcp".into()).unwrap()
    }

    #[test]
    fn challenges_and_base_urls() {
        for body in [
            r#"{"TwoFactorProviders":["0"]}"#,
            r#"{"TwoFactorProviders":[0]}"#,
        ] {
            assert!(matches!(
                challenge(body.as_bytes()),
                Ok(LoginOutcome::NeedsSecondFactor {
                    totp_available: true,
                    ..
                })
            ));
        }
        for base in ["http://example.com", "https://a@host", "https://host/?q=x"] {
            assert!(BwApi::new(base.parse().unwrap(), String::new()).is_err());
        }
        let api = BwApi::new("https://example.com/bw".parse().unwrap(), String::new()).unwrap();
        assert!(api.endpoint("api/sync").unwrap().path() == "/bw/api/sync");
    }

    #[tokio::test]
    async fn batches() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let api = mock(Router::new().route(
            "/api/ciphers/move",
            put(move |Json(body): Json<Value>| async move { tx.send(body).unwrap() }),
        ))
        .await;
        let token = AccessToken(Zeroizing::new("CANARY-TOKEN-x".into()));
        for n in [1, 500, 501] {
            let ids: Vec<_> = (0..n).map(|i| CipherId(i.to_string())).collect();
            let folder = (n != 1).then(|| FolderId("folder".into()));
            api.move_ciphers(&token, &ids, folder.as_ref())
                .await
                .unwrap();
            for batch in ids.chunks(500) {
                let expected: Vec<_> = batch.iter().map(|id| &id.0).collect();
                assert!(
                    rx.try_recv().unwrap()
                        == json!({"ids":expected,"folderId":folder.as_ref().map(|f|&f.0)})
                );
            }
            assert!(rx.try_recv().is_err());
        }
    }

    #[tokio::test]
    async fn login_and_limits() {
        let api = mock(
            Router::new()
                .route(
                    "/identity/accounts/prelogin",
                    post(|| async {
                        Json(json!({"kdf":1,"kdfIterations":3,"kdfMemory":64,"kdfParallelism":4}))
                    }),
                )
                .route(
                    "/identity/connect/token",
                    post(|body: String| async move {
                        let form: std::collections::HashMap<_, _> =
                            url::form_urlencoded::parse(body.as_bytes()).collect();
                        assert!(
                            form["grant_type"] == "password"
                                && form["deviceType"] == "8"
                                && form["scope"] == "api offline_access"
                        );
                        let reply = if form.contains_key("twoFactorToken") {
                            assert!(form["twoFactorProvider"] == "0");
                            json!({"ErrorModel":{"Message":"new device verification required"}})
                        } else if form.contains_key("newDeviceOtp") {
                            json!({"error":"CANARY-PW-7f3a"})
                        } else {
                            json!({"TwoFactorProviders2":{"0":null}})
                        };
                        (StatusCode::BAD_REQUEST, Json(reply))
                    }),
                )
                .route("/api/sync", get(|| async { "x".repeat(200) })),
        )
        .await;
        let email = "test@example.com";
        assert!(matches!(
            api.prelogin(email).await.unwrap(),
            Kdf::Argon2id { .. }
        ));
        let request = |second_factor| LoginRequest {
            email,
            master_password_hash: "test",
            second_factor,
        };
        assert!(matches!(
            api.login(request(None)).await.unwrap(),
            LoginOutcome::NeedsSecondFactor {
                totp_available: true,
                ..
            }
        ));
        assert!(matches!(
            api.login(request(Some(SecondFactor::Totp(Zeroizing::new(
                "123".into()
            )))))
            .await
            .unwrap(),
            LoginOutcome::NeedsSecondFactor {
                new_device_otp: true,
                ..
            }
        ));
        assert_eq!(
            api.login(request(Some(SecondFactor::NewDeviceOtp(Zeroizing::new(
                "123".into()
            )))))
            .await
            .unwrap_err()
            .public(),
            PublicError::Unauthorized
        );
        assert!(matches!(
            receive(api.http.get(api.endpoint("api/sync").unwrap()), 100).await,
            Err(Error::UpstreamMalformed)
        ));
    }
}
