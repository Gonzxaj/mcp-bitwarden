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

impl BwApi {
    pub fn new(base: url::Url, device_id: String) -> Result<Self> {
        todo!("phase 2A")
    }
    pub async fn prelogin(&self, email: &str) -> Result<Kdf> {
        todo!("phase 2A")
    }
    pub async fn login(&self, req: LoginRequest<'_>) -> Result<LoginOutcome> {
        todo!("phase 2A")
    }
    pub async fn sync(&self, t: &AccessToken) -> Result<model::Sync> {
        todo!("phase 2A")
    }
    pub async fn create_folder(&self, t: &AccessToken, name: EncString) -> Result<FolderId> {
        todo!("phase 2A")
    }
    pub async fn rename_folder(
        &self,
        t: &AccessToken,
        id: &FolderId,
        name: EncString,
    ) -> Result<()> {
        todo!("phase 2A")
    }
    /// `folder = None` moves to "no folder". Splits into batches of ≤500.
    pub async fn move_ciphers(
        &self,
        t: &AccessToken,
        ids: &[CipherId],
        folder: Option<&FolderId>,
    ) -> Result<()> {
        todo!("phase 2A")
    }
}
