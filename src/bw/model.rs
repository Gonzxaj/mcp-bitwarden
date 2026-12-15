//! Minimal deserialization of server JSON. Only fields VaultMCP uses; unknown fields ignored.
//! Rule: nothing here derives `Serialize` or `Debug` (compiler-enforced barrier to leaking).
//! Encrypted strings stay as `EncString` until `vault.rs` decides to decrypt them.

use bitwarden_crypto::EncString;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TokenResponse {
    // Plain String: freed memory is wiped by bitwarden-crypto's zeroizing global allocator.
    pub access_token: String,
    pub expires_in: u64,
    /// Encrypted user key (wrapped with the master key).
    pub key: EncString,
    /// Encrypted RSA private key (wrapped with the user key), needed for org keys.
    pub private_key: Option<EncString>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Sync {
    pub profile: Profile,
    pub folders: Vec<Folder>,
    pub ciphers: Vec<Cipher>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub organizations: Vec<ProfileOrg>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileOrg {
    pub id: String,
    /// Org key encrypted with the user's public key.
    pub key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Folder {
    pub id: String,
    pub name: EncString,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Cipher {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: u8,
    pub folder_id: Option<String>,
    pub organization_id: Option<String>,
    pub revision_date: String,
    pub deleted_date: Option<String>,
    /// Per-cipher key (encrypted with user or org key), if present.
    pub key: Option<EncString>,
    pub login: Option<Login>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Login {
    pub username: Option<EncString>,
    pub uris: Option<Vec<LoginUri>>,
    // Deliberately absent: password, totp, fido2Credentials, notes, fields, attachments, history.
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginUri {
    pub uri: Option<EncString>,
}
