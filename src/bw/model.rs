//! Minimal deserialization of server JSON. Only fields VaultMCP uses; unknown fields ignored.
//! Rule: nothing here derives `Serialize` or `Debug` (compiler-enforced barrier to leaking).
//! Encrypted strings stay as `EncString` until `vault.rs` decides to decrypt them.

use bitwarden_crypto::EncString;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TokenResponse {
    #[serde(
        rename = "access_token",
        alias = "AccessToken",
        deserialize_with = "secret"
    )]
    pub access_token: zeroize::Zeroizing<String>,
    #[serde(rename = "expires_in", alias = "ExpiresIn")]
    pub expires_in: u64,
    /// Encrypted user key (wrapped with the master key).
    #[serde(alias = "key")]
    pub key: EncString,
    /// Encrypted RSA private key (wrapped with the user key), needed for org keys.
    #[serde(alias = "privateKey")]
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

pub(crate) fn secret<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<zeroize::Zeroizing<String>, D::Error> {
    String::deserialize(d).map(zeroize::Zeroizing::new)
}

super::redacted_debug!(
    TokenResponse,
    Sync,
    Profile,
    ProfileOrg,
    Folder,
    Cipher,
    Login,
    LoginUri
);

#[test]
fn ignores_sensitive_fields() {
    let fixture = serde_json::json!({
        "id":"item", "type":1, "revisionDate":"r", "notes":"CANARY-NOTE-x",
        "fields":[{"value":"CANARY-FIELD-x"}],
        "passwordHistory":[{"password":"CANARY-PW-7f3a"}],
        "login":{
            "password":"CANARY-PW-7f3a", "totp":"CANARY-TOTP-x",
            "fido2Credentials":[{"keyValue":"CANARY-FIDO-x"}]
        }
    });
    let cipher: Cipher = serde_json::from_value(fixture).unwrap();
    assert_eq!(format!("{cipher:?}"), "[redacted]");
    // Exhaustive patterns make any new retained field require review.
    let Cipher {
        id,
        kind,
        folder_id,
        organization_id,
        revision_date,
        deleted_date,
        key,
        login,
    } = cipher;
    assert!(
        id == "item"
            && kind == 1
            && revision_date == "r"
            && folder_id.is_none()
            && organization_id.is_none()
            && deleted_date.is_none()
            && key.is_none()
    );
    let Login { username, uris } = login.unwrap();
    assert!(username.is_none() && uris.is_none());
}
