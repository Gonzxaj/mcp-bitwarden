//! Selective decryption into `VaultSnapshot`. Decrypts ONLY: folder names, login URIs (reduced to
//! `HostKind` immediately) and usernames (reduced to an HMAC `dup_key` immediately).

use crate::error::Error;
use bitwarden_crypto::{
    BitwardenLegacyKeyBytes, HashPurpose, KeyDecryptable, KeyEncryptable, Pkcs8PrivateKeyBytes,
    PrivateKey, UnsignedSharedKey,
};
use hmac::{Hmac, KeyInit, Mac};
use subtle::ConstantTimeEq;

use super::{CipherId, FolderId, OrgId, model};
use crate::{domain::HostKind, error::Result};
use bitwarden_crypto::{EncString, MasterKey, SymmetricCryptoKey};
use std::{collections::HashMap, time::Instant};
use zeroize::Zeroizing;

/// Key material for one unlocked session. Dropped (and zeroized by the crate) on lock.
pub struct VaultKeys {
    pub user: SymmetricCryptoKey,
    pub orgs: HashMap<OrgId, SymmetricCryptoKey>,
    /// `MasterKey::derive_master_key_hash(.., HashPurpose::LocalAuthorization)`; used by `approve`.
    pub local_auth_hash: Zeroizing<String>,
}

impl VaultKeys {
    /// Derives the master key, decrypts the user key, private key and org keys.
    pub fn unlock(
        master: &MasterKey,
        password: &[u8],
        token: &model::TokenResponse,
        sync: &model::Sync,
    ) -> Result<Self> {
        let user = master
            .decrypt_user_key(token.key.clone())
            .map_err(|_| Error::Crypto)?;
        let mut orgs = HashMap::new();
        if let Some(enc) = &token.private_key {
            let der: Vec<u8> = enc.decrypt_with_key(&user).map_err(|_| Error::Crypto)?;
            let private = PrivateKey::from_der(&Pkcs8PrivateKeyBytes::from(der))
                .map_err(|_| Error::Crypto)?;
            for org in &sync.profile.organizations {
                let Some(wrapped) = org
                    .key
                    .as_ref()
                    .and_then(|s| s.parse::<UnsignedSharedKey>().ok())
                else {
                    continue;
                };
                #[allow(deprecated)] // Legacy RSA organization keys in the sync protocol.
                if let Ok(key) = wrapped.decapsulate_key_unsigned(&private) {
                    orgs.insert(OrgId(org.id.clone()), key);
                }
            }
        }
        Ok(Self {
            user,
            orgs,
            local_auth_hash: local_hash(master, password),
        })
    }
    /// Constant-time check of a re-entered master password (approve flow).
    pub fn verify_password(&self, master: &MasterKey, password: &[u8]) -> bool {
        self.local_auth_hash
            .as_bytes()
            .ct_eq(local_hash(master, password).as_bytes())
            .into()
    }
    /// Encrypts a new folder name with the user key.
    pub fn encrypt_folder_name(&self, name: &str) -> Result<EncString> {
        name.encrypt_with_key(&self.user).map_err(|_| Error::Crypto)
    }
}

pub struct FolderEntry {
    pub id: FolderId,
    /// Decrypted, untrusted. Sanitized only at output time.
    pub name: String,
}

pub struct LoginEntry {
    pub id: CipherId,
    pub folder_id: Option<FolderId>,
    pub revision_date: String,
    pub hosts: Vec<HostKind>,
    pub dup_key: Option<Zeroizing<[u8; 32]>>,
    pub org_owned: bool,
}

pub struct VaultSnapshot {
    pub taken_at: Instant,
    pub folders: Vec<FolderEntry>,
    pub logins: Vec<LoginEntry>,
    /// Non-login, non-deleted items: counted only.
    pub other_item_count: usize,
}

/// Builds the snapshot. Skips deleted items. Undecryptable items become `hosts = []`
/// (stay unclassified) instead of failing the whole sync.
/// `dup_key_secret` is a per-session random key for HMAC over the normalized username.
pub fn snapshot(
    keys: &VaultKeys,
    sync: &model::Sync,
    dup_key_secret: &[u8; 32],
) -> Result<VaultSnapshot> {
    let folders = sync
        .folders
        .iter()
        .map(|f| {
            Ok(FolderEntry {
                id: FolderId(f.id.clone()),
                name: f
                    .name
                    .decrypt_with_key(&keys.user)
                    .map_err(|_| Error::Crypto)?,
            })
        })
        .collect::<Result<_>>()?;
    let mut logins = Vec::new();
    let mut other_item_count = 0;
    for c in sync.ciphers.iter().filter(|c| c.deleted_date.is_none()) {
        if c.kind != 1 {
            other_item_count += 1;
            continue;
        }
        let mut entry = LoginEntry {
            id: CipherId(c.id.clone()),
            folder_id: c.folder_id.clone().map(FolderId),
            org_owned: c.organization_id.is_some(),
            revision_date: c.revision_date.clone(),
            hosts: vec![],
            dup_key: None,
        };
        if populate(keys, c, dup_key_secret, &mut entry).is_none() {
            entry.hosts.clear();
            entry.dup_key = None;
        }
        logins.push(entry);
    }
    Ok(VaultSnapshot {
        taken_at: Instant::now(),
        folders,
        logins,
        other_item_count,
    })
}

super::redacted_debug!(VaultKeys, FolderEntry, LoginEntry, VaultSnapshot);

fn local_hash(master: &MasterKey, password: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(
        master
            .derive_master_key_hash(password, HashPurpose::LocalAuthorization)
            .to_string(),
    )
}

fn populate(
    keys: &VaultKeys,
    c: &model::Cipher,
    secret: &[u8; 32],
    entry: &mut LoginEntry,
) -> Option<()> {
    let login = c.login.as_ref()?;
    let owner = match &c.organization_id {
        Some(id) => keys.orgs.get(&OrgId(id.clone()))?,
        None => &keys.user,
    };
    let item;
    let key = if let Some(enc) = &c.key {
        let raw: Vec<u8> = enc.decrypt_with_key(owner).ok()?;
        item = SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(raw)).ok()?;
        &item
    } else {
        owner
    };
    if let Some(enc) = &login.username {
        let username: Zeroizing<String> = Zeroizing::new(enc.decrypt_with_key(key).ok()?);
        let normalized = Zeroizing::new(username.trim().to_lowercase());
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret).ok()?;
        mac.update(normalized.as_bytes());
        entry.dup_key = Some(Zeroizing::new(mac.finalize().into_bytes().into()));
    }
    for enc in login.uris.iter().flatten().filter_map(|u| u.uri.as_ref()) {
        let uri: Zeroizing<String> = Zeroizing::new(enc.decrypt_with_key(key).ok()?);
        entry.hosts.push(crate::domain::classify(&uri));
    }
    Some(())
}

#[test]
fn unlock_roundtrip_and_snapshot() {
    use bitwarden_crypto::Kdf;
    let pw = "CANARY-MASTER-x";
    let master = MasterKey::derive(
        pw,
        "test@example.com",
        &Kdf::PBKDF2 {
            iterations: 5000.try_into().unwrap(),
        },
    )
    .unwrap();
    let (user, key) = master.make_user_key().unwrap();
    let pair = user.make_key_pair().unwrap();
    let public = bitwarden_crypto::PublicKey::from_der(
        &bitwarden_crypto::SpkiPublicKeyBytes::from(&pair.public),
    )
    .unwrap();
    let (org, _) = master.make_user_key().unwrap();
    #[allow(deprecated)]
    let wrapped = UnsignedSharedKey::encapsulate_key_unsigned(&org.0, &public).unwrap();
    let token = model::TokenResponse {
        access_token: Zeroizing::default(),
        expires_in: 60,
        key,
        private_key: Some(pair.private),
    };
    let mut sync: model::Sync =
        serde_json::from_str(r#"{"profile":{"organizations":[]},"folders":[],"ciphers":[]}"#)
            .unwrap();
    sync.profile.organizations.push(model::ProfileOrg {
        id: "org".into(),
        key: Some(wrapped.to_string()),
    });
    let keys = VaultKeys::unlock(&master, pw.as_bytes(), &token, &sync).unwrap();
    assert!(keys.verify_password(&master, pw.as_bytes()));
    assert!(!keys.verify_password(&master, b"wrong"));
    let enc = |s: &str| keys.encrypt_folder_name(s).unwrap();
    sync.folders.push(model::Folder {
        id: "f".into(),
        name: enc("Test"),
    });
    for (i, name) in [" CANARY-USER-x ", "canary-user-x", "x", "y", "z"]
        .iter()
        .enumerate()
    {
        sync.ciphers.push(model::Cipher {
            id: i.to_string(),
            kind: if i == 3 { 2 } else { 1 },
            folder_id: None,
            revision_date: "r".into(),
            organization_id: (i == 2).then(String::new),
            deleted_date: (i == 4).then(String::new),
            key: None,
            login: Some(model::Login {
                username: Some(enc(name)),
                uris: None,
            }),
        });
    }
    // Use a 64-byte ASCII fixture to wrap a legacy key via the public string API.
    let raw = "a".repeat(64);
    let item =
        SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(raw.as_bytes())).unwrap();
    let c = &mut sync.ciphers[1];
    c.organization_id = Some("org".into());
    c.key = Some(raw.encrypt_with_key(&org.0).unwrap());
    c.login.as_mut().unwrap().username = Some("canary-user-x".encrypt_with_key(&item).unwrap());
    let snap = snapshot(&keys, &sync, &[1; 32]).unwrap();
    assert!(snap.folders[0].name == "Test");
    assert_eq!((snap.logins.len(), snap.other_item_count), (3, 1));
    assert!(snap.logins[0].dup_key.is_some() && snap.logins[0].dup_key == snap.logins[1].dup_key);
    sync.ciphers[1].login.as_mut().unwrap().uris = Some(vec![model::LoginUri {
        uri: Some(EncString::from("corrupt")),
    }]);
    let broken = snapshot(&keys, &sync, &[1; 32]).unwrap();
    assert!(broken.logins[1].dup_key.is_none() && broken.logins[1].hosts.is_empty());
    assert!(snap.logins[2].dup_key.is_none() && snap.logins[2].hosts.is_empty());
}
