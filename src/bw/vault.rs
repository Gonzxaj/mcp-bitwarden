//! Selective decryption into `VaultSnapshot`. Decrypts ONLY: folder names, login URIs (reduced to
//! `HostKind` immediately) and usernames (reduced to an HMAC `dup_key` immediately).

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
        todo!("phase 2A")
    }
    /// Constant-time check of a re-entered master password (approve flow).
    pub fn verify_password(&self, master: &MasterKey, password: &[u8]) -> bool {
        todo!("phase 2A")
    }
    /// Encrypts a new folder name with the user key.
    pub fn encrypt_folder_name(&self, name: &str) -> Result<EncString> {
        todo!("phase 2A")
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
    todo!("phase 2A")
}
