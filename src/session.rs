//! In-memory session. Never persisted.

use crate::{
    bw::{
        api::AccessToken,
        vault::{VaultKeys, VaultSnapshot},
    },
    ids::IdCodec,
    plan::{Draft, Plan},
};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

pub struct Unlocked {
    pub keys: VaultKeys,
    /// KDF parameters from prelogin; `approve` re-derives the master key without network.
    pub kdf: bitwarden_crypto::Kdf,
    pub token: AccessToken,
    pub snapshot: VaultSnapshot,
    pub ids: IdCodec,
    pub dup_key_secret: zeroize::Zeroizing<[u8; 32]>,
    pub draft: Draft,
    pub plans: HashMap<String, Plan>,
    pub created: Instant,
    pub last_used: Instant,
}

#[derive(Default)]
pub enum State {
    #[default]
    Locked,
    Unlocked(Box<Unlocked>),
}

/// Shared handle: `Arc<tokio::sync::Mutex<State>>` plus timeouts.
#[derive(Clone)]
pub struct Session {
    inner: std::sync::Arc<tokio::sync::Mutex<State>>,
    ttl: Duration,
    idle: Duration,
    pub(crate) plan_ttl: Duration,
}

impl Session {
    pub fn new(ttl: Duration, idle: Duration) -> Self {
        Self {
            inner: Default::default(),
            ttl,
            idle,
            plan_ttl: Duration::from_secs(900),
        }
    }
    /// Runs `f` on the unlocked state, refreshing `last_used`; `VaultLocked` if locked or expired
    /// (expiry is checked here too, not only by the timer).
    pub async fn with<T>(
        &self,
        f: impl FnOnce(&mut Unlocked) -> crate::error::Result<T>,
    ) -> crate::error::Result<T> {
        let mut state = self.inner.lock().await;
        let now = tokio::time::Instant::now().into_std();
        self.expire(&mut state, now);
        let State::Unlocked(u) = &mut *state else {
            return Err(crate::error::PublicError::VaultLocked.into());
        };
        u.last_used = now;
        f(u)
    }
    /// Whether the session is unlocked, applying expiry but without counting as activity.
    pub async fn is_unlocked(&self) -> bool {
        let mut state = self.inner.lock().await;
        self.expire(&mut state, tokio::time::Instant::now().into_std());
        matches!(*state, State::Unlocked(_))
    }
    pub async fn set_unlocked(&self, u: Unlocked) {
        *self.inner.lock().await = State::Unlocked(Box::new(u));
    }
    /// Drops all state (keys, token, snapshot, plans).
    pub async fn lock(&self) {
        *self.inner.lock().await = State::Locked;
    }
    /// Background task: locks on TTL or idle expiry.
    pub fn spawn_expiry(&self) -> tokio::task::JoinHandle<()> {
        let session = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(5));
            loop {
                tick.tick().await;
                let mut state = session.inner.lock().await;
                session.expire(&mut state, tokio::time::Instant::now().into_std());
            }
        })
    }
    pub fn with_plan_ttl(mut self, ttl: Duration) -> Self {
        self.plan_ttl = ttl;
        self
    }
    fn expire(&self, state: &mut State, now: Instant) {
        if let State::Unlocked(u) = state {
            if now.duration_since(u.created) >= self.ttl
                || now.duration_since(u.last_used) >= self.idle
            {
                *state = State::Locked;
            } else {
                for plan in u.plans.values_mut() {
                    plan.expire(now, self.plan_ttl);
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn fixture() -> Unlocked {
    use crate::bw::{
        CipherId, FolderId,
        vault::{FolderEntry, LoginEntry},
    };
    use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};
    let now = tokio::time::Instant::now().into_std();
    Unlocked {
        keys: VaultKeys {
            user: SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
            orgs: HashMap::new(),
            local_auth_hash: String::from("CANARY-MASTER").into(),
        },
        kdf: bitwarden_crypto::Kdf::default_pbkdf2(),
        token: AccessToken(String::from("CANARY-TOKEN").into()),
        snapshot: VaultSnapshot {
            folders: vec![FolderEntry {
                id: FolderId("CANARY-FOLDER-ID".into()),
                name: "Café".into(),
            }],
            logins: (0..3)
                .map(|i| LoginEntry {
                    id: CipherId(format!("CANARY-ID-{i}")),
                    folder_id: None,
                    revision_date: "CANARY-REV".into(),
                    hosts: vec![crate::domain::classify(
                        "https://u:CANARY-PW@sub.example.org/CANARY-URL",
                    )],
                    dup_key: Some([1; 32].into()),
                })
                .collect(),
            other_item_count: 2,
        },
        ids: IdCodec::new([3; 32]),
        dup_key_secret: [4; 32].into(),
        draft: Draft::default(),
        plans: HashMap::new(),
        created: now,
        last_used: now,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn locks() {
        let s = Session::new(Duration::from_secs(10), Duration::from_secs(6));
        let check = || s.with(|_| Ok(()));
        s.set_unlocked(fixture()).await;
        tokio::time::advance(Duration::from_secs(5)).await;
        check().await.unwrap();
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(
            check().await.unwrap_err().public(),
            crate::error::PublicError::VaultLocked
        );
        s.set_unlocked(fixture()).await;
        tokio::time::advance(Duration::from_secs(6)).await;
        assert!(check().await.is_err());
        s.set_unlocked(fixture()).await;
        s.lock().await;
        assert!(check().await.is_err());
        s.set_unlocked(fixture()).await;
        let task = s.spawn_expiry();
        tokio::time::sleep(Duration::from_secs(11)).await;
        assert!(matches!(*s.inner.lock().await, State::Locked));
        task.abort();
    }
}
