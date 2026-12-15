//! In-memory session. Owner: agent 2A. Never persisted.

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
}

impl Session {
    pub fn new(ttl: Duration, idle: Duration) -> Self {
        Self {
            inner: Default::default(),
            ttl,
            idle,
        }
    }
    /// Runs `f` on the unlocked state, refreshing `last_used`; `VaultLocked` if locked or expired
    /// (expiry is checked here too, not only by the timer).
    pub async fn with<T>(
        &self,
        f: impl FnOnce(&mut Unlocked) -> crate::error::Result<T>,
    ) -> crate::error::Result<T> {
        todo!("phase 2A")
    }
    pub async fn set_unlocked(&self, u: Unlocked) {
        todo!("phase 2A")
    }
    /// Drops all state (keys, token, snapshot, plans).
    pub async fn lock(&self) {
        *self.inner.lock().await = State::Locked;
    }
    /// Background task: locks on TTL or idle expiry.
    pub fn spawn_expiry(&self) -> tokio::task::JoinHandle<()> {
        todo!("phase 2A")
    }
}
