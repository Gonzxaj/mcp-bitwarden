//! Opaque per-session ids: prefix + base32(HMAC-SHA256(session_key, kind||uuid))[..16].
//! Owner: agent 2B.

pub struct IdCodec {
    key: zeroize::Zeroizing<[u8; 32]>,
}

#[derive(Clone, Copy)]
pub enum Kind {
    Item,
    Folder,
    Plan,
}

impl IdCodec {
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            key: zeroize::Zeroizing::new(key),
        }
    }
    /// `i_…`, `f_…`, `p_…`.
    pub fn encode(&self, kind: Kind, raw: &str) -> String {
        todo!("phase 2B")
    }
    /// Strict format check (prefix, length, alphabet) before any lookup.
    pub fn is_well_formed(kind: Kind, s: &str) -> bool {
        todo!("phase 2B")
    }
}
