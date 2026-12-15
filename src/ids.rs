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
        use hmac::{Hmac, KeyInit, Mac};
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(self.key.as_ref()).expect("HMAC key");
        mac.update(kind.prefix().as_bytes());
        mac.update(raw.as_bytes());
        let digest = mac.finalize().into_bytes();
        format!(
            "{}{}",
            kind.prefix(),
            data_encoding::BASE32_NOPAD
                .encode(&digest[..10])
                .to_ascii_lowercase()
        )
    }
    /// Strict format check (prefix, length, alphabet) before any lookup.
    pub fn is_well_formed(kind: Kind, s: &str) -> bool {
        s.len() == 18
            && s.strip_prefix(kind.prefix()).is_some_and(|tail| {
                tail.bytes()
                    .all(|c| c.is_ascii_lowercase() || matches!(c, b'2'..=b'7'))
            })
    }
}
impl Kind {
    fn prefix(self) -> &'static str {
        match self {
            Self::Item => "i_",
            Self::Folder => "f_",
            Self::Plan => "p_",
        }
    }
}
#[test]
fn opaque() {
    let c = IdCodec::new([1; 32]);
    for k in [Kind::Item, Kind::Folder, Kind::Plan] {
        let s = c.encode(k, "raw");
        assert!(IdCodec::is_well_formed(k, &s));
        assert_ne!(s, IdCodec::new([2; 32]).encode(k, "raw"));
        for bad in [
            &s[..17],
            &s.to_uppercase(),
            &format!("{}{}", k.prefix(), "1".repeat(16)),
        ] {
            assert!(!IdCodec::is_well_formed(k, bad))
        }
    }
    assert_ne!(
        c.encode(Kind::Item, "raw")[2..],
        c.encode(Kind::Folder, "raw")[2..]
    );
}
