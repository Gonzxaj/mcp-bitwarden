//! Local duplicate detection. Owner: agent 2B.
//! A group = same primary public domain AND same `dup_key` (HMAC of normalized username).
//! Items without dup_key never group. Output never contains usernames or keys.

use crate::bw::{CipherId, vault::VaultSnapshot};

pub struct DupGroup<'a> {
    pub domain: &'a str,
    pub items: Vec<&'a CipherId>,
}

pub fn find(snapshot: &VaultSnapshot) -> Vec<DupGroup<'_>> {
    todo!("phase 2B")
}
