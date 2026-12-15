//! Local duplicate detection. Owner: agent 2B.
//! A group = same primary public domain AND same `dup_key` (HMAC of normalized username).
//! Items without dup_key never group. Output never contains usernames or keys.

use crate::bw::{CipherId, vault::VaultSnapshot};

pub struct DupGroup<'a> {
    pub domain: &'a str,
    pub items: Vec<&'a CipherId>,
}

pub fn find(snapshot: &VaultSnapshot) -> Vec<DupGroup<'_>> {
    let mut groups = std::collections::BTreeMap::new();
    for item in &snapshot.logins {
        if let (Some(domain), Some(key)) =
            (crate::domain::primary(&item.hosts), item.dup_key.as_deref())
        {
            groups
                .entry((domain, key))
                .or_insert_with(Vec::new)
                .push(&item.id);
        }
    }
    groups
        .into_iter()
        .filter(|(_, items)| items.len() > 1)
        .map(|((domain, _), items)| DupGroup { domain, items })
        .collect()
}

#[test]
fn grouping() {
    let mut s = crate::session::fixture().snapshot;
    s.logins[2].dup_key = Some([2; 32].into());
    assert_eq!(find(&s)[0].items.len(), 2);
    s.logins[1].hosts.clear();
    assert!(find(&s).is_empty());
    s.logins[1].hosts = vec![crate::domain::classify("example.net")];
    assert!(find(&s).is_empty());
    s.logins[1].dup_key = None;
    s.logins[0].dup_key = None;
    assert!(find(&s).is_empty());
}
