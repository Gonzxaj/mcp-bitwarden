//! Draft → frozen plan → apply. Owner: agent 2B (data model, validation, conflicts);
//! `apply` wiring in phase 3.

use crate::bw::{CipherId, FolderId};
use std::{collections::HashMap, time::Instant};

#[derive(Clone)]
pub enum Target {
    Existing(FolderId),
    /// Index into the draft's `CreateFolder` ops, exposed to the client as `new_N`.
    New(usize),
    NoFolder,
}

#[derive(Clone)]
pub enum Op {
    CreateFolder { name: String },
    RenameFolder { id: FolderId, name: String },
    Move { ids: Vec<CipherId>, target: Target },
}

#[derive(Default)]
pub struct Draft {
    pub ops: Vec<Op>,
}

pub enum Status {
    Pending,
    Applied,
    Rejected,
    Failed(crate::error::PublicError),
    Expired,
}

pub struct Plan {
    pub ops: Vec<Op>,
    /// 6 chars from an unambiguous alphabet; shown to the agent and typed by the human.
    pub approval_code: String,
    /// Per affected item: (folder at freeze time, revision_date at freeze time).
    pub base: HashMap<CipherId, (Option<FolderId>, String)>,
    pub created: Instant,
    pub status: Status,
}

pub enum Conflict {
    FolderNameExists,
    ItemAlreadyInTarget,
    UnknownItem,
    UnknownFolder,
    ItemChanged,
}

use crate::{
    bw::vault::VaultSnapshot,
    error::{PublicError::*, Result},
    mcp::{MAX_ITEMS_PER_MOVE, MAX_NAME_CHARS},
};
use std::collections::HashSet;
use unicode_general_category::{GeneralCategory, get_general_category};
use unicode_normalization::UnicodeNormalization;

pub fn control(c: char) -> bool {
    matches!(
        get_general_category(c),
        GeneralCategory::Control | GeneralCategory::Format
    )
}
fn normalized(name: &str) -> String {
    name.trim()
        .nfc()
        .collect::<String>()
        .to_lowercase()
        .nfc()
        .collect()
}
/// Normalized names of existing folders, except `skip` (folders being renamed free their name).
fn names(s: &VaultSnapshot, skip: &[&FolderId]) -> HashSet<String> {
    s.folders
        .iter()
        .filter(|f| !skip.contains(&&f.id))
        .map(|f| normalized(&f.name))
        .collect()
}
impl Draft {
    fn name(&self, s: &VaultSnapshot, name: &str, renaming: Option<&FolderId>) -> Result<String> {
        if name.chars().any(control) || !(1..=MAX_NAME_CHARS).contains(&name.trim().chars().count())
        {
            return Err(InvalidParameter.into());
        }
        let key = normalized(name);
        if names(s, renaming.as_slice()).contains(&key)
            || self.ops.iter().any(|op| match op {
                Op::CreateFolder { name } | Op::RenameFolder { name, .. } => {
                    normalized(name) == key
                }
                _ => false,
            })
        {
            return Err(Conflict.into());
        }
        Ok(name.trim().into())
    }
    pub fn create(&mut self, s: &VaultSnapshot, name: &str) -> Result<()> {
        let name = self.name(s, name, None)?;
        self.ops.push(Op::CreateFolder { name });
        Ok(())
    }
    pub fn rename(&mut self, s: &VaultSnapshot, id: FolderId, name: &str) -> Result<()> {
        if !s.folders.iter().any(|f| f.id == id) {
            return Err(NotFound.into());
        }
        if self
            .ops
            .iter()
            .any(|o| matches!(o,Op::RenameFolder{id:i,..} if i==&id))
        {
            return Err(Conflict.into());
        }
        let name = self.name(s, name, Some(&id))?;
        self.ops.push(Op::RenameFolder { id, name });
        Ok(())
    }
    pub fn move_items(
        &mut self,
        s: &VaultSnapshot,
        ids: Vec<CipherId>,
        target: Target,
    ) -> Result<()> {
        if !(1..=MAX_ITEMS_PER_MOVE).contains(&ids.len()) {
            return Err(InvalidParameter.into());
        }
        let selected: HashSet<_> = ids.iter().collect();
        if selected.len() != ids.len() {
            return Err(InvalidParameter.into());
        }
        if s.logins.iter().filter(|l| selected.contains(&l.id)).count() != ids.len() {
            return Err(NotFound.into());
        }
        if self
            .ops
            .iter()
            .any(|op| matches!(op,Op::Move{ids,..} if ids.iter().any(|i|selected.contains(i))))
        {
            return Err(Conflict.into());
        }
        match &target {
            Target::Existing(id) if !s.folders.iter().any(|f| &f.id == id) => {
                return Err(NotFound.into());
            }
            Target::New(i)
                if *i
                    >= self
                        .ops
                        .iter()
                        .filter(|o| matches!(o, Op::CreateFolder { .. }))
                        .count() =>
            {
                return Err(NotFound.into());
            }
            _ => {}
        }
        self.ops.push(Op::Move { ids, target });
        Ok(())
    }
}
pub fn freeze(draft: Draft, snapshot: &VaultSnapshot) -> Plan {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut affected = HashSet::new();
    for op in &draft.ops {
        if let Op::Move { ids, .. } = op {
            affected.extend(ids.iter());
        }
    }
    let base = snapshot
        .logins
        .iter()
        .filter(|l| affected.contains(&l.id))
        .map(|l| (l.id.clone(), (l.folder_id.clone(), l.revision_date.clone())))
        .collect();
    Plan {
        ops: draft.ops,
        base,
        approval_code: rand::random::<[u8; 6]>()
            .map(|b| ALPHABET[(b & 31) as usize] as char)
            .into_iter()
            .collect(),
        created: tokio::time::Instant::now().into_std(),
        status: Status::Pending,
    }
}
impl Plan {
    pub fn expire(&mut self, now: Instant, ttl: std::time::Duration) {
        if matches!(self.status, Status::Pending) && now.duration_since(self.created) >= ttl {
            self.status = Status::Expired
        }
    }
}
pub fn validate_against(plan: &Plan, s: &VaultSnapshot) -> Result<(), Vec<Conflict>> {
    let mut errors = vec![];
    let renamed: Vec<_> = plan
        .ops
        .iter()
        .filter_map(|op| match op {
            Op::RenameFolder { id, .. } => Some(id),
            _ => None,
        })
        .collect();
    let mut used = names(s, &renamed);
    let folders: HashSet<_> = s.folders.iter().map(|f| &f.id).collect();
    let items: HashMap<_, _> = s.logins.iter().map(|l| (&l.id, l)).collect();
    let mut created = 0;
    for op in &plan.ops {
        match op {
            Op::CreateFolder { name } | Op::RenameFolder { name, .. } => {
                if !used.insert(normalized(name)) {
                    errors.push(Conflict::FolderNameExists)
                }
                if let Op::RenameFolder { id, .. } = op {
                    if !folders.contains(id) {
                        errors.push(Conflict::UnknownFolder)
                    }
                } else {
                    created += 1
                }
            }
            Op::Move { ids, target } => {
                match target {
                    Target::Existing(id) if !folders.contains(id) => {
                        errors.push(Conflict::UnknownFolder)
                    }
                    Target::New(i) if *i >= created => errors.push(Conflict::UnknownFolder),
                    _ => {}
                }
                for id in ids {
                    let (Some(l), Some((folder, revision))) = (items.get(id), plan.base.get(id))
                    else {
                        errors.push(Conflict::UnknownItem);
                        continue;
                    };
                    if folder.as_ref().is_some_and(|id| !folders.contains(id)) {
                        errors.push(Conflict::UnknownFolder)
                    }
                    if &l.folder_id != folder || &l.revision_date != revision {
                        errors.push(Conflict::ItemChanged)
                    } else if match target {
                        Target::Existing(id) => folder.as_ref() == Some(id),
                        Target::NoFolder => folder.is_none(),
                        Target::New(_) => false,
                    } {
                        errors.push(Conflict::ItemAlreadyInTarget)
                    }
                }
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

#[test]
fn validation() {
    let mut u = crate::session::fixture();
    let s = &mut u.snapshot;
    let d = &mut u.draft;
    for bad in [" ", "\nabc", "a\u{2066}", &"x".repeat(129)] {
        assert_eq!(d.create(s, bad).unwrap_err().public(), InvalidParameter)
    }
    assert_eq!(d.create(s, "CAFE\u{301}").unwrap_err().public(), Conflict);
    d.create(s, " Work ").unwrap();
    assert!(d.create(s, "work").is_err());
    let ids = vec![s.logins[0].id.clone()];
    assert!(d.move_items(s, ids.clone(), Target::New(1)).is_err());
    d.move_items(s, ids, Target::New(0)).unwrap();
    let mut p = freeze(u.draft, s);
    assert_eq!(p.approval_code.len(), 6);
    assert!(validate_against(&p, s).is_ok());
    s.logins[0].revision_date.push('x');
    assert!(matches!(
        validate_against(&p, s).unwrap_err()[0],
        Conflict::ItemChanged
    ));
    s.logins[0].revision_date.pop();
    s.logins[0].folder_id = Some(s.folders[0].id.clone());
    assert!(validate_against(&p, s).is_err());
    let ttl = std::time::Duration::from_secs(1);
    p.expire(p.created + ttl, ttl);
    assert!(matches!(p.status, Status::Expired));
}

#[test]
fn fresh_snapshot_conflicts() {
    let mut u = crate::session::fixture();
    let s = &mut u.snapshot;
    let folder = s.folders[0].id.clone();
    let item = s.logins[0].id.clone();
    let d = &mut u.draft;
    d.rename(s, folder.clone(), "Archive").unwrap();
    assert_eq!(d.create(s, "ARCHIVE").unwrap_err().public(), Conflict);
    assert!(
        d.move_items(s, vec![item.clone(), item.clone()], Target::NoFolder)
            .is_err()
    );
    d.move_items(s, vec![item.clone()], Target::Existing(folder))
        .unwrap();
    assert!(d.move_items(s, vec![item], Target::NoFolder).is_err());
    let p = freeze(u.draft, s);
    assert!(validate_against(&p, s).is_ok());
    // Renaming a folder to its current name is fine; another folder taking the name is not.
    s.folders[0].name = "Archive".into();
    assert!(validate_against(&p, s).is_ok());
    s.folders.push(crate::bw::vault::FolderEntry {
        id: crate::bw::FolderId("other".into()),
        name: "archive".into(),
    });
    assert!(matches!(
        validate_against(&p, s).unwrap_err()[0],
        Conflict::FolderNameExists
    ));
    s.folders.clear();
    s.logins.clear();
    let conflicts = validate_against(&p, s).unwrap_err();
    assert!(
        conflicts
            .iter()
            .any(|c| matches!(c, Conflict::UnknownFolder))
    );
    assert!(conflicts.iter().any(|c| matches!(c, Conflict::UnknownItem)));
}
