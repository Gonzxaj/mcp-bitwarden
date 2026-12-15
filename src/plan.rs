//! Draft → frozen plan → apply. Owner: agent 2B (data model, validation, conflicts);
//! `apply` wiring in phase 3.

use crate::bw::{CipherId, FolderId};
use std::{collections::HashMap, time::Instant};

pub enum Target {
    Existing(FolderId),
    /// Index into the draft's `CreateFolder` ops, exposed to the client as `new_N`.
    New(usize),
    NoFolder,
}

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
}
