//! MCP tools (rmcp). Owner: agent 2B. See ARCHITECTURE.md §4.5 for the tool table.
//! Every response is built ONLY from the DTOs below. Every vault-derived string goes through
//! `sanitize_untrusted`. No tool writes to the vault.

use serde::Serialize;

pub const MAX_NAME_CHARS: usize = 128;
pub const MAX_ITEMS_PER_MOVE: usize = 500;
pub const MAX_PAGE: usize = 200;

/// Strips control/format/bidi chars, collapses whitespace, truncates to MAX_NAME_CHARS.
pub fn sanitize_untrusted(s: &str) -> String {
    todo!("phase 2B")
}

#[derive(Serialize)]
pub struct DomainItem {
    pub id: String,
    pub domain: Option<String>,
    pub folder_id: Option<String>,
    pub folder_name: Option<String>,
}

#[derive(Serialize)]
pub struct DomainPage {
    pub items: Vec<DomainItem>,
    pub next_cursor: Option<String>,
}

#[derive(Serialize)]
pub struct FolderDto {
    pub id: String,
    pub name: String,
    pub item_count: usize,
}

#[derive(Serialize)]
pub struct FolderList {
    pub folders: Vec<FolderDto>,
    pub unclassified_count: usize,
}

#[derive(Serialize)]
pub struct DraftDto {
    pub operations: Vec<OpDto>,
    pub affected_items: usize,
}

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum OpDto {
    CreateFolder {
        temp_id: String,
        name: String,
    },
    RenameFolder {
        folder_id: String,
        from: String,
        to: String,
    },
    Move {
        item_count: usize,
        from: Vec<FolderCount>,
        to: String,
    },
}

#[derive(Serialize)]
pub struct FolderCount {
    pub folder_id: Option<String>,
    pub count: usize,
}

#[derive(Serialize)]
pub struct PlanDto {
    pub plan_id: String,
    pub approval_code: String,
    pub status: &'static str,
    pub operations: Vec<OpDto>,
    pub conflicts: Vec<ConflictDto>,
    /// Fixed text telling the agent to ask the human to run `vaultmcp approve <plan_id>`.
    pub next_step: &'static str,
}

#[derive(Serialize)]
pub struct ConflictDto {
    pub kind: &'static str,
    pub id: Option<String>,
}

#[derive(Serialize)]
pub struct DupGroupDto {
    pub domain: String,
    pub reason: &'static str,
    pub item_ids: Vec<String>,
}

#[derive(Serialize)]
pub struct DupPage {
    pub groups: Vec<DupGroupDto>,
    pub next_cursor: Option<String>,
}

#[derive(Serialize)]
pub struct StatsDto {
    pub total_items: usize,
    pub login_items: usize,
    pub folder_count: usize,
    pub items_per_folder: Vec<FolderCount>,
    pub unclassified: usize,
    pub duplicate_groups: usize,
}

#[derive(Serialize)]
pub struct ErrorDto {
    pub error: &'static str,
    pub message: &'static str,
}

/// Builds the rmcp `StreamableHttpService` router at `/mcp` (stateless mode is fine).
pub fn router(session: crate::session::Session) -> axum::Router {
    todo!("phase 2B")
}
