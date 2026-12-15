//! Bitwarden/Vaultwarden integration. Owner: agent 2A.
pub mod api;
pub mod model;
pub mod vault;

/// Server-side UUIDs. Never sent to MCP clients (see `crate::ids`).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CipherId(pub String);
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct FolderId(pub String);
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct OrgId(pub String);

macro_rules! redacted_debug {
    ($($t:ty),*) => {$(
        impl std::fmt::Debug for $t {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("[redacted]") }
        }
    )*};
}
redacted_debug!(CipherId, FolderId, OrgId);
pub(crate) use redacted_debug;
