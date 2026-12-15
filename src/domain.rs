//! URL → public registrable domain. Owner: agent 2B. Pure, no I/O.

#[derive(Clone, PartialEq, Eq)]
pub enum HostKind {
    /// eTLD+1, lowercase, punycode. Never contains subdomains, ports, paths or credentials.
    Public(String),
    /// IP literal, localhost, or suffix not in the Public Suffix List.
    Internal,
    /// Unparseable or non-http(s) scheme.
    Invalid,
}

impl std::fmt::Debug for HostKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Public(_) => "Public([redacted])",
            Self::Internal => "Internal",
            Self::Invalid => "Invalid",
        })
    }
}

/// Normalizes one decrypted URI. Input length capped (e.g. 2048) before parsing.
pub fn classify(uri: &str) -> HostKind {
    todo!("phase 2B")
}

/// Domain chosen for an item: first `Public` host, if any.
pub fn primary(hosts: &[HostKind]) -> Option<&str> {
    hosts.iter().find_map(|h| match h {
        HostKind::Public(d) => Some(d.as_str()),
        _ => None,
    })
}
