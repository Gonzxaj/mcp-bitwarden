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
    use HostKind::*;
    if uri.len() > 2048 || uri.chars().any(char::is_control) {
        return Invalid;
    }
    let uri = uri.trim();
    let head = uri.split(['/', '?', '#']).next().unwrap_or_default();
    if uri.parse::<std::net::IpAddr>().is_ok() {
        return Internal;
    }
    // A numeric port after a bare host is not a URL scheme.
    let explicit_scheme = head.split_once(':').is_some_and(|(prefix, tail)| {
        !prefix.contains('[') && (tail.is_empty() || !tail.bytes().all(|b| b.is_ascii_digit()))
    });
    let parsed = if explicit_scheme {
        url::Url::parse(uri)
    } else {
        url::Url::parse(&format!("https://{uri}"))
    };
    let Ok(url) = parsed else { return Invalid };
    if !matches!(url.scheme(), "http" | "https") {
        return Invalid;
    }
    let host = match url.host() {
        Some(url::Host::Domain(d)) => d.trim_end_matches('.'),
        Some(_) => return Internal,
        None => return Invalid,
    };
    if host.is_empty() || host.split('.').any(str::is_empty) {
        return Invalid;
    }
    if host == "home.arpa"
        || host.ends_with(".home.arpa")
        || !psl::suffix(host.as_bytes()).is_some_and(|s| s.is_known())
    {
        return Internal;
    }
    psl::domain_str(host).map_or(Internal, |d| Public(d.to_owned()))
}

/// Domain chosen for an item: first `Public` host, if any.
pub fn primary(hosts: &[HostKind]) -> Option<&str> {
    hosts.iter().find_map(|h| match h {
        HostKind::Public(d) => Some(d.as_str()),
        _ => None,
    })
}

#[test]
fn domains() {
    use HostKind::*;
    for uri in [
        "https://u:p@a.b.Example.co.uk:443/path?q#frag",
        "a.example.co.uk:443",
        "example.co.uk.",
    ] {
        assert_eq!(classify(uri), Public("example.co.uk".into()))
    }
    assert_eq!(classify("bücher.de"), Public("xn--bcher-kva.de".into()));
    for uri in [
        "localhost",
        "192.168.1.1",
        "8.8.8.8",
        "https://[::1]",
        "[2001:4860::1]",
        "a.local",
        "a.lan",
        "a.internal",
        "a.home.arpa",
        "a.corp",
    ] {
        assert_eq!(classify(uri), Internal)
    }
    for uri in [
        "androidapp://example.com",
        "ssh://example.com",
        "https://[",
        "bad host",
        "",
        "https://example.com:bad",
        &"a".repeat(2049),
    ] {
        assert_eq!(classify(uri), Invalid)
    }
}
