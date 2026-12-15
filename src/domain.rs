//! URL → public registrable domain. Owner: agent 2B. Pure, no I/O.

#[derive(Clone, PartialEq, Eq)]
pub enum HostKind {
    /// eTLD+1, lowercase, punycode. Never contains subdomains, ports, paths or credentials.
    Public(String),
    /// IP literal, localhost, or no known ICANN suffix.
    Internal,
    /// Unparseable, non-http(s) scheme, or bare ICANN suffix.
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
    if host == "home.arpa" || host.ends_with(".home.arpa") {
        return Internal;
    }

    // A private rule can mask the ICANN suffix. Drop labels until the
    // longest match is ICANN, keeping the original host for the +1 label.
    let mut candidate = host;
    while let Some(suffix) = psl::suffix(candidate.as_bytes()) {
        match suffix.typ() {
            Some(psl::Type::Icann) => {
                let prefix = &host[..host.len() - suffix.as_bytes().len()];
                let Some(labels) = prefix.strip_suffix('.') else {
                    return Invalid;
                };
                let start = labels.rfind('.').map_or(0, |i| i + 1);
                return Public(host[start..].to_owned());
            }
            Some(psl::Type::Private) => {
                let Some((_, rest)) = candidate.split_once('.') else {
                    return Internal;
                };
                candidate = rest;
            }
            None => return Internal,
        }
    }
    Internal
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
        "a.b.example.co.uk",
        "example.co.uk.",
    ] {
        assert_eq!(classify(uri), Public("example.co.uk".into()))
    }
    for (host, expected) in [
        ("casa.dyndns.org", "dyndns.org"),
        ("usuario.github.io", "github.io"),
        ("github.io", "github.io"),
        ("x.blogspot.com", "blogspot.com"),
        ("foo.s3.amazonaws.com", "amazonaws.com"),
    ] {
        assert_eq!(classify(host), Public(expected.into()));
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
        "home.arpa",
        "a.home.arpa",
        "a.corp",
    ] {
        assert_eq!(classify(uri), Internal)
    }
    for uri in [
        "co.uk",
        "com",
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
