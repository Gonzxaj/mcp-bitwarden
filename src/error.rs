//! Errors. `Error` is internal (may carry details for local debugging, never logged with
//! external text). `PublicError` is the only thing that crosses to MCP clients or the CLI.

/// Closed set of client-visible errors with fixed messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicError {
    VaultLocked,
    InvalidParameter,
    NotFound,
    PlanExpired,
    Conflict,
    UpstreamUnavailable,
    Unauthorized,
    Internal,
}

impl PublicError {
    pub fn code(self) -> &'static str {
        match self {
            Self::VaultLocked => "vault_locked",
            Self::InvalidParameter => "invalid_parameter",
            Self::NotFound => "not_found",
            Self::PlanExpired => "plan_expired",
            Self::Conflict => "conflict",
            Self::UpstreamUnavailable => "upstream_unavailable",
            Self::Unauthorized => "unauthorized",
            Self::Internal => "internal",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::VaultLocked => {
                "Vault is locked. Ask the human operator to run `vaultmcp unlock` in the container."
            }
            Self::InvalidParameter => "A parameter is invalid.",
            Self::NotFound => "Unknown id for this session.",
            Self::PlanExpired => "The plan expired or was discarded.",
            Self::Conflict => "The vault changed since the plan was created. Create a new plan.",
            Self::UpstreamUnavailable => "The vault server is unavailable.",
            Self::Unauthorized => "Authentication failed.",
            Self::Internal => "Internal error.",
        }
    }
}

/// Internal error. Variants carry no external error text on purpose: map dependency errors
/// to a variant at the call site and drop the source.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("public: {0:?}")]
    Public(PublicError),
    #[error("crypto failure")]
    Crypto,
    #[error("upstream http status {0}")]
    UpstreamStatus(u16),
    #[error("upstream transport")]
    UpstreamTransport,
    #[error("upstream response malformed")]
    UpstreamMalformed,
    #[error("second factor required")]
    SecondFactorRequired,
    #[error("config: {0}")]
    Config(&'static str),
    #[error("io")]
    Io,
}

impl Error {
    pub fn public(&self) -> PublicError {
        match self {
            Self::Public(p) => *p,
            Self::UpstreamStatus(401 | 403) | Self::SecondFactorRequired => {
                PublicError::Unauthorized
            }
            Self::UpstreamStatus(_) | Self::UpstreamTransport | Self::UpstreamMalformed => {
                PublicError::UpstreamUnavailable
            }
            Self::Crypto | Self::Config(_) | Self::Io => PublicError::Internal,
        }
    }
}

impl From<PublicError> for Error {
    fn from(p: PublicError) -> Self {
        Self::Public(p)
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
