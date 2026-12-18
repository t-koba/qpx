#[cfg(feature = "basic-auth")]
use std::collections::HashMap;
use thiserror::Error;

mod authenticator;
#[cfg(feature = "basic-auth")]
mod local;
#[cfg(feature = "basic-auth")]
mod util;

#[cfg(feature = "basic-auth")]
use local::LocalUserEntry;
#[cfg(all(test, feature = "basic-auth"))]
use util::escape_quoted_header_value;

/// Authenticated user identity returned by the local Basic backend.
#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    /// User name.
    pub username: String,
    /// Group names associated with the user.
    pub groups: Vec<String>,
    /// Provider that authenticated the user.
    pub provider: String,
}

/// Proxy authentication challenge to send to a client.
#[derive(Debug, Clone)]
pub struct AuthChallenge {
    /// Header values for `Proxy-Authenticate`.
    pub header_values: Vec<String>,
}

/// Authentication decision.
#[derive(Debug, Clone)]
pub enum AuthOutcome {
    /// Request is authenticated.
    Allowed(AuthenticatedUser),
    /// Client should retry with credentials.
    Challenge(AuthChallenge),
}

/// Result type used by authentication operations.
pub type AuthResult<T> = std::result::Result<T, AuthError>;

/// Error returned by authentication operations.
#[derive(Debug, Error)]
pub enum AuthError {
    /// Authentication backend failed.
    #[error("authentication backend error")]
    Backend(#[from] anyhow::Error),
}

/// Optional local Basic authenticator.
#[derive(Debug, Clone)]
pub struct Authenticator {
    #[cfg(feature = "basic-auth")]
    realm: String,
    #[cfg(feature = "basic-auth")]
    audit_redact_query_keys: Vec<String>,
    #[cfg(feature = "basic-auth")]
    local: HashMap<String, LocalUserEntry>,
}

#[cfg(all(test, feature = "basic-auth"))]
mod tests;
