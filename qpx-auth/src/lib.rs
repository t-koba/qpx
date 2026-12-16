//! Optional local Basic authentication and proxy challenge helpers.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

mod auth;
pub use auth::{
    AuthChallenge, AuthError, AuthOutcome, AuthResult, AuthenticatedUser, Authenticator,
};

#[doc(hidden)]
pub mod fuzz_support {
    #[cfg(feature = "basic-auth")]
    use base64::Engine;
    #[cfg(feature = "basic-auth")]
    use base64::engine::general_purpose::STANDARD as BASE64;

    /// Exercises the configured Basic credential parser without backend I/O.
    pub fn parse_auth_credential(input: &[u8]) {
        #[cfg(feature = "basic-auth")]
        if let Ok(value) = std::str::from_utf8(input) {
            let value = value.trim();
            if let Some(payload) = strip_basic_scheme(value) {
                let _ = BASE64.decode(payload);
            }
        }
        #[cfg(not(feature = "basic-auth"))]
        let _ = input;
    }

    #[cfg(feature = "basic-auth")]
    fn strip_basic_scheme(value: &str) -> Option<&str> {
        let prefix = value.get(..5)?;
        if !prefix.eq_ignore_ascii_case("Basic") {
            return None;
        }
        let rest = &value[5..];
        if !rest.chars().next().is_some_and(|c| c.is_ascii_whitespace()) {
            return None;
        }
        Some(rest.trim_start_matches(|c: char| c.is_ascii_whitespace()))
    }
}
