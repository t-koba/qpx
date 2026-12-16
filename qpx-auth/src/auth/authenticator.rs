#[cfg(feature = "basic-auth")]
use super::{AuthChallenge, AuthOutcome, AuthenticatedUser};
use super::{AuthResult, Authenticator};
use qpx_core::config::{AuthConfig, CaptureRedactionConfig};

#[cfg(feature = "basic-auth")]
use super::util::{constant_time_eq_digest, escape_quoted_header_value, sha256_digest};
#[cfg(feature = "basic-auth")]
use base64::Engine;
#[cfg(feature = "basic-auth")]
use base64::engine::general_purpose::STANDARD as BASE64;
#[cfg(feature = "basic-auth")]
use qpx_core::redaction::redact_uri_query_keys;
#[cfg(feature = "basic-auth")]
use std::net::IpAddr;
#[cfg(feature = "basic-auth")]
use tracing::Level;

impl Authenticator {
    /// Builds an authenticator from config and realm.
    pub fn new(config: &AuthConfig, realm: &str) -> AuthResult<Self> {
        Self::new_with_audit_redaction(config, realm, &CaptureRedactionConfig::default().query_keys)
    }

    /// Builds an authenticator with explicit audit URI redaction keys.
    pub fn new_with_audit_redaction(
        config: &AuthConfig,
        realm: &str,
        audit_redact_query_keys: &[String],
    ) -> AuthResult<Self> {
        #[cfg(feature = "basic-auth")]
        let local = config
            .users
            .iter()
            .map(|user| {
                (
                    user.username.clone(),
                    super::LocalUserEntry::from_config(user),
                )
            })
            .collect();
        #[cfg(not(feature = "basic-auth"))]
        let _ = (config, audit_redact_query_keys);

        Ok(Self {
            realm: realm.to_string(),
            #[cfg(feature = "basic-auth")]
            audit_redact_query_keys: audit_redact_query_keys.to_vec(),
            #[cfg(feature = "basic-auth")]
            local,
        })
    }

    /// Returns the authentication realm.
    pub fn realm(&self) -> &str {
        &self.realm
    }

    #[cfg(feature = "basic-auth")]
    fn strip_auth_scheme<'a>(header_value: &'a str, scheme: &str) -> Option<&'a str> {
        let value = header_value.trim_start();
        let prefix = value.get(..scheme.len())?;
        if !prefix.eq_ignore_ascii_case(scheme) {
            return None;
        }
        let rest = &value[scheme.len()..];
        let mut chars = rest.chars();
        match chars.next() {
            Some(c) if c.is_ascii_whitespace() => {
                Some(rest.trim_start_matches(|c: char| c.is_ascii_whitespace()))
            }
            _ => None,
        }
    }

    /// Authenticates one proxy request using configured local Basic credentials.
    #[cfg(feature = "basic-auth")]
    pub async fn authenticate_proxy(
        &self,
        src_ip: Option<IpAddr>,
        headers: &qpx_core::http_message::Headers,
        required_providers: &[String],
        method: &str,
        uri: &str,
    ) -> AuthResult<AuthOutcome> {
        if required_providers.is_empty() {
            return Ok(AuthOutcome::Allowed(AuthenticatedUser {
                username: "anonymous".to_string(),
                groups: Vec::new(),
                provider: "none".to_string(),
            }));
        }

        let header = headers
            .get(
                &qpx_core::http_message::OrdinaryHeaderName::try_from("proxy-authorization")
                    .expect("static ordinary field"),
            )
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        let audit_uri = self.redact_audit_uri(uri);
        let user = Self::strip_auth_scheme(header, "Basic")
            .filter(|_| {
                required_providers
                    .iter()
                    .any(|provider| provider == "local")
            })
            .and_then(|payload| self.verify_basic(payload));

        if let Some(user) = user {
            if tracing::enabled!(target: "audit_log", Level::INFO) {
                tracing::info!(
                    target: "audit_log",
                    event = "auth",
                    outcome = "allowed",
                    src_ip = src_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                    method,
                    uri = audit_uri.as_str(),
                    username = %user.username,
                    provider = %user.provider,
                    required_providers = ?required_providers,
                );
            }
            return Ok(AuthOutcome::Allowed(user));
        }

        let reason = if header.is_empty() {
            "missing_proxy_authorization"
        } else {
            "invalid_basic_credentials"
        };
        if tracing::enabled!(target: "audit_log", Level::INFO) {
            tracing::info!(
                target: "audit_log",
                event = "auth",
                outcome = "challenge",
                reason,
                src_ip = src_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                method,
                uri = audit_uri.as_str(),
                required_providers = ?required_providers,
            );
        }
        Ok(AuthOutcome::Challenge(self.build_challenge()))
    }

    #[cfg(feature = "basic-auth")]
    fn verify_basic(&self, payload: &str) -> Option<AuthenticatedUser> {
        const DUMMY_PASSWORD_DIGEST: [u8; 32] = [
            0x34, 0x7c, 0x3b, 0xa5, 0x45, 0x25, 0xb0, 0xe6, 0x71, 0xa9, 0x2b, 0xb1, 0x9c, 0xc4,
            0x65, 0x8c, 0x67, 0xc0, 0x58, 0x69, 0x7b, 0x65, 0x67, 0x10, 0xbc, 0xf2, 0xd3, 0x9e,
            0x08, 0x5d, 0xd7, 0x37,
        ];
        let decoded = BASE64
            .decode(payload)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok());
        let (username, password) = decoded
            .as_deref()
            .and_then(|value| value.split_once(':'))
            .unwrap_or(("", ""));
        let entry = self.local.get(username);
        let stored = entry
            .map(|entry| &entry.password_digest.0)
            .unwrap_or(&DUMMY_PASSWORD_DIGEST);
        let candidate = sha256_digest(password.as_bytes());
        if username.is_empty()
            || password.is_empty()
            || entry.is_none()
            || !constant_time_eq_digest(stored, &candidate)
        {
            return None;
        }
        Some(AuthenticatedUser {
            username: username.to_string(),
            groups: Vec::new(),
            provider: "local".to_string(),
        })
    }

    #[cfg(feature = "basic-auth")]
    fn build_challenge(&self) -> AuthChallenge {
        let realm = escape_quoted_header_value(&self.realm);
        AuthChallenge {
            header_values: vec![format!("Basic realm=\"{realm}\", charset=\"UTF-8\"")],
        }
    }

    #[cfg(feature = "basic-auth")]
    pub(crate) fn redact_audit_uri(&self, uri: &str) -> String {
        redact_uri_query_keys(uri, &self.audit_redact_query_keys)
    }
}
