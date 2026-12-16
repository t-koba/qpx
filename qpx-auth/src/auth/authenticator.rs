#[cfg(feature = "ldap-auth")]
use anyhow::Context;
#[cfg(any(not(feature = "ldap-auth"), not(feature = "digest-auth")))]
use anyhow::anyhow;
#[cfg(feature = "basic-auth")]
use base64::Engine;
#[cfg(feature = "basic-auth")]
use base64::engine::general_purpose::STANDARD as BASE64;
#[cfg(feature = "ldap-auth")]
use std::env;
#[cfg(any(feature = "basic-auth", feature = "digest-auth"))]
use std::net::IpAddr;
#[cfg(any(feature = "ldap-auth", feature = "digest-auth"))]
use std::time::Duration;
#[cfg(any(feature = "basic-auth", feature = "digest-auth"))]
use tracing::Level;

#[cfg(feature = "digest-auth")]
use qpx_core::config::DEFAULT_DIGEST_NONCE_TTL_SECS;
#[cfg(feature = "ldap-auth")]
use qpx_core::config::DEFAULT_LDAP_CACHE_TTL_SECS;
use qpx_core::config::{AuthConfig, CaptureRedactionConfig};
#[cfg(any(feature = "basic-auth", feature = "digest-auth"))]
use qpx_core::redaction::redact_uri_query_keys;

#[cfg(feature = "ldap-auth")]
use super::LdapAuthenticator;
#[cfg(feature = "ldap-auth")]
use super::cache::LdapCache;
#[cfg(feature = "digest-auth")]
use super::digest::sha256_hex;
#[cfg(feature = "digest-auth")]
use super::digest::{
    DigestAlgorithm, NonceCheck, NonceStore, constant_time_eq_hex_lower, parse_digest,
};
#[cfg(any(feature = "basic-auth", feature = "digest-auth"))]
use super::local::LocalUserEntry;
#[cfg(any(feature = "basic-auth", feature = "digest-auth"))]
use super::util::escape_quoted_header_value;
#[cfg(feature = "basic-auth")]
use super::util::{constant_time_eq_digest, sha256_digest};
#[cfg(any(feature = "basic-auth", feature = "digest-auth"))]
use super::{AuthChallenge, AuthOutcome, AuthenticatedUser};
use super::{AuthResult, Authenticator};

#[cfg(feature = "digest-auth")]
enum DigestAuthResult {
    Allowed(AuthenticatedUser),
    Stale,
    Invalid,
}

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
        #[cfg(not(any(feature = "basic-auth", feature = "digest-auth")))]
        let _ = audit_redact_query_keys;
        #[cfg(any(feature = "basic-auth", feature = "digest-auth"))]
        let mut local = std::collections::HashMap::new();
        #[cfg(any(feature = "basic-auth", feature = "digest-auth"))]
        for user in &config.users {
            local.insert(
                user.username.clone(),
                LocalUserEntry::from_config(user, realm),
            );
        }

        #[cfg(feature = "ldap-auth")]
        let ldap = match &config.ldap {
            Some(cfg) => {
                let bind_password = env::var(&cfg.bind_password_env).with_context(|| {
                    format!("missing LDAP bind password env {}", cfg.bind_password_env)
                })?;
                Some((
                    LdapAuthenticator::new(cfg.clone(), bind_password),
                    LdapCache::new(Duration::from_secs(
                        cfg.cache_ttl_secs.unwrap_or(DEFAULT_LDAP_CACHE_TTL_SECS),
                    )),
                ))
            }
            None => None,
        };
        #[cfg(not(feature = "ldap-auth"))]
        if config.ldap.is_some() {
            return Err(anyhow!(
                "LDAP auth support is not enabled in this build (enable qpx-auth/ldap-auth-*)"
            )
            .into());
        }
        #[cfg(not(feature = "digest-auth"))]
        if config
            .users
            .iter()
            .any(|user| user.password.is_none() && user.ha1.is_some())
        {
            return Err(anyhow!(
                "Digest auth support is not enabled in this build (enable qpx-auth/digest-auth)"
            )
            .into());
        }

        Ok(Self {
            realm: realm.to_string(),
            #[cfg(any(feature = "basic-auth", feature = "digest-auth"))]
            audit_redact_query_keys: audit_redact_query_keys.to_vec(),
            #[cfg(any(feature = "basic-auth", feature = "digest-auth"))]
            local,
            #[cfg(feature = "ldap-auth")]
            ldap,
            #[cfg(feature = "digest-auth")]
            nonces: NonceStore::new(Duration::from_secs(
                config
                    .digest_nonce_ttl_secs
                    .unwrap_or(DEFAULT_DIGEST_NONCE_TTL_SECS),
            )),
        })
    }

    /// Returns the authentication realm.
    pub fn realm(&self) -> &str {
        &self.realm
    }

    #[cfg(any(feature = "basic-auth", feature = "digest-auth"))]
    fn strip_auth_scheme<'a>(header_value: &'a str, scheme: &str) -> Option<&'a str> {
        let value = header_value.trim_start();
        let prefix = value.get(..scheme.len())?;
        if !prefix.eq_ignore_ascii_case(scheme) {
            return None;
        }
        let rest = &value[scheme.len()..];
        let mut chars = rest.chars();
        match chars.next() {
            Some(c) if c.is_ascii_whitespace() => {}
            _ => return None,
        }
        Some(rest.trim_start_matches(|c: char| c.is_ascii_whitespace()))
    }

    /// Authenticates one proxy request.
    #[cfg(any(feature = "basic-auth", feature = "digest-auth"))]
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
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let audit_uri = self.redact_audit_uri(uri);

        if header.is_empty() {
            if tracing::enabled!(target: "audit_log", Level::INFO) {
                tracing::info!(
                    target: "audit_log",
                    event = "auth",
                    outcome = "challenge",
                    reason = "missing_proxy_authorization",
                    src_ip = src_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                    method = method,
                    uri = audit_uri.as_str(),
                    required_providers = ?required_providers,
                );
            }
            return Ok(AuthOutcome::Challenge(
                self.build_challenge(false, required_providers)?,
            ));
        }

        #[cfg(feature = "basic-auth")]
        {
            if let Some(basic) = Self::strip_auth_scheme(header, "Basic") {
                if let Some(user) = self.verify_basic(basic, required_providers).await? {
                    if tracing::enabled!(target: "audit_log", Level::INFO) {
                        tracing::info!(
                            target: "audit_log",
                            event = "auth",
                            outcome = "allowed",
                            src_ip = src_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                            method = method,
                            uri = audit_uri.as_str(),
                            username = %user.username,
                            provider = %user.provider,
                            required_providers = ?required_providers,
                        );
                    }
                    return Ok(AuthOutcome::Allowed(user));
                }
                if tracing::enabled!(target: "audit_log", Level::INFO) {
                    tracing::info!(
                        target: "audit_log",
                        event = "auth",
                        outcome = "challenge",
                        reason = "invalid_basic_credentials",
                        src_ip = src_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                        method = method,
                        uri = audit_uri.as_str(),
                        required_providers = ?required_providers,
                    );
                }
                return Ok(AuthOutcome::Challenge(
                    self.build_challenge(false, required_providers)?,
                ));
            }
        }

        if let Some(digest) = Self::strip_auth_scheme(header, "Digest") {
            #[cfg(feature = "digest-auth")]
            {
                if required_providers.iter().any(|p| p == "local") {
                    match self.verify_digest(digest, method, uri)? {
                        DigestAuthResult::Allowed(user) => {
                            if tracing::enabled!(target: "audit_log", Level::INFO) {
                                tracing::info!(
                                    target: "audit_log",
                                    event = "auth",
                                    outcome = "allowed",
                                    src_ip = src_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                                    method = method,
                                    uri = audit_uri.as_str(),
                                    username = %user.username,
                                    provider = %user.provider,
                                    required_providers = ?required_providers,
                                );
                            }
                            return Ok(AuthOutcome::Allowed(user));
                        }
                        DigestAuthResult::Stale => {
                            if tracing::enabled!(target: "audit_log", Level::INFO) {
                                tracing::info!(
                                    target: "audit_log",
                                    event = "auth",
                                    outcome = "challenge",
                                    reason = "stale_digest_nonce",
                                    src_ip = src_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                                    method = method,
                                    uri = audit_uri.as_str(),
                                    required_providers = ?required_providers,
                                );
                            }
                            return Ok(AuthOutcome::Challenge(
                                self.build_challenge(true, required_providers)?,
                            ));
                        }
                        DigestAuthResult::Invalid => {}
                    }
                }
            }
            #[cfg(not(feature = "digest-auth"))]
            let _ = digest;
            if tracing::enabled!(target: "audit_log", Level::INFO) {
                tracing::info!(
                    target: "audit_log",
                    event = "auth",
                    outcome = "challenge",
                    reason = "invalid_digest_credentials",
                    src_ip = src_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                    method = method,
                    uri = audit_uri.as_str(),
                    required_providers = ?required_providers,
                );
            }
            return Ok(AuthOutcome::Challenge(
                self.build_challenge(false, required_providers)?,
            ));
        }

        if tracing::enabled!(target: "audit_log", Level::INFO) {
            tracing::info!(
                target: "audit_log",
                event = "auth",
                outcome = "challenge",
                reason = "unsupported_proxy_authorization_scheme",
                src_ip = src_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                method = method,
                uri = audit_uri.as_str(),
                required_providers = ?required_providers,
            );
        }
        Ok(AuthOutcome::Challenge(
            self.build_challenge(false, required_providers)?,
        ))
    }

    #[cfg(feature = "basic-auth")]
    async fn verify_basic(
        &self,
        payload: &str,
        required_providers: &[String],
    ) -> AuthResult<Option<AuthenticatedUser>> {
        let decoded = match BASE64.decode(payload) {
            Ok(decoded) => decoded,
            Err(_) => return Ok(None),
        };
        let decoded = match String::from_utf8(decoded) {
            Ok(decoded) => decoded,
            Err(_) => return Ok(None),
        };
        let Some((username, password)) = decoded.split_once(':') else {
            return Ok(None);
        };
        if username.is_empty() || password.is_empty() {
            return Ok(None);
        }

        if required_providers.iter().any(|p| p == "local") {
            const DUMMY_LOCAL_PASSWORD_DIGEST: [u8; 32] = [
                0x34, 0x7c, 0x3b, 0xa5, 0x45, 0x25, 0xb0, 0xe6, 0x71, 0xa9, 0x2b, 0xb1, 0x9c, 0xc4,
                0x65, 0x8c, 0x67, 0xc0, 0x58, 0x69, 0x7b, 0x65, 0x67, 0x10, 0xbc, 0xf2, 0xd3, 0x9e,
                0x08, 0x5d, 0xd7, 0x37,
            ];
            let entry = self.local.get(username);
            let stored = entry
                .and_then(|entry| entry.password_digest.as_ref())
                .map(|digest| &digest.0)
                .unwrap_or(&DUMMY_LOCAL_PASSWORD_DIGEST);
            let candidate = sha256_digest(password.as_bytes());
            if constant_time_eq_digest(stored, &candidate) && entry.is_some() {
                return Ok(Some(AuthenticatedUser {
                    username: username.to_string(),
                    groups: Vec::new(),
                    provider: "local".to_string(),
                }));
            }
        }

        #[cfg(feature = "ldap-auth")]
        if required_providers.iter().any(|p| p == "ldap")
            && let Some((ldap, cache)) = &self.ldap
        {
            if let Some(groups) = cache.get(username, password) {
                return Ok(Some(AuthenticatedUser {
                    username: username.to_string(),
                    groups,
                    provider: "ldap".to_string(),
                }));
            }
            if let Some(groups) = ldap.authenticate(username, password).await? {
                cache.put(username, password, groups.clone());
                return Ok(Some(AuthenticatedUser {
                    username: username.to_string(),
                    groups,
                    provider: "ldap".to_string(),
                }));
            }
        }
        #[cfg(not(feature = "ldap-auth"))]
        let _ = required_providers;

        Ok(None)
    }

    #[cfg(feature = "digest-auth")]
    fn verify_digest(
        &self,
        payload: &str,
        method: &str,
        uri: &str,
    ) -> AuthResult<DigestAuthResult> {
        let Some(params) = parse_digest(payload) else {
            return Ok(DigestAuthResult::Invalid);
        };
        let username = params.get("username").map(String::as_str).unwrap_or("");
        let realm = params.get("realm").map(String::as_str).unwrap_or("");
        let nonce = params.get("nonce").map(String::as_str).unwrap_or("");
        let opaque = params.get("opaque").map(String::as_str).unwrap_or("");
        let digest_uri = params.get("uri").map(String::as_str).unwrap_or("");
        let response = params.get("response").map(String::as_str).unwrap_or("");
        let qop = params.get("qop").map(String::as_str);
        let algorithm = params.get("algorithm").map(String::as_str);
        let nc = params.get("nc").map(String::as_str).unwrap_or("");
        let cnonce = params.get("cnonce").map(String::as_str).unwrap_or("");

        if realm != self.realm {
            return Ok(DigestAuthResult::Invalid);
        }
        if digest_uri.is_empty() || digest_uri != uri {
            return Ok(DigestAuthResult::Invalid);
        }
        let algo = match algorithm {
            None => DigestAlgorithm::Sha256,
            Some(v) if v.eq_ignore_ascii_case("SHA-256") => DigestAlgorithm::Sha256,
            Some(v) if v.eq_ignore_ascii_case("SHA-256-sess") => DigestAlgorithm::Sha256Sess,
            Some(_) => return Ok(DigestAuthResult::Invalid),
        };
        if !matches!(qop, Some(q) if q.eq_ignore_ascii_case("auth")) {
            return Ok(DigestAuthResult::Invalid);
        }
        if cnonce.is_empty() {
            return Ok(DigestAuthResult::Invalid);
        }
        let parsed_nc = match self.nonces.validate_digest_nonce(nonce, opaque, nc) {
            NonceCheck::Valid(nc) => nc,
            NonceCheck::Stale => return Ok(DigestAuthResult::Stale),
            NonceCheck::Invalid => return Ok(DigestAuthResult::Invalid),
        };

        let entry = match self.local.get(username) {
            Some(entry) => entry,
            None => return Ok(DigestAuthResult::Invalid),
        };

        let ha1 = entry
            .digest_ha1_sha256
            .as_ref()
            .map(|ha1| ha1.0.clone())
            .ok_or_else(|| anyhow::anyhow!("missing ha1/password for digest user"))?;
        let ha1 = match algo {
            DigestAlgorithm::Sha256 => ha1,
            DigestAlgorithm::Sha256Sess => {
                sha256_hex(format!("{}:{}:{}", ha1, nonce, cnonce).as_bytes())
            }
        };

        let ha2 = sha256_hex(format!("{}:{}", method, uri).as_bytes());
        let expected = sha256_hex(
            format!("{}:{}:{}:{}:{}:{}", ha1, nonce, nc, cnonce, "auth", ha2).as_bytes(),
        );

        if constant_time_eq_hex_lower(expected.as_str(), response) {
            if !self.nonces.mark_digest_nc_used(nonce, parsed_nc) {
                return Ok(DigestAuthResult::Invalid);
            }
            return Ok(DigestAuthResult::Allowed(AuthenticatedUser {
                username: username.to_string(),
                groups: Vec::new(),
                provider: "local".to_string(),
            }));
        }

        Ok(DigestAuthResult::Invalid)
    }

    #[cfg(any(feature = "basic-auth", feature = "digest-auth"))]
    fn build_challenge(
        &self,
        stale: bool,
        required_providers: &[String],
    ) -> AuthResult<AuthChallenge> {
        let mut headers = Vec::new();
        let escaped_realm = escape_quoted_header_value(self.realm.as_str());
        #[cfg(feature = "basic-auth")]
        headers.push(format!(
            "Basic realm=\"{}\", charset=\"UTF-8\"",
            escaped_realm
        ));
        #[cfg(feature = "digest-auth")]
        if required_providers
            .iter()
            .any(|provider| provider == "local")
        {
            let challenge = self
                .nonces
                .issue_digest_challenge()
                .ok_or_else(|| anyhow::anyhow!("secure random digest nonce generation failed"))?;
            let stale_param = if stale { ", stale=true" } else { "" };
            headers.push(format!(
                "Digest realm=\"{}\", qop=\"auth\", nonce=\"{}\", opaque=\"{}\", algorithm=SHA-256{}",
                escaped_realm, challenge.nonce, challenge.opaque, stale_param
            ));
        }
        #[cfg(not(feature = "digest-auth"))]
        let _ = required_providers;
        Ok(AuthChallenge {
            header_values: headers,
            stale,
        })
    }

    #[cfg(any(feature = "basic-auth", feature = "digest-auth"))]
    pub(crate) fn redact_audit_uri(&self, uri: &str) -> String {
        redact_uri_query_keys(uri, &self.audit_redact_query_keys)
    }
}
