use super::identity::ResolvedIdentity;
use super::jwt::{
    CompiledIdentityClaims, JwtAlgorithm, decode_jwt_payload, decode_jwt_segment,
    load_hmac_secret_from_env, load_public_key_from_env, parse_jwt_header, split_jwt,
    validate_claims_with_skew,
};
use anyhow::{Result, anyhow};
use http::HeaderName;
use qpx_core::config::SignedAssertionConfig;
use qpx_core::http_message::Headers;
use std::fmt;
use std::sync::Arc;
use thiserror::Error;
use tracing::warn;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
#[error("invalid signed assertion for identity source {source_name}: {detail}")]
pub(super) struct SignedAssertionAuthenticationError {
    source_name: String,
    detail: String,
}

impl SignedAssertionAuthenticationError {
    fn new(source: &str, detail: impl Into<String>) -> Self {
        Self {
            source_name: source.to_string(),
            detail: detail.into(),
        }
    }
}

pub(super) struct CompiledSignedAssertion {
    name: String,
    header: HeaderName,
    prefix: Option<String>,
    algorithms: Vec<JwtAlgorithm>,
    issuer: Option<String>,
    audience: Option<String>,
    hmac_secret: Option<Zeroizing<Vec<u8>>>,
    public_key: Option<Arc<[u8]>>,
    clock_skew_seconds: u64,
    claims: CompiledIdentityClaims,
}

impl fmt::Debug for CompiledSignedAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledSignedAssertion")
            .field("name", &self.name)
            .field("header", &self.header)
            .field("prefix", &self.prefix)
            .field("algorithms", &self.algorithms)
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field(
                "hmac_secret",
                &self.hmac_secret.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "public_key",
                &self.public_key.as_ref().map(|_| "<redacted>"),
            )
            .field("clock_skew_seconds", &self.clock_skew_seconds)
            .field("claims", &self.claims)
            .finish()
    }
}

impl CompiledSignedAssertion {
    pub(super) fn from_config(name: &str, config: &SignedAssertionConfig) -> Result<Self> {
        let header = HeaderName::from_bytes(config.header.trim().as_bytes())?;
        let hmac_secret = config
            .secret_env
            .as_deref()
            .filter(|env| !env.trim().is_empty())
            .map(load_hmac_secret_from_env)
            .transpose()?;
        let public_key = config
            .public_key_env
            .as_deref()
            .filter(|env| !env.trim().is_empty())
            .map(load_public_key_from_env)
            .transpose()?;
        if hmac_secret.is_none() && public_key.is_none() {
            return Err(anyhow!(
                "signed_assertion {name} requires assertion.secret_env or assertion.public_key_env"
            ));
        }
        let algorithms = if config.algorithms.is_empty() {
            let mut derived = Vec::new();
            if hmac_secret.is_some() {
                derived.push(JwtAlgorithm::Hs256);
            }
            if public_key.is_some() {
                derived.extend([
                    JwtAlgorithm::Rs256,
                    JwtAlgorithm::Rs384,
                    JwtAlgorithm::Rs512,
                    JwtAlgorithm::Es256,
                    JwtAlgorithm::Es384,
                    JwtAlgorithm::Ed25519,
                ]);
            }
            derived
        } else {
            config
                .algorithms
                .iter()
                .map(|value| JwtAlgorithm::parse(value))
                .collect::<Result<Vec<_>>>()?
        };
        for algorithm in &algorithms {
            if algorithm.is_hmac() && hmac_secret.is_none() {
                return Err(anyhow!(
                    "signed_assertion {name} HMAC algorithms require assertion.secret_env"
                ));
            }
            if !algorithm.is_hmac() && public_key.is_none() {
                return Err(anyhow!(
                    "signed_assertion {name} public-key algorithms require assertion.public_key_env"
                ));
            }
        }
        if let Some(minimum_bytes) = algorithms
            .iter()
            .filter_map(|algorithm| algorithm.minimum_hmac_key_bytes())
            .max()
        {
            let key = hmac_secret.as_ref().ok_or_else(|| {
                anyhow!("signed_assertion {name} HMAC algorithms require assertion.secret_env")
            })?;
            if key.len() < minimum_bytes {
                return Err(anyhow!(
                    "signed_assertion {name} HMAC secret must be at least {minimum_bytes} bytes for configured algorithms"
                ));
            }
        }
        Ok(Self {
            name: name.to_string(),
            header,
            prefix: config.prefix.clone(),
            algorithms,
            issuer: config.issuer.clone(),
            audience: config.audience.clone(),
            hmac_secret,
            public_key,
            clock_skew_seconds: config.clock_skew_seconds,
            claims: CompiledIdentityClaims::from_config(&config.claims),
        })
    }

    pub(super) fn extract(&self, headers: &Headers) -> Result<ResolvedIdentity> {
        let Some(token) = extract_assertion_token(headers, &self.header, self.prefix.as_deref())
        else {
            return Ok(ResolvedIdentity::default());
        };
        match self.verify_and_extract(&token) {
            Ok(identity) => Ok(identity),
            Err(error) => {
                warn!(
                    source = %self.name,
                    header = %self.header,
                    error = ?error,
                    "signed assertion verification failed"
                );
                super::metrics::signed_assertion_verification_failed(&self.name);
                Err(SignedAssertionAuthenticationError::new(&self.name, error.to_string()).into())
            }
        }
    }

    fn verify_and_extract(&self, token: &str) -> Result<ResolvedIdentity> {
        let segments = split_jwt(token)?;
        let header = parse_jwt_header(segments.header)?;
        let algorithm = JwtAlgorithm::parse(&header.alg)?;
        if !self.algorithms.contains(&algorithm) {
            return Err(anyhow!("JWT algorithm is not allowed"));
        }
        let signed = format!("{}.{}", segments.header, segments.payload);
        let signature = decode_jwt_segment(segments.signature)?;
        algorithm.verify(
            self.hmac_secret.as_ref().map(|secret| secret.as_slice()),
            self.public_key.as_deref(),
            signed.as_bytes(),
            &signature,
        )?;
        let payload = decode_jwt_payload(segments.payload)?;
        validate_claims_with_skew(
            &payload,
            self.issuer.as_deref(),
            self.audience.as_deref(),
            self.clock_skew_seconds,
        )?;
        Ok(self.claims.extract(&self.name, &payload))
    }
}

fn extract_assertion_token(
    headers: &Headers,
    name: &HeaderName,
    prefix: Option<&str>,
) -> Option<String> {
    // Preserve occurrence order and literal text for any configured header,
    // including framing names, while skipping non-textual values.
    let fields = headers.selected_fields_for_serialization(std::slice::from_ref(name));
    let values = fields.into_values().next()?;
    for value in values {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        if let Some(prefix) = prefix {
            let Some(token) = value.strip_prefix(prefix) else {
                continue;
            };
            let token = token.trim();
            if !token.is_empty() {
                return Some(token.to_string());
            }
            continue;
        }
        return Some(value.to_string());
    }
    None
}

#[cfg(test)]
mod tests;
