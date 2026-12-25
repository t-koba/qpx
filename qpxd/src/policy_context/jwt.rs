use super::identity::ResolvedIdentity;
use anyhow::{Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use qpx_core::config::IdentityClaimsConfig;
use ring::{hmac, signature};
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;
use x509_parser::x509::SubjectPublicKeyInfo;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum JwtAlgorithm {
    Hs256,
    Hs384,
    Hs512,
    Rs256,
    Rs384,
    Rs512,
    Es256,
    Es384,
    Ed25519,
}

impl JwtAlgorithm {
    pub(super) fn parse(raw: &str) -> Result<Self> {
        // JOSE `alg` values are case-sensitive exact identifiers.
        match raw {
            "HS256" => Ok(Self::Hs256),
            "HS384" => Ok(Self::Hs384),
            "HS512" => Ok(Self::Hs512),
            "RS256" => Ok(Self::Rs256),
            "RS384" => Ok(Self::Rs384),
            "RS512" => Ok(Self::Rs512),
            "ES256" => Ok(Self::Es256),
            "ES384" => Ok(Self::Es384),
            "EdDSA" => Ok(Self::Ed25519),
            _ => Err(anyhow!("unsupported JWT algorithm")),
        }
    }

    pub(super) fn parse_asymmetric(raw: &str) -> Result<Self> {
        let algorithm = Self::parse(raw)?;
        if algorithm.is_hmac() {
            return Err(anyhow!("unsupported JWT algorithm"));
        }
        Ok(algorithm)
    }

    pub(super) fn is_hmac(self) -> bool {
        self.minimum_hmac_key_bytes().is_some()
    }

    // RFC 7518 §3.2 requires each HMAC key to be at least the hash output size.
    pub(super) fn minimum_hmac_key_bytes(self) -> Option<usize> {
        match self {
            Self::Hs256 => Some(32),
            Self::Hs384 => Some(48),
            Self::Hs512 => Some(64),
            Self::Rs256 | Self::Rs384 | Self::Rs512 | Self::Es256 | Self::Es384 | Self::Ed25519 => {
                None
            }
        }
    }

    pub(super) fn verify_asymmetric(
        self,
        public_key: &[u8],
        data: &[u8],
        signature_bytes: &[u8],
    ) -> Result<()> {
        let verification_algorithm: &'static dyn signature::VerificationAlgorithm = match self {
            Self::Rs256 => &signature::RSA_PKCS1_2048_8192_SHA256,
            Self::Rs384 => &signature::RSA_PKCS1_2048_8192_SHA384,
            Self::Rs512 => &signature::RSA_PKCS1_2048_8192_SHA512,
            Self::Es256 => &signature::ECDSA_P256_SHA256_FIXED,
            Self::Es384 => &signature::ECDSA_P384_SHA384_FIXED,
            Self::Ed25519 => &signature::ED25519,
            Self::Hs256 | Self::Hs384 | Self::Hs512 => {
                return Err(anyhow!("JWT algorithm requires symmetric key material"));
            }
        };
        signature::UnparsedPublicKey::new(verification_algorithm, public_key)
            .verify(data, signature_bytes)
            .map_err(|_| anyhow!("JWT signature verification failed"))
    }

    pub(super) fn verify_hmac(
        self,
        secret: &[u8],
        data: &[u8],
        signature_bytes: &[u8],
    ) -> Result<()> {
        let algorithm = match self {
            Self::Hs256 => hmac::HMAC_SHA256,
            Self::Hs384 => hmac::HMAC_SHA384,
            Self::Hs512 => hmac::HMAC_SHA512,
            Self::Rs256 | Self::Rs384 | Self::Rs512 | Self::Es256 | Self::Es384 | Self::Ed25519 => {
                return Err(anyhow!("JWT algorithm requires public key material"));
            }
        };
        let key = hmac::Key::new(algorithm, secret);
        hmac::verify(&key, data, signature_bytes)
            .map_err(|_| anyhow!("JWT signature verification failed"))
    }

    pub(super) fn verify(
        self,
        hmac_secret: Option<&[u8]>,
        public_key: Option<&[u8]>,
        data: &[u8],
        signature_bytes: &[u8],
    ) -> Result<()> {
        if self.is_hmac() {
            let secret = hmac_secret
                .ok_or_else(|| anyhow!("JWT algorithm requires symmetric key material"))?;
            self.verify_hmac(secret, data, signature_bytes)
        } else {
            let key =
                public_key.ok_or_else(|| anyhow!("JWT algorithm requires public key material"))?;
            self.verify_asymmetric(key, data, signature_bytes)
        }
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct JwtHeader {
    pub(super) alg: String,
    #[serde(default)]
    pub(super) kid: Option<String>,
    #[serde(default)]
    crit: Option<Vec<String>>,
    #[serde(default)]
    b64: Option<bool>,
}

pub(super) struct JwtSegments<'a> {
    pub(super) header: &'a str,
    pub(super) payload: &'a str,
    pub(super) signature: &'a str,
}

pub(super) fn split_jwt(token: &str) -> Result<JwtSegments<'_>> {
    let mut segments = token.split('.');
    let header = segments
        .next()
        .ok_or_else(|| anyhow!("missing JWT header"))?;
    let payload = segments
        .next()
        .ok_or_else(|| anyhow!("missing JWT payload"))?;
    let signature = segments
        .next()
        .ok_or_else(|| anyhow!("missing JWT signature"))?;
    if segments.next().is_some() {
        return Err(anyhow!("JWT must contain exactly three segments"));
    }
    Ok(JwtSegments {
        header,
        payload,
        signature,
    })
}

pub(super) fn parse_jwt_header(segment: &str) -> Result<JwtHeader> {
    let bytes = decode_jwt_segment(segment)?;
    let header: JwtHeader =
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("invalid JWT header"))?;
    if header.crit.is_some() || header.b64 == Some(false) {
        return Err(anyhow!("JWT critical header parameters are unsupported"));
    }
    Ok(header)
}

pub(super) fn decode_jwt_segment(segment: &str) -> Result<Vec<u8>> {
    if segment.is_empty() {
        return Err(anyhow!("empty JWT segment"));
    }
    URL_SAFE_NO_PAD
        .decode(segment.as_bytes())
        .map_err(|error| anyhow!("invalid base64url segment: {error}"))
}

pub(super) fn decode_jwt_payload(segment: &str) -> Result<Value> {
    let bytes = decode_jwt_segment(segment)?;
    serde_json::from_slice(&bytes).map_err(|_| anyhow!("invalid JWT payload"))
}

pub(super) fn unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub(super) fn validate_claims_with_skew(
    payload: &Value,
    expected_issuer: Option<&str>,
    expected_audience: Option<&str>,
    skew: u64,
) -> Result<()> {
    if let Some(expected_issuer) = expected_issuer
        && payload.get("iss").and_then(Value::as_str) != Some(expected_issuer)
    {
        return Err(anyhow!("JWT issuer mismatch"));
    }
    if let Some(expected_audience) = expected_audience {
        let audience_matches = match payload.get("aud") {
            Some(Value::String(value)) => value == expected_audience,
            Some(Value::Array(values)) => values
                .iter()
                .any(|value| value.as_str() == Some(expected_audience)),
            _ => false,
        };
        if !audience_matches {
            return Err(anyhow!("JWT audience mismatch"));
        }
    }
    let now = i128::from(unix_seconds());
    let skew = i128::from(skew);
    let exp =
        i128::from(json_i64_claim(payload, "exp").ok_or_else(|| anyhow!("JWT exp is missing"))?);
    if now - skew >= exp {
        return Err(anyhow!("JWT is expired"));
    }
    if let Some(value) = payload.get("nbf") {
        let nbf = value
            .as_i64()
            .ok_or_else(|| anyhow!("JWT nbf is invalid"))?;
        if now + skew < i128::from(nbf) {
            return Err(anyhow!("JWT is not yet valid"));
        }
    }
    Ok(())
}

pub(super) fn json_i64_claim(payload: &Value, claim: &str) -> Option<i64> {
    payload.get(claim)?.as_i64()
}

fn json_string_claim(payload: &Value, claim: &str) -> Option<String> {
    payload
        .get(claim)?
        .as_str()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn json_subject_claim(payload: &Value) -> Option<String> {
    // Subject identifiers are opaque; preserve their exact string value.
    payload
        .get("sub")?
        .as_str()
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn json_list_claim(payload: &Value, claim: &str, separator: Option<&str>) -> Vec<String> {
    let Some(value) = payload.get(claim) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match value {
        Value::String(raw) => {
            let separator = separator.unwrap_or(",");
            for item in raw.split(separator) {
                let item = item.trim();
                if !item.is_empty() && !out.iter().any(|existing| existing == item) {
                    out.push(item.to_string());
                }
            }
        }
        Value::Array(values) => {
            for value in values {
                if let Some(item) = value.as_str().map(str::trim)
                    && !item.is_empty()
                    && !out.iter().any(|existing| existing == item)
                {
                    out.push(item.to_string());
                }
            }
        }
        _ => {}
    }
    out
}

#[derive(Debug, Clone)]
pub(super) struct CompiledIdentityClaims {
    config: IdentityClaimsConfig,
}

impl CompiledIdentityClaims {
    pub(super) fn from_config(config: &IdentityClaimsConfig) -> Self {
        Self {
            config: config.clone(),
        }
    }

    pub(super) fn extract(&self, source_name: &str, payload: &Value) -> ResolvedIdentity {
        let mut identity = ResolvedIdentity::default();
        if self.config.user_from_sub {
            identity.user = json_subject_claim(payload);
        }
        if identity.user.is_none() {
            identity.user = self
                .config
                .user
                .as_deref()
                .and_then(|claim| json_string_claim(payload, claim));
        }
        identity.groups = self
            .config
            .groups
            .as_deref()
            .map(|claim| json_list_claim(payload, claim, self.config.groups_separator.as_deref()))
            .unwrap_or_default();
        identity.roles = self
            .config
            .roles
            .as_deref()
            .map(|claim| json_list_claim(payload, claim, None))
            .unwrap_or_default();
        identity.entitlements = self
            .config
            .entitlements
            .as_deref()
            .map(|claim| json_list_claim(payload, claim, None))
            .unwrap_or_default();
        identity.device_id = self
            .config
            .device_id
            .as_deref()
            .and_then(|claim| json_string_claim(payload, claim));
        identity.posture = self
            .config
            .posture
            .as_deref()
            .map(|claim| json_list_claim(payload, claim, None))
            .unwrap_or_default();
        identity.tenant = self
            .config
            .tenant
            .as_deref()
            .and_then(|claim| json_string_claim(payload, claim));
        identity.auth_strength = self
            .config
            .auth_strength
            .as_deref()
            .and_then(|claim| json_string_claim(payload, claim));
        identity.idp = self
            .config
            .idp
            .as_deref()
            .and_then(|claim| json_string_claim(payload, claim));
        if identity.user.is_some()
            || !identity.groups.is_empty()
            || !identity.roles.is_empty()
            || !identity.entitlements.is_empty()
            || identity.device_id.is_some()
            || !identity.posture.is_empty()
            || identity.tenant.is_some()
            || identity.auth_strength.is_some()
            || identity.idp.is_some()
        {
            identity.identity_source = Some(source_name.to_string());
        }
        identity
    }
}

pub(super) fn load_hmac_secret_from_env(env_name: &str) -> Result<Zeroizing<Vec<u8>>> {
    let value =
        std::env::var(env_name).map_err(|_| anyhow!("missing environment variable {env_name}"))?;
    if value.is_empty() {
        return Err(anyhow!(
            "signed assertion secret in environment variable {env_name} is empty"
        ));
    }
    Ok(Zeroizing::new(value.into_bytes()))
}

pub(super) fn load_public_key_from_env(env_name: &str) -> Result<Arc<[u8]>> {
    let raw =
        std::env::var(env_name).map_err(|_| anyhow!("missing environment variable {env_name}"))?;
    Ok(Arc::<[u8]>::from(parse_public_key_material(raw.as_str())?))
}

pub(super) fn parse_public_key_material(raw: &str) -> Result<Vec<u8>> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(anyhow!("signed assertion public key is empty"));
    }
    if raw.contains("-----BEGIN") {
        let blocks = pem::parse_many(raw)?;
        for block in blocks {
            match block.tag() {
                "PUBLIC KEY" => {
                    let der = block.into_contents();
                    let (_, spki) = SubjectPublicKeyInfo::from_der(der.as_slice())
                        .map_err(|_| anyhow!("invalid PUBLIC KEY PEM"))?;
                    return Ok(spki.subject_public_key.data.to_vec());
                }
                "CERTIFICATE" => {
                    let der = block.into_contents();
                    let (_, cert) = X509Certificate::from_der(der.as_slice())
                        .map_err(|_| anyhow!("invalid CERTIFICATE PEM"))?;
                    return Ok(cert.public_key().subject_public_key.data.to_vec());
                }
                _ => continue,
            }
        }
        return Err(anyhow!(
            "signed assertion public_key_env did not contain a supported PEM block"
        ));
    }
    let decoded = match STANDARD.decode(raw.as_bytes()) {
        Ok(decoded) => decoded,
        Err(_) => URL_SAFE_NO_PAD
            .decode(raw.as_bytes())
            .map_err(|error| anyhow!("invalid public key encoding: {error}"))?,
    };
    match SubjectPublicKeyInfo::from_der(decoded.as_slice()) {
        Ok((_, spki)) => Ok(spki.subject_public_key.data.to_vec()),
        Err(_) => Ok(decoded),
    }
}
