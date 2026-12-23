//! DPoP (Demonstrating Proof of Possession) validation primitives.
//!
//! This module deliberately owns protocol validation only. Signature
//! verification and replay persistence are supplied by the caller through
//! [`crate::dpop::DpopSignatureVerifier`] and [`crate::dpop::DpopReplayStore`]. Keeping those operations
//! behind explicit interfaces prevents an unavailable security dependency or
//! replay database from becoming an accidental allow path.

use crate::http_message::{Headers, OrdinaryHeaderName};
use serde::de::{DeserializeSeed, Deserializer, Error as DeError, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use std::fmt;
use thiserror::Error;
use url::Url;

const DPOP_HEADER: &str = "dpop";
const MAX_PROOF_BYTES: usize = 64 * 1024;
const MAX_ACCESS_TOKEN_BYTES: usize = 64 * 1024;
const MAX_JTI_BYTES: usize = 512;
const MAX_NONCE_BYTES: usize = 512;
const DEFAULT_MAX_AGE_SECONDS: u64 = 300;
const DEFAULT_CLOCK_SKEW_SECONDS: u64 = 5;

mod parse;
use parse::*;

/// A DPoP signature algorithm accepted by the protocol validator.
///
/// Symmetric JWS algorithms are intentionally absent. DPoP proofs are bound
/// to a public key carried by the proof and therefore must use an asymmetric
/// signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DpopAlgorithm {
    /// ECDSA using P-256 and SHA-256.
    Es256,
    /// ECDSA using P-384 and SHA-384.
    Es384,
    /// RSA PKCS#1 v1.5 using SHA-256.
    Rs256,
    /// RSA PKCS#1 v1.5 using SHA-384.
    Rs384,
    /// RSA PKCS#1 v1.5 using SHA-512.
    Rs512,
    /// EdDSA using an Ed25519 public key.
    Ed25519,
}

impl DpopAlgorithm {
    /// Parses a JOSE `alg` value.
    pub fn parse(value: &str) -> Result<Self, DpopError> {
        match value {
            "ES256" => Ok(Self::Es256),
            "ES384" => Ok(Self::Es384),
            "RS256" => Ok(Self::Rs256),
            "RS384" => Ok(Self::Rs384),
            "RS512" => Ok(Self::Rs512),
            "EdDSA" => Ok(Self::Ed25519),
            _ => Err(DpopError::UnsupportedAlgorithm(value.to_string())),
        }
    }

    /// Returns the JOSE `alg` spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Ed25519 => "EdDSA",
        }
    }

    fn matches_key(self, key: &DpopJwk) -> bool {
        match (self, key) {
            (Self::Es256, DpopJwk::Ec { crv, .. }) => crv == "P-256",
            (Self::Es384, DpopJwk::Ec { crv, .. }) => crv == "P-384",
            (Self::Rs256 | Self::Rs384 | Self::Rs512, DpopJwk::Rsa { .. }) => true,
            (Self::Ed25519, DpopJwk::Okp { crv, .. }) => crv == "Ed25519",
            _ => false,
        }
    }

    fn expected_signature_length(self) -> Option<usize> {
        match self {
            Self::Es256 => Some(64),
            Self::Es384 => Some(96),
            Self::Ed25519 => Some(64),
            Self::Rs256 | Self::Rs384 | Self::Rs512 => None,
        }
    }
}

/// A validated public JWK embedded in a DPoP proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DpopJwk {
    /// An EC public key.
    Ec {
        /// The named curve (`P-256`, `P-384`, or `P-521`).
        crv: String,
        /// Base64url-encoded affine X coordinate.
        x: String,
        /// Base64url-encoded affine Y coordinate.
        y: String,
        /// Decoded affine X coordinate.
        x_bytes: Vec<u8>,
        /// Decoded affine Y coordinate.
        y_bytes: Vec<u8>,
    },
    /// An RSA public key.
    Rsa {
        /// Base64url-encoded modulus.
        n: String,
        /// Base64url-encoded public exponent.
        e: String,
        /// Decoded modulus.
        n_bytes: Vec<u8>,
        /// Decoded public exponent.
        e_bytes: Vec<u8>,
    },
    /// An OKP public key. DPoP currently accepts Ed25519 here.
    Okp {
        /// The named curve (`Ed25519`).
        crv: String,
        /// Base64url-encoded public key bytes.
        x: String,
        /// Decoded public key bytes.
        x_bytes: Vec<u8>,
    },
}

impl DpopJwk {
    /// Returns the JWK key type.
    pub const fn kty(&self) -> &'static str {
        match self {
            Self::Ec { .. } => "EC",
            Self::Rsa { .. } => "RSA",
            Self::Okp { .. } => "OKP",
        }
    }

    /// Returns EC or OKP X/public-key bytes, if applicable.
    pub fn x_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Ec { x_bytes, .. } | Self::Okp { x_bytes, .. } => Some(x_bytes),
            Self::Rsa { .. } => None,
        }
    }

    /// Returns the RSA modulus bytes, if applicable.
    pub fn n_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Rsa { n_bytes, .. } => Some(n_bytes),
            Self::Ec { .. } | Self::Okp { .. } => None,
        }
    }

    /// Returns the RSA public exponent bytes, if applicable.
    pub fn e_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Rsa { e_bytes, .. } => Some(e_bytes),
            Self::Ec { .. } | Self::Okp { .. } => None,
        }
    }

    /// Returns an uncompressed SEC1 point for an EC key.
    pub fn ec_uncompressed_point(&self) -> Option<Vec<u8>> {
        let Self::Ec {
            x_bytes, y_bytes, ..
        } = self
        else {
            return None;
        };
        let mut point = Vec::with_capacity(1 + x_bytes.len() + y_bytes.len());
        point.push(4);
        point.extend_from_slice(x_bytes);
        point.extend_from_slice(y_bytes);
        Some(point)
    }

    /// Computes the RFC 7638 JWK thumbprint.
    pub fn thumbprint(&self) -> String {
        let canonical = match self {
            Self::Ec { crv, x, y, .. } => {
                format!(r#"{{"crv":"{crv}","kty":"EC","x":"{x}","y":"{y}"}}"#)
            }
            Self::Rsa { n, e, .. } => {
                format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#)
            }
            Self::Okp { crv, x, .. } => {
                format!(r#"{{"crv":"{crv}","kty":"OKP","x":"{x}"}}"#)
            }
        };
        encode_base64url(&sha256(canonical.as_bytes()))
    }
}

/// A parsed and semantically validated DPoP proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpopProof {
    /// The selected JWS algorithm.
    pub algorithm: DpopAlgorithm,
    /// The proof's embedded public key.
    pub jwk: DpopJwk,
    /// The HTTP method claim.
    pub htm: String,
    /// The normalized target URI claim.
    pub htu: String,
    /// The issued-at NumericDate claim.
    pub iat: i64,
    /// The unique proof identifier.
    pub jti: String,
    /// The access-token hash claim, if present.
    pub ath: Option<String>,
    /// The server nonce claim, if present.
    pub nonce: Option<String>,
    /// The RFC 7638 thumbprint of [`Self::jwk`].
    pub jkt: String,
    signing_input: Vec<u8>,
    signature: Vec<u8>,
}

impl DpopProof {
    /// Returns the exact JWS signing input (`header.payload`).
    pub fn signing_input(&self) -> &[u8] {
        &self.signing_input
    }

    /// Returns the decoded JWS signature bytes.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

/// Input facts supplied by the HTTP runtime for one DPoP validation.
#[derive(Debug, Clone, Copy)]
pub struct DpopValidationContext<'a> {
    /// The exact request method.
    pub method: &'a str,
    /// The absolute HTTP(S) request URI. Its query is ignored for matching,
    /// while a query in the DPoP `htu` claim is rejected.
    pub request_uri: &'a str,
    /// The access token carried by the request, when one exists.
    pub access_token: Option<&'a str>,
    /// The `cnf.jkt` value obtained from the already-verified access token.
    pub expected_jkt: Option<&'a str>,
    /// The nonce required by the resource server, if any.
    pub expected_nonce: Option<&'a str>,
    /// The trusted current Unix time in seconds.
    pub now: i64,
}

/// DPoP proof lifetime and clock-skew policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DpopPolicy {
    /// Maximum age of a proof in seconds.
    pub max_age_seconds: u64,
    /// Permitted clock skew in seconds.
    pub clock_skew_seconds: u64,
}

impl Default for DpopPolicy {
    fn default() -> Self {
        Self {
            max_age_seconds: DEFAULT_MAX_AGE_SECONDS,
            clock_skew_seconds: DEFAULT_CLOCK_SKEW_SECONDS,
        }
    }
}

impl DpopPolicy {
    /// Creates a policy after validating non-zero lifetime bounds.
    pub fn new(max_age_seconds: u64, clock_skew_seconds: u64) -> Result<Self, DpopError> {
        if max_age_seconds == 0 {
            return Err(DpopError::InvalidPolicy(
                "max_age_seconds must be greater than zero",
            ));
        }
        Ok(Self {
            max_age_seconds,
            clock_skew_seconds,
        })
    }
}

/// A replay key that must be inserted atomically before accepting a proof.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DpopReplayKey {
    /// The public-key thumbprint that scopes `jti` uniqueness.
    pub jkt: String,
    /// The proof's unique identifier.
    pub jti: String,
    /// The proof's issued-at timestamp, useful for expiry-aware stores.
    pub iat: i64,
}

/// Signature verification supplied by the runtime's real crypto backend.
pub trait DpopSignatureVerifier {
    /// Verifies the exact JWS signing input and signature under the embedded
    /// public key. Implementations must fail closed for unsupported algorithms.
    fn verify(
        &self,
        algorithm: DpopAlgorithm,
        key: &DpopJwk,
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<(), DpopSignatureError>;
}

/// Atomic replay persistence supplied by the runtime.
pub trait DpopReplayStore {
    /// Stores a replay key if unseen, or returns [`DpopReplayError::Replay`]
    /// when it has already been consumed. Any backend failure must return
    /// [`DpopReplayError::Unavailable`] or [`DpopReplayError::Failure`]; the
    /// validator never treats such failures as an allow.
    fn check_and_store(&mut self, key: &DpopReplayKey) -> Result<(), DpopReplayError>;
}

/// Signature verification failure.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DpopSignatureError {
    /// The signature is invalid.
    #[error("DPoP signature verification failed")]
    Invalid,
    /// The configured crypto backend cannot verify this algorithm.
    #[error("DPoP signature algorithm is unavailable")]
    Unavailable,
    /// The crypto backend failed closed for an internal reason.
    #[error("DPoP signature backend failed")]
    Failure,
}

/// Replay persistence failure.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DpopReplayError {
    /// The proof `jti` was already consumed for this key.
    #[error("DPoP proof was replayed")]
    Replay,
    /// The replay store is unavailable.
    #[error("DPoP replay store is unavailable")]
    Unavailable,
    /// The replay store failed closed.
    #[error("DPoP replay store failed")]
    Failure,
}

/// A DPoP proof validation failure.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DpopError {
    /// The request did not contain exactly one DPoP field.
    #[error("DPoP header is missing")]
    MissingHeader,
    /// Multiple DPoP field lines were supplied.
    #[error("DPoP header must occur exactly once")]
    DuplicateHeader,
    /// The compact proof token is malformed.
    #[error("malformed DPoP proof: {0}")]
    MalformedProof(&'static str),
    /// A proof segment exceeded the bounded parser input.
    #[error("DPoP proof exceeds the maximum size")]
    ProofTooLarge,
    /// A base64url segment is malformed.
    #[error("invalid DPoP base64url encoding")]
    InvalidBase64,
    /// The protected header is not a DPoP JOSE header.
    #[error("DPoP typ must be dpop+jwt")]
    InvalidType,
    /// The algorithm is not allowed for DPoP.
    #[error("unsupported DPoP algorithm: {0}")]
    UnsupportedAlgorithm(String),
    /// The key type and algorithm do not agree.
    #[error("DPoP algorithm and JWK key type do not match")]
    AlgorithmKeyMismatch,
    /// The embedded key is malformed or private.
    #[error("invalid DPoP JWK: {0}")]
    InvalidJwk(&'static str),
    /// A required claim is absent or has the wrong JSON type.
    #[error("invalid DPoP claim: {0}")]
    InvalidClaim(&'static str),
    /// The proof method does not match the request.
    #[error("DPoP htm does not match the request method")]
    MethodMismatch,
    /// The proof URI does not match the request target.
    #[error("DPoP htu does not match the request target")]
    TargetMismatch,
    /// The proof timestamp is outside the configured acceptance window.
    #[error("DPoP iat is outside the acceptance window")]
    InvalidIssuedAt,
    /// The supplied access token is too large to hash safely.
    #[error("access token exceeds the maximum DPoP binding size")]
    AccessTokenTooLarge,
    /// The proof's `ath` does not bind the supplied access token.
    #[error("DPoP access-token hash does not match")]
    AccessTokenMismatch,
    /// An `ath` was supplied without a token to bind it to.
    #[error("DPoP ath requires an access token")]
    UnexpectedAccessTokenHash,
    /// The proof key does not bind to the access token's `cnf.jkt`.
    #[error("DPoP key thumbprint does not match cnf.jkt")]
    KeyBindingMismatch,
    /// A required server nonce is missing or wrong.
    #[error("DPoP nonce is missing or invalid")]
    InvalidNonce,
    /// The configured policy is invalid.
    #[error("invalid DPoP policy: {0}")]
    InvalidPolicy(&'static str),
    /// The signature backend rejected the proof.
    #[error(transparent)]
    Signature(#[from] DpopSignatureError),
    /// The replay store rejected the proof.
    #[error(transparent)]
    Replay(#[from] DpopReplayError),
}

/// Validates a request's DPoP proof, including signature and replay checks.
///
/// The replay store is called only after all proof claims and the signature
/// have passed. A store error is returned directly and is never converted to
/// success. The caller must obtain `expected_jkt` from a separately verified
/// access token `cnf.jkt` claim; this function does not trust an unverified JWT.
pub fn validate_dpop(
    headers: &Headers,
    context: &DpopValidationContext<'_>,
    policy: DpopPolicy,
    verifier: &dyn DpopSignatureVerifier,
    replay_store: &mut dyn DpopReplayStore,
) -> Result<DpopProof, DpopError> {
    let token = extract_dpop_header(headers)?;
    let parsed = parse_proof(token, context, policy)?;
    verifier.verify(
        parsed.algorithm,
        &parsed.jwk,
        parsed.signing_input(),
        parsed.signature(),
    )?;
    let replay_key = DpopReplayKey {
        jkt: parsed.jkt.clone(),
        jti: parsed.jti.clone(),
        iat: parsed.iat,
    };
    replay_store.check_and_store(&replay_key)?;
    Ok(parsed)
}

/// Extracts the `cnf.jkt` binding from already-verified access-token claims.
pub fn access_token_jkt(claims: &Value) -> Result<String, DpopError> {
    let jkt = claims
        .get("cnf")
        .and_then(Value::as_object)
        .and_then(|cnf| cnf.get("jkt"))
        .and_then(Value::as_str)
        .ok_or(DpopError::InvalidClaim("cnf.jkt"))?;
    validate_thumbprint(jkt)?;
    Ok(jkt.to_string())
}

/// Computes the RFC 9449 `ath` value for an access token.
pub fn access_token_hash(access_token: &str) -> Result<String, DpopError> {
    if access_token.is_empty() {
        return Err(DpopError::InvalidClaim("access token"));
    }
    if access_token.len() > MAX_ACCESS_TOKEN_BYTES {
        return Err(DpopError::AccessTokenTooLarge);
    }
    Ok(encode_base64url(&sha256(access_token.as_bytes())))
}

#[cfg(test)]
mod tests;
