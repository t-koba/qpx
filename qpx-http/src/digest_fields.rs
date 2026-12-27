//! RFC 9530 Content-Digest and Repr-Digest field parsing and SHA-256 verification.
use crate::structured_fields::{BareItem, ListEntry, parse_dictionary_fields};
use anyhow::{Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::{HeaderMap, HeaderName, HeaderValue};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// RFC 9530 `Content-Digest` header name.
pub static CONTENT_DIGEST: HeaderName = HeaderName::from_static("content-digest");
/// RFC 9530 `Repr-Digest` header name.
pub static REPR_DIGEST: HeaderName = HeaderName::from_static("repr-digest");

#[derive(Debug, Clone, PartialEq, Eq)]
/// Parsed digest members keyed by algorithm name.
pub struct DigestField {
    /// Digest byte values keyed by algorithm name.
    pub digests: HashMap<String, Vec<u8>>,
}

impl DigestField {
    /// Parses the named digest field into a [`DigestField`].
    ///
    /// Returns `Ok(None)` when the field is absent; rejects a present but empty
    /// field, invalid Structured Field dictionaries, non-byte-sequence digest
    /// members, and digest members with parameters.
    pub fn parse(headers: &HeaderMap, name: &HeaderName) -> Result<Option<Self>> {
        let Some(dictionary) = parse_dictionary_fields(headers, name)
            .map_err(|error| anyhow!("invalid {} Structured Field: {error}", name.as_str()))?
        else {
            return if headers.contains_key(name) {
                Err(anyhow!("{} must not be empty", name.as_str()))
            } else {
                Ok(None)
            };
        };
        if dictionary.is_empty() {
            return Err(anyhow!("{} must not be empty", name.as_str()));
        }
        let mut digests = HashMap::new();
        for (algorithm, entry) in dictionary {
            let ListEntry::Item(item) = entry else {
                return Err(anyhow!("digest value must be a byte sequence"));
            };
            let BareItem::ByteSequence(value) = item.bare_item else {
                return Err(anyhow!("digest value must be a byte sequence"));
            };
            if !item.params.is_empty() {
                return Err(anyhow!("digest members must not have parameters"));
            }
            digests.insert(algorithm.as_str().to_string(), value);
        }
        Ok(Some(Self { digests }))
    }

    /// Verifies the `sha-256` digest member against `representation`; fails
    /// when the member is missing or does not match.
    pub fn verify_sha256(&self, representation: &[u8]) -> Result<()> {
        let expected = self
            .digests
            .get("sha-256")
            .ok_or_else(|| anyhow!("sha-256 digest is required"))?;
        let actual = Sha256::digest(representation);
        if expected.as_slice() != actual.as_slice() {
            return Err(anyhow!("sha-256 digest mismatch"));
        }
        Ok(())
    }
}

/// Returns a field value carrying the RFC 9530 `sha-256` structured byte
/// sequence for `representation`.
pub fn sha256_header_value(representation: &[u8]) -> Result<HeaderValue> {
    let digest = STANDARD.encode(Sha256::digest(representation));
    HeaderValue::from_str(&format!("sha-256=:{digest}:"))
        .map_err(|error| anyhow!("failed to encode digest field: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_digest_round_trips_and_verifies() {
        let body = b"hello";
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_DIGEST.clone(), sha256_header_value(body).unwrap());
        let digest = DigestField::parse(&headers, &CONTENT_DIGEST)
            .unwrap()
            .unwrap();
        digest.verify_sha256(body).unwrap();
        assert!(digest.verify_sha256(b"modified").is_err());
    }

    #[test]
    fn rejects_present_empty_content_digest() {
        let mut headers = HeaderMap::new();
        assert!(
            DigestField::parse(&headers, &CONTENT_DIGEST)
                .unwrap()
                .is_none()
        );

        headers.insert(CONTENT_DIGEST.clone(), HeaderValue::from_static(""));
        assert!(DigestField::parse(&headers, &CONTENT_DIGEST).is_err());
    }

    #[test]
    fn rejects_non_binary_digest_members() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_DIGEST.clone(),
            HeaderValue::from_static("sha-256=wrong"),
        );
        assert!(DigestField::parse(&headers, &CONTENT_DIGEST).is_err());
    }
}
