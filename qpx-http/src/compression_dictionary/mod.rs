//! RFC 9842 Compression Dictionary Transport field and framing validation.

use crate::structured_fields::{BareItem, ListEntry, parse_dictionary, parse_item};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Cursor, Error as IoError, ErrorKind, Write};
use std::sync::RwLock;
use std::time::{Duration, Instant};
use thiserror::Error;
use url::Url;

/// Magic prefix (`\xffDCB`) of a Brotli dictionary-compressed payload (RFC 9842 §4.1).
pub const DCB_MAGIC: [u8; 4] = [0xff, 0x44, 0x43, 0x42];
/// Magic prefix of a Zstandard dictionary-compressed payload (RFC 9842 §4.1).
pub const DCZ_MAGIC: [u8; 8] = [0x5e, 0x2a, 0x4d, 0x18, 0x20, 0, 0, 0];

#[derive(Debug, Clone, PartialEq, Eq)]
/// Parsed RFC 9842 `Use-As-Dictionary` field.
pub struct UseAsDictionary {
    /// URL path pattern from `match`; a single `*` may match a prefix/suffix pair.
    pub match_pattern: String,
    /// Allowed destinations from `match-dest`; empty matches any destination.
    pub match_destinations: Vec<String>,
    /// Optional dictionary identifier from `id`.
    pub id: Option<String>,
    /// Dictionary `type` token; defaults to `raw` when absent.
    pub dictionary_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
/// Reasons compression dictionary fields, cache operations, or encoders are rejected.
pub enum CompressionDictionaryError {
    #[error("field is not a valid RFC 9651 value: {0}")]
    /// Field is not a valid RFC 9651 Structured Field.
    StructuredField(String),
    #[error("Use-As-Dictionary requires a String match member")]
    /// `Use-As-Dictionary` lacks a String `match` member.
    MissingMatch,
    #[error("Use-As-Dictionary contains an invalid member type")]
    /// A dictionary member has the wrong Structured Field type.
    InvalidMember,
    #[error("dictionary id exceeds 1024 characters")]
    /// Dictionary identifier exceeds 1024 characters.
    IdentifierTooLong,
    #[error("Available-Dictionary must contain one SHA-256 byte sequence")]
    /// `Available-Dictionary` is not a single 32-byte byte sequence.
    InvalidAvailableDictionary,
    #[error("dictionary compression failed: {0}")]
    /// Compression using the dictionary failed.
    Compression(String),
    #[error("compression dictionaries require secure same-origin URLs")]
    /// Dictionary or request URL is not HTTPS or not same-origin.
    InsecureOrCrossOrigin,
    #[error("compression dictionary freshness must be greater than zero")]
    /// Freshness duration is zero.
    InvalidFreshness,
    #[error("compression dictionary exceeds the configured cache size")]
    /// Dictionary body exceeds the byte limit, or a cache limit is zero.
    DictionaryTooLarge,
    #[error("compression dictionary cache lock is poisoned")]
    /// Cache lock is poisoned.
    CachePoisoned,
}

#[derive(Debug, Clone)]
/// A compression dictionary cached for RFC 9842 dictionary compression.
pub struct CachedDictionary {
    /// HTTPS URL the dictionary was fetched from.
    pub source_url: Url,
    /// SHA-256 hash identifying the dictionary.
    pub hash: [u8; 32],
    /// Optional dictionary identifier from the `Use-As-Dictionary` policy.
    pub id: Option<String>,
    /// Raw dictionary bytes.
    pub body: Vec<u8>,
    /// Parsed `Use-As-Dictionary` policy governing use of the dictionary.
    pub policy: UseAsDictionary,
    expires_at: Instant,
    inserted_at: Instant,
}

#[derive(Debug)]
/// Bounded, time-limited cache of compression dictionaries keyed by SHA-256 hash.
pub struct CompressionDictionaryCache {
    maximum_entries: usize,
    maximum_dictionary_bytes: usize,
    entries: RwLock<HashMap<[u8; 32], CachedDictionary>>,
}

impl CompressionDictionaryCache {
    /// Creates an empty cache; rejects zero entry or byte limits with
    /// [`CompressionDictionaryError::DictionaryTooLarge`].
    pub fn new(
        maximum_entries: usize,
        maximum_dictionary_bytes: usize,
    ) -> Result<Self, CompressionDictionaryError> {
        if maximum_entries == 0 || maximum_dictionary_bytes == 0 {
            return Err(CompressionDictionaryError::DictionaryTooLarge);
        }
        Ok(Self {
            maximum_entries,
            maximum_dictionary_bytes,
            entries: RwLock::new(HashMap::new()),
        })
    }

    /// Stores a dictionary body after checking HTTPS same-origin, nonzero
    /// freshness, and the byte limit.
    ///
    /// Expired entries are dropped and the oldest entry is evicted when the
    /// cache is full and the hash is new. Returns the dictionary SHA-256 hash.
    pub fn insert(
        &self,
        request_url: &Url,
        source_url: Url,
        body: Vec<u8>,
        policy: UseAsDictionary,
        freshness: Duration,
    ) -> Result<[u8; 32], CompressionDictionaryError> {
        require_secure_same_origin(request_url, &source_url)?;
        if freshness.is_zero() {
            return Err(CompressionDictionaryError::InvalidFreshness);
        }
        if body.len() > self.maximum_dictionary_bytes {
            return Err(CompressionDictionaryError::DictionaryTooLarge);
        }
        let hash: [u8; 32] = Sha256::digest(&body).into();
        let now = Instant::now();
        let entry = CachedDictionary {
            source_url,
            hash,
            id: policy.id.clone(),
            body,
            policy,
            expires_at: now + freshness,
            inserted_at: now,
        };
        let mut entries = self
            .entries
            .write()
            .map_err(|_| CompressionDictionaryError::CachePoisoned)?;
        entries.retain(|_, candidate| candidate.expires_at > now);
        if entries.len() >= self.maximum_entries
            && !entries.contains_key(&hash)
            && let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, candidate)| candidate.inserted_at)
                .map(|(hash, _)| *hash)
        {
            entries.remove(&oldest);
        }
        entries.insert(hash, entry);
        Ok(hash)
    }

    /// Looks up a dictionary by hash for a request URL, matching the stored id,
    /// destination and path pattern after dropping expired entries.
    ///
    /// Returns `None` when the entry is absent, expired, or does not match;
    /// errors on insecure or cross-origin URLs and poisoned locks.
    pub fn lookup(
        &self,
        request_url: &Url,
        destination: &str,
        advertised_hash: [u8; 32],
        dictionary_id: Option<&str>,
    ) -> Result<Option<CachedDictionary>, CompressionDictionaryError> {
        let now = Instant::now();
        let mut entries = self
            .entries
            .write()
            .map_err(|_| CompressionDictionaryError::CachePoisoned)?;
        entries.retain(|_, candidate| candidate.expires_at > now);
        let Some(entry) = entries.get(&advertised_hash) else {
            return Ok(None);
        };
        require_secure_same_origin(request_url, &entry.source_url)?;
        if entry.id.as_deref() != dictionary_id
            || !destination_matches(&entry.policy.match_destinations, destination)
            || !path_pattern_matches(&entry.policy.match_pattern, request_url.path())
        {
            return Ok(None);
        }
        Ok(Some(entry.clone()))
    }
}

fn require_secure_same_origin(
    request_url: &Url,
    source_url: &Url,
) -> Result<(), CompressionDictionaryError> {
    if request_url.scheme() != "https"
        || source_url.scheme() != "https"
        || request_url.origin() != source_url.origin()
    {
        return Err(CompressionDictionaryError::InsecureOrCrossOrigin);
    }
    Ok(())
}

fn destination_matches(configured: &[String], destination: &str) -> bool {
    configured.is_empty() || configured.iter().any(|value| value == destination)
}

fn path_pattern_matches(pattern: &str, path: &str) -> bool {
    if let Some((prefix, suffix)) = pattern.split_once('*') {
        !suffix.contains('*') && path.starts_with(prefix) && path.ends_with(suffix)
    } else {
        pattern == path
    }
}

/// Parses a `Use-As-Dictionary` dictionary.
///
/// Rejects invalid Structured Field values, a missing or non-String `match`,
/// a non-inner-list `match-dest`, non-String destinations, a non-Token `type`,
/// and identifiers longer than 1024 characters.
pub fn parse_use_as_dictionary(
    value: &[u8],
) -> Result<UseAsDictionary, CompressionDictionaryError> {
    let dictionary = parse_dictionary(value)
        .map_err(|error| CompressionDictionaryError::StructuredField(error.to_string()))?;
    let match_pattern =
        string_member(dictionary.get("match"))?.ok_or(CompressionDictionaryError::MissingMatch)?;
    let match_destinations = match dictionary.get("match-dest") {
        None => Vec::new(),
        Some(ListEntry::InnerList(list)) => list
            .items
            .iter()
            .map(|item| match &item.bare_item {
                BareItem::String(value) => Ok(value.as_str().to_owned()),
                _ => Err(CompressionDictionaryError::InvalidMember),
            })
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => return Err(CompressionDictionaryError::InvalidMember),
    };
    let id = string_member(dictionary.get("id"))?;
    if id
        .as_ref()
        .is_some_and(|value| value.chars().count() > 1024)
    {
        return Err(CompressionDictionaryError::IdentifierTooLong);
    }
    let dictionary_type = match dictionary.get("type") {
        None => "raw".to_owned(),
        Some(ListEntry::Item(item)) => match &item.bare_item {
            BareItem::Token(value) => value.as_str().to_owned(),
            _ => return Err(CompressionDictionaryError::InvalidMember),
        },
        Some(_) => return Err(CompressionDictionaryError::InvalidMember),
    };
    Ok(UseAsDictionary {
        match_pattern,
        match_destinations,
        id,
        dictionary_type,
    })
}

/// Parses an `Available-Dictionary` item and returns its 32-byte SHA-256
/// value; rejects non-byte-sequence items and other lengths.
pub fn parse_available_dictionary(value: &[u8]) -> Result<[u8; 32], CompressionDictionaryError> {
    let item = parse_item(value)
        .map_err(|error| CompressionDictionaryError::StructuredField(error.to_string()))?;
    let BareItem::ByteSequence(bytes) = item.bare_item else {
        return Err(CompressionDictionaryError::InvalidAvailableDictionary);
    };
    bytes
        .try_into()
        .map_err(|_| CompressionDictionaryError::InvalidAvailableDictionary)
}

/// Parses a `Dictionary-ID` String item; rejects non-String items and
/// identifiers longer than 1024 characters.
pub fn parse_dictionary_id(value: &[u8]) -> Result<String, CompressionDictionaryError> {
    let item = parse_item(value)
        .map_err(|error| CompressionDictionaryError::StructuredField(error.to_string()))?;
    let BareItem::String(value) = item.bare_item else {
        return Err(CompressionDictionaryError::InvalidMember);
    };
    if value.as_str().chars().count() > 1024 {
        return Err(CompressionDictionaryError::IdentifierTooLong);
    }
    Ok(value.as_str().to_owned())
}

/// Compresses `content` with Zstandard using `dictionary` as a raw prefix and
/// prefixes the result with [`DCZ_MAGIC`] and the dictionary SHA-256.
pub fn encode_dcz(
    content: &[u8],
    dictionary: &[u8],
    level: i32,
) -> Result<Vec<u8>, CompressionDictionaryError> {
    let mut encoder = zstd::stream::write::Encoder::with_ref_prefix(Vec::new(), level, dictionary)
        .map_err(|error| CompressionDictionaryError::Compression(error.to_string()))?;
    encoder
        .write_all(content)
        .map_err(|error| CompressionDictionaryError::Compression(error.to_string()))?;
    let payload = encoder
        .finish()
        .map_err(|error| CompressionDictionaryError::Compression(error.to_string()))?;
    let mut encoded = Vec::with_capacity(DCZ_MAGIC.len() + 32 + payload.len());
    encoded.extend_from_slice(&DCZ_MAGIC);
    encoded.extend_from_slice(&Sha256::digest(dictionary));
    encoded.extend_from_slice(&payload);
    Ok(encoded)
}

/// Compresses `content` with Brotli using `dictionary`, prefixing the result
/// with [`DCB_MAGIC`] and the dictionary SHA-256; rejects quality above 11.
pub fn encode_dcb(
    content: &[u8],
    dictionary: &[u8],
    quality: u32,
) -> Result<Vec<u8>, CompressionDictionaryError> {
    if quality > 11 {
        return Err(CompressionDictionaryError::Compression(
            "Brotli quality must be in 0..=11".to_owned(),
        ));
    }
    let mut input = Cursor::new(content);
    let mut payload = Vec::new();
    let mut input_buffer = vec![0; 4096];
    let mut output_buffer = vec![0; 4096];
    let params = brotli::enc::BrotliEncoderParams {
        quality: quality as i32,
        lgwin: 24,
        ..Default::default()
    };
    let mut callback = ignore_brotli_metablock;
    brotli::BrotliCompressCustomIoCustomDict(
        &mut brotli::IoReaderWrapper(&mut input),
        &mut brotli::IoWriterWrapper(&mut payload),
        &mut input_buffer,
        &mut output_buffer,
        &params,
        brotli::enc::StandardAlloc::default(),
        &mut callback,
        dictionary,
        IoError::new(ErrorKind::UnexpectedEof, "unexpected Brotli input end"),
    )
    .map_err(|error| CompressionDictionaryError::Compression(error.to_string()))?;
    let mut encoded = Vec::with_capacity(DCB_MAGIC.len() + 32 + payload.len());
    encoded.extend_from_slice(&DCB_MAGIC);
    encoded.extend_from_slice(&Sha256::digest(dictionary));
    encoded.extend_from_slice(&payload);
    Ok(encoded)
}

fn ignore_brotli_metablock<'a, 'b>(
    _: &mut brotli::interface::PredictionModeContextMap<brotli::InputReferenceMut<'a>>,
    _: &mut [brotli::interface::StaticCommand],
    _: brotli::InputPair<'b>,
    _: &mut brotli::enc::StandardAlloc,
) {
}

fn string_member(member: Option<&ListEntry>) -> Result<Option<String>, CompressionDictionaryError> {
    match member {
        None => Ok(None),
        Some(ListEntry::Item(item)) => match &item.bare_item {
            BareItem::String(value) => Ok(Some(value.as_str().to_owned())),
            _ => Err(CompressionDictionaryError::InvalidMember),
        },
        Some(_) => Err(CompressionDictionaryError::InvalidMember),
    }
}

#[cfg(test)]
mod tests;
