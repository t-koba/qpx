//! Stored response heads. Historical wire pairs keep their persistence schema;
//! hydration and live responses use opaque headers with owner-backed framing.
use super::*;
use crate::directives::{CDN_CACHE_CONTROL, parse_response_directives};
use http::header::{AGE, CONTENT_LENGTH, CONTENT_RANGE};
use qpx_core::config::CachePolicyConfig;
use qpx_core::http_message::{CacheFields, OrdinaryHeaderName};
use qpx_http::digest_fields::CONTENT_DIGEST;
use qpx_http::protocol::semantics::{
    ensure_date_header, http_date_header_value_at, is_hop_by_hop_header_name,
    sanitize_hop_by_hop_headers,
};
use std::time::SystemTime;

#[derive(Clone, Default)]
pub(crate) struct CachedHeaders {
    fields: CacheFields,
    target_cdn_cache_control: bool,
    map: OnceLock<Box<qpx_core::http_message::Headers>>,
}

impl std::fmt::Debug for CachedHeaders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedHeaders").finish_non_exhaustive()
    }
}

impl CachedHeaders {
    #[cfg(test)]
    pub(crate) fn from_pairs(pairs: Vec<(String, String)>) -> Self {
        Self {
            fields: CacheFields::from_cache_json(&serde_json::to_string(&pairs).unwrap()).unwrap(),
            ..Self::default()
        }
    }

    fn map(&self) -> &qpx_core::http_message::Headers {
        self.map.get_or_init(|| Box::new(self.fields.hydrate()))
    }

    pub(crate) fn declared_content_length(&self) -> Option<u64> {
        self.fields.declared_content_length()
    }

    /// Lookup cannot expose a stored framing declaration, even for dynamic names.
    pub(crate) fn get(&self, name: http::HeaderName) -> Option<&http::HeaderValue> {
        if name == CONTENT_LENGTH {
            return None;
        }
        self.map().get(&ord(name.as_str()))
    }

    pub(crate) fn no_vary_search(&self) -> Option<Vec<u8>> {
        crate::no_vary_search::field_value(self.map())
    }

    pub(crate) fn targets_cdn_cache_control(&self) -> bool {
        self.target_cdn_cache_control
    }

    pub(crate) fn directives(&self) -> ResponseDirectives {
        parse_response_directives(self.map(), self.target_cdn_cache_control)
    }

    pub(crate) fn cache_groups(&self) -> Option<HashSet<String>> {
        crate::groups::parse_group_labels(self.map(), crate::groups::CACHE_GROUPS)
    }

    pub(crate) fn vary_spec(&self) -> VarySpec {
        crate::vary::parse_vary(self.map())
    }

    pub(crate) fn freshness_lifetime_secs(
        &self,
        policy: &CachePolicyConfig,
        now: u64,
        directives: &ResponseDirectives,
    ) -> Option<u64> {
        crate::freshness::freshness_lifetime_secs(self.map(), policy, now, directives)
    }

    pub(crate) fn merge_after_304(
        &self,
        headers: &mut qpx_core::http_message::Headers,
        stored_body_len: u64,
        response_time_ms: u64,
    ) -> Result<(Self, bool)> {
        // RFC 9110 §6.6.1 supplies Date at receipt before the RFC 9111 §4.3.4
        // update. Strip hop fields first so a nominated Date cannot survive
        // as an origin validator or suppress the cache's own Date.
        sanitize_hop_by_hop_headers(headers, false);
        let mut date_is_origin = true;
        ensure_date_header(
            headers,
            || {
                date_is_origin = false;
                let receipt = SystemTime::UNIX_EPOCH + Duration::from_millis(response_time_ms);
                http_date_header_value_at(receipt)
            },
            true,
        )?;
        // Content-Digest covers message content, not the selected
        // representation. A bodyless 304 cannot replace a digest for a
        // non-empty stored body, and the replaced value must not be revived.
        let discard_content_digest =
            stored_body_len != 0 && headers.contains_key(&ord(CONTENT_DIGEST.as_str()));
        let merged = Self {
            fields: self.fields.merge_after_304_preserving(
                headers,
                |name| {
                    is_hop_by_hop_header_name(name)
                        || (discard_content_digest && name == CONTENT_DIGEST.as_str())
                },
                // Framing of the unchanged stored body is not updated.
                |name| {
                    matches!(
                        name,
                        "content-length" | "content-encoding" | "content-range"
                    ) || (discard_content_digest && name == CONTENT_DIGEST.as_str())
                },
                preserve_field_bytes,
            ),
            target_cdn_cache_control: self.target_cdn_cache_control,
            map: OnceLock::new(),
        };
        Ok((merged, date_is_origin))
    }

    /// Hot admission without a JSON round trip: direct textual capture with
    /// cache no-cache/private filtering. No raw pairs escape this adapter,
    /// and live operations use `map()`.
    pub(crate) fn from_live(
        headers: &qpx_core::http_message::Headers,
        directives: &ResponseDirectives,
        target_cdn_cache_control: bool,
    ) -> Self {
        let excluded = directives.excluded_fields().map(str::to_owned).collect();
        Self {
            fields: headers.cache_fields_preserving(&excluded, preserve_field_bytes),
            target_cdn_cache_control,
            map: OnceLock::new(),
        }
    }

    pub(crate) fn sanitized(&self, directives: &ResponseDirectives) -> Self {
        Self::from_live(self.map(), directives, self.target_cdn_cache_control)
    }

    pub(crate) fn is_revalidation_storable(
        &self,
        status: StatusCode,
        request_headers: &qpx_core::http_message::Headers,
        request_method: &Method,
        policy: &CachePolicyConfig,
        freshness: u64,
        directives: &ResponseDirectives,
    ) -> bool {
        // Storability inspects policy fields, never the stored framing text.
        crate::store::is_response_storable(
            request_headers,
            request_method,
            None,
            &crate::store::ResponseHead {
                status,
                headers: self.map(),
            },
            policy,
            Some(freshness),
            directives,
        )
    }

    /// Discard stored framing text before writing the computed (or HEAD/range
    /// override) length through the live owner. No raw map leaves persistence.
    /// A stored 206 keeps its `Content-Range` interval; other statuses strip it.
    pub(crate) fn build_response(
        &self,
        status: StatusCode,
        body: Body,
        length: u64,
        age: http::HeaderValue,
        cache_status: http::HeaderValue,
    ) -> Response<Body> {
        let mut headers = self.map().clone();
        qpx_core::http_message::OrdinaryHeaderMut::ordinary_reserve(&mut headers, 5);
        headers.remove(&ord(AGE.as_str()));
        headers.remove_content_length();
        if status != hyper::StatusCode::PARTIAL_CONTENT {
            headers.remove(&ord(CONTENT_RANGE.as_str()));
        }
        headers.insert(ord(AGE.as_str()), age);
        headers.insert(ord(CACHE_HEADER), cache_status);
        headers.set_content_length(length);
        let mut response = Response::new(body);
        *response.status_mut() = status;
        *response.headers_mut() = headers;
        response
    }

    #[cfg(test)]
    pub(crate) fn from_hydrated_for_test(headers: http::HeaderMap) -> Self {
        Self {
            map: OnceLock::from(Box::new(crate::tests::owned_headers(&headers))),
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(crate) fn pairs_for_test(&self) -> Vec<(String, String)> {
        serde_json::from_str(&self.fields.to_cache_json().expect("fields encode for test"))
            .expect("fields hydrate to pairs for test")
    }
}

fn preserve_field_bytes(name: &str) -> bool {
    // A valid quoted Cache-Control extension may contain obs-text. Preserve its
    // whole field line so adjacent cache directives survive storage and 304 merge.
    // Keep opaque targeted policy fields visible to their fail-closed parsers.
    name == "cache-control"
        || name == "qpx-cache-control"
        || name == crate::no_vary_search::NAME
        || name == CDN_CACHE_CONTROL.as_str()
}

#[derive(Debug, Serialize, Deserialize)]
struct CachedResponseMetadata {
    status: u16,
    headers: Box<serde_json::value::RawValue>,
    body_len: u64,
    stored_at_ms: u64,
    initial_age_secs: u64,
    #[serde(default)]
    response_delay_secs: u64,
    freshness_lifetime_secs: u64,
    vary_headers: Vec<String>,
    vary_values: Vec<(String, VarySelector)>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    date_is_origin: bool,
    // Older metadata always targeted CDN-Cache-Control. Its freshness cannot
    // be reused by a generic cache, so absence denotes the old target list.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    ignore_cdn_cache_control: bool,
}

const CACHE_METADATA_MAGIC_V1: &[u8] = b"QPX-CACHE-META\0\x01";
const CACHE_METADATA_MAGIC: &[u8] = b"QPX-CACHE-META\0\x02";

pub fn encode_cached_response_metadata(envelope: &CachedResponseEnvelope) -> Result<Vec<u8>> {
    let metadata = CachedResponseMetadata {
        status: envelope.status,
        headers: serde_json::value::RawValue::from_string(
            envelope.headers.fields.to_cache_json()?,
        )?,
        body_len: envelope.body_len,
        stored_at_ms: envelope.stored_at_ms,
        initial_age_secs: envelope.initial_age_secs,
        response_delay_secs: envelope.response_delay_secs,
        freshness_lifetime_secs: envelope.freshness_lifetime_secs,
        vary_headers: envelope.vary_headers.clone(),
        vary_values: envelope.vary_values.clone(),
        date_is_origin: envelope.date_is_origin,
        ignore_cdn_cache_control: !envelope.headers.targets_cdn_cache_control(),
    };
    let metadata = serde_json::to_vec(&metadata)?;
    let mut out = Vec::with_capacity(CACHE_METADATA_MAGIC.len() + metadata.len());
    out.extend_from_slice(CACHE_METADATA_MAGIC);
    out.extend_from_slice(&metadata);
    Ok(out)
}

pub fn decode_cached_response_metadata(raw: Bytes) -> Result<CachedResponseEnvelope> {
    let bytes = raw.as_ref();
    let offset = if bytes.starts_with(CACHE_METADATA_MAGIC) {
        CACHE_METADATA_MAGIC.len()
    } else if bytes.starts_with(CACHE_METADATA_MAGIC_V1) {
        CACHE_METADATA_MAGIC_V1.len()
    } else {
        return Err(anyhow!("invalid cache metadata format"));
    };
    let metadata: CachedResponseMetadata = serde_json::from_slice(&bytes[offset..])?;
    qpx_http::protocol::semantics::validate_http_status_class(
        StatusCode::from_u16(metadata.status)
            .map_err(|err| anyhow!("invalid cached response status: {err}"))?,
        "cached response",
    )?;
    Ok(CachedResponseEnvelope {
        status: metadata.status,
        headers: CachedHeaders {
            fields: CacheFields::from_cache_json(metadata.headers.get())?,
            target_cdn_cache_control: !metadata.ignore_cdn_cache_control,
            map: OnceLock::new(),
        },
        date_is_origin: metadata.date_is_origin,
        body: CachedBody::default(),
        body_len: metadata.body_len,
        stored_at_ms: metadata.stored_at_ms,
        initial_age_secs: metadata.initial_age_secs,
        response_delay_secs: metadata.response_delay_secs,
        freshness_lifetime_secs: metadata.freshness_lifetime_secs,
        vary_headers: metadata.vary_headers,
        vary_values: metadata.vary_values,
        response_directives: OnceLock::new(),
        response_header_values: OnceLock::new(),
    })
}

#[cfg(test)]
mod tests;

fn ord(name: &str) -> OrdinaryHeaderName {
    OrdinaryHeaderName::try_from(name).expect("ordinary header name")
}
