//! Cached response envelopes, request keys and lookup outcomes.

use super::*;

pub struct CachedResponseCandidate {
    pub(crate) envelope: Arc<CachedResponseEnvelope>,
    pub(crate) body: CachedBodyStream,
}

impl CachedResponseCandidate {
    /// Creates a response candidate from already validated metadata and body.
    pub fn new(envelope: Arc<CachedResponseEnvelope>, body: CachedBodyStream) -> Self {
        Self { envelope, body }
    }
}

/// Normalized request key identifying one cache primary and optional content
/// variant.
///
/// The method is a cache method group, scheme and authority are normalized (see
/// `normalize_authority`), and `content_digest` binds content-dependent variants
/// without changing the primary index.
#[derive(Debug, Clone)]
pub struct CacheRequestKey {
    /// Cache method group (`GET`, `HEAD`, or an uppercased method).
    pub method: std::sync::Arc<str>,
    /// Lowercased scheme, defaulting to the caller's scheme for origin-form
    /// targets.
    pub scheme: std::sync::Arc<str>,
    /// Normalized authority (lowercased host, default port removed).
    pub authority: std::sync::Arc<str>,
    /// Origin-form path and query, defaulting to `/`.
    pub path_and_query: std::sync::Arc<str>,
    /// Optional RFC 10008 content digest binding request-content variants (such
    /// as QUERY).
    pub content_digest: Option<std::sync::Arc<str>>,
    pub(crate) primary_index_storage_key: std::sync::Arc<OnceLock<std::sync::Arc<str>>>,
}

#[derive(Debug)]
/// Live cache results retain the opaque response head.
///
/// ```compile_fail
/// use qpxd_cache::LookupOutcome;
/// fn raw_parts(outcome: LookupOutcome) {
///     if let LookupOutcome::Hit(response) = outcome {
///         let _ = response.into_parts();
///     }
/// }
/// ```
///
/// ```compile_fail
/// use qpxd_cache::LookupOutcome;
/// fn raw_framing(outcome: LookupOutcome) {
///     if let LookupOutcome::Hit(mut response) = outcome {
///         response.headers_mut().insert(
///             http::header::CONTENT_LENGTH, http::HeaderValue::from_static("7"));
///     }
/// }
/// ```
pub enum LookupOutcome {
    /// A usable stored response, fresh or stale within request-permitted bounds,
    /// with `Age` and `Cache-Status` rendered.
    Hit(Response<Body>),
    /// A stale response inside its `stale-while-revalidate` window; serve it and
    /// refresh the variant in the background using the carried state.
    StaleWhileRevalidate(Box<Response<Body>>, RevalidationState),
    /// No usable stored response was found.
    Miss,
    /// A stored variant requires origin revalidation before it can be served;
    /// attach cached validators with `attach_revalidation_headers` and keep the
    /// state for stale-if-error handling.
    Revalidate(RevalidationState),
    /// An `only-if-cached` request had no usable stored response and must not
    /// contact the origin.
    OnlyIfCachedMiss,
}

/// State carried by a cache lookup that may need origin revalidation.
///
/// The cached response envelope is intentionally internal to `qpxd-cache`;
/// downstream users can pass this state through without reading its stored
/// response headers.
///
/// ```compile_fail
/// use qpxd_cache::RevalidationState;
///
/// fn read_cached_headers(state: &RevalidationState) {
///     let _ = state.envelope.header_map();
/// }
/// ```
///
/// Neither the historical wire pairs nor a hydrated raw map are an API:
///
/// ```compile_fail,E0616
/// use qpxd_cache::RevalidationState;
/// fn read_wire_pairs(state: &RevalidationState) {
///     let _ = &state.envelope.headers.pairs;
/// }
/// ```
///
/// ```compile_fail,E0616
/// use qpxd_cache::RevalidationState;
/// fn read_raw_map(state: &RevalidationState) {
///     let _ = &state.envelope.headers.map;
/// }
/// ```
#[derive(Clone)]
pub struct RevalidationState {
    /// Backend holding the stored variant.
    pub backend: Arc<dyn CacheBackend>,
    /// Effective cache namespace holding the variant.
    pub namespace: String,
    /// Storage key of the stored variant.
    pub variant_key: String,
    pub(crate) stored_key: CacheRequestKey,
    /// The stored response and request have the same target URI. RFC 9111
    /// scopes validators to the URI that produced the stored response;
    /// No-Vary-Search extends response reuse matching, not validator sourcing.
    pub(crate) same_uri: bool,
    /// Method group of the request that selected this state.
    pub request_method: Method,
    /// Parsed request cache directives from the lookup request.
    pub request_directives: RequestDirectives,
    pub(crate) envelope: CachedResponseEnvelope,
    /// Stored response's `stale-if-error` window in seconds, if present.
    pub stale_if_error_secs: Option<u64>,
    /// Per-runtime background-revalidation registry, carried so the spawned task
    /// can dedupe without a process-global.
    pub revalidations: Arc<InFlightRevalidations>,
}

impl RevalidationState {
    /// Both the outbound conditional request and acceptance of an origin
    /// 304 use the same URI scope and validator checks.
    pub(crate) fn validators(&self) -> (Option<&http::HeaderValue>, Option<&http::HeaderValue>) {
        if !self.same_uri {
            return (None, None);
        }
        let date = self
            .envelope
            .headers
            .get(http::header::LAST_MODIFIED)
            .filter(|date| {
                date.to_str()
                    .is_ok_and(|v| httpdate::parse_http_date(v).is_ok())
            });
        (self.envelope.etag(), date)
    }

    /// Attempts to claim the background-revalidation slot for this entry, returning
    /// a guard or `None` if one is already in flight.
    pub fn begin_background_revalidation(&self) -> Option<BackgroundRevalidationGuard> {
        self.revalidations
            .try_begin(&self.namespace, &self.variant_key)
    }
}

impl std::fmt::Debug for RevalidationState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevalidationState")
            .field("namespace", &self.namespace)
            .field("variant_key", &self.variant_key)
            .field("request_method", &self.request_method)
            .field("same_uri", &self.same_uri)
            .field("request_directives", &self.request_directives)
            .field("envelope", &self.envelope)
            .field("stale_if_error_secs", &self.stale_if_error_secs)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct CachedResponseEnvelope {
    pub status: u16,
    // Only the private metadata codec can project stored pairs. Cached consumers
    // use typed declarations, non-length lookup or final-response egress.
    pub(crate) headers: CachedHeaders,
    /// The cached Date is a single valid origin field, not a receipt fallback.
    pub(crate) date_is_origin: bool,
    pub body: CachedBody,
    pub body_len: u64,
    pub stored_at_ms: u64,
    pub initial_age_secs: u64,
    pub response_delay_secs: u64,
    pub freshness_lifetime_secs: u64,
    pub vary_headers: Vec<String>,
    pub vary_values: Vec<(String, VarySelector)>,
    /// The parse for this envelope's stored target policy, also used to compute its
    /// freshness lifetime. Lookups only use envelopes with a matching policy.
    pub response_directives: OnceLock<ResponseDirectives>,
    /// Last rendered age-dependent response fields. Cache age advances in whole
    /// seconds, so all hits within the same second can share immutable values.
    pub(crate) response_header_values: OnceLock<Arc<ArcSwapOption<CachedResponseHeaderValues>>>,
}

#[derive(Debug)]
pub(crate) struct CachedResponseHeaderValues {
    cache_state: &'static str,
    current_age: u64,
    ttl: Option<u64>,
    pub(crate) age: http::HeaderValue,
    pub(crate) cache_status: http::HeaderValue,
}

impl CachedResponseEnvelope {
    /// First case-insensitive ETag value from the hydrated headers.
    pub fn etag(&self) -> Option<&http::HeaderValue> {
        self.headers
            .get(http::header::ETAG)
            .filter(|value| crate::directives::valid_entity_tag(value.as_bytes().trim_ascii()))
    }

    /// First case-insensitive Last-Modified value from the hydrated headers.
    pub fn last_modified(&self) -> Option<&str> {
        self.headers
            .get(http::header::LAST_MODIFIED)
            .and_then(|value| value.to_str().ok())
    }

    /// First case-insensitive Date value from the hydrated headers.
    pub fn date(&self) -> Option<&str> {
        self.headers
            .get(http::header::DATE)
            .and_then(|value| value.to_str().ok())
    }

    pub fn response_directives(&self) -> &ResponseDirectives {
        self.response_directives
            .get_or_init(|| self.headers.directives())
    }

    pub(crate) fn response_header_values(
        &self,
        cache_state: &'static str,
        current_age: u64,
        ttl: Option<u64>,
    ) -> Result<(http::HeaderValue, http::HeaderValue)> {
        let cache = self
            .response_header_values
            .get_or_init(|| Arc::new(ArcSwapOption::empty()));
        let cached = cache.load();
        if let Some(values) = cached.as_ref()
            && values.cache_state == cache_state
            && values.current_age == current_age
            && values.ttl == ttl
        {
            return Ok((values.age.clone(), values.cache_status.clone()));
        }
        drop(cached);
        let values = Arc::new(CachedResponseHeaderValues {
            cache_state,
            current_age,
            ttl,
            age: http::HeaderValue::from_maybe_shared(current_age.to_string())
                .map_err(|error| anyhow!("invalid generated Age header value: {error}"))?,
            cache_status: cache_status_header(cache_state, ttl)?,
        });
        let rendered = (values.age.clone(), values.cache_status.clone());
        cache.store(Some(Arc::clone(&values)));
        Ok(rendered)
    }
}
