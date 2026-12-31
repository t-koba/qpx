use super::directives::{parse_request_directives, parse_response_directives};
use super::entry::{
    primary_from_variant_key, resolve_range, response_from_envelope_for_request,
    response_from_envelope_for_request_with_body,
};
use super::freshness::{active_range, current_age_secs, freshness_lifetime_secs, initial_age_secs};
use super::no_vary_search::{self, PendingMember, Update as SearchUpdate};
use super::types::{
    BodyStreamWriteOptions, CACHE_HEADER, CacheBackend, CacheRequestKey, CacheWritebackAdmission,
    CacheWritebackPermit, CachedBody, CachedHeaders, CachedResponseEnvelope, INDEX_TTL_SECS,
    RequestCollapseGuard, ResponseDirectives, RevalidationState, VarySpec, cache_body_storage_key,
    cache_status_header, encode_cached_response_metadata,
};
use super::util::{cache_namespace, load_variant_index, now_millis, upsert_variant_with_cap};
use super::vary::{
    index_storage_key, parse_vary, variant_storage_key, vary_values_from_request_headers,
};
use anyhow::Result;
use http::header::{AGE, CONTENT_LOCATION, DATE, EXPIRES, SET_COOKIE};
use hyper::{Method, StatusCode};
use qpx_core::config::CachePolicyConfig;
use qpx_core::http_content_length::VarySelector;
use qpx_core::http_message::OwnedHeaderView;
use qpx_core::http_message::Response;
use qpx_core::http_message::{
    Headers as OwnedHeaders, OrdinaryHeaderName, Request as OwnerRequest,
};
use qpx_http::body::Body;
use qpx_http::protocol::semantics::sanitize_hop_by_hop_headers;

fn ord(name: &str) -> OrdinaryHeaderName {
    OrdinaryHeaderName::try_from(name).expect("ordinary header name")
}
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::task::JoinSet;
use tracing::warn;

mod body;
pub(crate) mod commit;
use self::body::{expected_body_length, validate_body_length};
mod policy;
mod revalidation;
mod writeback;
use self::policy::*;
pub use self::revalidation::{
    CacheRevalidationTiming, revalidate_not_modified, revalidate_not_modified_at,
};
use self::writeback::{CACHE_WRITEBACK_MIRROR_CHANNEL_CAPACITY, CacheWriteback};

/// Timing and request-collapse inputs for one cache writeback.
pub struct CacheStoreTiming {
    /// Whole seconds from request dispatch to arrival of the upstream response
    /// head, used for RFC 9111 age calculation. Must end at the same head as the
    /// response receipt time.
    pub response_delay_secs: u64,
    /// Maximum time to wait for each body read while the writeback consumes the
    /// mirrored response body.
    pub body_read_timeout: Duration,
    /// Request-collapse leader guard held until the writeback completes or is
    /// dropped, waking followers and reporting the published variant on success;
    /// `None` when this request does not lead a collapse group.
    pub request_collapse_guard: Option<RequestCollapseGuard>,
}

/// Inputs for deciding and scheduling one response cache writeback.
pub struct CacheStoreContext<'a> {
    /// Per-response timing and request-collapse inputs.
    pub timing: CacheStoreTiming,
    /// Bounds concurrent background writebacks; when no slot is available the
    /// response is delivered unstored and the rejection is counted.
    pub writeback_admission: &'a CacheWritebackAdmission,
    /// Named backends available for the policy's configured backend.
    pub backends: &'a HashMap<String, Arc<dyn CacheBackend>>,
}

/// Stores a cacheable upstream response without blocking client delivery.
///
/// Takes the response after its head arrived at the current time and returns a
/// response that streams to the client independently. A storable response is
/// mirrored into a bounded background writeback that holds the request-collapse
/// guard until publication completes or the writeback drops; backend writeback
/// failures are logged and never alter the delivered response. Non-storable
/// responses, disabled policies, unknown backends, and rejected writeback
/// admission pass through without storing.
pub async fn maybe_store(
    request: &OwnerRequest<()>,
    key: &CacheRequestKey,
    policy: &CachePolicyConfig,
    response: Response<Body>,
    context: CacheStoreContext<'_>,
) -> Result<Response<Body>> {
    maybe_store_at(request, key, policy, response, now_millis(), context).await
}

/// Store using the wall-clock time when the upstream response head arrived.
/// `context.timing.response_delay_secs` must end at that same head.
pub async fn maybe_store_at(
    request: &OwnerRequest<()>,
    key: &CacheRequestKey,
    policy: &CachePolicyConfig,
    mut response: Response<Body>,
    response_time_ms: u64,
    context: CacheStoreContext<'_>,
) -> Result<Response<Body>> {
    let Some((writeback, expected_body_length)) = prepare_writeback(
        request,
        key,
        policy,
        &mut response,
        response_time_ms,
        context,
    )?
    else {
        return Ok(response);
    };
    let (parts, body) = response.into_head_and_body();
    let (primary_body, mut mirrors) = qpx_http::body::tee::tee_body_lossy_with_metrics(
        body,
        vec![Some(writeback.max_cacheable_body_bytes)],
        CACHE_WRITEBACK_MIRROR_CHANNEL_CAPACITY,
        Some("cache_writeback"),
    );
    if let Some(mirror_body) = mirrors.pop() {
        tokio::spawn(async move {
            if let Err(err) = writeback
                .store(validate_body_length(mirror_body, expected_body_length))
                .await
            {
                warn!(error = ?err, "cache writeback failed");
            }
        });
    } else {
        warn!("cache writeback mirror was not created");
    }
    Ok(parts.map_body(|()| primary_body))
}

/// A background refresh has no client. Send replacements directly to the
/// bounded backend writer and drop bypassed bodies without reading them.
pub async fn refresh_at(
    request: &OwnerRequest<()>,
    key: &CacheRequestKey,
    policy: &CachePolicyConfig,
    mut response: Response<Body>,
    response_time_ms: u64,
    state: RevalidationState,
    context: CacheStoreContext<'_>,
) -> Result<()> {
    if response.status() == StatusCode::NOT_MODIFIED {
        let timing = CacheRevalidationTiming {
            response_time_ms,
            response_delay_secs: context.timing.response_delay_secs,
        };
        let replay = revalidate_not_modified_at(
            request,
            policy,
            response,
            state,
            timing,
            context.backends,
            context.timing.request_collapse_guard,
        )
        .await?;
        // Metadata publication requires complete, length-checked delivery.
        let mut body = replay.into_head_and_body().1;
        while let Some(chunk) =
            tokio::time::timeout(context.timing.body_read_timeout, body.data()).await?
        {
            chunk?;
        }
    } else if let Some((writeback, expected)) = prepare_writeback(
        request,
        key,
        policy,
        &mut response,
        response_time_ms,
        context,
    )? {
        writeback
            .store(validate_body_length(
                response.into_head_and_body().1,
                expected,
            ))
            .await?;
    }
    Ok(())
}

fn prepare_writeback(
    request: &OwnerRequest<()>,
    key: &CacheRequestKey,
    policy: &CachePolicyConfig,
    response: &mut Response<Body>,
    response_time_ms: u64,
    context: CacheStoreContext<'_>,
) -> Result<Option<(CacheWriteback, Option<u64>)>> {
    if !policy.enabled {
        return Ok(None);
    }
    let request_method = request.method();
    let request_headers = request.headers();
    let req = parse_request_directives(request_headers);
    if req.no_store {
        response
            .headers_mut()
            .insert(ord(CACHE_HEADER), cache_status_header("BYPASS", None)?);
        return Ok(None);
    }

    let Some(backend) = context.backends.get(policy.backend.as_str()) else {
        return Ok(None);
    };

    // RFC 9110 §6.6.1: a cache recipient records receipt time and supplies
    // Date before storing or forwarding a response that lacks a valid field.
    // Carry this receipt value so finalization can restore it after sanitation.
    let receipt_time = SystemTime::UNIX_EPOCH + Duration::from_millis(response_time_ms);
    let receipt_date = qpx_http::protocol::semantics::http_date_header_value_at(receipt_time)?;
    response
        .extensions_mut()
        .insert(qpx_http::protocol::semantics::ReceiptDateHeader(
            receipt_date.clone(),
        ));
    // Track provenance before normalizing the live response, and only after
    // removing hop-by-hop fields from the cache copy. A Connection-nominated
    // Date cannot establish validator strength, even if its value is valid.
    let mut cache_headers = response.headers().clone();
    sanitize_hop_by_hop_headers(&mut cache_headers, false);
    let mut date_is_origin = true;
    qpx_http::protocol::semantics::ensure_date_header(
        &mut cache_headers,
        || {
            date_is_origin = false;
            Ok(receipt_date.clone())
        },
        true,
    )?;
    qpx_http::protocol::semantics::ensure_date_header(
        response.headers_mut(),
        || Ok(receipt_date),
        true,
    )?;

    response
        .headers_mut()
        .insert(ord(CACHE_HEADER), cache_status_header("MISS", None)?);
    let resp_directives =
        parse_response_directives(&cache_headers, policy.target_cdn_cache_control);
    let freshness =
        freshness_lifetime_secs(&cache_headers, policy, response_time_ms, &resp_directives);
    let is_storable = is_response_storable(
        request_headers,
        request_method,
        Some(key),
        &ResponseHead {
            status: response.status(),
            headers: &cache_headers,
        },
        policy,
        freshness,
        &resp_directives,
    );

    let max_cacheable_body_bytes = policy.max_object_bytes;
    if !is_storable {
        return Ok(None);
    }
    let mut expected_body_length =
        match expected_body_length(request_method, response.status(), response.headers()) {
            Ok(length) => length,
            Err(_) => {
                // Malformed framing is not cacheable, but the client stream is
                // still the protocol writer's responsibility, not the cache's.
                return Ok(None);
            }
        };
    let vary = parse_vary(&cache_headers);
    let vary = match vary {
        VarySpec::Any => {
            return Ok(None);
        }
        VarySpec::Fields(v) => v,
    };

    let Some(freshness_lifetime_secs) = freshness else {
        return Ok(None);
    };

    let Some(writeback_permit) = context.writeback_admission.try_acquire() else {
        super::metrics::writeback_admission_rejected();
        return Ok(None);
    };

    let storage_key =
        response_storage_key(request_method, &cache_headers, key).unwrap_or_else(|| key.clone());
    let storage_primary = storage_key.primary_hash_arc();
    let initial_age_secs = initial_age_secs(
        &cache_headers,
        response_time_ms,
        context.timing.response_delay_secs,
    );
    let Some(mut vary_values) = cache_vary_values(
        request_headers.view(),
        &vary,
        storage_key.content_digest.as_deref(),
    ) else {
        // Fail-closed: a Vary selector that cannot be represented losslessly
        // (e.g. obs-text) must neither be stored nor served to others.
        return Ok(None);
    };
    // A qualified no-cache/private directive can remove a named field from
    // cached metadata. Content-Range is mandatory to replay a 206, so such a
    // partial response cannot be stored as a reusable entry.
    if response.status() == StatusCode::PARTIAL_CONTENT
        && content_range_is_excluded(&resp_directives)
    {
        return Ok(None);
    }
    // Exact-match partial: validate the complete 206 before publication and
    // diversify the variant with private Range/If-Range selectors. Any
    // mismatch bypasses storage without touching the client stream.
    if response.status() == StatusCode::PARTIAL_CONTENT {
        let Some(validated) = super::partial::validate_partial_store(&req, &cache_headers) else {
            return Ok(None);
        };
        if validated.interval_len > max_cacheable_body_bytes as u64 {
            return Ok(None);
        }
        // Content-Length is optional for a framed 206. Even when absent, the
        // cache mirror must prove the body contains exactly the range bytes
        // before the backend can publish metadata or an index entry.
        expected_body_length = Some(validated.interval_len);
        vary_values.push((
            super::partial::PARTIAL_RANGE_SELECTOR.to_string(),
            validated.range_selector,
        ));
        vary_values.push((
            super::partial::PARTIAL_IF_RANGE_SELECTOR.to_string(),
            validated.if_range_selector,
        ));
    }
    let variant_key = super::vary::representation_storage_key(&variant_storage_key(
        storage_primary.as_ref(),
        &vary_values,
    ));
    let namespace = cache_namespace(policy, "default");
    let namespace = namespace.as_str();
    let ttl = object_retention_ttl_secs(freshness_lifetime_secs, &resp_directives);
    let headers = CachedHeaders::from_live(
        &cache_headers,
        &resp_directives,
        policy.target_cdn_cache_control,
    );
    let search = cache_headers
        .contains_key(&ord(no_vary_search::NAME))
        .then(|| {
            PendingMember::new(&storage_key, &variant_key, &headers, response_time_ms, ttl)
                .map(|member| (no_vary_search::index_key(&storage_key), member))
        })
        .flatten();
    let writeback = CacheWriteback {
        backend: backend.clone(),
        namespace: namespace.to_string(),
        storage_primary,
        search,
        variant_key,
        status: response.status().as_u16(),
        headers,
        date_is_origin: date_is_origin
            && !resp_directives
                .excluded_fields()
                .any(|name| name == DATE.as_str()),
        stored_at_ms: response_time_ms,
        initial_age_secs,
        response_delay_secs: context.timing.response_delay_secs,
        freshness_lifetime_secs,
        vary_headers: vary,
        vary_values,
        ttl,
        group_labels: policy
            .enable_cache_groups
            .then(|| super::groups::parse_group_labels(&cache_headers, super::groups::CACHE_GROUPS))
            .flatten()
            .filter(|labels| !labels.is_empty()),
        cache_groups_enabled: policy.enable_cache_groups,
        origin_scheme: storage_key.scheme.to_string(),
        origin_authority: storage_key.authority.to_string(),
        max_cacheable_body_bytes,
        body_read_timeout: context.timing.body_read_timeout,
        _request_collapse_guard: context.timing.request_collapse_guard,
        _writeback_permit: writeback_permit,
    };

    Ok(Some((writeback, expected_body_length)))
}

async fn remove_group_memberships(
    backend: &dyn CacheBackend,
    namespace: &str,
    origin_scheme: &str,
    origin_authority: &str,
    memberships: Vec<(String, HashSet<String>)>,
) {
    if let Err(err) = super::groups::remove_memberships(
        backend,
        namespace,
        origin_scheme,
        origin_authority,
        memberships,
    )
    .await
    {
        warn!(error = ?err, "obsolete cache group membership removal failed");
    }
}

pub(crate) fn object_expiry_ms(envelope: &CachedResponseEnvelope) -> u64 {
    envelope.stored_at_ms.saturating_add(
        object_retention_ttl_secs(
            envelope.freshness_lifetime_secs,
            envelope.response_directives(),
        )
        .saturating_mul(1000),
    )
}

pub(crate) fn object_retention_ttl_secs(
    freshness_lifetime_secs: u64,
    directives: &ResponseDirectives,
) -> u64 {
    let extra = directives
        .stale_while_revalidate
        .unwrap_or(0)
        .max(directives.stale_if_error.unwrap_or(0));
    freshness_lifetime_secs.saturating_add(extra).max(1)
}

/// The status and policy-relevant headers used for storage decisions, without
/// exposing the live response body or its framing owner.
pub(super) struct ResponseHead<'a> {
    pub(super) status: StatusCode,
    pub(super) headers: &'a OwnedHeaders,
}

pub(super) fn is_response_storable(
    request_headers: &OwnedHeaders,
    request_method: &Method,
    key: Option<&CacheRequestKey>,
    response: &ResponseHead<'_>,
    policy: &CachePolicyConfig,
    freshness_lifetime: Option<u64>,
    directives: &ResponseDirectives,
) -> bool {
    if freshness_lifetime.is_none() {
        return false;
    };
    if status_forbids_storage(response.status) {
        return false;
    }
    let understands_status_requirements =
        cache_understands_status_storage_requirements(response.status);
    if directives.must_understand && !understands_status_requirements {
        return false;
    }
    // RFC 9111 §5.2.2.3: a cache implementing must-understand SHOULD ignore
    // no-store when it understands and implements the status code's caching
    // requirements; §5.2.2.5 notes that override. Without that combination,
    // no-store still forbids storage unconditionally.
    if (directives.no_store && !(directives.must_understand && understands_status_requirements))
        || directives.private
    {
        return false;
    }
    if governing_cache_control_field_is_excluded(response.headers, directives, policy) {
        return false;
    }
    if response.headers.contains_key(&ord(SET_COOKIE.as_str())) {
        if !policy.allow_set_cookie_store {
            return false;
        }
        if !directives.public {
            return false;
        }
        match parse_vary(response.headers) {
            VarySpec::Fields(fields) if fields.iter().any(|name| name == "cookie") => {}
            _ => return false,
        }
    }
    // RFC 9111 §3.5: shared reuse of Authorization-bearing responses requires
    // public, bare must-revalidate, or s-maxage. proxy-revalidate alone governs
    // stale revalidation, not storage permission (s-maxage implies
    // proxy-revalidate semantics, not the reverse).
    if request_headers.contains_key(&ord("authorization"))
        && !(directives.public
            || directives.s_maxage.is_some()
            || directives.must_revalidate_authorization_storage)
    {
        return false;
    }
    // Fail-closed: an Authorization-bearing request that clears the RFC 9111
    // §3.5 shared-storage gate must also carry `Vary: Authorization`, or the
    // Vary-less canonical variant would be served to other credentials.
    // Mirrors the `Set-Cookie` gate above; operators whose representations do
    // not vary by credentials can opt out via policy.
    if request_headers.contains_key(&ord("authorization"))
        && !policy.allow_authorization_without_vary_store
    {
        match parse_vary(response.headers) {
            VarySpec::Fields(fields) if fields.iter().any(|name| name == "authorization") => {}
            _ => return false,
        }
    }
    if response.status.is_informational() {
        return false;
    }
    if response.status == StatusCode::PARTIAL_CONTENT {
        // Opt-in exact-match partial caching: only complete GET 206s are
        // candidates; deeper Content-Range/Range/size checks happen at store
        // time so mismatches bypass without touching the client stream.
        return policy.enable_partial_responses && *request_method == Method::GET;
    }
    match *request_method {
        Method::GET | Method::HEAD | Method::QUERY => true,
        Method::POST | Method::PATCH => {
            has_explicit_freshness(response.headers, directives)
                && key
                    .map(|key| content_location_matches_target(response.headers, key))
                    .unwrap_or(false)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests;
