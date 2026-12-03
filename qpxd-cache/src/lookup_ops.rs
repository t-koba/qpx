use super::directives::parse_request_directives;
use super::entry::{
    not_modified_from_envelope, precondition_failed_response, resolve_range,
    response_from_envelope_for_request, response_from_envelope_for_request_with_body,
};
use super::freshness::{
    active_range, conditional_not_modified, current_age_secs, parse_http_date_secs,
    precondition_failed,
};
use super::no_vary_search;
use super::types::{
    CACHE_HEADER, CacheBackend, CacheEntryDisposition, CacheRequestKey, CachedResponseCandidate,
    CachedResponseEnvelope, LookupOutcome, RequestDirectives, RevalidationState, VariantIndex,
    cache_body_storage_key, cache_status_header,
};
use super::util::{cache_namespace, now_millis};
use super::vary::matches_vary;
use anyhow::Result;
use hyper::{Method, StatusCode};
use qpx_core::config::CachePolicyConfig;
use qpx_core::http_message::Response;
use qpx_core::http_message::{
    Headers as OwnedHeaders, OrdinaryHeaderName, Request as OwnerRequest,
};
use qpx_http::body::Body;
use std::cmp::Reverse;
use std::collections::HashMap;
use std::sync::Arc;

fn ord(name: &str) -> OrdinaryHeaderName {
    OrdinaryHeaderName::try_from(name).expect("ordinary header name")
}

fn matches_candidate(
    request_headers: &OwnedHeaders,
    content_digest: Option<&str>,
    envelope: &CachedResponseEnvelope,
    policy: &CachePolicyConfig,
    req: &RequestDirectives,
    request_method: &Method,
) -> bool {
    if envelope.headers.targets_cdn_cache_control() != policy.target_cdn_cache_control {
        return false;
    }
    // A Vary-less public response cached before credentials were supplied must
    // not become the default representation for an authenticated request.
    // The explicit policy opt-out retains the existing shared-cache behavior.
    if request_headers.contains_key(&ord("authorization"))
        && !policy.allow_authorization_without_vary_store
        && !envelope
            .vary_headers
            .iter()
            .any(|name| name.eq_ignore_ascii_case("authorization"))
    {
        return false;
    }
    let partial_status = envelope.status == StatusCode::PARTIAL_CONTENT.as_u16();
    let partial_selectors = super::partial::is_partial_envelope(envelope);
    if partial_status != partial_selectors {
        // Only the opt-in writer may publish 206 entries, and every such
        // entry must carry both private selectors. Fail closed on malformed
        // or legacy metadata instead of treating a body fragment as complete.
        return false;
    }
    if partial_status {
        // Exact-match partial: only an enabled GET with identical canonical
        // Range/If-Range reuses the entry; full-body or other-range requests
        // never do, and ranges are never combined.
        if !policy.enable_partial_responses || *request_method != Method::GET {
            return false;
        }
        if !matches_vary(request_headers.view(), content_digest, envelope) {
            return false;
        }
        return super::partial::request_matches_partial(req, envelope);
    }
    if !matches_vary(request_headers.view(), content_digest, envelope) {
        return false;
    }
    // A full 200 entry never serves as a partial hit confusion: a stored
    // partial is the only 206 source, and 200 slicing is unchanged.
    true
}

pub async fn lookup(
    request: &OwnerRequest<()>,
    key: &CacheRequestKey,
    policy: &CachePolicyConfig,
    backends: &HashMap<String, Arc<dyn CacheBackend>>,
    revalidations: &Arc<crate::InFlightRevalidations>,
) -> Result<LookupOutcome> {
    if !policy.enabled {
        return Ok(LookupOutcome::Miss);
    }
    let request_method = request.method();
    let request_headers = request.headers();
    let req = parse_request_directives(request_headers);
    if let Some(outcome) = lookup_precheck(request_method, &req) {
        return Ok(outcome);
    }

    let Some(backend) = backends.get(policy.backend.as_str()) else {
        return Ok(LookupOutcome::Miss);
    };

    let namespace = cache_namespace(policy, "default");
    let namespace = namespace.as_str();
    if can_use_hot_response_candidate(request_method, &req) {
        let storage_key = key.primary_index_storage_key_arc();
        let lookup_time_ms = now_millis();
        if let Some(candidate) = backend.get_response_candidate(
            namespace,
            storage_key.as_ref(),
            key.primary_default_variant_storage_key().as_ref(),
            lookup_time_ms,
        )? && matches_candidate(
            request_headers,
            key.content_digest.as_deref(),
            candidate.envelope.as_ref(),
            policy,
            &req,
            request_method,
        ) && matches!(
            classify_for_request(&req, candidate.envelope.as_ref(), lookup_time_ms),
            CacheEntryDisposition::ServeFresh | CacheEntryDisposition::ServeStale
        ) {
            return Ok(LookupOutcome::Hit(
                response_from_envelope_for_request_with_body(
                    request_method,
                    &req,
                    candidate.envelope.as_ref(),
                    now_millis(),
                    "HIT",
                    candidate.body.body,
                    candidate.body.len,
                )?,
            ));
        }
    }
    let index =
        load_candidate_variant_keys(backend.as_ref(), namespace, key, request_method).await?;
    let lookup = Lookup {
        backend,
        namespace,
        requested_key: key,
        request_method,
        request_headers,
        req: &req,
        policy,
        content_digest: key.content_digest.as_deref(),
        revalidations,
    };
    if !index.variants.is_empty() {
        let metadata = backend
            .get_decoded_response_metadata_many(namespace, &index.variants)
            .await?;
        anyhow::ensure!(
            metadata.len() == index.variants.len(),
            "cache backend returned {} metadata values for {} keys",
            metadata.len(),
            index.variants.len()
        );
        let get = (*request_method == Method::HEAD).then(|| key.with_method_group("GET"));
        let get_hash = get.as_ref().map(CacheRequestKey::primary_hash_arc);
        let exact = index
            .variants
            .iter()
            .zip(&metadata)
            .filter_map(|(variant, envelope)| {
                let stored_key =
                    if crate::entry::primary_from_variant_key(variant) == get_hash.as_deref() {
                        get.as_ref().unwrap_or(key)
                    } else {
                        key
                    };
                Some((stored_key, variant, envelope.as_deref()?))
            });
        let outcome = if index.variants.len() > 1 {
            let mut exact: Vec<_> = exact.collect();
            // RFC 9111 §§4 and 4.1 prefer the newest matching response. Use
            // receipt time for missing or invalid Dates (RFC 9110 §6.6.1),
            // and keep index order when effective Dates tie.
            exact.sort_by_cached_key(|(_, _, envelope)| {
                Reverse(
                    envelope
                        .date()
                        .and_then(parse_http_date_secs)
                        .unwrap_or(envelope.stored_at_ms / 1000),
                )
            });
            lookup.evaluate(exact.into_iter()).await?
        } else {
            lookup.evaluate(exact).await?
        };
        if let Some(outcome) = outcome {
            return Ok(outcome);
        }
    }

    // Inconsistent or inaccessible secondary state must not affect exact URI
    // cache semantics, or turn a miss into an unvalidated cross-query hit.
    match no_vary_search::candidates(backend.as_ref(), namespace, key).await {
        Ok(candidates) => {
            let candidates = candidates
                .iter()
                .map(|(key, variant, envelope)| (key, variant, envelope.as_ref()));
            if let Some(outcome) = lookup.evaluate(candidates).await? {
                return Ok(outcome);
            }
        }
        Err(error) => tracing::warn!(?error, "No-Vary-Search index lookup failed"),
    }
    Ok(miss_or_only_if_cached(&req))
}

struct Lookup<'a> {
    backend: &'a Arc<dyn CacheBackend>,
    namespace: &'a str,
    requested_key: &'a CacheRequestKey,
    request_method: &'a Method,
    request_headers: &'a OwnedHeaders,
    req: &'a RequestDirectives,
    policy: &'a CachePolicyConfig,
    content_digest: Option<&'a str>,
    revalidations: &'a Arc<crate::InFlightRevalidations>,
}

impl Lookup<'_> {
    async fn evaluate<'a>(
        &self,
        candidates: impl Iterator<Item = (&'a CacheRequestKey, &'a String, &'a CachedResponseEnvelope)>,
    ) -> Result<Option<LookupOutcome>> {
        let Self {
            backend,
            namespace,
            requested_key,
            request_method,
            request_headers,
            req,
            policy,
            content_digest,
            revalidations,
        } = *self;
        let lookup_time_ms = now_millis();
        let mut revalidation = None;
        for (stored_key, variant_key, envelope) in candidates {
            if !matches_candidate(
                request_headers,
                content_digest,
                envelope,
                policy,
                req,
                request_method,
            ) {
                continue;
            }
            let disposition = classify_for_request(req, envelope, lookup_time_ms);
            let same_uri = stored_key.scheme == requested_key.scheme
                && stored_key.authority == requested_key.authority
                && stored_key.path_and_query == requested_key.path_and_query;
            let state = || RevalidationState {
                backend: backend.clone(),
                namespace: namespace.to_string(),
                variant_key: variant_key.clone(),
                stored_key: stored_key.clone(),
                same_uri,
                request_method: request_method.clone(),
                request_directives: req.clone(),
                stale_if_error_secs: envelope.response_directives().stale_if_error,
                envelope: envelope.clone(),
                revalidations: revalidations.clone(),
            };
            if matches!(disposition, CacheEntryDisposition::RequiresRevalidation) {
                // Exact candidates are newest first. Keep the first fallback
                // while still looking for a candidate that can be served.
                if !req.only_if_cached && (!same_uri || revalidation.is_none()) {
                    revalidation = Some(state());
                }
                continue;
            }
            if precondition_failed(req, envelope) {
                return Ok(Some(LookupOutcome::Hit(precondition_failed_response(
                    "HIT",
                )?)));
            }
            let response = if conditional_not_modified(req, envelope) {
                not_modified_from_envelope(request_method, envelope, now_millis(), "HIT")?
            } else if *request_method == Method::HEAD {
                response_from_envelope_for_request(
                    request_method,
                    req,
                    envelope,
                    now_millis(),
                    "HIT",
                )?
            } else {
                let Some(response) = load_cached_response(
                    backend.as_ref(),
                    namespace,
                    variant_key,
                    envelope,
                    request_method,
                    req,
                )
                .await?
                else {
                    continue;
                };
                response
            };
            return Ok(Some(
                if matches!(
                    disposition,
                    CacheEntryDisposition::ServeStaleWhileRevalidate
                ) {
                    LookupOutcome::StaleWhileRevalidate(Box::new(response), state())
                } else {
                    LookupOutcome::Hit(response)
                },
            ));
        }
        Ok(revalidation.map(LookupOutcome::Revalidate))
    }
}

fn can_use_hot_response_candidate(request_method: &Method, req: &RequestDirectives) -> bool {
    *request_method == Method::GET
        && !req.has_conditional
        && req.if_match.is_empty()
        && req.if_none_match.is_empty()
        && req.if_modified_since.is_none()
        && req.if_unmodified_since.is_none()
        && req.if_range.is_none()
        && req.range.is_none()
}

/// Builds the unconditional-GET HIT response for an already validated hot
/// candidate without touching the backend again. The lookup time governs
/// selection; the rendered Age and ttl use the time after acquisition.
///
/// Returns `Ok(None)` when the envelope requires request-specific handling
/// (vary negotiation, conditionals, ranges, revalidation) so the caller can
/// route the request through the full `lookup` path instead. This is the
/// contract shared with the raw HTTP/1 fast path: anything this function does
/// not serve must behave exactly as it would have without it.
pub fn build_hot_hit_response(
    candidate: CachedResponseCandidate,
    lookup_time_ms: u64,
    target_cdn_cache_control: bool,
) -> Result<Option<Response<Body>>> {
    if candidate.envelope.headers.targets_cdn_cache_control() != target_cdn_cache_control
        || !candidate.envelope.vary_values.is_empty()
        || candidate.envelope.status == StatusCode::PARTIAL_CONTENT.as_u16()
        || super::partial::is_partial_envelope(candidate.envelope.as_ref())
    {
        return Ok(None);
    }
    let directives = RequestDirectives::default();
    if !matches!(
        classify_for_request(&directives, candidate.envelope.as_ref(), lookup_time_ms),
        CacheEntryDisposition::ServeFresh | CacheEntryDisposition::ServeStale
    ) {
        return Ok(None);
    }
    let envelope = candidate.envelope;
    response_from_envelope_for_request_with_body(
        &Method::GET,
        &directives,
        &envelope,
        now_millis(),
        "HIT",
        candidate.body.body,
        candidate.body.len,
    )
    .map(Some)
}

fn lookup_precheck(request_method: &Method, req: &RequestDirectives) -> Option<LookupOutcome> {
    if *request_method != Method::GET
        && *request_method != Method::HEAD
        && *request_method != Method::QUERY
        || req.has_unsupported_conditionals
        || req.no_store
    {
        Some(miss_or_only_if_cached(req))
    } else {
        None
    }
}

fn miss_or_only_if_cached(req: &RequestDirectives) -> LookupOutcome {
    if req.only_if_cached {
        LookupOutcome::OnlyIfCachedMiss
    } else {
        LookupOutcome::Miss
    }
}

async fn load_candidate_variant_keys(
    backend: &dyn CacheBackend,
    namespace: &str,
    key: &CacheRequestKey,
    request_method: &Method,
) -> Result<Arc<VariantIndex>> {
    let primary = key.primary_hash_arc();
    let storage_key = super::vary::index_storage_key(primary.as_ref());
    let mut variants = backend
        .get_decoded_variant_index(namespace, storage_key.as_str())
        .await?
        .unwrap_or_else(|| Arc::new(VariantIndex::default()));
    let mut get_primary = None;
    if variants.variants.is_empty() && *request_method == Method::HEAD {
        let get_key = key.with_method_group("GET");
        get_primary = Some(get_key.primary_hash_arc());
        let get_storage_key = super::vary::index_storage_key(get_primary.as_ref().unwrap());
        let get_variants = backend
            .get_decoded_variant_index(namespace, get_storage_key.as_str())
            .await?
            .unwrap_or_else(|| Arc::new(VariantIndex::default()));
        if !get_variants.variants.is_empty() {
            variants = get_variants;
        }
    }
    if variants.variants.is_empty() {
        // Untouched historical Vary-less stores published no index. Superseded
        // canonical objects have their metadata retired by the writeback.
        let mut probed = vec![super::vary::variant_storage_key(primary.as_ref(), &[])];
        if let Some(get_primary) = get_primary.as_ref() {
            probed.push(super::vary::variant_storage_key(get_primary, &[]));
        }
        variants = Arc::new(VariantIndex {
            variants: probed,
            ..VariantIndex::default()
        });
    }
    Ok(variants)
}

async fn load_cached_response(
    backend: &dyn CacheBackend,
    namespace: &str,
    variant_key: &str,
    envelope: &CachedResponseEnvelope,
    request_method: &Method,
    req: &RequestDirectives,
) -> Result<Option<Response<Body>>> {
    let range = active_range(req, envelope);
    let stream_range = match range {
        Some(range) => {
            let Some((start, end)) = resolve_range(range, envelope.body_len) else {
                return Ok(Some(response_from_envelope_for_request(
                    request_method,
                    req,
                    envelope,
                    now_millis(),
                    "HIT",
                )?));
            };
            Some((start, end.min(envelope.body_len.saturating_sub(1))))
        }
        None => None,
    };
    let Some(body) = backend
        .get_object_stream(
            namespace,
            cache_body_storage_key(variant_key).as_str(),
            envelope.body_len,
            stream_range,
        )
        .await?
    else {
        return Ok(None);
    };
    Ok(Some(response_from_envelope_for_request_with_body(
        request_method,
        req,
        envelope,
        now_millis(),
        "HIT",
        body.body,
        body.len,
    )?))
}

/// Attach cached validators unless the client supplied its own condition.
///
/// Validators are scoped to the stored response's target URI (RFC 9111
/// Section 4.3.1). No-Vary-Search extends response reuse matching, but does not
/// extend validator sourcing to a different target URI.
///
/// Returns whether the cache owns revalidation for this request. A client
/// condition is end-to-end and must not be replaced or consumed by the cache.
/// For an alternate URI, keep the state for stale-if-error handling but do not
/// source validators from the stored response. Exact-URI entries without
/// validators still leave the cache owning a plain revalidation request.
pub fn attach_revalidation_headers(
    request_headers: &mut OwnedHeaders,
    state: &RevalidationState,
) -> bool {
    if request_headers.contains_key(&ord("if-none-match"))
        || request_headers.contains_key(&ord("if-modified-since"))
    {
        return false;
    }

    if state.same_uri {
        let etag = state.envelope.etag();
        let last_modified = state.envelope.last_modified();

        if let Some(v) = etag
            && let Ok(hv) = http::HeaderValue::from_str(v)
        {
            request_headers.insert(ord("if-none-match"), hv);
        }
        if let Some(v) = last_modified
            && let Ok(hv) = http::HeaderValue::from_str(v)
        {
            request_headers.insert(ord("if-modified-since"), hv);
        }
    }
    true
}

pub fn build_only_if_cached_miss_response(message: &str) -> Response<Body> {
    let mut response = Response::new(Body::from(message.to_owned()));
    *response.status_mut() = StatusCode::GATEWAY_TIMEOUT;
    response.headers_mut().insert(
        ord(CACHE_HEADER),
        cache_status_header("BYPASS", None)
            .expect("the static bypass Cache-Status value must be valid"),
    );
    response
}

/// Whether a request permits a stored response of the given staleness.
///
/// RFC 9111 §5.2.1.1: max-age without max-stale means the client does not
/// want a stale response. §5.2.1.2: max-stale permits staleness only up to
/// its stated limit. Shared by the freshness classifier and the stale-on-error
/// fallback so a request preference cannot be bypassed by either path.
fn request_allows_stale(req: &RequestDirectives, staleness: u64) -> bool {
    match req.max_stale {
        Some(Some(limit)) => staleness <= limit,
        Some(None) => true,
        None => req.max_age.is_none(),
    }
}

pub async fn maybe_build_stale_if_error_response(
    state: &RevalidationState,
) -> Option<Response<Body>> {
    let directives = state.envelope.response_directives();
    // RFC 9111 §5.2.1.4: a request asking for successful validation must not
    // be answered with a stale fallback after that validation fails. The other
    // stale paths already reject this; the error fallback must do the same.
    if state.request_directives.no_cache || directives.forbids_stale_reuse() {
        return None;
    }
    let limit = state.stale_if_error_secs?;
    let now = now_millis();
    let age = current_age_secs(&state.envelope, now);
    let freshness = state.envelope.freshness_lifetime_secs;
    // Freshness is strict per RFC 9111 §4.2 (fresh iff age < freshness), so a
    // just-expired entry is stale with staleness 0 and falls inside the
    // stale-if-error window (RFC 5861 §4) rather than bypassing it.
    if age < freshness {
        return None;
    }
    let staleness = age.saturating_sub(freshness);
    if staleness > limit || !request_allows_stale(&state.request_directives, staleness) {
        return None;
    }
    if state.request_method == Method::HEAD {
        return response_from_envelope_for_request(
            &state.request_method,
            &state.request_directives,
            &state.envelope,
            now,
            "HIT",
        )
        .ok();
    }
    load_cached_response(
        state.backend.as_ref(),
        state.namespace.as_str(),
        state.variant_key.as_str(),
        &state.envelope,
        &state.request_method,
        &state.request_directives,
    )
    .await
    .ok()
    .flatten()
}

pub fn classify_for_request(
    req: &RequestDirectives,
    envelope: &CachedResponseEnvelope,
    now_ms: u64,
) -> CacheEntryDisposition {
    let resp = envelope.response_directives();
    let age = current_age_secs(envelope, now_ms);
    let freshness = envelope.freshness_lifetime_secs;
    // RFC 9111 §4.2: response_is_fresh = (freshness_lifetime > current_age).
    // At age == freshness the entry is stale, so max-age=0 and exactly
    // expired must-revalidate entries revalidate instead of serving fresh.
    // Request max-age/min-fresh keep their own comparison semantics below.
    let fresh_by_age = age < freshness;
    let fresh_by_req = match req.max_age {
        Some(max_age) => age <= max_age,
        None => true,
    };
    let fresh_by_min_fresh = match req.min_fresh {
        Some(min_fresh) => age.saturating_add(min_fresh) <= freshness,
        None => true,
    };
    let fresh = fresh_by_age && fresh_by_req && fresh_by_min_fresh;

    if fresh && !req.no_cache && !resp.no_cache {
        return CacheEntryDisposition::ServeFresh;
    }

    if !fresh {
        let staleness = age.saturating_sub(freshness);
        let can_serve_stale = !req.no_cache
            && !resp.no_cache
            && !resp.forbids_stale_reuse()
            && match req.max_stale {
                Some(None) => true,
                Some(Some(limit)) => staleness <= limit,
                None => false,
            };
        if can_serve_stale {
            return CacheEntryDisposition::ServeStale;
        }

        // Staleness 0 (the exact expiry second) is inside the window: the
        // entry is stale per the strict boundary and RFC 5861 §3 permits
        // serving it while revalidating. The request-side stale gate still
        // applies, including a bounded max-stale limit.
        if let Some(swr) = resp.stale_while_revalidate
            && request_allows_stale(req, staleness)
            && !req.no_cache
            && !resp.forbids_stale_reuse()
            && staleness <= swr
        {
            // RFC 5861: allow serving stale for SWR window. For only-if-cached, do not
            // trigger background network activity.
            return if req.only_if_cached {
                CacheEntryDisposition::ServeStale
            } else {
                CacheEntryDisposition::ServeStaleWhileRevalidate
            };
        }
    }

    CacheEntryDisposition::RequiresRevalidation
}
