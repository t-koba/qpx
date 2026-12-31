use super::directives::parse_request_directives;
use super::entry::{
    not_modified_from_envelope, resolve_range, response_from_envelope_for_request,
    response_from_envelope_for_request_with_body,
};
use super::freshness::{
    active_range, conditional_not_modified, current_age_secs, effective_date_secs,
};
use super::no_vary_search;
use super::types::{
    CACHE_HEADER, CacheBackend, CacheEntryDisposition, CacheRequestKey, CachedResponseCandidate,
    CachedResponseEnvelope, LookupOutcome, RequestDirectives, RevalidationState,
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

/// Looks up a stored response for `request` without contacting the origin.
///
/// A fresh variant, or a stale one the request permits (`max-stale`, or
/// `only-if-cached` with `stale-while-revalidate`), is returned as a ready
/// response in `LookupOutcome::Hit`, including a `304` when a client condition
/// matches. A stale variant inside
/// `stale-while-revalidate` carries the state needed to queue a background
/// refresh. Variants that need origin revalidation return
/// `LookupOutcome::Revalidate` so the caller can attach cached validators and
/// retain the state for stale-if-error; an `only-if-cached` request cannot
/// revalidate and returns `LookupOutcome::OnlyIfCachedMiss` instead. Backend
/// errors are logged and treated as a miss, never as a lookup failure.
pub async fn lookup(
    request: &OwnerRequest<()>,
    key: &CacheRequestKey,
    policy: &CachePolicyConfig,
    backends: &HashMap<String, Arc<dyn CacheBackend>>,
    revalidations: &Arc<crate::InFlightRevalidations>,
) -> Result<LookupOutcome> {
    lookup_internal(request, key, policy, backends, revalidations, None).await
}

/// Looks up a response just published by a completed request-collapse leader.
///
/// The response may be stale on arrival, but is treated as first-hand for this
/// concurrent request. Only the matching published variant receives that
/// treatment; variant matching and request cache directives still apply.
pub async fn lookup_after_collapse(
    request: &OwnerRequest<()>,
    key: &CacheRequestKey,
    policy: &CachePolicyConfig,
    backends: &HashMap<String, Arc<dyn CacheBackend>>,
    revalidations: &Arc<crate::InFlightRevalidations>,
    published_variant_key: &str,
) -> Result<LookupOutcome> {
    lookup_internal(
        request,
        key,
        policy,
        backends,
        revalidations,
        Some(published_variant_key),
    )
    .await
}

async fn lookup_internal(
    request: &OwnerRequest<()>,
    key: &CacheRequestKey,
    policy: &CachePolicyConfig,
    backends: &HashMap<String, Arc<dyn CacheBackend>>,
    revalidations: &Arc<crate::InFlightRevalidations>,
    first_hand_variant: Option<&str>,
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
    let looked_up: Result<LookupOutcome> = async {
        if first_hand_variant.is_none() && can_use_hot_response_candidate(request_method, &req) {
            let storage_key = key.primary_index_storage_key_arc();
            let lookup_time_ms = now_millis();
            if let Some(candidate) =
                backend.get_response_candidate(namespace, storage_key.as_ref(), lookup_time_ms)?
                && matches_candidate(
                    request_headers,
                    key.content_digest.as_deref(),
                    candidate.envelope.as_ref(),
                    policy,
                    &req,
                    request_method,
                )
                && matches!(
                    classify_for_request(&req, candidate.envelope.as_ref(), lookup_time_ms),
                    CacheEntryDisposition::ServeFresh | CacheEntryDisposition::ServeStale
                )
            {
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
            first_hand_variant,
        };
        if let Some(outcome) = lookup.exact(key).await? {
            return Ok(outcome);
        }
        // A nonempty HEAD index may contain only unusable entries.
        if *request_method == Method::HEAD
            && let Some(outcome) = lookup.exact(&key.with_method_group("GET")).await?
        {
            return Ok(outcome);
        }

        // Inaccessible secondary state degrades to a plain miss, never to an
        // unvalidated cross-query hit.
        let candidates = no_vary_search::candidates(backend.as_ref(), namespace, key).await?;
        let candidates = candidates
            .iter()
            .map(|(key, variant, envelope)| (key, variant, envelope.as_ref()));
        if let Some(outcome) = lookup.evaluate(candidates).await? {
            return Ok(outcome);
        }
        Ok(miss_or_only_if_cached(&req))
    }
    .await;
    match looked_up {
        Ok(outcome) => Ok(outcome),
        Err(error) => {
            tracing::warn!(?error, "cache lookup failed; serving as a miss");
            Ok(miss_or_only_if_cached(&req))
        }
    }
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
    first_hand_variant: Option<&'a str>,
}

impl Lookup<'_> {
    async fn exact(&self, key: &CacheRequestKey) -> Result<Option<LookupOutcome>> {
        let storage_key = key.primary_index_storage_key_arc();
        let Some(index) = self
            .backend
            .get_decoded_variant_index(self.namespace, &storage_key)
            .await?
        else {
            return Ok(None);
        };
        if index.variants.is_empty() {
            return Ok(None);
        }
        let metadata = self
            .backend
            .get_decoded_response_metadata_many(self.namespace, &index.variants)
            .await?;
        anyhow::ensure!(
            metadata.len() == index.variants.len(),
            "cache backend returned {} metadata values for {} keys",
            metadata.len(),
            index.variants.len()
        );
        let exact = index
            .variants
            .iter()
            .zip(&metadata)
            .filter_map(|(variant, envelope)| Some((key, variant, envelope.as_deref()?)));
        if index.variants.len() > 1 {
            let mut exact: Vec<_> = exact.collect();
            // RFC 9111 §4.1 prefers a matching Vary over a default that
            // omitted it. Rank each group by Date, using receipt time for
            // absent or invalid Dates (RFC 9110 §6.6.1). Preserve index ties.
            exact.sort_by_cached_key(|(_, _, envelope)| {
                (
                    envelope.vary_headers.is_empty(),
                    Reverse(effective_date_secs(envelope)),
                )
            });
            self.evaluate(exact.into_iter()).await
        } else {
            self.evaluate(exact).await
        }
    }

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
            first_hand_variant,
        } = *self;
        let lookup_time_ms = now_millis();
        let mut revalidation = None;
        for (stored_key, variant_key, envelope) in candidates {
            if !super::vary::is_generation(variant_key) {
                continue;
            }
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
            let disposition = classify_for_request_with_first_hand(
                req,
                envelope,
                lookup_time_ms,
                first_hand_variant.is_some_and(|published| published == variant_key),
            );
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
                // Both exact and equivalent-query candidates arrive in preference
                // order. Keep the first fallback while looking for a usable hit.
                if !req.only_if_cached && revalidation.is_none() {
                    revalidation = Some(state());
                }
                continue;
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
        && req.if_none_match.is_empty()
        && req.if_modified_since.is_none()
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

    let (tag, date) = state.validators();
    if let Some(tag) = tag {
        request_headers.insert(ord("if-none-match"), tag.clone());
    }
    if let Some(date) = date {
        request_headers.insert(ord("if-modified-since"), date.clone());
    }
    true
}

/// Builds the 504 gateway-timeout response for an `only-if-cached` request with
/// no usable stored response, with a `Cache-Status: qpx; fwd=bypass` header and
/// `message` as the body.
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

/// RFC 9111 §5.2.1.1–3: stale responses cannot provide remaining freshness.
/// An explicit max-stale can relax max-age, but only within its own bound.
fn request_allows_stale(req: &RequestDirectives, staleness: u64) -> bool {
    if req.min_fresh.is_some() || req.no_cache {
        return false;
    }
    match req.max_stale {
        Some(Some(limit)) => staleness <= limit,
        Some(None) => true,
        None => req.max_age.is_none(),
    }
}

/// Builds a stale-hit response after an upstream error when the stored response
/// permits it.
///
/// Returns `None` while the entry is still fresh, when response directives
/// forbid stale reuse, when there is no `stale-if-error` window, when staleness
/// exceeds that window, or when request directives disallow stale reuse.
/// Otherwise loads the stored body (or builds a bodyless response for `HEAD`)
/// as a cache hit.
pub async fn maybe_build_stale_if_error_response(
    state: &RevalidationState,
) -> Option<Response<Body>> {
    let directives = state.envelope.response_directives();
    if directives.forbids_stale_reuse() {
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
    classify_for_request_with_first_hand(req, envelope, now_ms, false)
}

fn classify_for_request_with_first_hand(
    req: &RequestDirectives,
    envelope: &CachedResponseEnvelope,
    now_ms: u64,
    first_hand: bool,
) -> CacheEntryDisposition {
    let resp = envelope.response_directives();
    let age = current_age_secs(envelope, now_ms);
    let freshness = envelope.freshness_lifetime_secs;
    if req.no_cache || (resp.no_cache && !first_hand) {
        return CacheEntryDisposition::RequiresRevalidation;
    }
    // RFC 9111 §4.2: only origin expiry makes an entry stale. A fresh
    // entry outside the client's constraints needs validation instead.
    if age < freshness {
        return if req.max_age.is_none_or(|limit| age <= limit)
            && req.min_fresh.is_none_or(|min| freshness - age >= min)
        {
            CacheEntryDisposition::ServeFresh
        } else {
            CacheEntryDisposition::RequiresRevalidation
        };
    }

    if first_hand {
        // RFC 9111 §4.7 permits a successfully collapsed origin response to
        // satisfy each concurrent request as first-hand, but request age
        // constraints still describe the response the client will accept.
        return if req.max_age.is_none_or(|limit| age <= limit)
            && req
                .min_fresh
                .is_none_or(|min| freshness.saturating_sub(age) >= min)
        {
            CacheEntryDisposition::ServeFirstHand
        } else {
            CacheEntryDisposition::RequiresRevalidation
        };
    }

    let staleness = age - freshness;
    if resp.forbids_stale_reuse() || !request_allows_stale(req, staleness) {
        return CacheEntryDisposition::RequiresRevalidation;
    }
    if req.max_stale.is_some() {
        return CacheEntryDisposition::ServeStale;
    }
    if resp
        .stale_while_revalidate
        .is_some_and(|window| staleness <= window)
    {
        // only-if-cached must not start a background network request.
        return if req.only_if_cached {
            CacheEntryDisposition::ServeStale
        } else {
            CacheEntryDisposition::ServeStaleWhileRevalidate
        };
    }
    CacheEntryDisposition::RequiresRevalidation
}
