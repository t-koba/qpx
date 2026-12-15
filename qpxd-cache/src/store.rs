use super::directives::{parse_request_directives, parse_response_directives};
use super::entry::{header_map_from_vec, merge_headers_after_304, primary_from_variant_key};
use super::freshness::{freshness_lifetime_secs, initial_age_secs, strong_etag_eq, weak_etag_eq};
use super::invalidate::invalidate_primary;
use super::types::{
    BodyStreamWriteOptions, CACHE_HEADER, CacheBackend, CacheRequestKey, CacheWritebackAdmission,
    CacheWritebackPermit, CachedBody, CachedResponseEnvelope, INDEX_TTL_SECS,
    MAX_CACHE_OBJECT_BYTES, RequestCollapseGuard, ResponseDirectives, RevalidationState, VarySpec,
    cache_body_storage_key, cache_status_header, encode_cached_response_metadata,
};
use super::util::{
    cache_namespace, load_variant_index, now_millis, sanitize_cached_headers_for_storage,
    upsert_variant_with_cap,
};
use super::vary::{
    index_storage_key, parse_vary, variant_storage_key, vary_values_from_request_headers,
};
use anyhow::{Context, Result};
use http::header::{
    AUTHORIZATION, CONTENT_LOCATION, ETAG, EXPIRES, IF_MODIFIED_SINCE, IF_NONE_MATCH,
    LAST_MODIFIED, SET_COOKIE,
};
use hyper::{Method, Response, StatusCode};
use qpx_core::config::CachePolicyConfig;
use qpx_http::body::Body;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;
use tracing::warn;

const CACHE_WRITEBACK_MIRROR_CHANNEL_CAPACITY: usize = 128;
pub struct CacheStoreTiming {
    pub response_delay_secs: u64,
    pub body_read_timeout: Duration,
    pub request_collapse_guard: Option<RequestCollapseGuard>,
}

pub struct CacheStoreContext<'a> {
    pub timing: CacheStoreTiming,
    pub writeback_admission: &'a CacheWritebackAdmission,
    pub backends: &'a HashMap<String, Arc<dyn CacheBackend>>,
}

pub async fn maybe_store(
    request_method: &Method,
    request_headers: &http::HeaderMap,
    key: &CacheRequestKey,
    policy: &CachePolicyConfig,
    mut response: Response<Body>,
    context: CacheStoreContext<'_>,
) -> Result<Response<Body>> {
    if !policy.enabled {
        return Ok(response);
    }

    let req = parse_request_directives(request_headers);
    if req.no_store {
        response
            .headers_mut()
            .insert(CACHE_HEADER, cache_status_header("BYPASS", None)?);
        return Ok(response);
    }

    let Some(backend) = context.backends.get(policy.backend.as_str()) else {
        return Ok(response);
    };

    let now = now_millis();
    let resp_directives = parse_response_directives(response.headers());
    let freshness = freshness_lifetime_secs(response.headers(), policy, now, &resp_directives);
    let is_storable = is_response_storable(
        request_headers,
        request_method,
        Some(key),
        &response,
        policy,
        freshness,
        &resp_directives,
    );

    let max_cacheable_body_bytes = policy.max_object_bytes.min(MAX_CACHE_OBJECT_BYTES);
    if !is_storable {
        response
            .headers_mut()
            .insert(CACHE_HEADER, cache_status_header("MISS", None)?);
        return Ok(response);
    }
    let vary = parse_vary(response.headers());
    let vary = match vary {
        VarySpec::Any => {
            response
                .headers_mut()
                .insert(CACHE_HEADER, cache_status_header("MISS", None)?);
            return Ok(response);
        }
        VarySpec::Fields(v) => v,
    };

    let Some(freshness_lifetime_secs) = freshness else {
        response
            .headers_mut()
            .insert(CACHE_HEADER, cache_status_header("MISS", None)?);
        return Ok(response);
    };

    let Some(writeback_permit) = context.writeback_admission.try_acquire() else {
        super::metrics::writeback_admission_rejected();
        response
            .headers_mut()
            .insert(CACHE_HEADER, cache_status_header("MISS", None)?);
        return Ok(response);
    };

    let storage_key = response_storage_key(request_method, response.headers(), key)
        .unwrap_or_else(|| key.clone());
    let storage_primary = storage_key.primary_hash_arc();
    let initial_age_secs =
        initial_age_secs(response.headers(), now, context.timing.response_delay_secs);
    let vary_values = cache_vary_values(
        request_headers,
        &vary,
        storage_key.content_digest.as_deref(),
    );
    let variant_key = variant_storage_key(storage_primary.as_ref(), &vary_values);
    let namespace = cache_namespace(policy, "default");
    let ttl = object_retention_ttl_secs(freshness_lifetime_secs, &resp_directives);
    let writeback = CacheWriteback {
        backend: backend.clone(),
        namespace: namespace.to_string(),
        storage_primary,
        variant_key,
        status: response.status().as_u16(),
        headers: sanitize_cached_headers_for_storage(response.headers(), &resp_directives),
        stored_at_ms: now,
        initial_age_secs,
        response_delay_secs: context.timing.response_delay_secs,
        freshness_lifetime_secs,
        vary_headers: vary,
        vary_values,
        ttl,
        max_cacheable_body_bytes,
        body_read_timeout: context.timing.body_read_timeout,
        _request_collapse_guard: context.timing.request_collapse_guard,
        _writeback_permit: writeback_permit,
    };

    let (parts, body) = response.into_parts();
    let (primary_body, mut mirrors) = qpx_http::body::tee::tee_body_lossy_with_metrics(
        body,
        vec![Some(max_cacheable_body_bytes)],
        CACHE_WRITEBACK_MIRROR_CHANNEL_CAPACITY,
        Some("cache_writeback"),
    );
    if let Some(mirror_body) = mirrors.pop() {
        tokio::spawn(async move {
            if let Err(err) = writeback.store(mirror_body).await {
                warn!(error = ?err, "cache writeback failed");
            }
        });
    } else {
        warn!("cache writeback mirror was not created");
    }
    let mut response = Response::from_parts(parts, primary_body);

    response
        .headers_mut()
        .insert(CACHE_HEADER, cache_status_header("MISS", None)?);
    Ok(response)
}

struct CacheWriteback {
    backend: Arc<dyn CacheBackend>,
    namespace: String,
    storage_primary: Arc<str>,
    variant_key: String,
    status: u16,
    headers: Vec<(String, String)>,
    stored_at_ms: u64,
    initial_age_secs: u64,
    response_delay_secs: u64,
    freshness_lifetime_secs: u64,
    vary_headers: Vec<String>,
    vary_values: Vec<(String, String)>,
    ttl: u64,
    max_cacheable_body_bytes: usize,
    body_read_timeout: Duration,
    _request_collapse_guard: Option<RequestCollapseGuard>,
    _writeback_permit: CacheWritebackPermit,
}

impl CacheWriteback {
    async fn store(self, body: Body) -> Result<()> {
        let vary_less = self.vary_values.is_empty();
        let CacheWriteback {
            status,
            headers,
            stored_at_ms,
            initial_age_secs,
            response_delay_secs,
            freshness_lifetime_secs,
            vary_headers,
            vary_values,
            ..
        } = self;
        let response_put = self.backend.put_response(
            self.namespace.as_str(),
            self.variant_key.as_str(),
            body,
            BodyStreamWriteOptions {
                max_body_bytes: self.max_cacheable_body_bytes,
                body_read_timeout: self.body_read_timeout,
                ttl_secs: self.ttl,
            },
            Box::new(move |body_len| {
                record_cache_writeback_body_stream(body_len);
                let envelope = CachedResponseEnvelope {
                    status,
                    headers,
                    body: CachedBody::default(),
                    body_len,
                    stored_at_ms,
                    initial_age_secs,
                    response_delay_secs,
                    freshness_lifetime_secs,
                    vary_headers,
                    vary_values,
                    header_map: std::sync::OnceLock::new(),
                    response_directives: std::sync::OnceLock::new(),
                    response_base_headers: Default::default(),
                    response_header_values: std::sync::OnceLock::new(),
                };
                encode_cached_response_metadata(&envelope)
            }),
        );
        let index_load = async {
            // Vary-less responses use the deterministic `obj:{primary}:default`
            // key without loading or publishing an index. Remove an older Vary
            // index only after the replacement object has been published.
            if vary_less {
                return Ok(None);
            }
            load_variant_index(
                self.backend.as_ref(),
                self.namespace.as_str(),
                self.storage_primary.as_ref(),
            )
            .await
            .map(Some)
        };
        let (_body_len, loaded_index) = tokio::try_join!(response_put, index_load)?;
        // The removal of superseded variants is independent of the index
        // update and runs concurrently to shorten the writeback tail.
        let index_payload = match loaded_index {
            Some(mut index) => {
                let obsolete = upsert_variant_with_cap(&mut index, &self.variant_key);
                let (cleanup, payload) = tokio::join!(
                    delete_obsolete_variants(
                        self.backend.clone(),
                        self.namespace.clone(),
                        obsolete,
                    ),
                    async { serde_json::to_vec(&index) },
                );
                cleanup?;
                Some(payload?)
            }
            None => None,
        };
        if let Some(index_payload) = index_payload {
            self.backend
                .put(
                    self.namespace.as_str(),
                    index_storage_key(self.storage_primary.as_ref()).as_str(),
                    &index_payload,
                    self.ttl.max(INDEX_TTL_SECS),
                )
                .await?;
        } else {
            // Publish the default object before removing an older Vary index.
            // Otherwise its variants continue to shadow the replacement.
            self.backend
                .delete(
                    self.namespace.as_str(),
                    index_storage_key(self.storage_primary.as_ref()).as_str(),
                )
                .await?;
        }
        Ok(())
    }
}

fn record_cache_writeback_body_stream(bytes: u64) {
    super::metrics::writeback_body_bytes(bytes);
}

async fn delete_obsolete_variants(
    backend: Arc<dyn CacheBackend>,
    namespace: String,
    variants: Vec<String>,
) -> Result<()> {
    const DELETE_CONCURRENCY: usize = 16;
    for chunk in variants.chunks(DELETE_CONCURRENCY) {
        let mut tasks = JoinSet::new();
        for variant in chunk {
            let backend = backend.clone();
            let namespace = namespace.clone();
            let variant = variant.clone();
            tasks.spawn(async move {
                backend.delete(namespace.as_str(), variant.as_str()).await?;
                let body_key = cache_body_storage_key(variant.as_str());
                backend.delete(namespace.as_str(), body_key.as_str()).await
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.context("obsolete cache variant deletion task failed")??;
        }
    }
    Ok(())
}

pub async fn revalidate_not_modified(
    request_method: &Method,
    request_headers: &http::HeaderMap,
    policy: &CachePolicyConfig,
    mut not_modified: Response<Body>,
    state: RevalidationState,
    timing: CacheStoreTiming,
    backends: &HashMap<String, Arc<dyn CacheBackend>>,
) -> Result<Response<Body>> {
    if !policy.enabled {
        return Ok(not_modified);
    }
    let Some(backend) = backends.get(policy.backend.as_str()) else {
        return Ok(not_modified);
    };

    let client_conditional = request_headers.contains_key(IF_NONE_MATCH)
        || request_headers.contains_key(IF_MODIFIED_SINCE);
    // A client's validator can select a representation absent from this cache.
    // Never attach that representation's 304 metadata to another stored body.
    if !revalidation_identifies_stored_response(not_modified.headers(), &state.envelope) {
        if client_conditional {
            return Ok(not_modified);
        }
        return Err(anyhow::anyhow!(
            "origin 304 validators do not identify the cached response"
        ));
    }

    let now = now_millis();
    let merged_headers = merge_headers_after_304(&state.envelope.headers, not_modified.headers());
    let merged_header_map = header_map_from_vec(&merged_headers);
    let directives = parse_response_directives(&merged_header_map);
    let freshness = freshness_lifetime_secs(&merged_header_map, policy, now, &directives)
        .unwrap_or_else(|| policy.default_ttl_secs.unwrap_or(1));
    let vary_headers = state.envelope.vary_headers.clone();
    let initial_age_secs = initial_age_secs(&merged_header_map, now, timing.response_delay_secs);
    let mut storable_response = Response::new(Body::empty());
    *storable_response.status_mut() = qpx_http::protocol::semantics::validate_http_status_class(
        StatusCode::from_u16(state.envelope.status)
            .map_err(|err| anyhow::anyhow!("invalid cached response status: {err}"))?,
        "cached response revalidation",
    )?;
    *storable_response.headers_mut() = merged_header_map.clone();
    let max_body_bytes = policy.max_object_bytes.min(MAX_CACHE_OBJECT_BYTES);
    let storable = state.envelope.body_len <= max_body_bytes as u64
        && is_response_storable(
            request_headers,
            request_method,
            None,
            &storable_response,
            policy,
            Some(freshness),
            &directives,
        );

    // Lookup intentionally defers body I/O until the origin confirms 304.
    // Collect with bounded memory/spooling before replacing or purging the object.
    let source = backend
        .get_object_stream(
            state.namespace.as_str(),
            cache_body_storage_key(state.variant_key.as_str()).as_str(),
            state.envelope.body_len,
            None,
        )
        .await?
        .ok_or_else(|| anyhow::anyhow!("cached response body disappeared during revalidation"))?;
    let body = CachedBody::from_body_limited(
        source.body,
        MAX_CACHE_OBJECT_BYTES,
        timing.body_read_timeout,
    )
    .await?;
    if body.len() != state.envelope.body_len {
        return Err(anyhow::anyhow!(
            "cached response body length changed during revalidation"
        ));
    }
    let updated = CachedResponseEnvelope {
        status: state.envelope.status,
        headers: if storable {
            sanitize_cached_headers_for_storage(&merged_header_map, &directives)
        } else {
            merged_headers
        },
        body,
        body_len: state.envelope.body_len,
        stored_at_ms: now,
        initial_age_secs,
        response_delay_secs: timing.response_delay_secs,
        freshness_lifetime_secs: freshness,
        vary_headers: vary_headers.clone(),
        vary_values: refreshed_vary_values(
            request_headers,
            &vary_headers,
            &state.envelope.vary_values,
        ),
        header_map: std::sync::OnceLock::new(),
        response_directives: std::sync::OnceLock::new(),
        response_base_headers: Default::default(),
        response_header_values: std::sync::OnceLock::new(),
    };

    if storable {
        let metadata = encode_cached_response_metadata(&updated)?;
        let expected_len = updated.body_len;
        // Publish body and metadata through the same backend transaction. A plain
        // metadata put cannot refresh a disk object's co-located metadata trailer.
        backend
            .put_response(
                state.namespace.as_str(),
                state.variant_key.as_str(),
                updated.body.to_body(),
                BodyStreamWriteOptions {
                    max_body_bytes,
                    body_read_timeout: timing.body_read_timeout,
                    ttl_secs: object_retention_ttl_secs(freshness, &directives),
                },
                Box::new(move |body_len| {
                    if body_len != expected_len {
                        return Err(anyhow::anyhow!("revalidated cache body length mismatch"));
                    }
                    record_cache_writeback_body_stream(body_len);
                    Ok(metadata)
                }),
            )
            .await?;
    } else if let Some(primary) = primary_from_variant_key(state.variant_key.as_str()) {
        invalidate_primary(backend.as_ref(), state.namespace.as_str(), primary).await?;
    } else {
        backend
            .delete(state.namespace.as_str(), state.variant_key.as_str())
            .await?;
        backend
            .delete(
                state.namespace.as_str(),
                cache_body_storage_key(state.variant_key.as_str()).as_str(),
            )
            .await?;
    }

    if client_conditional {
        not_modified
            .headers_mut()
            .insert(CACHE_HEADER, cache_status_header("REVALIDATED", None)?);
        return Ok(not_modified);
    }

    super::entry::response_from_envelope_for_request(
        request_method,
        &parse_request_directives(request_headers),
        &updated,
        now,
        "REVALIDATED",
    )
}

fn revalidation_identifies_stored_response(
    headers: &http::HeaderMap,
    envelope: &CachedResponseEnvelope,
) -> bool {
    if let Some(received) = headers.get(ETAG).and_then(|value| value.to_str().ok()) {
        return envelope.header_str(&ETAG).is_some_and(|stored| {
            if received.trim().starts_with("W/") {
                weak_etag_eq(received, stored)
            } else {
                strong_etag_eq(received, stored)
            }
        });
    }
    if let Some(received) = headers.get(LAST_MODIFIED) {
        return envelope.header_map().get(LAST_MODIFIED) == Some(received);
    }
    envelope.header_str(&ETAG).is_none() && envelope.header_str(&LAST_MODIFIED).is_none()
}

fn object_retention_ttl_secs(freshness_lifetime_secs: u64, directives: &ResponseDirectives) -> u64 {
    let extra = directives
        .stale_while_revalidate
        .unwrap_or(0)
        .max(directives.stale_if_error.unwrap_or(0));
    freshness_lifetime_secs.saturating_add(extra).max(1)
}

fn is_response_storable(
    request_headers: &http::HeaderMap,
    request_method: &Method,
    key: Option<&CacheRequestKey>,
    response: &Response<Body>,
    policy: &CachePolicyConfig,
    freshness_lifetime: Option<u64>,
    directives: &ResponseDirectives,
) -> bool {
    if freshness_lifetime.is_none() {
        return false;
    };
    let understands_status_requirements =
        cache_understands_status_storage_requirements(response.status());
    if directives.must_understand && !understands_status_requirements {
        return false;
    }
    if (directives.no_store && !(directives.must_understand && understands_status_requirements))
        || (directives.private && directives.private_fields.is_empty())
    {
        return false;
    }
    if response.headers().contains_key(SET_COOKIE) {
        if !policy.allow_set_cookie_store {
            return false;
        }
        if !directives.public {
            return false;
        }
        match parse_vary(response.headers()) {
            VarySpec::Fields(fields) if fields.iter().any(|name| name == "cookie") => {}
            _ => return false,
        }
    }
    if request_headers.contains_key(AUTHORIZATION)
        && !(directives.public
            || directives.s_maxage.is_some()
            || directives.must_revalidate
            || directives.proxy_revalidate)
    {
        return false;
    }
    if response.status().is_informational() {
        return false;
    }
    if response.status() == StatusCode::PARTIAL_CONTENT {
        return false;
    }
    match *request_method {
        Method::GET | Method::HEAD => true,
        _ if request_method.as_str() == "QUERY" => true,
        Method::POST | Method::PATCH => {
            has_explicit_freshness(response.headers(), directives)
                && key
                    .map(|key| content_location_matches_target(response.headers(), key))
                    .unwrap_or(false)
        }
        _ => false,
    }
}

fn response_storage_key(
    request_method: &Method,
    response_headers: &http::HeaderMap,
    key: &CacheRequestKey,
) -> Option<CacheRequestKey> {
    match *request_method {
        Method::GET | Method::HEAD => Some(key.clone()),
        _ if request_method.as_str() == "QUERY" => Some(key.clone()),
        Method::POST | Method::PATCH if content_location_matches_target(response_headers, key) => {
            Some(key.with_method_group("GET"))
        }
        _ => None,
    }
}

fn has_explicit_freshness(
    response_headers: &http::HeaderMap,
    directives: &ResponseDirectives,
) -> bool {
    directives.s_maxage.is_some()
        || directives.max_age.is_some()
        || response_headers.contains_key(EXPIRES)
}

fn cache_vary_values(
    request_headers: &http::HeaderMap,
    vary_headers: &[String],
    content_digest: Option<&str>,
) -> Vec<(String, String)> {
    let mut values = vary_values_from_request_headers(request_headers, vary_headers);
    if let Some(digest) = content_digest {
        values.push(("@query-content".to_string(), digest.to_string()));
    }
    values
}

fn refreshed_vary_values(
    request_headers: &http::HeaderMap,
    vary_headers: &[String],
    previous: &[(String, String)],
) -> Vec<(String, String)> {
    let content_digest = previous
        .iter()
        .find(|(name, _)| name == "@query-content")
        .map(|(_, value)| value.as_str());
    cache_vary_values(request_headers, vary_headers, content_digest)
}

fn content_location_matches_target(
    response_headers: &http::HeaderMap,
    key: &CacheRequestKey,
) -> bool {
    let Some(raw) = response_headers
        .get(CONTENT_LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return false;
    };
    let Some(base) = key.absolute_url() else {
        return false;
    };
    let Ok(resolved) = base.join(raw) else {
        return false;
    };
    if resolved.fragment().is_some() {
        return false;
    }
    let Some(authority) = super::key::normalize_url_authority(&resolved) else {
        return false;
    };
    resolved.scheme().eq_ignore_ascii_case(key.scheme.as_ref())
        && authority.as_str() == key.authority.as_ref()
        && resolved.path() == base.path()
        && resolved.query() == base.query()
}

fn cache_understands_status_storage_requirements(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::OK
            | StatusCode::CREATED
            | StatusCode::ACCEPTED
            | StatusCode::NON_AUTHORITATIVE_INFORMATION
            | StatusCode::NO_CONTENT
            | StatusCode::RESET_CONTENT
            | StatusCode::MULTI_STATUS
            | StatusCode::ALREADY_REPORTED
            | StatusCode::MULTIPLE_CHOICES
            | StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
            | StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::PAYMENT_REQUIRED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::METHOD_NOT_ALLOWED
            | StatusCode::NOT_ACCEPTABLE
            | StatusCode::PROXY_AUTHENTICATION_REQUIRED
            | StatusCode::REQUEST_TIMEOUT
            | StatusCode::CONFLICT
            | StatusCode::GONE
            | StatusCode::LENGTH_REQUIRED
            | StatusCode::PRECONDITION_FAILED
            | StatusCode::PAYLOAD_TOO_LARGE
            | StatusCode::URI_TOO_LONG
            | StatusCode::UNSUPPORTED_MEDIA_TYPE
            | StatusCode::RANGE_NOT_SATISFIABLE
            | StatusCode::EXPECTATION_FAILED
            | StatusCode::MISDIRECTED_REQUEST
            | StatusCode::UNPROCESSABLE_ENTITY
            | StatusCode::LOCKED
            | StatusCode::FAILED_DEPENDENCY
            | StatusCode::UPGRADE_REQUIRED
            | StatusCode::PRECONDITION_REQUIRED
            | StatusCode::TOO_MANY_REQUESTS
            | StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
            | StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
            | StatusCode::INTERNAL_SERVER_ERROR
            | StatusCode::NOT_IMPLEMENTED
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
            | StatusCode::HTTP_VERSION_NOT_SUPPORTED
            | StatusCode::VARIANT_ALSO_NEGOTIATES
            | StatusCode::INSUFFICIENT_STORAGE
            | StatusCode::LOOP_DETECTED
            | StatusCode::NOT_EXTENDED
            | StatusCode::NETWORK_AUTHENTICATION_REQUIRED
    )
}

#[cfg(test)]
mod tests;
