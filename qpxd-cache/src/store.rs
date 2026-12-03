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
    MAX_CACHE_OBJECT_BYTES, RequestCollapseGuard, ResponseDirectives, RevalidationState,
    VariantIndex, VarySpec, cache_body_storage_key, cache_status_header,
    encode_cached_response_metadata,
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

const CACHE_WRITEBACK_MIRROR_CHANNEL_CAPACITY: usize = 128;

/// Whether a staged generation is still unreferenced by any variant index.
/// Once the index write may have taken effect, its objects must be left to
/// their TTL: deleting them would leave readers a dangling index entry.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IndexPublication {
    Unpublished,
    Published,
    Uncertain,
}

impl IndexPublication {
    fn may_delete_staged(self) -> bool {
        matches!(self, Self::Unpublished)
    }
}

/// A failed fenced write cannot distinguish a refused mutation from an
/// acknowledgement lost after the index was updated, so it is uncertain.
fn track_index_publication(state: &mut IndexPublication, result: Result<()>) -> Result<()> {
    match result {
        Ok(()) => {
            *state = IndexPublication::Published;
            Ok(())
        }
        Err(err) => {
            *state = IndexPublication::Uncertain;
            Err(err)
        }
    }
}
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
    if !policy.enabled {
        return Ok(response);
    }
    let request_method = request.method();
    let request_headers = request.headers();
    let req = parse_request_directives(request_headers);
    if req.no_store {
        response
            .headers_mut()
            .insert(ord(CACHE_HEADER), cache_status_header("BYPASS", None)?);
        return Ok(response);
    }

    let Some(backend) = context.backends.get(policy.backend.as_str()) else {
        return Ok(response);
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

    let max_cacheable_body_bytes = policy.max_object_bytes.min(MAX_CACHE_OBJECT_BYTES);
    if !is_storable {
        response
            .headers_mut()
            .insert(ord(CACHE_HEADER), cache_status_header("MISS", None)?);
        return Ok(response);
    }
    let mut expected_body_length =
        match expected_body_length(request_method, response.status(), response.headers()) {
            Ok(length) => length,
            Err(_) => {
                // Malformed framing is not cacheable, but the client stream is
                // still the protocol writer's responsibility, not the cache's.
                response
                    .headers_mut()
                    .insert(ord(CACHE_HEADER), cache_status_header("MISS", None)?);
                return Ok(response);
            }
        };
    let vary = parse_vary(&cache_headers);
    let vary = match vary {
        VarySpec::Any => {
            response
                .headers_mut()
                .insert(ord(CACHE_HEADER), cache_status_header("MISS", None)?);
            return Ok(response);
        }
        VarySpec::Fields(v) => v,
    };

    let Some(freshness_lifetime_secs) = freshness else {
        response
            .headers_mut()
            .insert(ord(CACHE_HEADER), cache_status_header("MISS", None)?);
        return Ok(response);
    };

    let Some(writeback_permit) = context.writeback_admission.try_acquire() else {
        super::metrics::writeback_admission_rejected();
        response
            .headers_mut()
            .insert(ord(CACHE_HEADER), cache_status_header("MISS", None)?);
        return Ok(response);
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
        response
            .headers_mut()
            .insert(ord(CACHE_HEADER), cache_status_header("MISS", None)?);
        return Ok(response);
    };
    // A qualified no-cache/private directive can remove a named field from
    // cached metadata. Content-Range is mandatory to replay a 206, so such a
    // partial response cannot be stored as a reusable entry.
    if response.status() == StatusCode::PARTIAL_CONTENT
        && content_range_is_excluded(&resp_directives)
    {
        response
            .headers_mut()
            .insert(ord(CACHE_HEADER), cache_status_header("MISS", None)?);
        return Ok(response);
    }
    // Exact-match partial: validate the complete 206 before publication and
    // diversify the variant with private Range/If-Range selectors. Any
    // mismatch bypasses storage without touching the client stream.
    if response.status() == StatusCode::PARTIAL_CONTENT {
        let Some(validated) = super::partial::validate_partial_store(&req, &cache_headers) else {
            response
                .headers_mut()
                .insert(ord(CACHE_HEADER), cache_status_header("MISS", None)?);
            return Ok(response);
        };
        if validated.interval_len > max_cacheable_body_bytes as u64 {
            response
                .headers_mut()
                .insert(ord(CACHE_HEADER), cache_status_header("MISS", None)?);
            return Ok(response);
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

    let (parts, body) = response.into_head_and_body();
    let (primary_body, mut mirrors) = qpx_http::body::tee::tee_body_lossy_with_metrics(
        body,
        vec![Some(max_cacheable_body_bytes)],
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
    let mut response = parts.map_body(|()| primary_body);

    response
        .headers_mut()
        .insert(ord(CACHE_HEADER), cache_status_header("MISS", None)?);
    Ok(response)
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

struct CacheWriteback {
    backend: Arc<dyn CacheBackend>,
    namespace: String,
    storage_primary: Arc<str>,
    search: Option<(String, PendingMember)>,
    variant_key: String,
    status: u16,
    headers: CachedHeaders,
    date_is_origin: bool,
    stored_at_ms: u64,
    initial_age_secs: u64,
    response_delay_secs: u64,
    freshness_lifetime_secs: u64,
    vary_headers: Vec<String>,
    vary_values: Vec<(String, VarySelector)>,
    ttl: u64,
    group_labels: Option<HashSet<String>>,
    cache_groups_enabled: bool,
    origin_scheme: String,
    origin_authority: String,
    max_cacheable_body_bytes: usize,
    body_read_timeout: Duration,
    _request_collapse_guard: Option<RequestCollapseGuard>,
    _writeback_permit: CacheWritebackPermit,
}

impl CacheWriteback {
    async fn store(mut self, body: Body) -> Result<()> {
        let group_labels = self.group_labels.clone();
        let cache_groups_enabled = self.cache_groups_enabled;
        let origin_scheme = self.origin_scheme.clone();
        let origin_authority = self.origin_authority.clone();
        let CacheWriteback {
            status,
            headers,
            date_is_origin,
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
                    date_is_origin,
                    body: CachedBody::default(),
                    body_len,
                    stored_at_ms,
                    initial_age_secs,
                    response_delay_secs,
                    freshness_lifetime_secs,
                    vary_headers,
                    vary_values,
                    response_directives: std::sync::OnceLock::new(),
                    response_header_values: std::sync::OnceLock::new(),
                };
                encode_cached_response_metadata(&envelope)
            }),
        );
        // Stage the immutable object before taking publication coordination:
        // backend producers/writers must release their operation permits first.
        let staged = response_put.await;
        let mut publication = IndexPublication::Unpublished;
        let mut published_group_cleanup = Vec::new();
        let committed: Result<()> = async {
            staged?;
            let group_locks = if let Some(labels) = group_labels.as_ref() {
                Some(
                    super::groups::lock_groups(
                        self.backend.as_ref(),
                        &self.namespace,
                        &origin_scheme,
                        &origin_authority,
                        labels,
                    )
                    .await?,
                )
            } else {
                None
            };
            if let (Some(labels), Some(locks)) = (group_labels.as_ref(), group_locks.as_ref()) {
                locks
                    .add_member(
                        self.backend.as_ref(),
                        &self.namespace,
                        labels,
                        &self.variant_key,
                        self.ttl,
                        now_millis(),
                    )
                    .await?;
            }
            let (obsolete, old_group_memberships) = {
                let commit = commit::lock(
                    self.backend.as_ref(),
                    &self.namespace,
                    &self.storage_primary,
                )
                .await?;
                commit.validate().await?;
                let (token, fence_key) = commit.fence();
                let result = async {
                    let mut index = load_variant_index(
                        self.backend.as_ref(),
                        &self.namespace,
                        &self.storage_primary,
                    )
                    .await?;
                    let member = self.search.take().map(|(path, member)| {
                        index.search_path = Some(path);
                        member
                    });
                    let search = SearchUpdate::begin(
                        self.backend.as_ref(),
                        &self.namespace,
                        &commit,
                        index.search_path.as_deref(),
                        member.as_ref(),
                    )
                    .await?;
                    let legacy_key = variant_storage_key(&self.storage_primary, &[]);
                    let superseded = if cache_groups_enabled {
                        index
                            .variants
                            .iter()
                            .filter(|key| {
                                key.as_str() != self.variant_key
                                    && super::vary::variant_identity(key)
                                        == super::vary::variant_identity(&self.variant_key)
                            })
                            .cloned()
                            .collect::<Vec<_>>()
                    } else {
                        Vec::new()
                    };
                    let obsolete = upsert_variant_with_cap(&mut index, &self.variant_key)
                        .into_iter()
                        // Retirement must preserve a historical body's active readers
                        // even when that canonical key was listed in an old index.
                        .filter(|key| key != &legacy_key)
                        .collect::<Vec<_>>();
                    let old_group_memberships = if cache_groups_enabled {
                        let mut cleanup_keys = superseded;
                        cleanup_keys.extend(obsolete.iter().cloned());
                        cleanup_keys.sort();
                        cleanup_keys.dedup();
                        if cleanup_keys.is_empty() {
                            Vec::new()
                        } else {
                            let metadata = self
                                .backend
                                .get_decoded_response_metadata_many(&self.namespace, &cleanup_keys)
                                .await?;
                            cleanup_keys
                                .into_iter()
                                .zip(metadata)
                                .filter_map(|(key, envelope)| {
                                    envelope.map(|envelope| {
                                        (key, envelope.headers.cache_groups().unwrap_or_default())
                                    })
                                })
                                .filter(|(_, labels)| !labels.is_empty())
                                .collect::<Vec<_>>()
                        }
                    } else {
                        Vec::new()
                    };
                    if legacy_key != self.variant_key {
                        self.backend
                            .retire_fenced(&self.namespace, &legacy_key, token, fence_key)
                            .await?;
                    }
                    track_index_publication(
                        &mut publication,
                        self.backend
                            .put_fenced(
                                &self.namespace,
                                &index_storage_key(&self.storage_primary),
                                &serde_json::to_vec(&index)?,
                                self.ttl.max(INDEX_TTL_SECS),
                                token,
                                fence_key,
                            )
                            .await,
                    )?;
                    if let Some(search) = search
                        && let Err(error) = search
                            .finish(&self.storage_primary, &index.variants, None, member)
                            .await
                    {
                        warn!(?error, "No-Vary-Search index publication failed");
                    }
                    Ok::<_, anyhow::Error>((obsolete, old_group_memberships))
                }
                .await;
                if let Ok((_, memberships)) = &result {
                    published_group_cleanup = memberships.clone();
                }
                commit.validate().await?;
                commit.release().await?;
                result?
            };
            // Remove references to all generations that the new primary index
            // replaced or evicted, using each stored response's own labels.
            // Group locks are acquired after releasing the primary lease to
            // preserve lock order and avoid holding unrelated group locks.
            drop(group_locks);
            remove_group_memberships(
                self.backend.as_ref(),
                &self.namespace,
                &origin_scheme,
                &origin_authority,
                old_group_memberships,
            )
            .await;
            // Delete I/O must not hold the primary commit lock: the index
            // already excludes these variants, and invalidation coordinates
            // through the same lock before this point.
            delete_obsolete_variants(self.backend.clone(), self.namespace.clone(), obsolete).await;
            Ok(())
        }
        .await;
        // A lease can fail after the index write is confirmed. In that case the
        // live index has already replaced the old entries, so clean their group
        // memberships even though the writeback reports the lease error.
        if committed.is_err() && publication == IndexPublication::Published {
            remove_group_memberships(
                self.backend.as_ref(),
                &self.namespace,
                &origin_scheme,
                &origin_authority,
                published_group_cleanup,
            )
            .await;
        }
        // Lease validate/release and acknowledgement errors are independent of
        // whether the index was updated. Only a definitely unpublished staged
        // generation can be removed; a published or uncertain one expires by TTL.
        if committed.is_err() && publication.may_delete_staged() {
            if let Some(labels) = group_labels.as_ref() {
                match super::groups::lock_groups(
                    self.backend.as_ref(),
                    &self.namespace,
                    &origin_scheme,
                    &origin_authority,
                    labels,
                )
                .await
                {
                    Ok(locks) => {
                        if let Err(err) = locks
                            .remove_member(
                                self.backend.as_ref(),
                                &self.namespace,
                                labels,
                                &self.variant_key,
                                now_millis(),
                            )
                            .await
                        {
                            warn!(error = ?err, "staged cache group membership cleanup failed");
                        }
                    }
                    Err(err) => warn!(error = ?err, "staged cache group membership lock failed"),
                }
            }
            invalidate_revalidated(self.backend.as_ref(), &self.namespace, &self.variant_key).await;
        }
        committed
    }
}

fn record_cache_writeback_body_stream(bytes: u64) {
    super::metrics::writeback_body_bytes(bytes);
}

async fn delete_obsolete_variants(
    backend: Arc<dyn CacheBackend>,
    namespace: String,
    variants: Vec<String>,
) {
    const DELETE_CONCURRENCY: usize = 16;
    for chunk in variants.chunks(DELETE_CONCURRENCY) {
        let mut tasks = JoinSet::new();
        for variant in chunk {
            let backend = backend.clone();
            let namespace = namespace.clone();
            let variant = variant.clone();
            tasks.spawn(async move {
                let _ = backend.delete(namespace.as_str(), variant.as_str()).await;
                let body_key = cache_body_storage_key(variant.as_str());
                let _ = backend.delete(namespace.as_str(), body_key.as_str()).await;
            });
        }
        while tasks.join_next().await.is_some() {}
    }
}

pub async fn revalidate_not_modified<B>(
    request: &OwnerRequest<B>,
    policy: &CachePolicyConfig,
    not_modified: Response<Body>,
    state: RevalidationState,
    response_delay_secs: u64,
    body_read_timeout: Duration,
    backends: &HashMap<String, Arc<dyn CacheBackend>>,
) -> Result<Response<Body>> {
    revalidate_not_modified_at(
        request,
        policy,
        not_modified,
        state,
        CacheRevalidationTiming {
            response_time_ms: now_millis(),
            response_delay_secs,
            body_read_timeout,
        },
        backends,
    )
    .await
}

/// Both age calculation inputs refer to arrival of the upstream 304 head.
pub struct CacheRevalidationTiming {
    pub response_time_ms: u64,
    pub response_delay_secs: u64,
    pub body_read_timeout: Duration,
}

/// Refresh using the recorded upstream head receipt, not the writeback clock.
pub async fn revalidate_not_modified_at<B>(
    request: &OwnerRequest<B>,
    policy: &CachePolicyConfig,
    mut not_modified: Response<Body>,
    state: RevalidationState,
    timing: CacheRevalidationTiming,
    backends: &HashMap<String, Arc<dyn CacheBackend>>,
) -> Result<Response<Body>> {
    if !policy.enabled
        || !state.same_uri
        || state.envelope.headers.targets_cdn_cache_control() != policy.target_cdn_cache_control
    {
        // A 304 must not freshen a response for a different URI or target policy.
        return Ok(not_modified);
    }
    let request_method = request.method();
    let request_headers = request.headers();
    let Some(backend) = backends.get(policy.backend.as_str()) else {
        return Ok(not_modified);
    };

    let CacheRevalidationTiming {
        response_time_ms,
        response_delay_secs,
        body_read_timeout,
    } = timing;
    let (merged_headers, mut date_is_origin) = state.envelope.headers.merge_after_304(
        not_modified.headers_mut(),
        state.envelope.body_len,
        response_time_ms,
    )?;
    // The merge normalizes the received 304 in place. Age describes this
    // receipt, not any older Age field retained by the stored-header merge.
    let initial_age_secs = initial_age_secs(
        not_modified.headers(),
        response_time_ms,
        response_delay_secs,
    );
    let directives = merged_headers.directives();
    let freshness = merged_headers
        .freshness_lifetime_secs(policy, response_time_ms, &directives)
        .unwrap_or_else(|| policy.default_ttl_secs.unwrap_or(1));
    let parsed_vary_headers = match merged_headers.vary_spec() {
        VarySpec::Fields(fields) => Some(fields),
        VarySpec::Any => None,
    };
    let is_partial_refresh = super::partial::is_partial_envelope(&state.envelope);
    let (selectors_unchanged, vary_headers, vary_values) = if !is_partial_refresh {
        let refreshed_values = parsed_vary_headers.as_deref().and_then(|vary_headers| {
            refreshed_vary_values(
                request_headers.view(),
                vary_headers,
                &state.envelope.vary_values,
            )
        });
        let unchanged = match (&parsed_vary_headers, &refreshed_values) {
            (Some(vary_headers), Some(vary_values)) => {
                vary_headers == &state.envelope.vary_headers
                    && vary_values == &state.envelope.vary_values
                    && primary_from_variant_key(state.variant_key.as_str()).is_some_and(|primary| {
                        variant_storage_key(primary, vary_values).as_str()
                            == super::vary::variant_identity(&state.variant_key)
                    })
            }
            _ => false,
        };
        let headers = parsed_vary_headers.unwrap_or_else(|| state.envelope.vary_headers.clone());
        let values = refreshed_values.unwrap_or_else(|| state.envelope.vary_values.clone());
        (unchanged, headers, values)
    } else {
        // Stored partial: origin selectors refresh as usual, private
        // Range/If-Range selectors must still match the revalidating request
        // and are preserved verbatim rather than recomputed from `Vary`.
        let current_req = parse_request_directives(request_headers);
        let origin_stored: Vec<(String, VarySelector)> = state
            .envelope
            .vary_values
            .iter()
            .filter(|(name, _)| {
                name != super::partial::PARTIAL_RANGE_SELECTOR
                    && name != super::partial::PARTIAL_IF_RANGE_SELECTOR
            })
            .cloned()
            .collect();
        let refreshed_origin = parsed_vary_headers.as_deref().and_then(|vary_headers| {
            refreshed_vary_values(
                request_headers.view(),
                vary_headers,
                &state.envelope.vary_values,
            )
        });
        let synthetic_ok = super::partial::request_matches_partial(&current_req, &state.envelope);
        let unchanged = match (&parsed_vary_headers, &refreshed_origin) {
            (Some(vary_headers), Some(refreshed)) => {
                vary_headers == &state.envelope.vary_headers
                    && refreshed == &origin_stored
                    && synthetic_ok
                    && {
                        let mut full = refreshed.clone();
                        for name in [
                            super::partial::PARTIAL_RANGE_SELECTOR,
                            super::partial::PARTIAL_IF_RANGE_SELECTOR,
                        ] {
                            if let Some((_, value)) =
                                state.envelope.vary_values.iter().find(|(n, _)| n == name)
                            {
                                full.push((name.to_string(), value.clone()));
                            }
                        }
                        primary_from_variant_key(state.variant_key.as_str()).is_some_and(
                            |primary| {
                                variant_storage_key(primary, &full).as_str()
                                    == super::vary::variant_identity(&state.variant_key)
                            },
                        )
                    }
            }
            _ => false,
        };
        // Preserve the stored private selectors; origin values refresh only
        // when they were recomputable, otherwise keep the stored origin.
        let headers = parsed_vary_headers.unwrap_or_else(|| state.envelope.vary_headers.clone());
        let values = refreshed_origin.map(|mut refreshed| {
            for name in [
                super::partial::PARTIAL_RANGE_SELECTOR,
                super::partial::PARTIAL_IF_RANGE_SELECTOR,
            ] {
                if let Some((_, value)) = state.envelope.vary_values.iter().find(|(n, _)| n == name)
                {
                    refreshed.push((name.to_string(), value.clone()));
                }
            }
            refreshed
        });
        let values = values.unwrap_or_else(|| state.envelope.vary_values.clone());
        (unchanged, headers, values)
    };
    let status = qpx_http::protocol::semantics::validate_http_status_class(
        StatusCode::from_u16(state.envelope.status)
            .map_err(|err| anyhow::anyhow!("invalid cached response status: {err}"))?,
        "cached response revalidation",
    )?;

    let policy_storable = merged_headers.is_revalidation_storable(
        status,
        request_headers,
        request_method,
        policy,
        freshness,
        &directives,
    );
    // A changed (or unrepresentable) Vary selector cannot be written under the
    // old variant key. Serve this successful revalidation to its request, but
    // evict the stale variant instead of leaving its metadata inconsistent.
    // If a 304 now excludes the required Content-Range, keep the validated
    // field only for this response and retire the shared partial afterwards.
    let content_range_excluded = is_partial_refresh && content_range_is_excluded(&directives);
    let storable = policy_storable && selectors_unchanged && !content_range_excluded;
    let sanitized = if policy_storable && !content_range_excluded {
        date_is_origin &= !directives
            .excluded_fields()
            .any(|name| name == DATE.as_str());
        merged_headers.sanitized(&directives)
    } else {
        merged_headers
    };
    let legacy = primary_from_variant_key(&state.variant_key)
        .filter(|primary| variant_storage_key(primary, &[]) == state.variant_key)
        .map(|_| -> Result<_> {
            Ok(LegacyRefresh {
                original: encode_cached_response_metadata(&state.envelope)?,
                body_len: state.envelope.body_len,
                max_body_bytes: policy.max_object_bytes.min(MAX_CACHE_OBJECT_BYTES),
                body_read_timeout,
            })
        })
        .transpose()?;
    let updated = CachedResponseEnvelope {
        status: state.envelope.status,
        headers: sanitized,
        date_is_origin,
        body: state.envelope.body,
        body_len: state.envelope.body_len,
        stored_at_ms: response_time_ms,
        initial_age_secs,
        response_delay_secs,
        freshness_lifetime_secs: freshness,
        vary_headers,
        vary_values,
        response_directives: std::sync::OnceLock::new(),
        response_header_values: std::sync::OnceLock::new(),
    };

    let group_refresh = policy.enable_cache_groups.then(|| CacheGroupRefresh {
        scheme: state.stored_key.scheme.clone(),
        authority: state.stored_key.authority.clone(),
        old_labels: state.envelope.headers.cache_groups().unwrap_or_default(),
        new_labels: updated.headers.cache_groups().unwrap_or_default(),
    });
    let req = parse_request_directives(request_headers);
    let range = active_range(&req, &updated);
    let stream_range = range.and_then(|range| resolve_range(range, updated.body_len));
    let no_body = *request_method == Method::HEAD || (range.is_some() && stream_range.is_none());
    // Encode/build before opening a producer, so preparation failures cannot
    // strand a body or mutate metadata while a backend permit is held.
    let search_tracked = state.envelope.headers.no_vary_search().is_some();
    let refresh = if storable {
        let ttl = object_retention_ttl_secs(updated.freshness_lifetime_secs, &directives);
        let member = PendingMember::new(
            &state.stored_key,
            &state.variant_key,
            &updated.headers,
            response_time_ms,
            ttl,
        );
        let search = (search_tracked || member.is_some()).then(|| SearchRefresh {
            key: no_vary_search::index_key(&state.stored_key),
            member,
            original_stored_at: state.envelope.stored_at_ms,
        });
        Some(Refresh {
            payload: encode_cached_response_metadata(&updated)?,
            ttl,
            legacy,
            group_refresh,
            search,
        })
    } else {
        None
    };
    // Prepare the response with its receipt age before opening a producer or
    // mutating the cache. Only Age needs updating after the wait: a forwarded
    // revalidation has no Cache-Status ttl.
    let mut response = if no_body {
        let response = response_from_envelope_for_request(
            request_method,
            &req,
            &updated,
            response_time_ms,
            "REVALIDATED",
        )?;
        // HEAD and unsatisfiable ranges have no stored-body producer to wait for.
        if let Some(refresh) = refresh {
            update_revalidated_metadata(
                backend.as_ref(),
                &state.namespace,
                &state.variant_key,
                refresh,
            )
            .await;
        } else {
            invalidate_refresh(
                backend.as_ref(),
                &state.namespace,
                &state.variant_key,
                search_tracked,
            )
            .await;
        }
        response
    } else {
        let expected_len = stream_range
            .map(|(start, end)| end - start + 1)
            .unwrap_or(updated.body_len);
        let mut response = response_from_envelope_for_request_with_body(
            request_method,
            &req,
            &updated,
            response_time_ms,
            "REVALIDATED",
            Body::empty(),
            expected_len,
        )?;
        let stream = match backend
            .get_object_stream(
                state.namespace.as_str(),
                cache_body_storage_key(state.variant_key.as_str()).as_str(),
                updated.body_len,
                stream_range,
            )
            .await
        {
            Ok(Some(stream)) => stream,
            result => {
                invalidate_refresh(
                    backend.as_ref(),
                    &state.namespace,
                    &state.variant_key,
                    search_tracked,
                )
                .await;
                return Err(result.err().unwrap_or_else(|| {
                    anyhow::anyhow!("missing or invalid cached body during revalidation")
                }));
            }
        };
        if stream.len != expected_len {
            drop(stream.body);
            let _ = stream.producer_done.await;
            invalidate_refresh(
                backend.as_ref(),
                &state.namespace,
                &state.variant_key,
                search_tracked,
            )
            .await;
            return Err(anyhow::anyhow!(
                "invalid cached body length during revalidation"
            ));
        }
        let backend = backend.clone();
        let namespace = state.namespace;
        let variant_key = state.variant_key;
        *response.body_mut() = body::after_delivery(
            body::validate_body_length(stream.body, Some(expected_len)),
            stream.producer_done,
            move |delivery| async move {
                match (delivery, refresh) {
                    (body::Delivery::Complete, Some(refresh)) => {
                        update_revalidated_metadata(
                            backend.as_ref(),
                            &namespace,
                            &variant_key,
                            refresh,
                        )
                        .await;
                    }
                    (body::Delivery::Abandoned, Some(_)) => {}
                    _ => {
                        invalidate_refresh(
                            backend.as_ref(),
                            &namespace,
                            &variant_key,
                            search_tracked,
                        )
                        .await
                    }
                }
            },
        );
        response
    };
    // RFC 9111 §4.2.3: include all time resident before returning the head.
    let age = current_age_secs(&updated, now_millis());
    if age != updated.initial_age_secs {
        response.headers_mut().insert(ord(AGE.as_str()), age.into());
    }
    Ok(response)
}

struct LegacyRefresh {
    original: Vec<u8>,
    body_len: u64,
    max_body_bytes: usize,
    body_read_timeout: Duration,
}

#[derive(Clone)]
struct CacheGroupRefresh {
    scheme: Arc<str>,
    authority: Arc<str>,
    old_labels: HashSet<String>,
    new_labels: HashSet<String>,
}

struct Refresh {
    payload: Vec<u8>,
    ttl: u64,
    legacy: Option<LegacyRefresh>,
    group_refresh: Option<CacheGroupRefresh>,
    search: Option<SearchRefresh>,
}

struct SearchRefresh {
    key: String,
    member: Option<PendingMember>,
    original_stored_at: u64,
}

async fn update_revalidated_metadata(
    backend: &dyn CacheBackend,
    namespace: &str,
    variant_key: &str,
    refresh: Refresh,
) {
    let Refresh {
        payload,
        ttl,
        legacy,
        group_refresh,
        search,
    } = refresh;
    let new_labels = group_refresh
        .as_ref()
        .map(|refresh| refresh.new_labels.clone())
        .unwrap_or_default();
    let group_locks = if let Some(refresh) = group_refresh.as_ref() {
        let labels: HashSet<_> = refresh.old_labels.union(&new_labels).cloned().collect();
        if labels.is_empty() {
            None
        } else {
            match super::groups::lock_groups(
                backend,
                namespace,
                &refresh.scheme,
                &refresh.authority,
                &labels,
            )
            .await
            {
                Ok(locks) => Some(locks),
                Err(err) => {
                    warn!(error = ?err, "cache group lock failed during revalidation");
                    return;
                }
            }
        }
    } else {
        None
    };

    if let Some(legacy) = legacy {
        let group_registration = group_locks.as_ref().map(|locks| GroupRegistration {
            locks,
            labels: &new_labels,
        });
        if let Err(err) = migrate_revalidated_legacy(
            backend,
            namespace,
            variant_key,
            &payload,
            ttl,
            legacy,
            (group_registration, search),
        )
        .await
        {
            warn!(error = ?err, "legacy cache revalidation migration failed");
        }
        return;
    }

    // Only the current generation may change path policy. Group locks (when
    // present) precede the primary lock, and the path lock is always last.
    let coordinated = async {
        if group_refresh.is_none() && search.is_none() {
            return Ok(None);
        }
        let primary = primary_from_variant_key(variant_key)
            .ok_or_else(|| anyhow::anyhow!("invalid cache variant key"))?;
        let commit = commit::lock(backend, namespace, primary).await?;
        commit.validate().await?;
        let index = load_variant_index(backend, namespace, primary).await?;
        Ok::<_, anyhow::Error>(Some((primary, commit, index)))
    }
    .await;
    let mut coordinated = match coordinated {
        Ok(coordinated) => coordinated,
        Err(error) => {
            warn!(?error, "cache revalidation coordination failed");
            return;
        }
    };
    if let Some((_, _, index)) = coordinated.as_ref()
        && !index
            .variants
            .iter()
            .any(|candidate| candidate == variant_key)
    {
        return;
    }

    if let Some(search) = search.as_ref() {
        let keys = [variant_key.to_owned()];
        match backend
            .get_decoded_response_metadata_many(namespace, &keys)
            .await
        {
            Ok(current) if matches!(current.as_slice(), [Some(envelope)] if envelope.stored_at_ms == search.original_stored_at) =>
                {}
            Ok(_) => return,
            Err(error) => {
                warn!(?error, "No-Vary-Search revalidation metadata read failed");
                return;
            }
        }
    }

    if let Some(locks) = group_locks.as_ref()
        && let Err(err) = locks
            .add_member(
                backend,
                namespace,
                &new_labels,
                variant_key,
                ttl,
                now_millis(),
            )
            .await
    {
        warn!(error = ?err, "cache group index update failed during revalidation");
        return;
    }
    let publication = async {
        let Some((primary, commit, index)) = coordinated.as_mut() else {
            return backend.put(namespace, variant_key, &payload, ttl).await;
        };
        let (token, fence_key) = commit.fence();
        let Some(search) = search else {
            // Preserve the existing Cache Groups-only refresh path.
            return backend.put(namespace, variant_key, &payload, ttl).await;
        };
        let add_path = index.search_path.is_none() && search.member.is_some();
        if add_path {
            index.search_path = Some(search.key);
        }
        let update = SearchUpdate::begin(
            backend,
            namespace,
            commit,
            index.search_path.as_deref(),
            search.member.as_ref(),
        )
        .await?;
        if add_path {
            let now = now_millis();
            let metadata = backend
                .get_decoded_response_metadata_many(namespace, &index.variants)
                .await?;
            anyhow::ensure!(
                metadata.len() == index.variants.len(),
                "incomplete primary index during cache revalidation"
            );
            let index_ttl =
                metadata
                    .iter()
                    .flatten()
                    .fold(ttl.max(INDEX_TTL_SECS), |ttl, envelope| {
                        ttl.max(
                            object_expiry_ms(envelope)
                                .saturating_sub(now)
                                .div_ceil(1000),
                        )
                    });
            backend
                .put_fenced(
                    namespace,
                    &index_storage_key(primary),
                    &serde_json::to_vec(index)?,
                    index_ttl,
                    token,
                    fence_key,
                )
                .await?;
        }
        backend
            .put_fenced(namespace, variant_key, &payload, ttl, token, fence_key)
            .await?;
        if let Some(update) = update
            && let Err(error) = update
                .finish(primary, &index.variants, Some(variant_key), search.member)
                .await
        {
            warn!(?error, "No-Vary-Search index refresh failed");
        }
        Ok(())
    }
    .await;
    if let Err(error) = publication {
        warn!(?error, "cache revalidation publication failed");
        return;
    }
    if let (Some(refresh), Some(locks)) = (group_refresh, group_locks.as_ref()) {
        let obsolete: HashSet<_> = refresh
            .old_labels
            .difference(&new_labels)
            .cloned()
            .collect();
        if let Err(err) = locks
            .remove_member(backend, namespace, &obsolete, variant_key, now_millis())
            .await
        {
            warn!(error = ?err, "stale cache group index removal failed during revalidation");
        }
    }
    if let Some((_, commit, _)) = coordinated {
        if let Err(err) = commit.validate().await {
            warn!(error = ?err, "cache commit lease failed after revalidation");
            return;
        }
        if let Err(err) = commit.release().await {
            warn!(error = ?err, "cache commit release failed after revalidation");
        }
    }
}

struct GroupRegistration<'a> {
    locks: &'a super::groups::GroupLocks,
    labels: &'a HashSet<String>,
}

/// A bare canonical fallback is mutable and must never be refreshed in place:
/// a delayed finalizer could undo retirement after the replacement index is
/// evicted. Copy into an immutable generation, then recheck and publish under
/// the same per-primary coordination used by ordinary response writebacks.
async fn migrate_revalidated_legacy(
    backend: &dyn CacheBackend,
    namespace: &str,
    variant_key: &str,
    payload: &[u8],
    ttl: u64,
    legacy: LegacyRefresh,
    (group_registration, search): (Option<GroupRegistration<'_>>, Option<SearchRefresh>),
) -> Result<()> {
    let Some(primary) = primary_from_variant_key(variant_key) else {
        return Ok(());
    };
    // A cheap early check also avoids opening a retired body's producer.
    if legacy_refresh_index(backend, namespace, variant_key, primary, &legacy.original)
        .await?
        .is_none()
    {
        return Ok(());
    }
    let stream = backend
        .get_object_stream(
            namespace,
            &cache_body_storage_key(variant_key),
            legacy.body_len,
            None,
        )
        .await?
        .ok_or_else(|| anyhow::anyhow!("missing legacy cache body"))?;
    // Bound both the spool and the producer handoff by the configured
    // body-read timeout so a stalled backend stream cannot retain a
    // task/permit indefinitely. The commit lock is only taken after staging,
    // so a timeout here never holds publication coordination.
    let spool_timeout = legacy.body_read_timeout;
    let body = CachedBody::from_body_limited(
        validate_body_length(stream.body, Some(legacy.body_len)),
        legacy.max_body_bytes,
        spool_timeout,
    )
    .await;
    // Even an unsuccessful spool must release the source producer's permit
    // before any backend operation (including cleanup or publication).
    // Dropping the spooled body wakes backpressured producers; stalled
    // upstream reads are bounded by the backend's own operation timeout, and
    // this handoff timeout keeps a never-signalling producer from hanging the
    // migration task.
    tokio::time::timeout(spool_timeout, stream.producer_done)
        .await
        .map_err(|_| anyhow::anyhow!("legacy body producer timed out"))?
        .map_err(|_| anyhow::anyhow!("legacy body producer failed"))?;
    let body = body?;
    let generation = super::vary::representation_storage_key(variant_key);
    let payload = payload.to_vec();
    let staged = backend
        .put_response(
            namespace,
            &generation,
            body.to_body(),
            BodyStreamWriteOptions {
                max_body_bytes: legacy.max_body_bytes,
                body_read_timeout: legacy.body_read_timeout,
                ttl_secs: ttl,
            },
            Box::new(move |_| Ok(payload)),
        )
        .await;
    let mut publication = IndexPublication::Unpublished;
    let committed = async {
        staged?;
        if let Some(registration) = group_registration {
            registration
                .locks
                .add_member(
                    backend,
                    namespace,
                    registration.labels,
                    &generation,
                    ttl,
                    now_millis(),
                )
                .await?;
        }
        let committed_pair: (bool, Vec<String>) = {
            let commit = commit::lock(backend, namespace, primary).await?;
            commit.validate().await?;
            let (token, fence_key) = commit.fence();
            let result = async {
                if let Some(mut index) =
                    legacy_refresh_index(backend, namespace, variant_key, primary, &legacy.original)
                        .await?
                {
                    let member = search.and_then(|search| {
                        search.member.map(|mut member| {
                            member.set_variant(&generation);
                            index.search_path = Some(search.key);
                            member
                        })
                    });
                    let update = SearchUpdate::begin(
                        backend,
                        namespace,
                        &commit,
                        index.search_path.as_deref(),
                        member.as_ref(),
                    )
                    .await?;
                    backend
                        .retire_fenced(namespace, variant_key, token, fence_key)
                        .await?;
                    // No newer generation can appear between this check and
                    // publication: invalidation holds the same per-primary lock.
                    let obsolete = upsert_variant_with_cap(&mut index, &generation);
                    track_index_publication(
                        &mut publication,
                        backend
                            .put_fenced(
                                namespace,
                                &index_storage_key(primary),
                                &serde_json::to_vec(&index)?,
                                ttl.max(INDEX_TTL_SECS),
                                token,
                                fence_key,
                            )
                            .await,
                    )?;
                    if let Some(update) = update
                        && let Err(error) =
                            update.finish(primary, &index.variants, None, member).await
                    {
                        warn!(
                            ?error,
                            "No-Vary-Search legacy migration index publication failed"
                        );
                    }
                    Ok::<_, anyhow::Error>((true, obsolete))
                } else {
                    Ok((false, Vec::new()))
                }
            }
            .await;
            commit.validate().await?;
            commit.release().await?;
            result?
        };
        let (published, evicted) = committed_pair;
        if !published {
            return Ok(false);
        }
        // Delete I/O must not hold the primary commit lock. The index already
        // excludes these variants; invalidation coordinated through the same
        // lock before publication.
        for key in evicted {
            // The historical body may still have readers. Its metadata was
            // retired above; leave the body to its original retention lifetime.
            if key != variant_key {
                invalidate_revalidated(backend, namespace, &key).await;
            }
        }
        Ok::<_, anyhow::Error>(true)
    }
    .await;
    if !matches!(committed, Ok(true)) && publication.may_delete_staged() {
        // A losing or definitely unpublished staged generation is never left
        // until TTL. A published or uncertain one stays: deleting its objects
        // would break the index that may already reference it.
        invalidate_revalidated(backend, namespace, &generation).await;
    }
    committed.map(|_| ())
}

async fn legacy_refresh_index(
    backend: &dyn CacheBackend,
    namespace: &str,
    variant_key: &str,
    primary: &str,
    original: &[u8],
) -> Result<Option<VariantIndex>> {
    let values = backend
        .get_decoded_response_metadata_many(namespace, &[variant_key.to_owned()])
        .await?;
    let Some(current) = values.into_iter().next().flatten() else {
        return Ok(None);
    };
    if encode_cached_response_metadata(&current)? != original {
        return Ok(None);
    }
    let index = load_variant_index(backend, namespace, primary).await?;
    Ok(index
        .variants
        .iter()
        .all(|key| key == variant_key)
        .then_some(index))
}

async fn invalidate_refresh(
    backend: &dyn CacheBackend,
    namespace: &str,
    variant_key: &str,
    search_tracked: bool,
) {
    if search_tracked {
        match crate::invalidate::invalidate_variant(backend, namespace, variant_key).await {
            Ok(true) => return,
            Ok(false) => {}
            Err(error) => warn!(?error, "No-Vary-Search refresh retirement failed"),
        }
    }
    invalidate_revalidated(backend, namespace, variant_key).await;
}

async fn invalidate_revalidated(backend: &dyn CacheBackend, namespace: &str, variant_key: &str) {
    // Never invalidate the primary/index here: it may already point at a new
    // representation, including another Vary selector. Only this generation is
    // owned by the revalidation that just completed.
    let _ = backend.delete(namespace, variant_key).await;
    let _ = backend
        .delete(namespace, &cache_body_storage_key(variant_key))
        .await;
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

/// RFC 6585 §§3-6: 428, 429, 431 and 511 MUST NOT be stored by a cache,
/// independently of freshness or any cache directive.
fn status_forbids_storage(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::PRECONDITION_REQUIRED
            | StatusCode::TOO_MANY_REQUESTS
            | StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
            | StatusCode::NETWORK_AUTHENTICATION_REQUIRED
    )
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

fn response_storage_key(
    request_method: &Method,
    response_headers: &OwnedHeaders,
    key: &CacheRequestKey,
) -> Option<CacheRequestKey> {
    match *request_method {
        Method::GET | Method::HEAD | Method::QUERY => Some(key.clone()),
        Method::POST | Method::PATCH if content_location_matches_target(response_headers, key) => {
            Some(key.with_method_group("GET"))
        }
        _ => None,
    }
}

fn content_range_is_excluded(directives: &ResponseDirectives) -> bool {
    directives
        .excluded_fields()
        .any(|name| name.eq_ignore_ascii_case("content-range"))
}

fn has_explicit_freshness(
    response_headers: &OwnedHeaders,
    directives: &ResponseDirectives,
) -> bool {
    directives.s_maxage.is_some()
        || directives.max_age.is_some()
        || response_headers.contains_key(&ord(EXPIRES.as_str()))
}

fn cache_vary_values(
    request_headers: OwnedHeaderView<'_>,
    vary_headers: &[String],
    content_digest: Option<&str>,
) -> Option<Vec<(String, VarySelector)>> {
    let mut values = vary_values_from_request_headers(request_headers, vary_headers)?;
    if let Some(digest) = content_digest {
        values.push(("@query-content".to_string(), digest.to_string().into()));
    }
    Some(values)
}

fn refreshed_vary_values(
    request_headers: OwnedHeaderView<'_>,
    vary_headers: &[String],
    previous: &[(String, VarySelector)],
) -> Option<Vec<(String, VarySelector)>> {
    let mut values = vary_values_from_request_headers(request_headers, vary_headers)?;
    if let Some(query_content) = previous.iter().find(|(name, _)| name == "@query-content") {
        values.push(query_content.clone());
    }
    Some(values)
}

fn content_location_matches_target(response_headers: &OwnedHeaders, key: &CacheRequestKey) -> bool {
    let Some(raw) = response_headers
        .get(&ord(CONTENT_LOCATION.as_str()))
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
    )
}

#[cfg(test)]
mod tests;
