use super::*;
use crate::freshness::{Validation, validation};
use tracing::warn;

/// Refreshes `state` from an origin 304 received at the current time and returns
/// the response to send to the client.
///
/// A validator conflict returns a 502; a replay-only validation replays the
/// stored response without extending freshness or adopting new validators.
/// Otherwise the 304 headers refresh the stored metadata, whose publication
/// waits for complete delivery of the replayed body (or happens immediately for
/// `HEAD` and unsatisfiable ranges, which stream no body). When the policy is
/// disabled, targets a different cache control mode, or has no matching
/// backend, the 304 is returned unchanged.
pub async fn revalidate_not_modified<B>(
    request: &OwnerRequest<B>,
    policy: &CachePolicyConfig,
    not_modified: Response<Body>,
    state: RevalidationState,
    response_delay_secs: u64,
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
        },
        backends,
        None,
    )
    .await
}

/// Both age calculation inputs refer to arrival of the upstream 304 head.
pub struct CacheRevalidationTiming {
    /// Wall-clock milliseconds when the upstream 304 head arrived.
    pub response_time_ms: u64,
    /// Whole seconds from request dispatch to that 304 head, used for age
    /// calculation.
    pub response_delay_secs: u64,
}

/// Refreshes `state` using the recorded upstream 304 head receipt, not the
/// writeback clock, and returns the replay response for the client.
///
/// See `revalidate_not_modified` for the 304 merge, replay-only, and metadata
/// publication contract. When `request_collapse_guard` is present, it remains
/// held until successful metadata publication or replay failure.
pub async fn revalidate_not_modified_at<B>(
    request: &OwnerRequest<B>,
    policy: &CachePolicyConfig,
    not_modified: Response<Body>,
    state: RevalidationState,
    timing: CacheRevalidationTiming,
    backends: &HashMap<String, Arc<dyn CacheBackend>>,
    request_collapse_guard: Option<RequestCollapseGuard>,
) -> Result<Response<Body>> {
    revalidate_not_modified_at_inner(
        request,
        policy,
        not_modified,
        state,
        timing,
        backends,
        request_collapse_guard,
    )
    .await
}

async fn revalidate_not_modified_at_inner<B>(
    request: &OwnerRequest<B>,
    policy: &CachePolicyConfig,
    mut not_modified: Response<Body>,
    state: RevalidationState,
    timing: CacheRevalidationTiming,
    backends: &HashMap<String, Arc<dyn CacheBackend>>,
    mut request_collapse_guard: Option<RequestCollapseGuard>,
) -> Result<Response<Body>> {
    if !policy.enabled
        || state.envelope.headers.targets_cdn_cache_control() != policy.target_cdn_cache_control
    {
        // A 304 must not freshen a response for a different target policy.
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
    } = timing;
    // Connection-nominated fields cannot identify the representation or
    // establish the origin Date.
    qpx_http::protocol::semantics::sanitize_hop_by_hop_headers(not_modified.headers_mut(), false);
    let can_refresh = match validation(&state, not_modified.headers()) {
        Validation::Refresh => true,
        Validation::ReplayOnly => {
            // No new byte identity for this body, even on the one-off replay.
            not_modified.headers_mut().remove(&ord("etag"));
            not_modified.headers_mut().remove(&ord("last-modified"));
            false
        }
        Validation::Conflict => {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::BAD_GATEWAY;
            return Ok(response);
        }
    };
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
    let is_partial_refresh = super::super::partial::is_partial_envelope(&state.envelope);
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
                            == super::super::vary::variant_identity(&state.variant_key)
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
                name != super::super::partial::PARTIAL_RANGE_SELECTOR
                    && name != super::super::partial::PARTIAL_IF_RANGE_SELECTOR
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
        let synthetic_ok =
            super::super::partial::request_matches_partial(&current_req, &state.envelope);
        let unchanged = match (&parsed_vary_headers, &refreshed_origin) {
            (Some(vary_headers), Some(refreshed)) => {
                vary_headers == &state.envelope.vary_headers
                    && refreshed == &origin_stored
                    && synthetic_ok
                    && {
                        let mut full = refreshed.clone();
                        for name in [
                            super::super::partial::PARTIAL_RANGE_SELECTOR,
                            super::super::partial::PARTIAL_IF_RANGE_SELECTOR,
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
                                    == super::super::vary::variant_identity(&state.variant_key)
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
                super::super::partial::PARTIAL_RANGE_SELECTOR,
                super::super::partial::PARTIAL_IF_RANGE_SELECTOR,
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
    let storable = can_refresh && policy_storable && selectors_unchanged && !content_range_excluded;
    let sanitized = if policy_storable && !content_range_excluded {
        date_is_origin &= !directives
            .excluded_fields()
            .any(|name| name == DATE.as_str());
        merged_headers.sanitized(&directives)
    } else {
        merged_headers
    };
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
            if update_revalidated_metadata(
                backend.as_ref(),
                &state.namespace,
                &state.variant_key,
                refresh,
            )
            .await
                && let Some(guard) = request_collapse_guard.as_ref()
            {
                guard.mark_published(state.variant_key.as_str());
            }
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
        let request_collapse_guard = request_collapse_guard.take();
        *response.body_mut() = body::after_delivery(
            body::validate_body_length(stream.body, Some(expected_len)),
            stream.producer_done,
            move |delivery| async move {
                match (delivery, refresh) {
                    (body::Delivery::Complete, Some(refresh)) => {
                        if update_revalidated_metadata(
                            backend.as_ref(),
                            &namespace,
                            &variant_key,
                            refresh,
                        )
                        .await
                            && let Some(guard) = request_collapse_guard.as_ref()
                        {
                            guard.mark_published(variant_key.as_str());
                        }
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
) -> bool {
    let Refresh {
        payload,
        ttl,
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
            match super::super::groups::lock_groups(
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
                    return false;
                }
            }
        }
    } else {
        None
    };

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
            return false;
        }
    };
    if let Some((_, _, index)) = coordinated.as_ref()
        && !index
            .variants
            .iter()
            .any(|candidate| candidate == variant_key)
    {
        return false;
    }

    if let Some(search) = search.as_ref() {
        let keys = [variant_key.to_owned()];
        match backend
            .get_decoded_response_metadata_many(namespace, &keys)
            .await
        {
            Ok(current) if matches!(current.as_slice(), [Some(envelope)] if envelope.stored_at_ms == search.original_stored_at) =>
                {}
            Ok(_) => return false,
            Err(error) => {
                warn!(?error, "No-Vary-Search revalidation metadata read failed");
                return false;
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
        return false;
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
        return false;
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
            return false;
        }
        if let Err(err) = commit.release().await {
            warn!(error = ?err, "cache commit release failed after revalidation");
        }
    }
    true
}

pub(super) async fn invalidate_refresh(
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

pub(super) async fn invalidate_revalidated(
    backend: &dyn CacheBackend,
    namespace: &str,
    variant_key: &str,
) {
    // Never invalidate the primary/index here: it may already point at a new
    // representation, including another Vary selector. Only this generation is
    // owned by the revalidation that just completed.
    let _ = backend.delete(namespace, variant_key).await;
    let _ = backend
        .delete(namespace, &cache_body_storage_key(variant_key))
        .await;
}
