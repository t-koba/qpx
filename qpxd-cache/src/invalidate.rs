use super::entry::primary_from_variant_key;
use super::key::normalize_url_authority;
use super::no_vary_search::Update as SearchUpdate;
use super::types::{CacheBackend, CacheRequestKey, INDEX_TTL_SECS, cache_body_storage_key};
use super::util::{cache_namespace, load_variant_index};
use super::vary::index_storage_key;
use super::vary::variant_storage_key;
use anyhow::Result;
use http::header::{CONTENT_LOCATION, LOCATION};
use hyper::{Method, StatusCode};
use qpx_core::config::CachePolicyConfig;
use qpx_core::http_message::{Headers as OwnedHeaders, OrdinaryHeaderName};
use qpx_http::protocol::semantics::sanitize_hop_by_hop_headers;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use url::Url;

pub async fn maybe_invalidate(
    request_method: &Method,
    response_status: StatusCode,
    response_headers: &OwnedHeaders,
    target_key: Option<&CacheRequestKey>,
    policy: &CachePolicyConfig,
    backends: &HashMap<String, Arc<dyn CacheBackend>>,
) -> Result<()> {
    if !policy.enabled {
        return Ok(());
    }
    let Some(key) = target_key else {
        return Ok(());
    };
    let Some(backend) = backends.get(policy.backend.as_str()) else {
        return Ok(());
    };
    let target_invalidation =
        is_unsafe_method(request_method) && is_invalidation_status(response_status);
    let mut invalidation_headers = response_headers.clone();
    sanitize_hop_by_hop_headers(&mut invalidation_headers, false);
    let group_labels = if policy.enable_cache_groups && is_unsafe_method(request_method) {
        super::groups::parse_group_labels(
            &invalidation_headers,
            super::groups::CACHE_GROUP_INVALIDATION,
        )
        .filter(|labels| !labels.is_empty())
    } else {
        None
    };
    if !target_invalidation && group_labels.is_none() {
        return Ok(());
    }

    let namespace = cache_namespace(policy, "default");
    let namespace = namespace.as_str();
    if target_invalidation {
        // RFC 9110 §7.6.1: a Connection-nominated Location/Content-Location is
        // hop-by-hop and must not purge another primary.
        let mut keys = invalidation_keys_for_target(key);
        keys.extend(collect_invalidation_targets(key, &invalidation_headers));
        let mut seen = HashSet::new();
        for target in keys {
            let primary = target.primary_hash_arc();
            if !seen.insert(primary.clone()) {
                continue;
            }
            invalidate_primary(
                backend.as_ref(),
                namespace,
                target.scheme.as_ref(),
                target.authority.as_ref(),
                primary.as_ref(),
                policy.enable_cache_groups,
            )
            .await?;
        }
    }

    if let Some(labels) = group_labels {
        let locks = super::groups::lock_groups(
            backend.as_ref(),
            namespace,
            &key.scheme,
            &key.authority,
            &labels,
        )
        .await?;
        let candidates = locks
            .members(
                backend.as_ref(),
                namespace,
                &labels,
                super::util::now_millis(),
            )
            .await?;
        let variant_keys: Vec<_> = candidates.keys().cloned().collect();
        let metadata = backend
            .get_decoded_response_metadata_many(namespace, &variant_keys)
            .await?;
        if metadata.len() != variant_keys.len() {
            return Err(anyhow::anyhow!(
                "cache backend returned {} group response metadata values for {} keys",
                metadata.len(),
                variant_keys.len()
            ));
        }
        let mut actions = Vec::new();
        for (variant_key, envelope) in variant_keys.into_iter().zip(metadata) {
            let Some(indexed_groups) = candidates.get(&variant_key) else {
                continue;
            };
            let current_groups = envelope
                .and_then(|envelope| envelope.headers.cache_groups())
                .unwrap_or_default();
            let matches = current_groups
                .iter()
                .any(|group| indexed_groups.contains(group) && labels.contains(group));
            actions.push((variant_key, indexed_groups.clone(), current_groups, matches));
        }
        let mut retired_memberships = Vec::new();
        for (variant_key, indexed_groups, current_groups, matches) in actions {
            if matches {
                // The selected group lock is acquired before the primary lock,
                // matching writers. Drop it before locking any other groups.
                invalidate_variant(backend.as_ref(), namespace, &variant_key).await?;
                let all_groups = indexed_groups.union(&current_groups).cloned().collect();
                retired_memberships.push((variant_key, all_groups));
            } else {
                // A group index entry whose stored response no longer carries
                // that group is stale; the selected group lock prevents a
                // writer from re-registering it until this removal completes.
                locks
                    .remove_member(
                        backend.as_ref(),
                        namespace,
                        &indexed_groups,
                        &variant_key,
                        super::util::now_millis(),
                    )
                    .await?;
            }
        }
        drop(locks);
        super::groups::remove_memberships(
            backend.as_ref(),
            namespace,
            key.scheme.as_ref(),
            key.authority.as_ref(),
            retired_memberships,
        )
        .await?;
    }
    Ok(())
}

pub(crate) async fn invalidate_variant(
    backend: &dyn CacheBackend,
    namespace: &str,
    variant_key: &str,
) -> Result<bool> {
    let Some(primary) = primary_from_variant_key(variant_key) else {
        return Ok(false);
    };
    let (retired, body_key) = {
        let commit = crate::store::commit::lock(backend, namespace, primary).await?;
        commit.validate().await?;
        let (token, fence_key) = commit.fence();
        let mut index = load_variant_index(backend, namespace, primary).await?;
        if !index
            .variants
            .iter()
            .any(|candidate| candidate == variant_key)
        {
            return Ok(false);
        }
        let search = SearchUpdate::begin(
            backend,
            namespace,
            &commit,
            index.search_path.as_deref(),
            None,
        )
        .await?;
        backend
            .retire_fenced(namespace, variant_key, token, fence_key)
            .await?;
        index.variants.retain(|candidate| candidate != variant_key);
        if index.variants.is_empty() {
            backend
                .delete_fenced(
                    namespace,
                    index_storage_key(primary).as_str(),
                    token,
                    fence_key,
                )
                .await?;
        } else {
            let metadata = backend
                .get_decoded_response_metadata_many(namespace, &index.variants)
                .await?;
            if metadata.len() != index.variants.len() {
                return Err(anyhow::anyhow!(
                    "cache backend returned {} response metadata values for {} variants",
                    metadata.len(),
                    index.variants.len()
                ));
            }
            let now = super::util::now_millis();
            let mut max_ttl = INDEX_TTL_SECS;
            let mut live_variants = Vec::with_capacity(index.variants.len());
            for (candidate, envelope) in index.variants.into_iter().zip(metadata) {
                let Some(envelope) = envelope else { continue };
                let expires_at = super::store::object_expiry_ms(&envelope);
                if expires_at <= now {
                    continue;
                }
                max_ttl = max_ttl.max(expires_at.saturating_sub(now).saturating_add(999) / 1_000);
                live_variants.push(candidate);
            }
            index.variants = live_variants;
            if index.variants.is_empty() {
                backend
                    .delete_fenced(
                        namespace,
                        index_storage_key(primary).as_str(),
                        token,
                        fence_key,
                    )
                    .await?;
            } else {
                backend
                    .put_fenced(
                        namespace,
                        index_storage_key(primary).as_str(),
                        &serde_json::to_vec(&index)?,
                        max_ttl,
                        token,
                        fence_key,
                    )
                    .await?;
            }
        }
        if let Some(search) = search {
            search.finish(primary, &index.variants, None, None).await?;
        }
        commit.validate().await?;
        (true, super::types::cache_body_storage_key(variant_key))
    };
    if retired {
        let _ = backend.delete(namespace, variant_key).await;
        let _ = backend.delete(namespace, body_key.as_str()).await;
    }
    Ok(retired)
}

pub async fn purge_cache_key(
    key: &CacheRequestKey,
    policy: &CachePolicyConfig,
    backends: &HashMap<String, Arc<dyn CacheBackend>>,
) -> Result<bool> {
    if !policy.enabled {
        return Ok(false);
    }
    let Some(backend) = backends.get(policy.backend.as_str()) else {
        return Ok(false);
    };
    let namespace = cache_namespace(policy, "default");
    let namespace = namespace.as_str();
    let mut seen = HashSet::new();
    for target in invalidation_keys_for_target(key) {
        let primary = target.primary_hash_arc();
        if !seen.insert(primary.clone()) {
            continue;
        }
        invalidate_primary(
            backend.as_ref(),
            namespace,
            key.scheme.as_ref(),
            key.authority.as_ref(),
            primary.as_ref(),
            policy.enable_cache_groups,
        )
        .await?;
    }
    Ok(true)
}

pub async fn invalidate_primary(
    backend: &dyn CacheBackend,
    namespace: &str,
    origin_scheme: &str,
    origin_authority: &str,
    primary: &str,
    cache_groups_enabled: bool,
) -> Result<()> {
    let default_variant = variant_storage_key(primary, &[]);
    let mut locked_labels = HashSet::new();
    loop {
        // Stores and revalidation acquire all relevant group locks before the
        // primary lock. Doing the same here lets us remove memberships without
        // a lock inversion and prevents a late refresh from reviving them.
        let group_locks = if cache_groups_enabled {
            Some(
                super::groups::lock_groups(
                    backend,
                    namespace,
                    origin_scheme,
                    origin_authority,
                    &locked_labels,
                )
                .await?,
            )
        } else {
            None
        };
        let commit = crate::store::commit::lock(backend, namespace, primary).await?;
        commit.validate().await?;
        let index = load_variant_index(backend, namespace, primary).await?;
        let variants = index.variants;
        let mut metadata_keys = variants.clone();
        metadata_keys.push(default_variant.clone());
        metadata_keys.sort_unstable();
        metadata_keys.dedup();
        let memberships = if cache_groups_enabled {
            let metadata = backend
                .get_decoded_response_metadata_many(namespace, &metadata_keys)
                .await?;
            if metadata.len() != metadata_keys.len() {
                return Err(anyhow::anyhow!(
                    "cache backend returned {} response metadata values for {} keys",
                    metadata.len(),
                    metadata_keys.len()
                ));
            }
            let memberships: Vec<_> = metadata_keys
                .into_iter()
                .zip(metadata)
                .filter_map(|(variant_key, envelope)| {
                    let labels = envelope?.headers.cache_groups().unwrap_or_default();
                    (!labels.is_empty()).then_some((variant_key, labels))
                })
                .collect();
            let discovered: HashSet<_> = memberships
                .iter()
                .flat_map(|(_, labels)| labels.iter().cloned())
                .collect();
            if !discovered.is_subset(&locked_labels) {
                commit.release().await?;
                drop(group_locks);
                locked_labels.extend(discovered);
                continue;
            }
            Some(memberships)
        } else {
            None
        };

        let search = SearchUpdate::begin(
            backend,
            namespace,
            &commit,
            index.search_path.as_deref(),
            None,
        )
        .await?;
        let (token, fence_key) = commit.fence();
        // Do not claim invalidation if the canonical fallback could not be
        // retired; an in-flight 304 must not race a falsely successful purge.
        backend
            .retire_fenced(namespace, default_variant.as_str(), token, fence_key)
            .await?;
        let deleted = backend
            .delete_fenced(
                namespace,
                index_storage_key(primary).as_str(),
                token,
                fence_key,
            )
            .await;
        if commit.has_backend_lease() || search.is_some() {
            deleted?;
        }
        if let Some(search) = search {
            search.finish(primary, &[], None, None).await?;
        }
        if let (Some(memberships), Some(locks)) = (memberships, group_locks.as_ref()) {
            for (variant_key, labels) in memberships {
                locks
                    .remove_member(
                        backend,
                        namespace,
                        &labels,
                        &variant_key,
                        super::util::now_millis(),
                    )
                    .await?;
            }
        }
        commit.validate().await?;
        commit.release().await?;
        drop(group_locks);
        // Retire bytes after the primary index and group indexes no longer
        // reference the exact generations; the canonical fallback is handled
        // separately because it is not necessarily part of the variant index.
        for variant in &variants {
            let _ = backend.delete(namespace, variant.as_str()).await;
            let _ = backend
                .delete(namespace, cache_body_storage_key(variant.as_str()).as_str())
                .await;
        }
        let _ = backend.delete(namespace, default_variant.as_str()).await;
        let _ = backend
            .delete(
                namespace,
                cache_body_storage_key(default_variant.as_str()).as_str(),
            )
            .await;
        break;
    }
    Ok(())
}

fn is_unsafe_method(method: &Method) -> bool {
    !qpx_http::protocol::method::method_semantics(method).safe
}

fn is_invalidation_status(status: StatusCode) -> bool {
    status.is_success() || status.is_redirection()
}

fn collect_invalidation_targets(
    request_target: &CacheRequestKey,
    response_headers: &OwnedHeaders,
) -> Vec<CacheRequestKey> {
    let Some(request_url) = request_target.absolute_url() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for header in [LOCATION, CONTENT_LOCATION] {
        for value in response_headers.get_all(&ord(header.as_str())) {
            let Ok(value) = value.to_str() else {
                continue;
            };
            let Ok(url) = request_url.join(value.trim()) else {
                continue;
            };
            if !same_authority(&request_url, &url) {
                continue;
            }
            let authority = normalize_url_authority(&url).unwrap_or_default();
            if authority.is_empty() {
                continue;
            }
            let path_and_query = match url.query() {
                Some(query) => format!("{}?{}", url.path(), query),
                None => url.path().to_string(),
            };
            for method in invalidated_method_groups(request_target.method.as_ref()) {
                out.push(CacheRequestKey::from_parts(
                    std::sync::Arc::from(*method),
                    std::sync::Arc::from(url.scheme().to_ascii_lowercase()),
                    std::sync::Arc::from(authority.as_str()),
                    std::sync::Arc::from(path_and_query.as_str()),
                ));
            }
        }
    }
    out
}

fn invalidation_keys_for_target(target: &CacheRequestKey) -> Vec<CacheRequestKey> {
    invalidated_method_groups(target.method.as_ref())
        .iter()
        .map(|method| target.with_method_group(*method))
        .collect()
}

fn invalidated_method_groups(request_method: &str) -> &'static [&'static str] {
    // RFC 9111 §4.4: invalidate all stored responses for the target URI.
    // QUERY is safe, so it never triggers invalidation itself, but its primary
    // holds cached responses that unsafe requests must purge.
    match request_method {
        "GET" | "HEAD" => &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "QUERY"],
        "POST" => &["GET", "HEAD", "POST", "QUERY"],
        "PUT" => &["GET", "HEAD", "PUT", "QUERY"],
        "PATCH" => &["GET", "HEAD", "PATCH", "QUERY"],
        "DELETE" => &["GET", "HEAD", "DELETE", "QUERY"],
        _ => &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "QUERY"],
    }
}

fn same_authority(a: &Url, b: &Url) -> bool {
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && a.host_str()
            .zip(b.host_str())
            .map(|(ah, bh)| ah.eq_ignore_ascii_case(bh))
            .unwrap_or(false)
        && a.port_or_known_default() == b.port_or_known_default()
}

fn ord(name: &str) -> OrdinaryHeaderName {
    OrdinaryHeaderName::try_from(name).expect("ordinary header name")
}
