use super::revalidation::invalidate_revalidated;
use super::*;

pub(super) const CACHE_WRITEBACK_MIRROR_CHANNEL_CAPACITY: usize = 128;

/// Whether a staged generation is still unreferenced by any variant index.
/// Once the index write may have taken effect, its objects must be left to
/// their TTL: deleting them would leave readers a dangling index entry.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IndexPublication {
    Unpublished,
    Published,
    Uncertain,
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

pub(super) struct CacheWriteback {
    pub(super) backend: Arc<dyn CacheBackend>,
    pub(super) namespace: String,
    pub(super) storage_primary: Arc<str>,
    pub(super) search: Option<(String, PendingMember)>,
    pub(super) variant_key: String,
    pub(super) status: u16,
    pub(super) headers: CachedHeaders,
    pub(super) date_is_origin: bool,
    pub(super) stored_at_ms: u64,
    pub(super) initial_age_secs: u64,
    pub(super) response_delay_secs: u64,
    pub(super) freshness_lifetime_secs: u64,
    pub(super) vary_headers: Vec<String>,
    pub(super) vary_values: Vec<(String, VarySelector)>,
    pub(super) ttl: u64,
    pub(super) group_labels: Option<HashSet<String>>,
    pub(super) cache_groups_enabled: bool,
    pub(super) origin_scheme: String,
    pub(super) origin_authority: String,
    pub(super) max_cacheable_body_bytes: usize,
    pub(super) body_read_timeout: Duration,
    pub(super) _request_collapse_guard: Option<RequestCollapseGuard>,
    pub(super) _writeback_permit: CacheWritebackPermit,
}

fn record_cache_writeback_body_stream(bytes: u64) {
    super::super::metrics::writeback_body_bytes(bytes);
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

impl IndexPublication {
    fn may_delete_staged(self) -> bool {
        matches!(self, Self::Unpublished)
    }
}

impl CacheWriteback {
    pub(super) async fn store(mut self, body: Body) -> Result<()> {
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
            _request_collapse_guard,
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
                    super::super::groups::lock_groups(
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
                    let superseded = if cache_groups_enabled {
                        index
                            .variants
                            .iter()
                            .filter(|key| {
                                key.as_str() != self.variant_key
                                    && super::super::vary::variant_identity(key)
                                        == super::super::vary::variant_identity(&self.variant_key)
                            })
                            .cloned()
                            .collect::<Vec<_>>()
                    } else {
                        Vec::new()
                    };
                    let obsolete = upsert_variant_with_cap(&mut index, &self.variant_key);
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
        if publication == IndexPublication::Published
            && let Some(guard) = _request_collapse_guard.as_ref()
        {
            guard.mark_published(self.variant_key.as_str());
        }
        if committed.is_err() && publication.may_delete_staged() {
            if let Some(labels) = group_labels.as_ref() {
                match super::super::groups::lock_groups(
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
