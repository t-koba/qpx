//! The CacheBackend implementation for the on-disk cache.

use super::*;

#[async_trait]
impl CacheBackend for DiskCacheBackend {
    async fn lock_commit(
        &self,
        namespace: &str,
        primary: &str,
    ) -> Result<Option<std::sync::Arc<dyn CommitLease>>> {
        #[cfg(unix)]
        if let Some(locks) = &self.commit_locks {
            return Ok(Some(std::sync::Arc::new(DiskCommitLease {
                _file: locks.lock(namespace, primary).await?,
            })));
        }
        let _ = (namespace, primary);
        Ok(None)
    }

    async fn lock_index(
        &self,
        namespace: &str,
        index: &str,
    ) -> Result<Option<std::sync::Arc<dyn CommitLease>>> {
        #[cfg(unix)]
        if let Some(locks) = &self.commit_locks {
            return Ok(Some(std::sync::Arc::new(DiskCommitLease {
                _file: locks.lock_index(namespace, index).await?,
            })));
        }
        let _ = (namespace, index);
        Ok(None)
    }

    async fn get(&self, namespace: &str, key: &str) -> Result<Option<Bytes>> {
        self.ensure_background_sweep();
        let path = match self.hot_get(namespace, key).await {
            HotCacheLookup::Hit { value, .. } => return Ok(Some(value)),
            HotCacheLookup::Miss(path) => path,
        };
        let Some(read) = self.open_valid(path).await? else {
            return Ok(None);
        };
        let mut file = TokioFile::from_std(read.file);
        file.seek(std::io::SeekFrom::Start(read.body_offset))
            .await?;
        let mut out = Vec::with_capacity(read.header.body_len.min(usize::MAX as u64) as usize);
        file.take(read.header.body_len)
            .read_to_end(&mut out)
            .await?;
        let value = Bytes::from(out);
        self.hot_insert(
            namespace,
            key,
            read.path,
            value.clone(),
            read.header.expires_at_ms,
            read.body_offset,
        )
        .await;
        Ok(Some(value))
    }

    async fn get_many(&self, namespace: &str, keys: &[String]) -> Result<Vec<Option<Bytes>>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        self.ensure_background_sweep();
        let now = now_ms();
        let mut out = vec![None; keys.len()];
        let mut misses = Vec::new();
        for (index, key) in keys.iter().enumerate() {
            match self.hot_recent_lookup(namespace, key, now) {
                Some(HotCacheLookup::Hit { value, .. }) => out[index] = Some(value),
                Some(HotCacheLookup::Miss(path)) => {
                    self.hot_remove(&path).await;
                    misses.push((index, key));
                }
                None => misses.push((index, key)),
            }
        }
        for (index, key) in misses {
            out[index] = self.get(namespace, key).await?;
        }
        Ok(out)
    }

    async fn get_decoded_variant_index(
        &self,
        namespace: &str,
        key: &str,
    ) -> Result<Option<std::sync::Arc<VariantIndex>>> {
        let source_generation = self.decoded_generation();
        let Some(raw) = self.get(namespace, key).await? else {
            return Ok(None);
        };
        self.decode_variant_index(namespace, key, raw, source_generation)
            .map(Some)
    }

    async fn get_decoded_response_metadata_many(
        &self,
        namespace: &str,
        keys: &[String],
    ) -> Result<Vec<Option<std::sync::Arc<CachedResponseEnvelope>>>> {
        let mut out = Vec::with_capacity(keys.len());
        let source_generation = self.decoded_generation();
        for key in keys {
            let raw = self.read_response_metadata(namespace, key).await?;
            let decoded = match raw {
                Some(raw) if raw.starts_with(crate::types::CACHE_METADATA_MAGIC) => {
                    Some(self.decode_response_metadata(namespace, key, raw, source_generation)?)
                }
                _ => None,
            };
            out.push(decoded);
        }
        Ok(out)
    }

    fn get_response_candidate(
        &self,
        namespace: &str,
        index_key: &str,
        now: u64,
    ) -> Result<Option<CachedResponseCandidate>> {
        if self.shared {
            return Ok(None);
        }
        let slot_index = hot_slot(namespace, index_key);
        let slot = &self.hot_responses[slot_index];
        let decoded_generation = self.decoded_generation();
        let generation = self.hot_recent_generation.load(Ordering::Acquire);
        if generation & 1 != 0 {
            return Ok(None);
        }
        let cached = slot.load();
        if let Some(entry) = cached.as_ref()
            && entry.namespace.as_ref() == namespace
            && entry.index_key.as_ref() == index_key
            && entry.source_generation == generation
            && entry.expires_at_ms > now
            && self.hot_recent_generation.load(Ordering::Acquire) == generation
        {
            return Ok(hot_response_candidate(entry.as_ref()));
        }
        drop(cached);
        if self.hot_recent_generation.load(Ordering::Acquire) != generation {
            return Ok(None);
        }
        if slot.load().is_some() {
            slot.store(None);
        }

        let recent = self.hot_recent.load();
        let Some(index_entry) = recent_hot_entry(&recent, namespace, index_key, now) else {
            return Ok(None);
        };
        let variants = self.decode_variant_index(
            namespace,
            index_key,
            index_entry.value.clone(),
            decoded_generation,
        )?;
        let [variant_key] = variants.variants.as_slice() else {
            return Ok(None);
        };
        let index_expires_at_ms = index_entry.expires_at_ms;
        let Some(metadata_entry) = recent_hot_entry(&recent, namespace, variant_key.as_str(), now)
        else {
            return Ok(None);
        };
        if !crate::vary::is_generation(variant_key)
            || !metadata_entry
                .value
                .starts_with(crate::types::CACHE_METADATA_MAGIC)
        {
            return Ok(None);
        }
        let envelope = self.decode_response_metadata(
            namespace,
            variant_key.as_str(),
            metadata_entry.value.clone(),
            decoded_generation,
        )?;
        let body_key = cache_body_storage_key(variant_key.as_str());
        let Some(body_entry) = recent_hot_entry(&recent, namespace, body_key.as_str(), now) else {
            return Ok(None);
        };
        if body_entry.value.len() as u64 != envelope.body_len {
            return Ok(None);
        }
        let entry = std::sync::Arc::new(HotResponseEntry {
            namespace: std::sync::Arc::from(namespace),
            index_key: std::sync::Arc::from(index_key),
            envelope,
            body: body_entry.value.clone(),
            body_offset: body_entry.body_offset,
            file: body_entry.file.clone(),
            expires_at_ms: index_expires_at_ms
                .min(metadata_entry.expires_at_ms)
                .min(body_entry.expires_at_ms),
            source_generation: generation,
        });
        let candidate = hot_response_candidate(entry.as_ref());
        if self.hot_recent_generation.load(Ordering::Acquire) != generation {
            return Ok(None);
        }
        if candidate.is_some() {
            slot.store(Some(entry));
        }
        Ok(candidate)
    }

    async fn get_object(&self, namespace: &str, key: &str) -> Result<Option<CachedBody>> {
        Ok(self.get(namespace, key).await?.map(CachedBody::from_bytes))
    }

    async fn get_object_stream(
        &self,
        namespace: &str,
        key: &str,
        expected_len: u64,
        range: Option<(u64, u64)>,
    ) -> Result<Option<CachedBodyStream>> {
        self.ensure_background_sweep();
        let path = match self.hot_get(namespace, key).await {
            HotCacheLookup::Hit {
                value,
                body_offset,
                file,
            } => {
                return Ok(hot_body_stream(
                    value,
                    expected_len,
                    range,
                    file,
                    body_offset,
                ));
            }
            HotCacheLookup::Miss(path) => path,
        };
        let Some(read) = self.open_valid(path).await? else {
            return Ok(None);
        };
        if read.header.body_len != expected_len {
            return Ok(None);
        }
        if read.header.body_len <= self.hot_max_object_bytes {
            // Pin the validated inode for zero-copy too; reopening the pathname
            // after reading could attach a replacement's bytes to this body.
            let source_file = if is_cache_body_storage_key(key)
                && read.header.body_len >= DISK_CACHE_ZERO_COPY_MIN_BYTES
            {
                read.file.try_clone().ok().map(std::sync::Arc::new)
            } else {
                None
            };
            let mut file = TokioFile::from_std(read.file);
            file.seek(std::io::SeekFrom::Start(read.body_offset))
                .await?;
            let mut out = Vec::with_capacity(read.header.body_len as usize);
            file.take(read.header.body_len)
                .read_to_end(&mut out)
                .await?;
            if out.len() as u64 != read.header.body_len {
                return Ok(None);
            }
            let value = Bytes::from(out);
            self.hot_insert(
                namespace,
                key,
                read.path.clone(),
                value.clone(),
                read.header.expires_at_ms,
                read.body_offset,
            )
            .await;
            return Ok(hot_body_stream(
                value,
                expected_len,
                range,
                source_file,
                read.body_offset,
            ));
        }
        let body_len = range
            .map(|(start, end)| end.saturating_sub(start).saturating_add(1))
            .unwrap_or(read.header.body_len);
        let start_offset = read
            .body_offset
            .saturating_add(range.map(|(start, _)| start).unwrap_or(0));
        let (mut sender, body) = Body::channel_with_capacity(16);
        let (done, producer_done) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let result = async {
                let mut file = TokioFile::from_std(read.file);
                file.seek(std::io::SeekFrom::Start(start_offset)).await?;
                let mut remaining = body_len;
                let mut buf = BytesMut::with_capacity(DISK_CACHE_CHUNK_BYTES);
                while remaining > 0 {
                    let want = remaining.min(DISK_CACHE_CHUNK_BYTES as u64) as usize;
                    buf.clear();
                    buf.reserve(want);
                    let read_len = (&mut file).take(want as u64).read_buf(&mut buf).await?;
                    if read_len == 0 {
                        return Err(anyhow!("disk cache object length mismatch"));
                    }
                    remaining = remaining.saturating_sub(read_len as u64);
                    if sender.send_data(buf.split().freeze()).await.is_err() {
                        return Ok::<_, anyhow::Error>(());
                    }
                }
                Ok(())
            }
            .await;
            if result.is_err() {
                sender.abort();
            }
            let _ = done.send(());
        });
        Ok(Some(CachedBodyStream::from_producer_for_backend(
            body_len,
            body,
            producer_done,
        )))
    }

    async fn put(&self, namespace: &str, key: &str, value: &[u8], ttl_secs: u64) -> Result<()> {
        if value.len() as u64 > self.max_bytes {
            return Err(anyhow!("disk cache object exceeds backend max_bytes"));
        }
        self.put_object(
            namespace,
            key,
            &CachedBody::Memory(Bytes::copy_from_slice(value)),
            ttl_secs,
        )
        .await?;
        self.release_decoded_records(namespace, key);
        Ok(())
    }

    async fn put_object(
        &self,
        namespace: &str,
        key: &str,
        body: &CachedBody,
        ttl_secs: u64,
    ) -> Result<()> {
        if body.len() > self.max_bytes {
            return Err(anyhow!("disk cache object exceeds backend max_bytes"));
        }
        self.ensure_background_sweep();
        let path = self.path_for(namespace, key);
        self.put_object_path(namespace, key, &path, body, None, ttl_secs)
            .await
    }

    async fn put_object_stream(
        &self,
        namespace: &str,
        key: &str,
        body: Body,
        max_body_bytes: usize,
        body_read_timeout: Duration,
        ttl_secs: u64,
    ) -> Result<u64> {
        if max_body_bytes as u64 > self.max_bytes {
            return Err(anyhow!(
                "disk cache max_body_bytes exceeds backend max_bytes"
            ));
        }
        self.ensure_background_sweep();
        let path = self.path_for(namespace, key);
        timeout(
            body_read_timeout,
            self.write_body_stream(
                namespace,
                key,
                &path,
                body,
                BodyStreamWriteOptions {
                    max_body_bytes,
                    body_read_timeout,
                    ttl_secs,
                },
                None,
            ),
        )
        .await?
    }

    async fn put_response(
        &self,
        namespace: &str,
        key: &str,
        body: Body,
        options: BodyStreamWriteOptions,
        encode_metadata: MetadataEncoder,
    ) -> Result<u64> {
        if options.max_body_bytes as u64 > self.max_bytes {
            return Err(anyhow!(
                "disk cache max_body_bytes exceeds backend max_bytes"
            ));
        }
        self.ensure_background_sweep();
        // The response is one file: the envelope metadata rides in a trailer
        // after the body, so a cache miss creates a single file and a cache
        // hit opens one file instead of two.
        let body_key = cache_body_storage_key(key);
        let path = self.path_for(namespace, body_key.as_str());
        let written = timeout(
            options.body_read_timeout,
            self.write_body_stream(
                namespace,
                body_key.as_str(),
                &path,
                body,
                options,
                Some((key.to_string(), encode_metadata)),
            ),
        )
        .await?;
        self.release_decoded_records(namespace, key);
        written
    }

    async fn retire_response_metadata(&self, namespace: &str, key: &str) -> Result<()> {
        let path = self.path_for(namespace, cache_body_storage_key(key).as_str());
        // Drop metadata and compound response candidates before changing the
        // trailer; body producers retain the unchanged body bytes and offset.
        self.hot_remove(&path).await;
        let _object = self.lock_object(&path).await?;
        let _update =
            HotRecentUpdateGuard::acquire(&self.hot_recent_update, &self.hot_recent_generation);
        let result = retire_metadata_trailer_sync(&path);
        drop(_update);
        if result.is_ok() {
            self.release_decoded_records(namespace, key);
        }
        result
    }

    async fn delete(&self, namespace: &str, key: &str) -> Result<()> {
        let path = self.path_for(namespace, key);
        self.delete_path(&path).await?;
        self.release_decoded_records(namespace, key);
        Ok(())
    }
}
