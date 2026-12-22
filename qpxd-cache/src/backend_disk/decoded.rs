//! Decoded metadata and variant-index records kept beside the hot cache.

use super::*;

pub(super) struct DecodedVariantIndexEntry {
    pub(super) namespace: std::sync::Arc<str>,
    pub(super) key: std::sync::Arc<str>,
    pub(super) raw: Bytes,
    pub(super) value: std::sync::Arc<VariantIndex>,
}

pub(super) struct DecodedMetadataEntry {
    pub(super) namespace: std::sync::Arc<str>,
    pub(super) key: std::sync::Arc<str>,
    pub(super) raw: Bytes,
    pub(super) value: std::sync::Arc<CachedResponseEnvelope>,
}

pub(super) fn decoded_slots<T>() -> Vec<ArcSwapOption<T>> {
    (0..DISK_CACHE_DECODED_SLOTS)
        .map(|_| ArcSwapOption::empty())
        .collect()
}

pub(super) fn same_bytes_allocation(left: &Bytes, right: &Bytes) -> bool {
    left.len() == right.len() && left.as_ptr() == right.as_ptr()
}

pub(super) fn same_arc_option<T>(
    left: Option<&std::sync::Arc<T>>,
    right: &Option<std::sync::Arc<T>>,
) -> bool {
    left.map(std::sync::Arc::as_ptr) == right.as_ref().map(std::sync::Arc::as_ptr)
}

pub(super) fn publish_decoded<T>(
    lifecycle: &std::sync::Mutex<()>,
    generation: &AtomicU64,
    slot: &ArcSwapOption<T>,
    observed: Option<std::sync::Arc<T>>,
    entry: std::sync::Arc<T>,
    source_generation: u64,
) {
    let _guard = lifecycle.lock().unwrap_or_else(|err| err.into_inner());
    if generation.load(Ordering::Acquire) != source_generation {
        return;
    }
    slot.rcu(|current| {
        if same_arc_option(observed.as_ref(), current) {
            Some(entry.clone())
        } else {
            current.clone()
        }
    });
}

pub(super) fn clear_decoded<T>(slot: &ArcSwapOption<T>, matches: impl Fn(&T) -> bool) {
    slot.rcu(|current| {
        if current.as_ref().is_some_and(|entry| matches(entry)) {
            None
        } else {
            current.clone()
        }
    });
}

impl DiskCacheBackend {
    pub(super) fn decoded_generation(&self) -> u64 {
        self.decoded_generation.load(Ordering::Acquire)
    }
    pub(super) fn decode_variant_index(
        &self,
        namespace: &str,
        key: &str,
        raw: Bytes,
        source_generation: u64,
    ) -> Result<std::sync::Arc<VariantIndex>> {
        if self.shared {
            return Ok(std::sync::Arc::new(serde_json::from_slice(&raw)?));
        }
        let slot = qpx_http::sharding::modulo(&(namespace, key), self.decoded_variants.len());
        let observed = self.decoded_variants[slot].load_full();
        if let Some(entry) = observed.as_ref()
            && entry.namespace.as_ref() == namespace
            && entry.key.as_ref() == key
            && same_bytes_allocation(&entry.raw, &raw)
        {
            return Ok(entry.value.clone());
        }
        let value: std::sync::Arc<VariantIndex> =
            std::sync::Arc::new(serde_json::from_slice(&raw)?);
        let entry = std::sync::Arc::new(DecodedVariantIndexEntry {
            namespace: std::sync::Arc::from(namespace),
            key: std::sync::Arc::from(key),
            raw,
            value: value.clone(),
        });
        self.publish_decoded_variant(slot, observed, entry, source_generation);
        Ok(value)
    }
    pub(super) fn publish_decoded_variant(
        &self,
        slot: usize,
        observed: Option<std::sync::Arc<DecodedVariantIndexEntry>>,
        entry: std::sync::Arc<DecodedVariantIndexEntry>,
        source_generation: u64,
    ) {
        publish_decoded(
            &self.decoded_lifecycle,
            &self.decoded_generation,
            &self.decoded_variants[slot],
            observed,
            entry,
            source_generation,
        );
    }
    pub(super) fn publish_decoded_metadata(
        &self,
        slot: usize,
        observed: Option<std::sync::Arc<DecodedMetadataEntry>>,
        entry: std::sync::Arc<DecodedMetadataEntry>,
        source_generation: u64,
    ) {
        publish_decoded(
            &self.decoded_lifecycle,
            &self.decoded_generation,
            &self.decoded_metadata[slot],
            observed,
            entry,
            source_generation,
        );
    }
    pub(super) fn release_decoded_records(&self, namespace: &str, key: &str) {
        if self.shared {
            return;
        }
        let _guard = self
            .decoded_lifecycle
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        self.decoded_generation.fetch_add(1, Ordering::AcqRel);
        let variant_slot =
            qpx_http::sharding::modulo(&(namespace, key), self.decoded_variants.len());
        clear_decoded(&self.decoded_variants[variant_slot], |entry| {
            entry.namespace.as_ref() == namespace && entry.key.as_ref() == key
        });
        let metadata_slot =
            qpx_http::sharding::modulo(&(namespace, key), self.decoded_metadata.len());
        clear_decoded(&self.decoded_metadata[metadata_slot], |entry| {
            entry.namespace.as_ref() == namespace && entry.key.as_ref() == key
        });
    }
    pub(super) fn decode_response_metadata(
        &self,
        namespace: &str,
        key: &str,
        raw: Bytes,
        source_generation: u64,
    ) -> Result<std::sync::Arc<CachedResponseEnvelope>> {
        if self.shared {
            return Ok(std::sync::Arc::new(decode_cached_response_metadata(raw)?));
        }
        let slot = qpx_http::sharding::modulo(&(namespace, key), self.decoded_metadata.len());
        let observed = self.decoded_metadata[slot].load_full();
        if let Some(entry) = observed.as_ref()
            && entry.namespace.as_ref() == namespace
            && entry.key.as_ref() == key
            && same_bytes_allocation(&entry.raw, &raw)
        {
            return Ok(entry.value.clone());
        }
        let value = std::sync::Arc::new(decode_cached_response_metadata(raw.clone())?);
        let entry = std::sync::Arc::new(DecodedMetadataEntry {
            namespace: std::sync::Arc::from(namespace),
            key: std::sync::Arc::from(key),
            raw,
            value: value.clone(),
        });
        self.publish_decoded_metadata(slot, observed, entry, source_generation);
        Ok(value)
    }
}
