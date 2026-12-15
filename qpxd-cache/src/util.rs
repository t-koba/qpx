use super::types::{CacheBackend, MAX_VARIANTS_PER_PRIMARY, ResponseDirectives, VariantIndex};
use super::vary::primary_storage_key;
use anyhow::Result;
#[cfg(test)]
use http::header::{CONTENT_LENGTH, TRANSFER_ENCODING};
use qpx_core::config::CachePolicyConfig;
pub use qpx_http::now_millis;
use std::collections::HashSet;

pub fn sanitize_cached_headers_for_storage(
    headers: &http::HeaderMap,
    directives: &ResponseDirectives,
) -> Vec<(String, String)> {
    let mut stripped = HashSet::new();
    stripped.extend(directives.no_cache_fields.iter().cloned());
    stripped.extend(directives.private_fields.iter().cloned());

    headers
        .iter()
        .filter_map(|(name, value)| {
            if stripped.contains(name.as_str()) {
                return None;
            }
            value
                .to_str()
                .ok()
                .map(|v| (name.as_str().to_string(), v.to_string()))
        })
        .collect()
}

#[cfg(test)]
pub fn cacheable_content_length(headers: &http::HeaderMap) -> Option<u64> {
    if headers.contains_key(TRANSFER_ENCODING) {
        return None;
    }
    let mut parsed: Option<u64> = None;
    for value in headers.get_all(CONTENT_LENGTH).iter() {
        let raw = value.to_str().ok()?;
        for part in raw.split(',') {
            let current = part.trim().parse::<u64>().ok()?;
            if let Some(prev) = parsed {
                if prev != current {
                    return None;
                }
            } else {
                parsed = Some(current);
            }
        }
    }
    parsed
}

pub fn upsert_variant_with_cap(index: &mut VariantIndex, variant_key: &str) -> Vec<String> {
    if let Some(pos) = index.variants.iter().position(|v| v == variant_key) {
        index.variants.remove(pos);
    }
    index.variants.push(variant_key.to_string());
    let mut evicted = Vec::new();
    while index.variants.len() > MAX_VARIANTS_PER_PRIMARY {
        if index.variants.is_empty() {
            break;
        }
        evicted.push(index.variants.remove(0));
    }
    evicted
}

pub async fn load_variant_index(
    backend: &dyn CacheBackend,
    namespace: &str,
    primary: &str,
) -> Result<VariantIndex> {
    match backend
        .get_decoded_primary_record(namespace, primary_storage_key(primary).as_str())
        .await?
    {
        Some(record) => match record.as_ref() {
            super::types::PrimaryCacheRecord::Variants(index) => Ok(index.clone()),
            super::types::PrimaryCacheRecord::Response(_) => Ok(VariantIndex::default()),
        },
        None => Ok(VariantIndex::default()),
    }
}

pub fn cache_namespace<'a>(policy: &'a CachePolicyConfig, fallback: &'a str) -> &'a str {
    policy
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or(fallback)
}
