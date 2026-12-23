//! Disk cache backend behaviour tests.

use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};

#[cfg(test)]
mod decoded;

#[cfg(test)]
mod durability;

#[cfg(test)]
mod lru;

#[cfg(test)]
mod private_directory;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(name: &str) -> PathBuf {
    let base = if Path::new("/private/tmp").is_dir() {
        PathBuf::from("/private/tmp")
    } else {
        std::env::temp_dir()
    };
    let path = base.join(format!(
        "qpx-disk-cache-{name}-{}-{}",
        std::process::id(),
        TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&path).expect("create temp dir");
    path
}

fn cfg(path: PathBuf, max_bytes: u64) -> CacheBackendConfig {
    CacheBackendConfig {
        writer_mode: Default::default(),
        commit_lock_stripes: 64,
        name: "disk".to_string(),
        kind: "disk".to_string(),
        endpoint: String::new(),
        path: Some(path.display().to_string()),
        max_bytes: Some(max_bytes),
        sweep_interval_secs: 1,
        timeout_ms: 500,
        writer_lease_ttl_ms: 5_000,
        allow_local_only_remote_coordination: false,
        max_object_bytes: 1024 * 1024,
        auth_header_env: None,
    }
}

// The streamed-file body path spills through qpx-core secure temp files,
// which only implement owner-only semantics on Unix today.

#[tokio::test]
async fn disk_backend_reuses_decoded_cache_records_and_invalidates_on_write() {
    let dir = temp_dir("decoded-records");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    let first_index = variant_index(&["v1"]);
    backend
        .put(
            "ns",
            "index",
            &serde_json::to_vec(&first_index).expect("encode index"),
            60,
        )
        .await
        .expect("put index");

    let first = backend
        .get_decoded_variant_index("ns", "index")
        .await
        .expect("decode first index")
        .expect("first index");
    let repeated = backend
        .get_decoded_variant_index("ns", "index")
        .await
        .expect("decode repeated index")
        .expect("repeated index");
    assert!(std::sync::Arc::ptr_eq(&first, &repeated));

    let second_index = variant_index(&["v2"]);
    backend
        .put(
            "ns",
            "index",
            &serde_json::to_vec(&second_index).expect("encode replacement index"),
            60,
        )
        .await
        .expect("replace index");
    let replaced = backend
        .get_decoded_variant_index("ns", "index")
        .await
        .expect("decode replacement index")
        .expect("replacement index");
    assert!(!std::sync::Arc::ptr_eq(&first, &replaced));
    assert_eq!(replaced.variants, vec!["v2"]);

    let envelope = text_envelope(7);
    backend
        .put(
            "ns",
            "metadata",
            &super::super::types::encode_cached_response_metadata(&envelope)
                .expect("encode metadata"),
            60,
        )
        .await
        .expect("put metadata");
    let keys = vec!["metadata".to_string()];
    let first = backend
        .get_decoded_response_metadata_many("ns", &keys)
        .await
        .expect("decode first metadata")
        .pop()
        .flatten()
        .expect("first metadata");
    let repeated = backend
        .get_decoded_response_metadata_many("ns", &keys)
        .await
        .expect("decode repeated metadata")
        .pop()
        .flatten()
        .expect("repeated metadata");
    assert!(std::sync::Arc::ptr_eq(&first, &repeated));
    let _ = fs::remove_dir_all(dir);
}

fn test_envelope(body_len: u64) -> CachedResponseEnvelope {
    CachedResponseEnvelope {
        status: 200,
        headers: crate::types::CachedHeaders::from_pairs(Vec::new()),
        body: CachedBody::default(),
        body_len,
        stored_at_ms: 1,
        initial_age_secs: 0,
        response_delay_secs: 0,
        freshness_lifetime_secs: 60,
        vary_headers: Vec::new(),
        vary_values: Vec::new(),
        response_directives: Default::default(),
        date_is_origin: false,
        response_header_values: Default::default(),
    }
}

fn text_envelope(body_len: u64) -> CachedResponseEnvelope {
    CachedResponseEnvelope {
        headers: crate::types::CachedHeaders::from_pairs(vec![(
            "content-type".to_string(),
            "text/plain".to_string(),
        )]),
        ..test_envelope(body_len)
    }
}

fn variant_index(variants: &[&str]) -> VariantIndex {
    VariantIndex {
        search_path: None,
        variants: variants.iter().map(|value| value.to_string()).collect(),
    }
}

fn variant_raw() -> Bytes {
    Bytes::from(serde_json::to_vec(&variant_index(&["v1"])).expect("encode index"))
}

fn metadata_raw(body_len: u64) -> Bytes {
    super::super::types::encode_cached_response_metadata(&test_envelope(body_len))
        .expect("encode metadata")
        .into()
}
