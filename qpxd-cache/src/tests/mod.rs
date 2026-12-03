use super::directives::parse_request_directives;
use super::lookup_ops::classify_for_request;
use super::types::{
    CACHE_HEADER, CacheEntryDisposition, CachedBody, CachedBodyStream, CachedResponseEnvelope,
    MAX_VARIANTS_PER_PRIMARY, RequestDirectives, VariantIndex, VarySpec, cache_body_storage_key,
    decode_cached_response_metadata, encode_cached_response_metadata,
};
use super::util::{cacheable_content_length, load_variant_index, upsert_variant_with_cap};
use super::vary::{index_storage_key, matches_vary, parse_vary, variant_storage_key};
use super::*;
use crate::purge_cache_key;
use anyhow::Result;
use async_trait::async_trait;
use bytes::Bytes;
use http::header::CONTENT_RANGE;
use http::header::{CACHE_CONTROL, CONTENT_LOCATION, DATE, VARY};
use http::header::{CONTENT_LENGTH, ETAG, HOST, LAST_MODIFIED, SET_COOKIE, TRANSFER_ENCODING};
use hyper::{Method, Response, StatusCode};
use qpx_core::config::CachePolicyConfig;
use qpx_core::http_message::{OrdinaryHeaderName, Request as OwnerRequest};
use qpx_http::body::Body;
use std::collections::HashMap;
use std::io::Write;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};

// Disk-cache fixtures need physical ancestors: system temp paths may contain
// symlinks (for example /var on macOS), which the cache correctly rejects.
pub(crate) fn canonical_temp_dir() -> std::path::PathBuf {
    std::env::temp_dir()
        .canonicalize()
        .expect("canonicalize the system temp directory for disk-cache test fixtures")
}

pub(crate) struct MockBackend {
    map: Mutex<HashMap<String, Vec<u8>>>,
    gets: Mutex<Vec<String>>,
    get_failure: Mutex<Option<String>>,
    stream_open_delay: Duration,
    put_delay: Duration,
    fenced_put_pause: Mutex<Option<Arc<FencedPutPause>>>,
}

struct FencedPutPause {
    key_prefix: String,
    entered: Arc<Notify>,
    release: Arc<Semaphore>,
    claimed: AtomicBool,
}

struct DefaultPutObjectBackend;

impl MockBackend {
    pub(crate) fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
            gets: Mutex::new(Vec::new()),
            get_failure: Mutex::new(None),
            stream_open_delay: Duration::ZERO,
            put_delay: Duration::ZERO,
            fenced_put_pause: Mutex::new(None),
        }
    }

    fn pause_fenced_put(&self, key_prefix: &str) -> (Arc<Notify>, Arc<Semaphore>) {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Semaphore::new(0));
        *self.fenced_put_pause.lock().expect("pause") = Some(Arc::new(FencedPutPause {
            key_prefix: key_prefix.to_string(),
            entered: entered.clone(),
            release: release.clone(),
            claimed: AtomicBool::new(false),
        }));
        (entered, release)
    }

    fn fail_next_get(&self, key_prefix: &str) {
        *self.get_failure.lock().expect("get failure") = Some(key_prefix.to_string());
    }

    fn key(namespace: &str, key: &str) -> String {
        format!("{}::{}", namespace, key)
    }

    fn get_log(&self) -> Vec<String> {
        self.gets.lock().expect("lock").clone()
    }

    fn clear_get_log(&self) {
        self.gets.lock().expect("lock").clear();
    }
}

#[async_trait]
impl CacheBackend for MockBackend {
    async fn get(&self, namespace: &str, key: &str) -> Result<Option<bytes::Bytes>> {
        self.gets
            .lock()
            .expect("lock")
            .push(Self::key(namespace, key));
        let fail = {
            let mut failure = self.get_failure.lock().expect("get failure");
            failure
                .as_ref()
                .is_some_and(|prefix| key.starts_with(prefix))
                .then(|| failure.take())
                .flatten()
        };
        if fail.is_some() {
            return Err(anyhow::anyhow!("injected cache backend read failure"));
        }
        Ok(self
            .map
            .lock()
            .expect("lock")
            .get(Self::key(namespace, key).as_str())
            .cloned()
            .map(bytes::Bytes::from))
    }

    async fn get_many(
        &self,
        namespace: &str,
        keys: &[String],
    ) -> Result<Vec<Option<bytes::Bytes>>> {
        let mut values = Vec::with_capacity(keys.len());
        for key in keys {
            values.push(self.get(namespace, key).await?);
        }
        Ok(values)
    }

    async fn put(&self, namespace: &str, key: &str, value: &[u8], _ttl_secs: u64) -> Result<()> {
        if !self.put_delay.is_zero() {
            tokio::time::sleep(self.put_delay).await;
        }
        self.map
            .lock()
            .expect("lock")
            .insert(Self::key(namespace, key), value.to_vec());
        Ok(())
    }

    async fn put_object(
        &self,
        namespace: &str,
        key: &str,
        body: &CachedBody,
        _ttl_secs: u64,
    ) -> Result<()> {
        let mut out = Vec::new();
        let mut stream = body.to_body();
        while let Some(chunk) = stream.data().await {
            out.extend_from_slice(chunk?.as_ref());
        }
        self.map
            .lock()
            .expect("lock")
            .insert(Self::key(namespace, key), out);
        Ok(())
    }

    async fn put_object_stream(
        &self,
        namespace: &str,
        key: &str,
        mut body: Body,
        max_body_bytes: usize,
        body_read_timeout: Duration,
        _ttl_secs: u64,
    ) -> Result<u64> {
        let mut out = Vec::new();
        while let Some(chunk) = tokio::time::timeout(body_read_timeout, body.data()).await? {
            let chunk = chunk?;
            let next = out
                .len()
                .checked_add(chunk.len())
                .ok_or_else(|| anyhow::anyhow!("cache object length overflow"))?;
            if next > max_body_bytes {
                return Err(anyhow::anyhow!(
                    "cache object exceeds configured limit: {} bytes",
                    max_body_bytes
                ));
            }
            out.extend_from_slice(chunk.as_ref());
        }
        let len = out.len() as u64;
        self.map
            .lock()
            .expect("lock")
            .insert(Self::key(namespace, key), out);
        Ok(len)
    }

    async fn get_object_stream(
        &self,
        namespace: &str,
        key: &str,
        expected_len: u64,
        range: Option<(u64, u64)>,
    ) -> Result<Option<CachedBodyStream>> {
        if !self.stream_open_delay.is_zero() {
            tokio::time::sleep(self.stream_open_delay).await;
        }
        self.gets
            .lock()
            .expect("lock")
            .push(Self::key(namespace, key));
        let Some(bytes) = self
            .map
            .lock()
            .expect("lock")
            .get(Self::key(namespace, key).as_str())
            .cloned()
            .map(Bytes::from)
        else {
            return Ok(None);
        };
        if bytes.len() as u64 != expected_len {
            return Ok(None);
        }
        let (len, body) = match range {
            Some((start, end)) => {
                let start = start as usize;
                let end = end as usize + 1;
                let slice = bytes.slice(start..end.min(bytes.len()));
                (slice.len() as u64, Body::from(slice))
            }
            None => (bytes.len() as u64, Body::from(bytes)),
        };
        Ok(Some(CachedBodyStream::from_body_for_backend(len, body)))
    }

    async fn put_fenced(
        &self,
        namespace: &str,
        key: &str,
        value: &[u8],
        ttl_secs: u64,
        _token: Option<&str>,
        _fence_key: Option<&str>,
    ) -> Result<()> {
        let pause = self.fenced_put_pause.lock().expect("pause").clone();
        if let Some(pause) = pause
            && key.starts_with(&pause.key_prefix)
            && !pause.claimed.swap(true, Ordering::SeqCst)
        {
            pause.entered.notify_one();
            pause.release.acquire().await?.forget();
        }
        self.put(namespace, key, value, ttl_secs).await
    }

    async fn delete(&self, namespace: &str, key: &str) -> Result<()> {
        self.map
            .lock()
            .expect("lock")
            .remove(Self::key(namespace, key).as_str());
        Ok(())
    }
}

#[async_trait]
impl CacheBackend for DefaultPutObjectBackend {
    async fn get(&self, _namespace: &str, _key: &str) -> Result<Option<bytes::Bytes>> {
        Ok(None)
    }

    async fn get_many(
        &self,
        _namespace: &str,
        keys: &[String],
    ) -> Result<Vec<Option<bytes::Bytes>>> {
        Ok(vec![None; keys.len()])
    }

    async fn put(&self, _namespace: &str, _key: &str, _value: &[u8], _ttl_secs: u64) -> Result<()> {
        Ok(())
    }

    async fn delete(&self, _namespace: &str, _key: &str) -> Result<()> {
        Ok(())
    }
}

fn parse_response_directives(
    headers: &qpx_core::http_message::Headers,
) -> super::types::ResponseDirectives {
    super::directives::parse_response_directives(headers, false)
}

fn policy() -> CachePolicyConfig {
    CachePolicyConfig {
        enabled: true,
        backend: "b".to_string(),
        namespace: Some("ns".to_string()),
        default_ttl_secs: Some(30),
        max_object_bytes: 1024 * 1024,
        allow_set_cookie_store: false,
        allow_authorization_without_vary_store: false,
        target_cdn_cache_control: false,
        enable_cache_groups: false,
        enable_partial_responses: false,
    }
}

fn backend_map() -> HashMap<String, Arc<dyn CacheBackend>> {
    let mut map = HashMap::new();
    map.insert(
        "b".to_string(),
        Arc::new(MockBackend::new()) as Arc<dyn CacheBackend>,
    );
    map
}

fn ord(name: &str) -> OrdinaryHeaderName {
    OrdinaryHeaderName::try_from(name).expect("ordinary header name")
}

fn make_get_request(path: &str) -> OwnerRequest<()> {
    OwnerRequest::from_http(
        http::Request::builder()
            .method(Method::GET)
            .uri(format!("http://example.com{}", path))
            .header(HOST, "example.com")
            .body(())
            .expect("request"),
    )
}

fn key_for_test_revalidation() -> CacheRequestKey {
    CacheRequestKey::for_lookup(&make_get_request("/"), "http")
        .unwrap()
        .unwrap()
}

fn make_head_request(path: &str) -> OwnerRequest<()> {
    OwnerRequest::from_http(
        http::Request::builder()
            .method(Method::HEAD)
            .uri(format!("http://example.com{}", path))
            .header(HOST, "example.com")
            .body(())
            .expect("request"),
    )
}

fn make_response(status: StatusCode, cache_control: &str, body: &str) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(CACHE_CONTROL, cache_control)
        .header(CONTENT_LENGTH, body.len().to_string())
        .body(Body::from(body.to_string()))
        .expect("response")
}

async fn store_and_drain(
    request: &OwnerRequest<()>,
    key: &CacheRequestKey,
    policy: &CachePolicyConfig,
    response: Response<Body>,
    timing: CacheStoreTiming,
    backends: &HashMap<String, Arc<dyn CacheBackend>>,
) -> Result<Response<Body>> {
    store_and_drain_at(
        request,
        key,
        policy,
        response,
        timing,
        backends,
        super::util::now_millis(),
    )
    .await
}

async fn store_and_drain_at(
    request: &OwnerRequest<()>,
    key: &CacheRequestKey,
    policy: &CachePolicyConfig,
    response: Response<Body>,
    timing: CacheStoreTiming,
    backends: &HashMap<String, Arc<dyn CacheBackend>>,
    received_at_ms: u64,
) -> Result<Response<Body>> {
    let writeback_admission = test_writeback_admission();
    let response = super::store::maybe_store_at(
        request,
        key,
        policy,
        qpx_core::http_message::Response::from_http(response),
        received_at_ms,
        CacheStoreContext {
            timing,
            writeback_admission: &writeback_admission,
            backends,
        },
    )
    .await?;
    let (parts, body) = response.into_http_for_library().into_parts();
    let body = qpx_http::body::to_bytes(body).await?;
    // Cache writeback runs behind the response body tee; let that task commit metadata/index.
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    Ok(Response::from_parts(parts, Body::from(body)))
}

/// Fresh per-test background-revalidation registry (formerly a process-global).
fn test_revalidations() -> Arc<crate::InFlightRevalidations> {
    Arc::new(crate::InFlightRevalidations::with_default_shards())
}

/// Fresh per-test request-collapse registry (formerly a process-global).
fn test_request_collapse() -> Arc<crate::InFlightLookups> {
    Arc::new(crate::InFlightLookups::with_default_shards())
}

fn test_writeback_admission() -> crate::CacheWritebackAdmission {
    crate::CacheWritebackAdmission::with_default_capacity()
}

mod age_timing_tests;
mod backend_tests;
mod body_length_tests;
mod body_spool_tests;
mod directive_tests;
mod freshness_tests;
mod index_metadata_tests;
mod lookup_head_post_tests;
mod lookup_policy_tests;
mod lookup_range_tests;
mod no_vary_search_tests;
mod partial_tests;
mod revalidation_delivery_tests;
mod revalidation_generation_tests;
mod store_flow_tests;

pub(crate) fn owned_headers(headers: &http::HeaderMap) -> qpx_core::http_message::Headers {
    let mut response = http::Response::new(());
    *response.headers_mut() = headers.clone();
    qpx_core::http_message::Response::from_http(response)
        .headers()
        .clone()
}

pub(crate) fn wire_headers(headers: &qpx_core::http_message::Headers) -> http::HeaderMap {
    let mut response = qpx_core::http_message::Response::new(());
    *response.headers_mut() = headers.clone();
    response.into_http_for_library().into_parts().0.headers
}
