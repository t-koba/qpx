//! HTTP commit leases: acquisition, heartbeat, validation and release.

use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// Namespace-wide writer lease implemented with HTTP conditional requests:
/// `PUT ... If-None-Match: *` creates the lease only when absent, and
/// `DELETE ... If-Match: "<token>"` releases only the holder's own lease.
/// The create carries `X-Qpx-Writer-Lease-Ttl-Ms`; a compliant gateway expires
/// the lease after that bound. A gateway that does not implement the endpoint
/// falls back to process-local coordination only, with a warning.
pub(super) struct HttpCommitLease {
    pub(super) backend: HttpCacheBackend,
    pub(super) uri: Uri,
    pub(super) token: String,
    pub(super) ttl: Duration,
    pub(super) renewal_interval: Duration,
    pub(super) released: AtomicBool,
    pub(super) revoked: Arc<AtomicBool>,
    pub(super) stop: Arc<Notify>,
}

impl HttpCommitLease {
    pub(super) async fn acquire(
        backend: &HttpCacheBackend,
        namespace: &str,
    ) -> Result<Option<Self>> {
        let token = uuid::Uuid::new_v4().to_string();
        let uri =
            format!("{}/v1/cache/{}/_writer_lock", backend.endpoint, namespace).parse::<Uri>()?;
        // Own the cleanup token before sending the conditional create. If the
        // create is applied but its reply is lost, or this future is cancelled,
        // the value still knows which lease to release.
        let candidate = Self {
            backend: backend.clone(),
            uri,
            token,
            ttl: backend.writer_lease_ttl,
            renewal_interval: backend.writer_lease_renewal,
            released: AtomicBool::new(false),
            revoked: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(Notify::new()),
        };
        let deadline = Instant::now() + backend.timeout.max(Duration::from_millis(250));
        loop {
            let mut req = owner_request(
                Method::PUT,
                candidate.uri.clone(),
                Body::from(candidate.token.clone()),
            );
            req.headers_mut()
                .insert(ord("if-none-match"), http::HeaderValue::from_static("*"));
            req.headers_mut().insert(
                ord("x-qpx-writer-lease-ttl-ms"),
                http::HeaderValue::from_str(&backend.writer_lease_ttl.as_millis().to_string())?,
            );
            req.headers_mut()
                .set_content_length(candidate.token.len() as u64);
            backend.apply_common_headers(&mut req);
            let status = match backend.send_status(req).await {
                Ok(status) => status,
                Err(err) => {
                    // The create may have been applied before the reply was
                    // lost. Clean up this token before reporting the error.
                    let _ = candidate.release().await;
                    return Err(err);
                }
            };
            match status {
                StatusCode::CREATED => {
                    candidate.start_heartbeat();
                    return Ok(Some(candidate));
                }
                StatusCode::PRECONDITION_FAILED => {}
                StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED => {
                    if !backend.allow_local_only_remote_coordination {
                        let err = anyhow!(
                            "http cache gateway at {} has no writer lease endpoint (PUT returned {}); refusing to write without exclusive coordination. Set allow_local_only_remote_coordination=true only if this namespace is written by a single process",
                            backend.endpoint,
                            status
                        );
                        let _ = candidate.release().await;
                        return Err(err);
                    }
                    tracing::warn!(
                        uri = %candidate.uri,
                        "http cache gateway has no writer lease endpoint; allow_local_only_remote_coordination is enabled, so cross-instance exclusivity is not enforced"
                    );
                    return Ok(None);
                }
                status => {
                    let err = anyhow!(
                        "http cache backend does not implement the writer lease at {} (PUT returned {}); refusing to write without exclusive coordination",
                        candidate.uri,
                        status
                    );
                    let _ = candidate.release().await;
                    return Err(err);
                }
            }
            if Instant::now() >= deadline {
                let err = anyhow!(
                    "http cache namespace {} already has an active writer (lease {})",
                    namespace,
                    candidate.uri
                );
                let _ = candidate.release().await;
                return Err(err);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    pub(super) async fn release_request(&self) -> Result<()> {
        release_http_lease(&self.backend, &self.uri, &self.token).await
    }

    pub(super) fn start_heartbeat(&self) {
        let backend = self.backend.clone();
        let uri = self.uri.clone();
        let token = self.token.clone();
        crate::util::spawn_lease_heartbeat(
            self.ttl,
            self.renewal_interval,
            self.revoked.clone(),
            self.stop.clone(),
            move |ttl| {
                let backend = backend.clone();
                let uri = uri.clone();
                let token = token.clone();
                async move { renew_http_lease(&backend, &uri, &token, ttl).await }
            },
        );
    }

    pub(super) async fn validate_request(&self) -> Result<()> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(anyhow!(
                "http cache writer lease {} was not renewed and is no longer held",
                self.uri
            ));
        }
        let mut req = owner_request(Method::GET, self.uri.clone(), Body::empty());
        self.backend.apply_common_headers(&mut req);
        let (status, body) = self.backend.send_collect(req).await?;
        if status == StatusCode::OK && body.as_ref() == self.token.as_bytes() {
            return Ok(());
        }
        Err(anyhow!(
            "http cache writer lease {} is no longer held (GET returned {}, expected the holder token)",
            self.uri,
            status
        ))
    }
}

pub(super) async fn renew_http_lease(
    backend: &HttpCacheBackend,
    uri: &Uri,
    token: &str,
    ttl: Duration,
) -> Result<()> {
    let mut req = owner_request(Method::PUT, uri.clone(), Body::empty());
    req.headers_mut().insert(
        ord("if-match"),
        http::HeaderValue::from_str(&format!("\"{}\"", token))?,
    );
    req.headers_mut().insert(
        ord("x-qpx-writer-lease-ttl-ms"),
        http::HeaderValue::from_str(&ttl.as_millis().to_string())?,
    );
    backend.apply_common_headers(&mut req);
    match backend.send_status(req).await? {
        StatusCode::NO_CONTENT | StatusCode::OK => Ok(()),
        status => Err(anyhow!(
            "http cache writer lease {} was not renewed (PUT returned {})",
            uri,
            status
        )),
    }
}

pub(super) async fn release_http_lease(
    backend: &HttpCacheBackend,
    uri: &Uri,
    token: &str,
) -> Result<()> {
    let mut req = owner_request(Method::DELETE, uri.clone(), Body::empty());
    req.headers_mut().insert(
        ord("if-match"),
        http::HeaderValue::from_str(&format!("\"{}\"", token))?,
    );
    backend.apply_common_headers(&mut req);
    match backend.send_status(req).await? {
        StatusCode::NO_CONTENT | StatusCode::OK => Ok(()),
        status => Err(anyhow!(
            "http cache writer lease {} was not released (DELETE returned {})",
            uri,
            status
        )),
    }
}

#[async_trait]
impl CommitLease for HttpCommitLease {
    fn covers_namespace(&self) -> bool {
        true
    }

    fn fence_token(&self) -> Option<&str> {
        Some(&self.token)
    }

    async fn release(&self) -> Result<()> {
        self.stop.notify_one();
        self.release_request().await?;
        self.released.store(true, Ordering::Release);
        Ok(())
    }

    async fn validate(&self) -> Result<()> {
        self.validate_request().await
    }
}

impl Drop for HttpCommitLease {
    fn drop(&mut self) {
        if self.released.load(Ordering::Acquire) {
            return;
        }
        self.stop.notify_one();
        // Cancellation cannot block on the network. The conditional delete is
        // idempotent, so a detached best-effort release is safe.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let backend = self.backend.clone();
            let uri = self.uri.clone();
            let token = self.token.clone();
            handle.spawn(async move {
                let _ = release_http_lease(&backend, &uri, &token).await;
            });
        }
    }
}
