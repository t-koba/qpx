//! ACME certificate provisioning and HTTP-01 challenge support.

#![warn(missing_docs)]

mod provisioner;
mod store;

pub use provisioner::run_manager;
pub use store::AcmeCertStore;
#[cfg(feature = "http3")]
pub use store::AcmeQuicCertStore;
use store::{Http01TokenStore, TlsAlpn01CertStore};

use anyhow::{Context, anyhow};
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use qpx_core::config::{AcmeDnsHookConfig, Config};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tracing::{info, warn};

type Http01Body = BoxBody<Bytes, std::convert::Infallible>;
/// Result type used by ACME operations.
pub type AcmeResult<T> = std::result::Result<T, AcmeError>;
const ACME_HTTP01_MAX_CONCURRENCY: usize = 128;
const ACME_HTTP01_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const ACME_HTTP01_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Error returned by ACME operations.
#[derive(Debug, Error)]
pub enum AcmeError {
    /// ACME backend operation failed.
    #[error("ACME operation failed")]
    Backend(#[source] anyhow::Error),
}

impl From<anyhow::Error> for AcmeError {
    fn from(source: anyhow::Error) -> Self {
        Self::Backend(source)
    }
}

/// Provides the current operational config to ACME renewal tasks.
pub trait ConfigProvider: Send + Sync {
    /// Returns the current operational configuration.
    fn current_operational_config(&self) -> Arc<Config>;
}
/// Runtime state shared by ACME provisioning and HTTP-01 challenge serving.
pub struct AcmeRuntime {
    pub(crate) operational_config_provider: Arc<dyn ConfigProvider>,
    pub(crate) directory_url: String,
    pub(crate) challenge: String,
    pub(crate) renew_before_days: u64,
    pub(crate) contact_email: Option<String>,
    pub(crate) tos_agreed: bool,
    pub(crate) http01_listen: Option<SocketAddr>,
    pub(crate) dns_hook: Option<AcmeDnsHookConfig>,
    pub(crate) certs_dir: PathBuf,
    pub(crate) account_path: PathBuf,
    pub(crate) store: Arc<AcmeCertStore>,
    #[cfg(feature = "http3")]
    pub(crate) quic_store: Arc<AcmeQuicCertStore>,
    pub(crate) tokens: Arc<Http01TokenStore>,
    pub(crate) tls_alpn01: Arc<TlsAlpn01CertStore>,
    pub(crate) issuance_deferrals: Mutex<HashMap<String, SystemTime>>,
    pub(crate) failure_deferrals: Mutex<HashMap<String, (SystemTime, u32)>>,
}

static STATE: OnceLock<Arc<AcmeRuntime>> = OnceLock::new();

/// Returns the global TLS certificate store when ACME is initialized.
pub fn cert_store() -> Option<&'static AcmeCertStore> {
    STATE.get().map(|s| s.store.as_ref())
}

#[cfg(feature = "http3")]
/// Returns the global QUIC certificate store when ACME is initialized.
pub fn quic_cert_store() -> Option<&'static AcmeQuicCertStore> {
    STATE.get().map(|s| s.quic_store.as_ref())
}

/// Initializes ACME runtime state from configuration.
pub fn init(
    config: &Config,
    config_provider: Arc<dyn ConfigProvider>,
) -> AcmeResult<Option<Arc<AcmeRuntime>>> {
    let Some(acme) = config.acme.as_ref().filter(|a| a.enabled) else {
        return Ok(None);
    };

    let state_root = config
        .state_dir
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| anyhow!("state_dir missing (required for ACME)"))?;
    let http01_listen = acme
        .http01_listen
        .as_deref()
        .map(|listen| {
            listen
                .parse::<SocketAddr>()
                .map_err(|e| anyhow!("acme.http01_listen is invalid: {e}"))
        })
        .transpose()?;

    let state_dir = PathBuf::from(state_root).join("acme");
    let certs_dir = state_dir.join("certs");
    let account_path = state_dir.join("account.json");
    provisioner::ensure_dir(&state_dir, 0o700)
        .with_context(|| format!("failed to create ACME state dir {}", state_dir.display()))?;
    provisioner::ensure_dir(&certs_dir, 0o700)
        .with_context(|| format!("failed to create ACME certs dir {}", certs_dir.display()))?;

    let rt = Arc::new(AcmeRuntime {
        operational_config_provider: config_provider,
        directory_url: provisioner::acme_directory_url(acme),
        challenge: acme.challenge.clone(),
        renew_before_days: acme.renew_before_days,
        contact_email: acme.email.clone(),
        tos_agreed: acme.terms_of_service_agreed,
        http01_listen,
        dns_hook: acme.dns_hook.clone(),
        certs_dir,
        account_path,
        store: Arc::new(AcmeCertStore::new()),
        #[cfg(feature = "http3")]
        quic_store: Arc::new(AcmeQuicCertStore::new()),
        tokens: Arc::new(Http01TokenStore::new()),
        tls_alpn01: Arc::new(TlsAlpn01CertStore::new()),
        issuance_deferrals: Mutex::new(HashMap::new()),
        failure_deferrals: Mutex::new(HashMap::new()),
    });

    let _ = STATE.set(rt.clone());
    provisioner::preload_certs(rt.as_ref())?;
    Ok(Some(rt))
}

/// Returns a temporary TLS-ALPN-01 certificate for the given SNI, if present.
pub fn tls_alpn01_cert(sni: &str) -> Option<Arc<rustls::sign::CertifiedKey>> {
    STATE.get().and_then(|s| s.tls_alpn01.get(sni))
}
/// Runs the HTTP-01 challenge server using the configured listener address.
pub async fn run_http01_server(state: Arc<AcmeRuntime>) -> AcmeResult<()> {
    let addr = state
        .http01_listen
        .ok_or_else(|| anyhow!("acme.http01_listen missing"))?;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind acme.http01_listen={addr}"))?;
    run_http01_server_with_listener(listener, state).await
}

/// Runs the HTTP-01 challenge server using an inherited standard listener.
pub async fn run_http01_server_with_std_listener(
    listener: std::net::TcpListener,
    state: Arc<AcmeRuntime>,
) -> AcmeResult<()> {
    listener
        .set_nonblocking(true)
        .context("failed to set inherited acme http-01 listener nonblocking")?;
    let listener = TcpListener::from_std(listener)
        .context("failed to adopt inherited acme http-01 listener")?;
    run_http01_server_with_listener(listener, state).await
}

async fn run_http01_server_with_listener(
    listener: TcpListener,
    state: Arc<AcmeRuntime>,
) -> AcmeResult<()> {
    let addr = listener
        .local_addr()
        .ok()
        .or(state.http01_listen)
        .ok_or_else(|| anyhow!("acme.http01_listen missing"))?;
    let tokens = state.tokens.clone();
    let concurrency = Arc::new(Semaphore::new(ACME_HTTP01_MAX_CONCURRENCY));
    info!(listen = %addr, "acme http-01 challenge server started");
    loop {
        let (stream, peer) = listener
            .accept()
            .await
            .map_err(|e| anyhow!("acme http-01 accept failed: {e}"))?;
        let permit = match concurrency.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                warn!(peer = %peer, "acme http-01 connection cap exceeded");
                drop(stream);
                continue;
            }
        };
        let tokens = tokens.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = service_fn(move |req: Request<Incoming>| {
                let tokens = tokens.clone();
                async move { Ok::<_, std::convert::Infallible>(handle_http01(req, &tokens)) }
            });
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .keep_alive(false)
                .header_read_timeout(Some(ACME_HTTP01_HEADER_READ_TIMEOUT))
                // Align to edge policy (MAX_HEADER_BYTES / MAX_HTTP1_REQUEST_HEADERS):
                // challenge requests are tiny GETs; fail closed on oversize heads.
                .max_buf_size(128 * 1024)
                .max_header_size(128 * 1024)
                .max_headers(128);
            let conn = builder.serve_connection(TokioIo::new(stream), service);
            let result = tokio::time::timeout(ACME_HTTP01_REQUEST_TIMEOUT, conn).await;
            match result {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    warn!(peer = %peer, error = ?err, "acme http-01 connection failed");
                }
                Err(_) => {
                    warn!(peer = %peer, "acme http-01 connection timed out");
                }
            }
        });
    }
}

fn empty_body() -> Http01Body {
    Empty::<Bytes>::new().boxed()
}

fn empty_response(status: StatusCode) -> Response<Http01Body> {
    let mut response = Response::new(empty_body());
    *response.status_mut() = status;
    response
}

fn handle_http01<B>(req: Request<B>, tokens: &Http01TokenStore) -> Response<Http01Body> {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        let mut response = empty_response(StatusCode::METHOD_NOT_ALLOWED);
        response.headers_mut().insert(
            http::header::ALLOW,
            http::HeaderValue::from_static("GET, HEAD"),
        );
        return response;
    }
    let Some(token) = req
        .uri()
        .path()
        .strip_prefix("/.well-known/acme-challenge/")
    else {
        return empty_response(StatusCode::NOT_FOUND);
    };
    if token.is_empty() || token.contains('/') {
        return empty_response(StatusCode::BAD_REQUEST);
    }
    match tokens.get(token) {
        Some(key_auth) => {
            let body = if req.method() == Method::HEAD {
                empty_body()
            } else {
                Full::new(key_auth.into()).boxed()
            };
            let mut response = Response::new(body);
            *response.status_mut() = StatusCode::OK;
            response.headers_mut().insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("text/plain"),
            );
            response
        }
        None => empty_response(StatusCode::NOT_FOUND),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Http01TokenStore;

    #[test]
    fn http01_method_not_allowed_advertises_get_and_head() {
        let tokens = Http01TokenStore::new();
        tokens.insert("token".to_owned(), "key-auth".to_owned());
        let request = Request::builder()
            .method(Method::POST)
            .uri("/.well-known/acme-challenge/token")
            .body(())
            .expect("challenge request");

        let response = handle_http01(request, &tokens);
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            response
                .headers()
                .get(http::header::ALLOW)
                .and_then(|value| value.to_str().ok()),
            Some("GET, HEAD")
        );
    }
}
