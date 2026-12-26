use anyhow::{Context, Result, anyhow};
use hyper::{Method, StatusCode};
use qpx_core::config::FtpConfig;
use qpx_core::http_message::{Request as OwnerRequest, Response as OwnerResponse};
use qpx_http::body::Body;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration as StdDuration;
use thiserror::Error;
use tokio::net::lookup_host;
use tokio::sync::Semaphore;
use tracing::warn;
use url::Url;

mod control;
mod get_put;
mod transfer;

#[cfg(test)]
mod tests;

use control::{FtpDeadline, ensure_safe_ftp_path, open_list_with_mode_fallback};
use get_put::{open_get_file_with_mode_fallback, put_file_with_mode_fallback};
use transfer::{FtpResponseTransform, spawn_ftp_response_body};

pub(crate) fn fuzz_parse_ftp_response_parser(bytes: &[u8]) {
    control::fuzz_parse_ftp_response_parser(bytes);
}

#[derive(Debug, Error)]
#[error("ftp request body exceeds configured limit: {0} bytes")]
pub(super) struct RequestBodyTooLarge(usize);

#[derive(Debug, Error)]
#[error("ftp response body exceeds configured limit: {0} bytes")]
pub(super) struct ResponseBodyTooLarge(usize);

#[derive(Debug, Error)]
#[error("ftp upstream operation timed out")]
pub(super) struct OperationTimedOut;

#[derive(Debug, Error)]
#[error("ftp too many concurrent operations")]
struct TooManyConcurrentOperations;

pub(super) const MAX_FTP_CONTROL_LINE: usize = 8 * 1024;
pub(super) const FTP_RESPONSE_STREAM_CHANNEL_CAPACITY: usize = 8;

/// FTP-only ingress value. Never include credentials in Debug or request metadata.
pub(crate) struct FtpCredentials {
    user: String,
    pass: String,
}

impl Default for FtpCredentials {
    fn default() -> Self {
        Self {
            user: "anonymous".into(),
            pass: "anonymous@".into(),
        }
    }
}

impl std::fmt::Debug for FtpCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FtpCredentials(<redacted>)")
    }
}

/// Only forward ingress calls this, before generic validation or observation.
/// Other schemes remain untouched so the generic userinfo rejection still applies.
pub(crate) fn extract_forward_credentials<B>(req: &mut OwnerRequest<B>) -> Result<FtpCredentials> {
    let mut credentials = FtpCredentials::default();
    if !req
        .uri()
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("ftp"))
        || req.method() == Method::CONNECT
    {
        return Ok(credentials);
    }
    if let Some(authority) = req.uri().authority()
        && let Some((userinfo, host)) = authority.as_str().rsplit_once('@')
    {
        if userinfo.contains('@') {
            return Err(anyhow!("invalid FTP credentials"));
        }
        let (user, pass) = userinfo.split_once(':').unwrap_or((userinfo, "anonymous@"));
        let decode = |value: &str| -> Result<String> {
            let bytes = value.as_bytes();
            let mut index = 0;
            while index < bytes.len() {
                if bytes[index] == b'%' {
                    if index + 2 >= bytes.len()
                        || !bytes[index + 1].is_ascii_hexdigit()
                        || !bytes[index + 2].is_ascii_hexdigit()
                    {
                        return Err(anyhow!("invalid FTP credentials"));
                    }
                    index += 3;
                } else {
                    index += 1;
                }
            }
            let value = percent_encoding::percent_decode_str(value)
                .decode_utf8()
                .map_err(|_| anyhow!("invalid FTP credentials"))?;
            if value.chars().any(char::is_control) {
                return Err(anyhow!("invalid FTP credentials"));
            }
            Ok(value.into_owned())
        };
        if !user.is_empty() {
            credentials.user = decode(user)?;
        }
        credentials.pass = decode(pass)?;
        let clean_authority = host
            .parse::<http::uri::Authority>()
            .map_err(|_| anyhow!("invalid FTP authority"))?;
        let mut parts = req.uri().clone().into_parts();
        parts.authority = Some(clean_authority);
        *req.uri_mut() = http::Uri::from_parts(parts).map_err(|_| anyhow!("invalid FTP URI"))?;
    }
    // Do not legitimize an invalid Host containing userinfo. Generic preflight
    // will reject it; it must never be used as an alternate credential source.
    Ok(credentials)
}

pub(crate) async fn handle_ftp(
    req: OwnerRequest<Body>,
    credentials: FtpCredentials,
    limits: FtpConfig,
    unsupported_method_message: Arc<str>,
    semaphore: Arc<Semaphore>,
) -> Result<OwnerResponse<Body>> {
    Ok(transfer_request(
        req,
        credentials,
        limits,
        unsupported_method_message,
        semaphore,
    )
    .await
    .unwrap_or_else(ftp_error))
}

async fn transfer_request(
    req: OwnerRequest<Body>,
    credentials: FtpCredentials,
    limits: FtpConfig,
    unsupported_method_message: Arc<str>,
    semaphore: Arc<Semaphore>,
) -> Result<OwnerResponse<Body>> {
    let method = req.method().clone();
    let url = Url::parse(&req.uri().to_string()).context("invalid ftp url")?;
    let (_, request_body) = req.into_head_and_body();
    let host = crate::upstream::url_peer_host(&url)?;
    let port = url.port().unwrap_or(21);
    let FtpCredentials { user, pass } = credentials;
    let path = url.path().trim_start_matches('/');
    let is_dir_listing = url.path().ends_with('/');
    let is_list = method.as_str().eq_ignore_ascii_case("LIST");
    if method != Method::GET && method != Method::PUT && !is_list {
        return Ok(ftp_response(
            StatusCode::METHOD_NOT_ALLOWED,
            Body::from(unsupported_method_message.to_string()),
        ));
    }
    let path_opt = (!path.is_empty()).then_some(path);
    ensure_safe_ftp_path(path_opt)?;

    let deadline = FtpDeadline::new(StdDuration::from_millis(limits.timeout_ms));
    let permit = deadline
        .run(semaphore.acquire_owned())
        .await
        .map_err(|_| TooManyConcurrentOperations)??;
    let addrs: Vec<SocketAddr> = deadline
        .run(lookup_host((host.as_str(), port)))
        .await??
        .collect();
    if addrs.is_empty() {
        return Err(anyhow!("unable to resolve ftp host"));
    }
    let max_download_bytes = limits.max_download_bytes;
    let max_request_body_bytes = limits.max_request_body_bytes;
    if is_list || (method == Method::GET && is_dir_listing) {
        let transfer =
            open_list_with_mode_fallback(&addrs, user.as_str(), pass.as_str(), path_opt, deadline)
                .await?;
        let body = spawn_ftp_response_body(
            transfer,
            FtpResponseTransform::Listing,
            max_download_bytes,
            permit,
        )?;
        return Ok(ftp_response(StatusCode::OK, body));
    }

    match method {
        Method::GET => {
            let transfer = open_get_file_with_mode_fallback(
                &addrs,
                user.as_str(),
                pass.as_str(),
                path,
                deadline,
            )
            .await?;
            let body = spawn_ftp_response_body(
                transfer,
                FtpResponseTransform::Raw,
                max_download_bytes,
                permit,
            )?;
            Ok(ftp_response(StatusCode::OK, body))
        }
        Method::PUT => {
            let _permit = permit;
            put_file_with_mode_fallback(
                &addrs,
                user.as_str(),
                pass.as_str(),
                path,
                request_body,
                max_request_body_bytes,
                deadline,
            )
            .await?;
            Ok(ftp_response(StatusCode::CREATED, Body::empty()))
        }
        _ => unreachable!("unsupported FTP methods are returned before connection setup"),
    }
}

fn ftp_error(err: anyhow::Error) -> OwnerResponse<Body> {
    warn!(error = ?err, "ftp upstream handling failed");
    let status = if err.downcast_ref::<RequestBodyTooLarge>().is_some() {
        StatusCode::PAYLOAD_TOO_LARGE
    } else if err.downcast_ref::<TooManyConcurrentOperations>().is_some() {
        StatusCode::SERVICE_UNAVAILABLE
    } else if err.downcast_ref::<OperationTimedOut>().is_some()
        || err.to_string().contains("timed out")
    {
        StatusCode::GATEWAY_TIMEOUT
    } else {
        StatusCode::BAD_GATEWAY
    };
    let body = if status == StatusCode::PAYLOAD_TOO_LARGE {
        "payload too large".to_string()
    } else if status == StatusCode::SERVICE_UNAVAILABLE {
        "ftp busy".to_string()
    } else if status == StatusCode::GATEWAY_TIMEOUT {
        "ftp upstream timeout".to_string()
    } else {
        "ftp upstream failure".to_string()
    };
    ftp_response(status, Body::from(body))
}

fn ftp_response(status: StatusCode, body: Body) -> OwnerResponse<Body> {
    let mut response = OwnerResponse::new(body);
    *response.status_mut() = status;
    response
}
