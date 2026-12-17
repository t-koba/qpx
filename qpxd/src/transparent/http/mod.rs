use super::destination::{ConnectTarget, resolve_http_target, resolve_upstream};
use crate::http::codec::h1::serve_http1_with_interim_and_capacity;
use crate::http::codec::interim::{
    H2_PREFACE, serve_h2_with_interim_and_capacity_and_tuning, sniff_h2_preface,
};
use crate::http::protocol::l7::finalize_response_for_request;
use crate::runtime::Runtime;
use anyhow::{Context, Result};
use hyper::{Request, StatusCode};
use qpx_core::http_message::Response as OwnerResponse;
use qpx_http::body::Body;
use qpx_observability::access_log::{AccessLogContext, AccessLogService};
use qpx_observability::handler_fn;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use tracing::error;

mod dispatch;

use self::dispatch::dispatch_transparent_request;

pub(super) async fn handle_http_connection<I>(
    stream: I,
    remote_addr: SocketAddr,
    direct_remote: SocketAddr,
    original_target: Option<ConnectTarget>,
    listener_name: &str,
    runtime: Runtime,
    connection_started: std::time::Instant,
) -> Result<()>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let listener_name = listener_name.to_string();
    let state = runtime.state();
    let header_read_timeout = state.plan.limits.timeouts.http_header_read_timeout();
    let idle_timeout = state.plan.limits.timeouts.idle_timeout();
    let body_channel_capacity = state.plan.limits.body.body_channel_capacity;
    let age_limit = state
        .plan
        .limits
        .timeouts
        .max_connection_age_limit(connection_started);
    let access_cfg = state.resources.access_log.clone();
    let access_name = Arc::<str>::from(listener_name.as_str());

    let request_runtime = runtime.clone();
    let service = handler_fn(move |req: Request<Body>| {
        let runtime = request_runtime.clone();
        let listener_name = listener_name.clone();
        let original_target = original_target.clone();

        async move {
            let error_state = runtime.state();
            let request_method = req.method().clone();
            let request_version = req.version();

            match crate::http::protocol::l7::with_trailer_idle_timeout(
                error_state.plan.limits.timeouts.idle_timeout(),
                dispatch_transparent_request(
                    qpx_core::http_message::Request::from_http(req),
                    runtime,
                    remote_addr,
                    direct_remote,
                    original_target,
                    listener_name.as_str(),
                ),
            )
            .await
            {
                Ok(response) => Ok::<_, Infallible>(response),
                Err(err) => {
                    error!(error = ?err, "transparent request handling failed");
                    let mut response =
                        OwnerResponse::new(Body::from(error_state.messages.proxy_error.clone()));
                    *response.status_mut() = StatusCode::BAD_GATEWAY;
                    Ok(finalize_response_for_request(
                        &request_method,
                        request_version,
                        error_state.plan.identity.proxy_name.as_ref(),
                        response,
                        false,
                    ))
                }
            }
        }
    });
    let service = AccessLogService::new(
        service,
        remote_addr,
        AccessLogContext {
            kind: crate::http::dispatch::ProxyKind::Transparent.as_str(),
            name: access_name,
        },
        &access_cfg,
    );

    let mut stream = stream;
    let preface = sniff_h2_preface(&mut stream, header_read_timeout).await?;
    let stream = crate::http::protocol::io_prefix::PrefixedIo::new(stream, preface.clone());
    if preface.as_ref() == H2_PREFACE {
        let h2_limits = state.plan.limits.h2;
        let h2_tuning = crate::http::codec::h2::H2ServerTuning::from(h2_limits);
        serve_h2_with_interim_and_capacity_and_tuning(
            stream,
            service,
            false,
            header_read_timeout,
            h2_tuning,
            age_limit,
        )
        .await
        .context("transparent HTTP/2 serve_connection failed")?;
    } else {
        serve_http1_with_interim_and_capacity(
            stream,
            service,
            crate::http::codec::h1_common::Http1ReadLimits::new(
                header_read_timeout,
                state.plan.limits.http1_max_header_bytes,
            ),
            idle_timeout,
            body_channel_capacity,
            age_limit,
        )
        .await
        .context("transparent HTTP/1 serve_connection failed")?;
    }

    Ok(())
}
