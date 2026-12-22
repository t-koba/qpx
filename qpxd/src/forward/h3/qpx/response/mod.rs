use crate::forward::h3::connect::finalize_h3_connect_owner_response;
use crate::forward::h3::connect_response_body::define_upstream_error_response_body;
use crate::http::codec::h2::join_duplicate_cookie_values;
use crate::http::protocol::l7::finalize_response_for_request;
#[cfg(test)]
use crate::http3::codec::h1_headers_to_http;
use crate::runtime::{ExecutionPlan, RuntimeState};
use anyhow::Result;
use bytes::Bytes;
use hyper::StatusCode;
use qpx_core::http_message::{
    Headers as OwnerHeaders, OrdinaryHeaderName, Response as OwnerResponse,
};
use qpx_core::rules::CompiledHeaderControl;
use qpx_http::body::Body;
use std::time::Duration;

pub(super) async fn send_qpx_static_response(
    req_stream: &mut qpx_h3::RequestStream,
    status: StatusCode,
    body: &[u8],
    request_method: &http::Method,
    proxy_name: &str,
    send_timeout: Duration,
) -> Result<()> {
    let response = qpx_static_response(status, body)?;
    let response = finalize_response_for_request(
        request_method,
        http::Version::HTTP_3,
        proxy_name,
        response,
        false,
    );
    send_qpx_response_stream(
        req_stream,
        response,
        request_method,
        body.len(),
        send_timeout,
    )
    .await
}

fn qpx_static_response(status: StatusCode, body: &[u8]) -> Result<OwnerResponse<Body>> {
    let content_length = u64::try_from(body.len())?;
    let mut response = OwnerResponse::new(Body::from(Bytes::copy_from_slice(body)));
    *response.status_mut() = status;
    response.headers_mut().set_content_length(content_length);
    Ok(response)
}

pub(super) async fn send_qpx_response_stream<R: crate::http::response_carrier::ResponseCarrier>(
    req_stream: &mut qpx_h3::RequestStream,
    response: R,
    request_method: &http::Method,
    max_body_bytes: usize,
    body_read_timeout: Duration,
) -> Result<()> {
    crate::http3::qpx_stream::send_qpx_response_stream(
        req_stream,
        response,
        request_method,
        max_body_bytes,
        body_read_timeout,
    )
    .await
}

pub(super) async fn send_qpx_response_stream_with_timeouts<
    R: crate::http::response_carrier::ResponseCarrier,
>(
    req_stream: &mut qpx_h3::RequestStream,
    response: R,
    request_method: &http::Method,
    max_body_bytes: usize,
    body_read_timeout: Duration,
    body_send_timeout: Duration,
) -> Result<()> {
    crate::http3::qpx_stream::send_qpx_response_stream_with_timeouts(
        req_stream,
        response,
        request_method,
        max_body_bytes,
        body_read_timeout,
        body_send_timeout,
    )
    .await
}

pub(super) async fn send_qpx_extended_connect_error_response(
    req_stream: &mut qpx_h3::RequestStream,
    response: OwnerResponse<Body>,
    state: &RuntimeState,
    selected_plan: &ExecutionPlan,
    body_read_timeout: Duration,
) -> Result<()> {
    let h3_read_timeout_ms = state.plan.limits.timeouts.h3_read_timeout_ms;
    send_qpx_response_stream_with_timeouts(
        req_stream,
        response,
        &http::Method::CONNECT,
        state.plan.limits.body.max_h3_response_body_bytes,
        body_read_timeout,
        crate::forward::h3::h3_response_send_timeout(
            h3_read_timeout_ms,
            Some(selected_plan.streaming.body_send_timeout_ms),
        ),
    )
    .await
}

pub(super) async fn send_qpx_policy_response<R: crate::http::response_carrier::ResponseCarrier>(
    req_stream: &mut qpx_h3::RequestStream,
    response: R,
    ctx: H3ConnectAuditContext<'_>,
) -> Result<()> {
    crate::forward::h3::connect::emit_h3_connect_audit(&ctx, response.status().as_u16());
    send_qpx_response_stream(
        req_stream,
        response,
        &http::Method::CONNECT,
        ctx.state.plan.limits.body.max_h3_response_body_bytes,
        crate::forward::h3::h3_response_send_timeout(
            ctx.state.plan.limits.timeouts.h3_read_timeout_ms,
            None,
        ),
    )
    .await
}

pub(super) use crate::forward::h3::connect::H3ConnectAuditContext;

pub(super) fn upstream_qpx_extended_connect_error_response(
    response: http::Response<()>,
    upstream: qpx_h3::RequestStream,
    proxy_name: &str,
    header_control: Option<&CompiledHeaderControl>,
    body_read_timeout: Duration,
) -> Result<OwnerResponse<Body>> {
    let response = owner_qpx_connect_error_response(response)?;
    let downstream =
        response.map_body(|_| body_from_upstream_qpx_stream(upstream, body_read_timeout));
    Ok(finalize_h3_connect_owner_response(
        proxy_name,
        downstream,
        header_control,
    ))
}

fn owner_qpx_connect_error_response(response: http::Response<()>) -> Result<OwnerResponse<()>> {
    let status = qpx_http::protocol::semantics::validate_http_status_class(
        response.status(),
        "QPX HTTP/3 extended CONNECT response",
    )?;
    let mut response = OwnerResponse::from_http(response);
    *response.status_mut() = status;
    *response.version_mut() = http::Version::HTTP_11;
    response.extensions_mut().clear();
    join_qpx_h3_cookie_fields(response.headers_mut())?;
    Ok(response)
}

fn join_qpx_h3_cookie_fields(headers: &mut OwnerHeaders) -> Result<()> {
    let cookie = OrdinaryHeaderName::try_from(http::header::COOKIE)?;
    let values: Vec<_> = headers.get_all(&cookie).collect();
    if values.len() <= 1 {
        return Ok(());
    }
    let merged = join_duplicate_cookie_values(values)?;
    headers.remove(&cookie);
    if let Some(value) = merged {
        headers.insert(cookie, value);
    }
    Ok(())
}

#[cfg(test)]
fn legacy_owner_qpx_connect_error_response(
    status: StatusCode,
    headers: &http::HeaderMap,
    body: Body,
) -> Result<OwnerResponse<Body>> {
    let mut response = OwnerResponse::new(body);
    *response.status_mut() = status;
    for (name, value) in headers {
        if name == http::header::CONTENT_LENGTH {
            response
                .headers_mut()
                .append_content_length_value(value.clone());
        } else {
            let name = OrdinaryHeaderName::try_from(name.clone())?;
            response.headers_mut().append(name, value.clone());
        }
    }
    Ok(response)
}

define_upstream_error_response_body!(
    body_from_upstream_qpx_stream,
    qpx_h3::RequestStream,
    |chunk| chunk,
);

#[cfg(test)]
mod tests;
