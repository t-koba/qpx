use crate::http::dispatch::audit::DispatchAuditContext;
use crate::http::dispatch::audit::annotate_dispatch_response;
use crate::http::dispatch::outcome::DispatchOutcome;
use crate::http::modules::{HttpModuleExecution, HttpModuleResponse};
use crate::http::protocol::l7::{
    finalize_response_for_request, finalize_response_with_headers_in_place,
    handle_max_forwards_in_place,
};
use anyhow::Result;
use hyper::{Method, StatusCode};
use qpx_core::config::LocalResponseConfig;
use qpx_core::http_message::{Request, Response as OwnerResponse};
use qpx_core::rules::CompiledHeaderControl;
use qpx_http::body::Body;
use std::time::Duration;

/// RFC 10036 Sec 4.1: an intermediary that cannot forward incrementally
/// refuses the request with 501 and an RFC 9209 error type instead of silently
/// buffering the whole body.
pub(crate) fn incremental_refused_response(
    method: &Method,
    version: http::Version,
    proxy_name: &str,
    audit: Option<&DispatchAuditContext>,
) -> Result<OwnerResponse<Body>> {
    let mut response = OwnerResponse::new(Body::from("incremental forwarding refused"));
    *response.status_mut() = StatusCode::NOT_IMPLEMENTED;
    let mut response = finalize_response_for_request(method, version, proxy_name, response, false);
    qpx_http::proxy_status::append_proxy_status_error(
        response.headers_mut(),
        proxy_name,
        "incremental_refused",
    )
    .map_err(|error| anyhow::anyhow!("failed to emit Proxy-Status error: {error}"))?;
    if let Some(audit) = audit {
        annotate_dispatch_response(&mut response, audit, DispatchOutcome::Error, &[]);
    }
    Ok(response)
}

pub(crate) fn request_body_too_large_response(
    method: &Method,
    version: http::Version,
    proxy_name: &str,
    audit: Option<&DispatchAuditContext>,
) -> Result<OwnerResponse<Body>> {
    let mut response = OwnerResponse::new(Body::from("request body too large"));
    *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
    let mut response = finalize_response_for_request(method, version, proxy_name, response, false);
    if let Some(audit) = audit {
        annotate_dispatch_response(&mut response, audit, DispatchOutcome::Error, &[]);
    }
    Ok(response)
}

pub(crate) async fn annotated_max_forwards_response(
    req: &mut Request<Body>,
    proxy_name: &str,
    trace_reflect_all_headers: bool,
    max_observed_request_body_bytes: usize,
    read_timeout: Duration,
    audit: &DispatchAuditContext,
) -> Option<OwnerResponse<Body>> {
    let mut response = handle_max_forwards_in_place(
        req,
        proxy_name,
        trace_reflect_all_headers,
        max_observed_request_body_bytes,
        read_timeout,
    )
    .await?;
    annotate_dispatch_response(&mut response, audit, DispatchOutcome::MaxForwards, &[]);
    Some(response)
}

pub(crate) async fn prepare_http_module_local_response(
    http_modules: &mut HttpModuleExecution,
    response: HttpModuleResponse,
    request_method: &Method,
    proxy_name: &str,
    headers: Option<&CompiledHeaderControl>,
    audit: &DispatchAuditContext,
) -> Result<OwnerResponse<Body>> {
    let mut response = http_modules
        .prepare_downstream_response(response.into_owner())
        .await?;
    finalize_response_with_headers_in_place(
        request_method,
        response.version(),
        proxy_name,
        &mut response,
        headers,
        false,
    );
    http_modules.on_logging(Some(response.status()), None).await;
    annotate_dispatch_response(
        &mut response,
        audit,
        DispatchOutcome::HttpModuleLocalResponse,
        &[],
    );
    Ok(response)
}

pub(crate) fn annotated_local_response(
    request_method: &Method,
    request_version: http::Version,
    proxy_name: &str,
    local: &LocalResponseConfig,
    headers: Option<&CompiledHeaderControl>,
    audit: &DispatchAuditContext,
    outcome: DispatchOutcome,
) -> Result<OwnerResponse<Body>> {
    let mut response = crate::http::local_response::build_local_response(local)?;
    finalize_response_with_headers_in_place(
        request_method,
        request_version,
        proxy_name,
        &mut response,
        headers,
        false,
    );
    annotate_dispatch_response(&mut response, audit, outcome, &[]);
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incremental_refusal_is_not_implemented_with_proxy_status_error() {
        let response =
            incremental_refused_response(&Method::QUERY, http::Version::HTTP_11, "edge.test", None)
                .expect("response");
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
        let name = qpx_core::http_message::OrdinaryHeaderName::try_from("proxy-status")
            .expect("ordinary field name");
        let value =
            qpx_core::http_message::OrdinaryHeaderMut::ordinary_values(response.headers(), &name)
                .next()
                .expect("proxy-status field");
        assert_eq!(
            value.to_str().expect("field text"),
            "edge.test;error=\"incremental_refused\""
        );
    }
}
