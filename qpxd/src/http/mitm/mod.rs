use crate::http::protocol::base_fields::{BaseRequestContext, extract_base_request_fields};
use crate::http::protocol::preflight::{PreflightOptions, PreflightOutcome, preflight_validate};
use crate::runtime::Runtime;
use anyhow::Result;
use hyper::Request;
use hyper::client::conn::http1::SendRequest;
use qpx_core::http_message::Request as OwnerRequest;
use qpx_core::http_message::Response;
use qpx_core::tls::UpstreamCertificateInfo;
use qpx_http::body::Body;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::Mutex;

mod dispatch;
mod upstream;

use self::dispatch::dispatch_mitm_request;

pub struct MitmRouteContext<'a> {
    pub listener_name: &'a str,
    pub src_addr: SocketAddr,
    /// Immediate TCP peer; only this address is trusted for identity headers.
    pub direct_remote: SocketAddr,
    pub dst_port: u16,
    pub host: &'a str,
    pub sni: &'a str,
    pub upstream_cert: Option<Arc<UpstreamCertificateInfo>>,
}

pub(crate) async fn proxy_mitm_request(
    req: Request<Body>,
    runtime: Runtime,
    sender: Arc<Mutex<SendRequest<Body>>>,
    route: MitmRouteContext<'_>,
) -> Result<Response<Body>> {
    // The MITM HTTP server has decoded the client request; retain its head
    // (including upgrade extensions) until the upstream client handoff.
    let req = OwnerRequest::from_http(req);
    let state = runtime.state();
    let proxy_name = state.plan.identity.proxy_name.as_ref();
    let validated_request = match preflight_validate(
        &req,
        proxy_name,
        PreflightOptions::allow_connect(
            state.plan.limits.general.trace_enabled,
            state.messages.trace_disabled.as_str(),
        ),
        None,
    ) {
        PreflightOutcome::Continue(validated) => validated,
        PreflightOutcome::Reject(response) => return Ok(*response),
    };
    let base = extract_base_request_fields(
        &req,
        BaseRequestContext {
            peer_ip: Some(route.src_addr.ip()),
            dst_port: Some(route.dst_port),
            host: Some(route.host),
            sni: Some(route.sni),
            shared_sni: None,
            scheme: Some(http::uri::Scheme::HTTPS),
            validated_request: Some(validated_request),
        },
    );
    crate::http::protocol::l7::with_trailer_idle_timeout(
        state.plan.limits.timeouts.idle_timeout(),
        dispatch_mitm_request(req, base, runtime, sender, route),
    )
    .await
}
