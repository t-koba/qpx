use super::*;
use crate::runtime::Runtime;
use crate::test_util::{decode_gzip, spawn_static_http_server, test_decision_service_config};
use http::StatusCode;
use qpx_core::config::{
    ActionConfig, ActionKind, AuthConfig, Config, HttpModuleConfig, HttpPolicyConfig,
    HttpResponseEffectsConfig, HttpResponseRuleConfig, IngressEdgeConfig, IngressEdgeMode,
    LocalResponseConfig, MatchConfig, PolicyContextConfig, RpcMatchConfig, RuleConfig,
    RuntimeConfig, StreamingRequirement, UnknownLengthExactSizePolicy,
};
use qpx_core::http_message::Request as OwnerRequest;
use qpx_http::body::to_bytes;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

mod authz;
mod core;
mod modules;
mod response_rules;

async fn dispatch_observation_request(
    runtime: Runtime,
    request: http::Request<Body>,
) -> qpx_core::http_message::Response<Body> {
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345);
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        handle_request_inner(
            OwnerRequest::from_http(request),
            runtime,
            "forward",
            peer,
            peer,
        ),
    )
    .await
    .expect("dispatch must not wait for a withheld body")
    .expect("response")
}

fn assert_incremental_refusal(response: &qpx_core::http_message::Response<Body>) {
    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
    let proxy_status =
        qpx_core::http_message::OrdinaryHeaderName::try_from("proxy-status").unwrap();
    assert!(
        response
            .headers()
            .get(&proxy_status)
            .unwrap()
            .to_str()
            .unwrap()
            .ends_with(";error=incremental_refused")
    );
}
