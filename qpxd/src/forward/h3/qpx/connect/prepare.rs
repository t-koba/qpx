use super::super::super::connect::parse::{
    default_connect_port_for_scheme, parse_connect_authority_with_default,
    parse_connect_udp_target, validate_connect_tcp_capsule_protocol, validate_connect_udp_scheme,
};
use super::super::super::connect::tcp::{
    is_connect_tcp_protocol_token, parse_connect_tcp_target, validate_connect_tcp_scheme,
};
use super::super::connect_upstream::validate_qpx_connect_head;
use super::super::response::{send_qpx_response_stream, send_qpx_static_response};
use super::ForwardQpxHandler;
use crate::destination::DestinationInputs;
use crate::http::protocol::incremental::incremental_enabled;
use crate::policy_context::{
    IdentityRequestContext, authentication_response_for_error, resolve_identity_for_request,
    sanitize_headers_for_policy,
};
use crate::rate_limit::RateLimitContext;
use anyhow::{Result, anyhow};
use hyper::StatusCode;
use qpx_core::config::{ActionConfig, ConnectIpConfig, ConnectTcpConfig, ConnectUdpConfig};
use qpx_core::rules::CompiledHeaderControl;
use qpx_http::protocol::semantics::request_capsule_protocol_enabled;
use qpx_observability::access_log::RequestLogContext;
use std::sync::Arc;
use tokio::time::Duration;
use tracing::warn;

mod policy;

use self::policy::{apply_connect_rate_limits, evaluate_connect_policy};

#[derive(Debug)]
pub(super) struct PreparedQpxConnect {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) action: ActionConfig,
    pub(super) response_headers: Option<Arc<CompiledHeaderControl>>,
    pub(super) log_context: RequestLogContext,
    pub(super) matched_rule: Option<String>,
    pub(super) decision_service_policy_id: Option<String>,
    pub(super) audit_path: Option<String>,
    pub(super) timeout_override: Option<Duration>,
    pub(super) rate_limit_profile: Option<String>,
    pub(super) rate_limit_context: RateLimitContext,
    pub(super) original_incremental: bool,
    pub(super) sanitized_headers: qpx_core::http_message::Headers,
}

pub(super) struct PrepareQpxConnectInput<'a> {
    pub(super) req_head: &'a qpx_core::http_message::Request<()>,
    pub(super) req_stream: &'a mut qpx_h3::RequestStream,
    pub(super) handler: &'a ForwardQpxHandler,
    pub(super) conn: &'a qpx_h3::ConnectionInfo,
    pub(super) protocol: Option<&'a qpx_h3::Protocol>,
    pub(super) connect_udp_cfg: Option<&'a ConnectUdpConfig>,
    pub(super) connect_tcp_cfg: Option<&'a ConnectTcpConfig>,
    pub(super) connect_ip_cfg: Option<&'a ConnectIpConfig>,
}

pub(super) struct ValidatedQpxConnect {
    pub(super) req_authority: String,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) auth_uri: String,
    pub(super) headers: qpx_core::http_message::Headers,
}

struct ValidatedQpxConnectTarget {
    host: String,
    port: u16,
    authority_host_for_validation: String,
    authority_port_for_validation: u16,
    auth_uri: String,
}

pub(super) struct ConnectPolicyContext {
    #[cfg(feature = "auth-basic")]
    pub(super) is_connect_tcp: bool,
    pub(super) req_authority: String,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) auth_uri: String,
    pub(super) sanitized_headers: qpx_core::http_message::Headers,
    pub(super) identity: crate::policy_context::ResolvedIdentity,
    pub(super) effective_policy: crate::policy_context::EffectivePolicyContext,
    pub(super) destination: crate::destination::DestinationMetadata,
    pub(super) audit_path: Option<String>,
}

pub(super) struct EvaluatedConnectPolicy {
    pub(super) context: ConnectPolicyContext,
    pub(super) action: ActionConfig,
    pub(super) matched_rule: Option<String>,
}

pub(super) async fn prepare_qpx_connect_request(
    mut input: PrepareQpxConnectInput<'_>,
) -> Result<Option<Box<PreparedQpxConnect>>> {
    let original_incremental = incremental_enabled(input.req_head.headers());
    let Some(validated) = validate_connect_request(&mut input).await? else {
        return Ok(None);
    };
    let context = match build_connect_policy_context(&input, validated).await {
        Ok(context) => context,
        Err(error) => {
            if let Some(response) = authentication_response_for_error(
                input.req_head.method(),
                http::Version::HTTP_3,
                input
                    .handler
                    .runtime
                    .state()
                    .plan
                    .identity
                    .proxy_name
                    .as_ref(),
                &error,
            ) {
                let state = input.handler.runtime.state();
                send_qpx_response_stream(
                    input.req_stream,
                    response?,
                    input.req_head.method(),
                    state.plan.limits.body.max_h3_response_body_bytes,
                    crate::forward::h3::h3_response_send_timeout(
                        state.plan.limits.timeouts.h3_read_timeout_ms,
                        None,
                    ),
                )
                .await?;
                return Ok(None);
            }
            return Err(error);
        }
    };
    let Some(evaluated) = evaluate_connect_policy(&mut input, context).await? else {
        return Ok(None);
    };
    let Some(prepared) =
        apply_connect_rate_limits(&mut input, evaluated, original_incremental).await?
    else {
        return Ok(None);
    };
    Ok(Some(Box::new(prepared)))
}

async fn validate_connect_request(
    input: &mut PrepareQpxConnectInput<'_>,
) -> Result<Option<ValidatedQpxConnect>> {
    let req_head = input.req_head;
    let req_stream = &mut *input.req_stream;
    let handler = input.handler;
    let protocol = input.protocol;
    let connect_udp_cfg = input.connect_udp_cfg;
    let connect_tcp_cfg = input.connect_tcp_cfg;
    let connect_ip_cfg = input.connect_ip_cfg;
    let state = handler.runtime.state();
    let proxy_name = state.plan.identity.proxy_name.as_ref();
    let response_send_timeout = crate::forward::h3::h3_response_send_timeout(
        state.plan.limits.timeouts.h3_read_timeout_ms,
        None,
    );
    let is_connect_udp = protocol == Some(&qpx_h3::Protocol::ConnectUdp);
    let is_connect_tcp = matches!(protocol, Some(qpx_h3::Protocol::Other(name)) if is_connect_tcp_protocol_token(name));
    let is_connect_ip = protocol == Some(&qpx_h3::Protocol::ConnectIp);
    let is_extended_connect = protocol.is_some();

    if is_connect_tcp && !connect_tcp_cfg.is_some_and(|cfg| cfg.enabled) {
        return reject_qpx_connect(
            req_stream,
            StatusCode::NOT_IMPLEMENTED,
            b"CONNECT-TCP is disabled",
            proxy_name,
            response_send_timeout,
        )
        .await;
    }
    if is_connect_udp && !connect_udp_cfg.is_some_and(|cfg| cfg.enabled) {
        return reject_qpx_connect(
            req_stream,
            StatusCode::NOT_IMPLEMENTED,
            state.messages.connect_udp_disabled.as_bytes(),
            proxy_name,
            response_send_timeout,
        )
        .await;
    }
    if is_connect_ip && !connect_ip_cfg.is_some_and(|cfg| cfg.enabled) {
        return reject_qpx_connect(
            req_stream,
            StatusCode::NOT_IMPLEMENTED,
            b"CONNECT-IP is disabled",
            proxy_name,
            response_send_timeout,
        )
        .await;
    }
    if is_connect_ip && !request_capsule_protocol_enabled(req_head.headers()) {
        return reject_bad_qpx_connect(
            req_stream,
            b"CONNECT-IP requires Capsule-Protocol: ?1",
            proxy_name,
            response_send_timeout,
        )
        .await;
    }
    if is_connect_tcp && validate_connect_tcp_capsule_protocol(req_head.headers()).is_err() {
        return reject_bad_qpx_connect(
            req_stream,
            b"invalid Capsule-Protocol for CONNECT-TCP",
            proxy_name,
            response_send_timeout,
        )
        .await;
    }

    let req_authority = match req_head.uri().authority().map(|a| a.as_str().to_string()) {
        Some(authority) => authority,
        None => {
            let message = if is_connect_udp {
                b"missing CONNECT-UDP authority".as_slice()
            } else if is_connect_tcp {
                b"missing CONNECT-TCP authority".as_slice()
            } else {
                b"missing CONNECT authority".as_slice()
            };
            return reject_bad_qpx_connect(req_stream, message, proxy_name, response_send_timeout)
                .await;
        }
    };

    let Some(target) = resolve_qpx_connect_target(ResolveQpxConnectTargetInput {
        req_head,
        req_stream,
        connect_udp_cfg,
        connect_tcp_cfg,
        connect_ip_cfg,
        req_authority: req_authority.as_str(),
        is_connect_udp,
        is_connect_tcp,
        is_connect_ip,
        is_extended_connect,
        proxy_name,
        response_send_timeout,
    })
    .await?
    else {
        return Ok(None);
    };

    let headers = req_head.headers().clone();

    if let Err(err) = validate_qpx_connect_head(
        req_head,
        &headers,
        target.authority_host_for_validation.as_str(),
        target.authority_port_for_validation,
        protocol,
    ) {
        let message = if is_connect_udp {
            b"bad CONNECT-UDP request".as_slice()
        } else if is_connect_tcp {
            b"bad CONNECT-TCP request".as_slice()
        } else {
            b"bad CONNECT request".as_slice()
        };
        warn!(error = ?err, "invalid forward HTTP/3 qpx-h3 CONNECT request");
        return reject_bad_qpx_connect(req_stream, message, proxy_name, response_send_timeout)
            .await;
    }
    Ok(Some(ValidatedQpxConnect {
        req_authority,
        host: target.host,
        port: target.port,
        auth_uri: target.auth_uri,
        headers,
    }))
}

async fn reject_qpx_connect<T>(
    req_stream: &mut qpx_h3::RequestStream,
    status: StatusCode,
    message: &[u8],
    proxy_name: &str,
    response_send_timeout: Duration,
) -> Result<Option<T>> {
    send_qpx_static_response(
        req_stream,
        status,
        message,
        &http::Method::CONNECT,
        proxy_name,
        response_send_timeout,
    )
    .await?;
    Ok(None)
}

async fn reject_bad_qpx_connect<T>(
    req_stream: &mut qpx_h3::RequestStream,
    message: &[u8],
    proxy_name: &str,
    response_send_timeout: Duration,
) -> Result<Option<T>> {
    reject_qpx_connect(
        req_stream,
        StatusCode::BAD_REQUEST,
        message,
        proxy_name,
        response_send_timeout,
    )
    .await
}

struct ResolveQpxConnectTargetInput<'a> {
    req_head: &'a qpx_core::http_message::Request<()>,
    req_stream: &'a mut qpx_h3::RequestStream,
    connect_udp_cfg: Option<&'a ConnectUdpConfig>,
    connect_tcp_cfg: Option<&'a ConnectTcpConfig>,
    connect_ip_cfg: Option<&'a ConnectIpConfig>,
    req_authority: &'a str,
    is_connect_udp: bool,
    is_connect_tcp: bool,
    is_connect_ip: bool,
    is_extended_connect: bool,
    proxy_name: &'a str,
    response_send_timeout: Duration,
}

async fn resolve_qpx_connect_target(
    input: ResolveQpxConnectTargetInput<'_>,
) -> Result<Option<ValidatedQpxConnectTarget>> {
    let ResolveQpxConnectTargetInput {
        req_head,
        req_stream,
        connect_udp_cfg,
        connect_tcp_cfg,
        connect_ip_cfg,
        req_authority,
        is_connect_udp,
        is_connect_tcp,
        is_connect_ip,
        is_extended_connect,
        proxy_name,
        response_send_timeout,
    } = input;
    if is_connect_tcp {
        return resolve_qpx_connect_tcp_target(
            req_head,
            req_stream,
            connect_tcp_cfg,
            req_authority,
            proxy_name,
            response_send_timeout,
        )
        .await;
    }
    if is_connect_udp {
        return resolve_qpx_connect_udp_target(
            req_head,
            req_stream,
            connect_udp_cfg,
            req_authority,
            proxy_name,
            response_send_timeout,
        )
        .await;
    }
    if is_connect_ip {
        return resolve_qpx_connect_ip_target(
            req_head,
            req_stream,
            connect_ip_cfg,
            req_authority,
            proxy_name,
            response_send_timeout,
        )
        .await;
    }
    let default_port = is_extended_connect
        .then(|| default_connect_port_for_scheme(req_head.uri().scheme_str()))
        .flatten();
    let (host, port) = match parse_connect_authority_with_default(req_authority, default_port) {
        Ok(parsed) => parsed,
        Err(_) => {
            return reject_bad_qpx_connect(
                req_stream,
                b"invalid CONNECT authority",
                proxy_name,
                response_send_timeout,
            )
            .await;
        }
    };
    let auth_uri = if is_extended_connect {
        let scheme = req_head.uri().scheme_str().unwrap_or("https");
        let path = req_head
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");
        format!("{scheme}://{req_authority}{path}")
    } else {
        req_authority.to_owned()
    };
    Ok(Some(ValidatedQpxConnectTarget {
        authority_host_for_validation: host.clone(),
        authority_port_for_validation: port,
        auth_uri,
        host,
        port,
    }))
}

async fn resolve_qpx_connect_ip_target(
    req_head: &qpx_core::http_message::Request<()>,
    req_stream: &mut qpx_h3::RequestStream,
    connect_ip_cfg: Option<&ConnectIpConfig>,
    req_authority: &str,
    proxy_name: &str,
    response_send_timeout: Duration,
) -> Result<Option<ValidatedQpxConnectTarget>> {
    let Some(config) = connect_ip_cfg else {
        return reject_bad_qpx_connect(
            req_stream,
            b"CONNECT-IP has no configuration",
            proxy_name,
            response_send_timeout,
        )
        .await;
    };
    let template = qpx_core::uri_template::UriTemplate::parse(&config.uri_template)?;
    let variables = match template.match_scalars(&req_head.uri().to_string()) {
        Ok(variables) => variables,
        Err(_) => {
            return reject_bad_qpx_connect(
                req_stream,
                b"invalid CONNECT-IP target",
                proxy_name,
                response_send_timeout,
            )
            .await;
        }
    };
    let target = variables
        .get("target")
        .ok_or_else(|| anyhow!("CONNECT-IP URI template did not recover target"))?;
    let target_ip = target
        .parse::<std::net::IpAddr>()
        .map_err(|_| anyhow!("CONNECT-IP target must be an IP address"))?;
    let ipproto = variables
        .get("ipproto")
        .ok_or_else(|| anyhow!("CONNECT-IP URI template did not recover ipproto"))?
        .parse::<u8>()
        .map_err(|_| anyhow!("CONNECT-IP ipproto must be in range 0..=255"))?;
    let (authority_host, authority_port) =
        match parse_connect_authority_with_default(req_authority, Some(443)) {
            Ok(parsed) => parsed,
            Err(_) => {
                return reject_bad_qpx_connect(
                    req_stream,
                    b"invalid CONNECT-IP authority",
                    proxy_name,
                    response_send_timeout,
                )
                .await;
            }
        };
    if req_head.uri().scheme_str() != Some("https") {
        return reject_bad_qpx_connect(
            req_stream,
            b"CONNECT-IP :scheme must be https",
            proxy_name,
            response_send_timeout,
        )
        .await;
    }
    Ok(Some(ValidatedQpxConnectTarget {
        host: target_ip.to_string(),
        port: authority_port,
        authority_host_for_validation: authority_host,
        authority_port_for_validation: authority_port,
        auth_uri: format!("{}#ipproto={ipproto}", req_head.uri()),
    }))
}

async fn resolve_qpx_connect_udp_target(
    req_head: &qpx_core::http_message::Request<()>,
    req_stream: &mut qpx_h3::RequestStream,
    connect_udp_cfg: Option<&ConnectUdpConfig>,
    req_authority: &str,
    proxy_name: &str,
    response_send_timeout: Duration,
) -> Result<Option<ValidatedQpxConnectTarget>> {
    let uri_template = connect_udp_cfg.and_then(|cfg| cfg.uri_template.as_deref());
    let (host, port) = match parse_connect_udp_target(req_head.uri(), uri_template) {
        Ok(parsed) => parsed,
        Err(_) => {
            return reject_bad_qpx_connect(
                req_stream,
                b"invalid CONNECT-UDP target",
                proxy_name,
                response_send_timeout,
            )
            .await;
        }
    };
    let scheme = match validate_connect_udp_scheme(req_head.uri(), uri_template) {
        Ok(scheme) => scheme,
        Err(_) => {
            let message = if req_head.uri().scheme_str().is_some() {
                b"invalid CONNECT-UDP :scheme".as_slice()
            } else {
                b"missing CONNECT-UDP :scheme".as_slice()
            };
            return reject_bad_qpx_connect(req_stream, message, proxy_name, response_send_timeout)
                .await;
        }
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return reject_bad_qpx_connect(
            req_stream,
            b"invalid CONNECT-UDP :scheme",
            proxy_name,
            response_send_timeout,
        )
        .await;
    }
    let (authority_host, authority_port) =
        match parse_connect_authority_with_default(req_authority, Some(443)) {
            Ok(parsed) => parsed,
            Err(_) => {
                return reject_bad_qpx_connect(
                    req_stream,
                    b"invalid CONNECT-UDP authority",
                    proxy_name,
                    response_send_timeout,
                )
                .await;
            }
        };
    let Some(path) = req_head.uri().path_and_query().map(|pq| pq.as_str()) else {
        return reject_bad_qpx_connect(
            req_stream,
            b"missing CONNECT-UDP :path",
            proxy_name,
            response_send_timeout,
        )
        .await;
    };
    Ok(Some(ValidatedQpxConnectTarget {
        host,
        port,
        authority_host_for_validation: authority_host,
        authority_port_for_validation: authority_port,
        auth_uri: format!("{scheme}://{req_authority}{path}"),
    }))
}

async fn resolve_qpx_connect_tcp_target(
    req_head: &qpx_core::http_message::Request<()>,
    req_stream: &mut qpx_h3::RequestStream,
    connect_tcp_cfg: Option<&ConnectTcpConfig>,
    req_authority: &str,
    proxy_name: &str,
    response_send_timeout: Duration,
) -> Result<Option<ValidatedQpxConnectTarget>> {
    let uri_template = connect_tcp_cfg.and_then(|cfg| cfg.uri_template.as_deref());
    let (host, port) = match parse_connect_tcp_target(req_head.uri(), uri_template) {
        Ok(parsed) => parsed,
        Err(_) => {
            return reject_bad_qpx_connect(
                req_stream,
                b"invalid CONNECT-TCP target",
                proxy_name,
                response_send_timeout,
            )
            .await;
        }
    };
    let scheme = match validate_connect_tcp_scheme(req_head.uri(), uri_template) {
        Ok(scheme) => scheme,
        Err(_) => {
            let message = if req_head.uri().scheme_str().is_some() {
                b"invalid CONNECT-TCP :scheme".as_slice()
            } else {
                b"missing CONNECT-TCP :scheme".as_slice()
            };
            return reject_bad_qpx_connect(req_stream, message, proxy_name, response_send_timeout)
                .await;
        }
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return reject_bad_qpx_connect(
            req_stream,
            b"invalid CONNECT-TCP :scheme",
            proxy_name,
            response_send_timeout,
        )
        .await;
    }
    let (authority_host, authority_port) =
        match parse_connect_authority_with_default(req_authority, Some(443)) {
            Ok(parsed) => parsed,
            Err(_) => {
                return reject_bad_qpx_connect(
                    req_stream,
                    b"invalid CONNECT-TCP authority",
                    proxy_name,
                    response_send_timeout,
                )
                .await;
            }
        };
    let Some(path) = req_head.uri().path_and_query().map(|pq| pq.as_str()) else {
        return reject_bad_qpx_connect(
            req_stream,
            b"missing CONNECT-TCP :path",
            proxy_name,
            response_send_timeout,
        )
        .await;
    };
    Ok(Some(ValidatedQpxConnectTarget {
        host,
        port,
        authority_host_for_validation: authority_host,
        authority_port_for_validation: authority_port,
        auth_uri: format!("{scheme}://{req_authority}{path}"),
    }))
}

async fn build_connect_policy_context(
    input: &PrepareQpxConnectInput<'_>,
    validated: ValidatedQpxConnect,
) -> Result<ConnectPolicyContext> {
    let req_head = input.req_head;
    let handler = input.handler;
    let conn = input.conn;
    let protocol = input.protocol;
    let state = handler.runtime.state();
    let is_connect_udp = protocol == Some(&qpx_h3::Protocol::ConnectUdp);
    let is_connect_tcp = matches!(protocol, Some(qpx_h3::Protocol::Other(name)) if is_connect_tcp_protocol_token(name));
    let is_connect_ip = protocol == Some(&qpx_h3::Protocol::ConnectIp);
    let ValidatedQpxConnect {
        req_authority,
        host,
        port,
        auth_uri,
        headers,
    } = validated;
    let base_plan = state
        .plan
        .ingress_edge_execution_plan(handler.listener_name.as_ref(), None)
        .ok_or_else(|| anyhow!("listener plan not found"))?;
    let effective_policy = base_plan.policy_context.clone();
    let mut sanitized_headers = headers;
    sanitize_headers_for_policy(
        &state,
        &effective_policy,
        conn.remote_addr.ip(),
        &mut sanitized_headers,
    )?;
    let request_uri = auth_uri
        .split_once('#')
        .map(|(uri, _)| uri.to_string())
        .unwrap_or_else(|| auth_uri.clone());
    let request_context = IdentityRequestContext::new(req_head.method().as_str(), request_uri);
    let identity = resolve_identity_for_request(
        &state,
        &effective_policy,
        conn.remote_addr.ip(),
        Some(&sanitized_headers),
        conn.peer_certificates
            .as_deref()
            .map(|certs| certs.as_slice()),
        Some(&request_context),
    )
    .await?;
    let destination = state.classify_destination(
        &DestinationInputs {
            host: Some(host.as_str()),
            ip: host.parse().ok(),
            sni: Some(host.as_str()),
            scheme: if is_connect_udp || is_connect_tcp || is_connect_ip {
                req_head.uri().scheme_str()
            } else {
                Some("https")
            },
            port: Some(port),
            alpn: Some("h3"),
            ..Default::default()
        },
        base_plan.destination_resolution.as_ref(),
    );
    let audit_path = req_head
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string());
    Ok(ConnectPolicyContext {
        #[cfg(feature = "auth-basic")]
        is_connect_tcp,
        req_authority,
        host,
        port,
        auth_uri,
        sanitized_headers,
        identity,
        effective_policy,
        destination,
        audit_path,
    })
}
