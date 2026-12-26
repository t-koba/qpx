use super::ForwardQpxHandler;
use super::connect_upstream::{
    OpenUpstreamQpxExtendedConnectInput, open_upstream_qpx_extended_connect_stream,
};
use super::relay::{
    ChainedConnectIpRelay, relay_qpx_connect_ip_device, relay_qpx_connect_ip_stream_chained,
    relay_qpx_extended_connect_stream,
};
use super::response::{
    send_qpx_extended_connect_error_response, send_qpx_policy_response,
    upstream_qpx_extended_connect_error_response,
};
use crate::forward::h3::connect::finalize_h3_connect_owner_response;
use crate::forward::h3::connect::{
    H3ConnectAuditContext, build_h3_connect_success_head, emit_h3_connect_audit,
    finalize_h3_connect_head_response,
};
use crate::forward::request::resolve_upstream;
use crate::http::dispatch::DispatchOutcome;
use crate::http::protocol::common::blocked_response as blocked;
use crate::rate_limit::TransportScope;
use crate::upstream::connect::connect_tunnel_target;
use anyhow::{Result, anyhow};
use hyper::StatusCode;
use qpx_core::config::{ActionKind, ConnectIpConfig};
use qpx_core::http_message::Response as OwnerResponse;
use qpx_http::body::Body;
use qpx_http::protocol::semantics::capsule_protocol_enabled;
use tokio::time::{Duration, timeout};
use tracing::warn;

mod prepare;
mod tcp;
mod udp;

use self::prepare::{PrepareQpxConnectInput, PreparedQpxConnect, prepare_qpx_connect_request};

/// Policy-response sender for one H3 CONNECT stream: bundles the audit
/// fields every CONNECT handler assembles at each send site.
pub(super) struct ConnectPolicyResponder<'a> {
    state: &'a crate::runtime::RuntimeState,
    listener_name: &'a str,
    remote_ip: std::net::IpAddr,
    host: &'a str,
    audit_path: Option<&'a str>,
    matched_rule: Option<&'a str>,
    decision_service_policy_id: Option<&'a str>,
    log_context: &'a qpx_observability::access_log::RequestLogContext,
}

impl ConnectPolicyResponder<'_> {
    async fn send<R: crate::http::response_carrier::ResponseCarrier>(
        &self,
        req_stream: &mut qpx_h3::RequestStream,
        response: R,
        outcome: DispatchOutcome,
    ) -> Result<()> {
        send_qpx_policy_response(
            req_stream,
            response,
            H3ConnectAuditContext {
                state: self.state,
                listener_name: self.listener_name,
                remote_ip: self.remote_ip,
                host: self.host,
                path: self.audit_path,
                outcome,
                matched_rule: self.matched_rule,
                decision_service_policy_id: self.decision_service_policy_id,
                log_context: self.log_context,
            },
        )
        .await
    }

    async fn send_proxy_error(
        &self,
        req_stream: &mut qpx_h3::RequestStream,
        proxy_name: &str,
        header_control: Option<&qpx_core::rules::CompiledHeaderControl>,
    ) -> Result<()> {
        self.send(
            req_stream,
            finalize_h3_connect_owner_response(
                proxy_name,
                crate::forward::h3::h3_bad_gateway_base_response(
                    self.state.messages.proxy_error.clone(),
                ),
                header_control,
            ),
            DispatchOutcome::Error,
        )
        .await
    }
}
pub(super) async fn handle_qpx_connect_stream(
    handler: &ForwardQpxHandler,
    req_head: qpx_core::http_message::Request<()>,
    mut req_stream: qpx_h3::RequestStream,
    conn: qpx_h3::ConnectionInfo,
    protocol: qpx_h3::Protocol,
    datagrams: Option<qpx_h3::StreamDatagrams>,
) -> Result<()> {
    let is_connect_tcp = matches!(&protocol, qpx_h3::Protocol::Other(name) if crate::forward::h3::connect::tcp::is_connect_tcp_protocol_token(name));
    let prepared = match prepare_qpx_connect_request(PrepareQpxConnectInput {
        req_head: &req_head,
        req_stream: &mut req_stream,
        handler,
        conn: &conn,
        protocol: Some(&protocol),
        connect_udp_cfg: Some(&handler.connect_udp),
        connect_tcp_cfg: Some(&handler.connect_tcp),
        connect_ip_cfg: Some(&handler.connect_ip),
    })
    .await?
    {
        Some(prepared) => *prepared,
        None => return Ok(()),
    };

    if is_connect_tcp {
        // Dedicated direct-TCP path; never chained upstream as generic extended CONNECT.
        return tcp::run_connect_tcp_relay(handler, prepared, req_stream, conn).await;
    }
    match protocol {
        qpx_h3::Protocol::ConnectUdp => {
            udp::run_connect_udp_relay(handler, prepared, req_stream, conn, datagrams).await
        }
        qpx_h3::Protocol::ConnectIp => {
            handle_qpx_extended_connect_stream(
                handler,
                prepared,
                req_head,
                req_stream,
                conn,
                "connect-ip".to_owned(),
                datagrams,
            )
            .await
        }
        qpx_h3::Protocol::Other(protocol_name) => {
            handle_qpx_extended_connect_stream(
                handler,
                prepared,
                req_head,
                req_stream,
                conn,
                protocol_name,
                datagrams,
            )
            .await
        }
    }
}

pub(super) async fn handle_qpx_traditional_connect_stream(
    handler: &ForwardQpxHandler,
    req_head: qpx_core::http_message::Request<()>,
    mut req_stream: qpx_h3::RequestStream,
    conn: qpx_h3::ConnectionInfo,
) -> Result<()> {
    let prepared = match prepare_qpx_connect_request(PrepareQpxConnectInput {
        req_head: &req_head,
        req_stream: &mut req_stream,
        handler,
        conn: &conn,
        protocol: None,
        connect_udp_cfg: None,
        connect_tcp_cfg: None,
        connect_ip_cfg: None,
    })
    .await?
    {
        Some(prepared) => *prepared,
        None => return Ok(()),
    };
    run_qpx_traditional_connect_tunnel(handler, prepared, req_stream, conn).await
}

async fn run_qpx_traditional_connect_tunnel(
    handler: &ForwardQpxHandler,
    prepared: PreparedQpxConnect,
    mut req_stream: qpx_h3::RequestStream,
    conn: qpx_h3::ConnectionInfo,
) -> Result<()> {
    let state = handler.runtime.state();
    let proxy_name = state.plan.identity.proxy_name.to_string();
    let PreparedQpxConnect {
        host,
        port,
        action,
        response_headers,
        log_context,
        matched_rule,
        decision_service_policy_id,
        audit_path,
        timeout_override,
        rate_limit_profile,
        rate_limit_context,
        original_incremental,
        ..
    } = prepared;
    let selected_plan = state
        .plan
        .ingress_edge_execution_plan(handler.listener_name.as_ref(), matched_rule.as_deref())
        .ok_or_else(|| anyhow!("compiled qpx-h3 CONNECT execution plan not found"))?;
    let matched_rule_name = matched_rule.as_deref();
    let mut request_limits = state.policy.rate_limiters.collect_plan_with_profile(
        &selected_plan.rate_limits,
        rate_limit_profile.as_deref(),
        TransportScope::Connect,
    )?;
    let upstream_timeout = timeout_override.unwrap_or_else(|| {
        Duration::from_millis(state.plan.limits.timeouts.upstream_http_timeout_ms)
    });
    let policy_responder = ConnectPolicyResponder {
        state: &state,
        listener_name: handler.listener_name.as_ref(),
        remote_ip: conn.remote_addr.ip(),
        host: host.as_str(),
        audit_path: audit_path.as_deref(),
        matched_rule: matched_rule_name,
        decision_service_policy_id: decision_service_policy_id.as_deref(),
        log_context: &log_context,
    };

    if !matches!(
        action.kind,
        ActionKind::Inspect | ActionKind::Tunnel | ActionKind::Direct | ActionKind::Proxy
    ) {
        let mut response = blocked(state.messages.blocked.as_str());
        crate::http::protocol::l7::finalize_response_with_headers_in_place(
            &http::Method::CONNECT,
            http::Version::HTTP_3,
            proxy_name.as_str(),
            &mut response,
            response_headers.as_deref(),
            false,
        );
        policy_responder
            .send(&mut req_stream, response, DispatchOutcome::Block)
            .await?;
        return Ok(());
    }

    let concurrency = request_limits.acquire_concurrency_with_retry(&rate_limit_context);
    let _concurrency_permits = match concurrency.permits {
        Some(permits) => permits,
        None => {
            let response = crate::forward::h3::connect::h3_connect_concurrency_limited_response(
                proxy_name.as_str(),
                response_headers.as_deref(),
                &request_limits,
                &concurrency,
                original_incremental,
            );
            policy_responder
                .send(
                    &mut req_stream,
                    response,
                    DispatchOutcome::ConcurrencyLimited,
                )
                .await?;
            return Ok(());
        }
    };

    let upstream = match resolve_upstream(&action, &state, handler.listener_name.as_ref()) {
        Ok(upstream) => upstream,
        Err(err) => {
            warn!(error = ?err, "forward HTTP/3 qpx-h3 CONNECT upstream resolution failed");
            let response = finalize_h3_connect_owner_response(
                proxy_name.as_str(),
                crate::forward::h3::h3_bad_gateway_base_response(
                    state.messages.proxy_error.clone(),
                ),
                response_headers.as_deref(),
            );
            policy_responder
                .send(&mut req_stream, response, DispatchOutcome::Error)
                .await?;
            return Ok(());
        }
    };
    let server = match connect_tunnel_target(
        host.as_str(),
        port,
        upstream.as_ref(),
        proxy_name.as_str(),
        upstream_timeout,
        state.plan.limits.timeouts.connect_handshake_timeout(),
    )
    .await
    {
        Ok(server) => server,
        Err(err) => {
            warn!(error = ?err, "forward HTTP/3 qpx-h3 CONNECT establish failed");
            let response = finalize_h3_connect_owner_response(
                proxy_name.as_str(),
                crate::forward::h3::h3_bad_gateway_base_response(
                    state.messages.proxy_error.clone(),
                ),
                response_headers.as_deref(),
            );
            policy_responder
                .send(&mut req_stream, response, DispatchOutcome::Error)
                .await?;
            return Ok(());
        }
    };

    let response = build_h3_connect_success_head(
        proxy_name.as_str(),
        &http::Method::CONNECT,
        false,
        response_headers.as_deref(),
        "QPX HTTP/3 extended CONNECT response",
    )?;
    timeout(
        Duration::from_millis(state.plan.limits.timeouts.h3_read_timeout_ms.max(1)),
        req_stream.send_response_head(&response),
    )
    .await
    .map_err(|_| anyhow!("qpx-h3 CONNECT response head send timed out"))??;
    emit_h3_connect_audit(
        &H3ConnectAuditContext {
            state: &state,
            listener_name: handler.listener_name.as_ref(),
            remote_ip: conn.remote_addr.ip(),
            host: host.as_str(),
            path: audit_path.as_deref(),
            outcome: crate::http::dispatch::DispatchOutcome::Allow,
            matched_rule: matched_rule_name,
            decision_service_policy_id: decision_service_policy_id.as_deref(),
            log_context: &log_context,
        },
        http::StatusCode::OK.as_u16(),
    );

    let (client_write, client_read) = req_stream.split();
    let (server_read, server_write) = tokio::io::split(server.io);
    let tunnel_idle_timeout =
        Duration::from_millis(state.plan.limits.timeouts.tunnel_idle_timeout_ms.max(1));
    if let Err(err) = crate::tunnel::relay_tunnel(
        client_read,
        client_write,
        server_read,
        server_write,
        crate::tunnel::TunnelPolicy::h3(
            Some(tunnel_idle_timeout),
            "qpx_h3_connect",
            handler.listener_name.clone(),
        ),
    )
    .await
    {
        warn!(error = ?err, "forward HTTP/3 qpx-h3 CONNECT relay failed");
    }
    Ok(())
}

async fn handle_qpx_extended_connect_stream(
    handler: &ForwardQpxHandler,
    prepared: PreparedQpxConnect,
    req_head: qpx_core::http_message::Request<()>,
    mut req_stream: qpx_h3::RequestStream,
    conn: qpx_h3::ConnectionInfo,
    protocol_name: String,
    datagrams: Option<qpx_h3::StreamDatagrams>,
) -> Result<()> {
    let state = handler.runtime.state();
    let mut connect_ip_policies = if protocol_name == "connect-ip" {
        Some(build_connect_ip_relay_policies(&handler.connect_ip)?)
    } else {
        None
    };
    let websocket_protocols =
        crate::http::protocol::websocket::validate_extended_connect_websocket_request(
            protocol_name.as_str(),
            req_head.headers(),
        )?;
    let proxy_name = state.plan.identity.proxy_name.to_string();
    let tunnel_idle_timeout =
        Duration::from_millis(state.plan.limits.timeouts.tunnel_idle_timeout_ms.max(1));
    let PreparedQpxConnect {
        host,
        port: _,
        action,
        response_headers,
        log_context,
        matched_rule,
        decision_service_policy_id,
        audit_path,
        timeout_override,
        rate_limit_profile,
        rate_limit_context,
        original_incremental,
        sanitized_headers,
    } = prepared;
    let selected_plan = state
        .plan
        .ingress_edge_execution_plan(handler.listener_name.as_ref(), matched_rule.as_deref())
        .ok_or_else(|| anyhow!("compiled qpx-h3 CONNECT execution plan not found"))?;
    let matched_rule_name = matched_rule.as_deref();
    let mut request_limits = state.policy.rate_limiters.collect_plan_with_profile(
        &selected_plan.rate_limits,
        rate_limit_profile.as_deref(),
        TransportScope::Connect,
    )?;
    let upstream_timeout = timeout_override.unwrap_or_else(|| {
        Duration::from_millis(state.plan.limits.timeouts.upstream_http_timeout_ms)
    });
    let policy_responder = ConnectPolicyResponder {
        state: &state,
        listener_name: handler.listener_name.as_ref(),
        remote_ip: conn.remote_addr.ip(),
        host: host.as_str(),
        audit_path: audit_path.as_deref(),
        matched_rule: matched_rule_name,
        decision_service_policy_id: decision_service_policy_id.as_deref(),
        log_context: &log_context,
    };

    if !matches!(
        action.kind,
        ActionKind::Tunnel | ActionKind::Direct | ActionKind::Proxy
    ) {
        let mut response = blocked(state.messages.blocked.as_str());
        crate::http::protocol::l7::finalize_response_with_headers_in_place(
            &http::Method::CONNECT,
            http::Version::HTTP_3,
            proxy_name.as_str(),
            &mut response,
            response_headers.as_deref(),
            false,
        );
        policy_responder
            .send(&mut req_stream, response, DispatchOutcome::Block)
            .await?;
        return Ok(());
    }

    let concurrency = request_limits.acquire_concurrency_with_retry(&rate_limit_context);
    let _concurrency_permits = match concurrency.permits {
        Some(permits) => permits,
        None => {
            let response = crate::forward::h3::connect::h3_connect_concurrency_limited_response(
                proxy_name.as_str(),
                response_headers.as_deref(),
                &request_limits,
                &concurrency,
                original_incremental,
            );
            policy_responder
                .send(
                    &mut req_stream,
                    response,
                    DispatchOutcome::ConcurrencyLimited,
                )
                .await?;
            return Ok(());
        }
    };

    if connect_ip_policies.is_some() && action.kind != ActionKind::Proxy {
        let Some(device_name) = handler.connect_ip.device.as_deref() else {
            let mut response =
                OwnerResponse::new(Body::from("CONNECT-IP local termination requires a device"));
            *response.status_mut() = StatusCode::NOT_IMPLEMENTED;
            let response = finalize_h3_connect_owner_response(
                proxy_name.as_str(),
                response,
                response_headers.as_deref(),
            );
            policy_responder
                .send(&mut req_stream, response, DispatchOutcome::Error)
                .await?;
            return Ok(());
        };
        let device = crate::connect_ip::SystemIpDevice::open(
            Some(device_name),
            handler.connect_ip.wintun_dll.as_deref(),
        )?;
        let interface_name = device.name().to_owned();
        let established = build_h3_connect_success_head(
            proxy_name.as_str(),
            &http::Method::CONNECT,
            true,
            response_headers.as_deref(),
            "QPX HTTP/3 extended CONNECT response",
        )?;
        timeout(
            upstream_timeout,
            req_stream.send_response_head(&established),
        )
        .await
        .map_err(|_| anyhow!("CONNECT-IP response send timed out"))??;
        let policies = connect_ip_policies
            .take()
            .ok_or_else(|| anyhow!("CONNECT-IP packet policies are unavailable"))?;
        if let Err(error) = relay_qpx_connect_ip_device(
            req_stream,
            datagrams,
            device,
            policies.downstream,
            policies.upstream,
            policies.max_capsule_buffer_bytes,
            policies.idle_timeout,
        )
        .await
        {
            warn!(error = ?error, interface = %interface_name, "CONNECT-IP device relay failed");
        }
        return Ok(());
    }

    let (verify_upstream, listener_trust) =
        crate::forward::connect::listener_upstream_tls_settings(
            &state,
            handler.listener_name.as_ref(),
            host.as_str(),
        )?;
    let mut proxy = None;
    let started = std::time::Instant::now();
    let upstream = match async {
        proxy = crate::forward::request::resolve_extended_proxy(
            &action,
            &state,
            handler.listener_name.as_ref(),
        )?;
        open_upstream_qpx_extended_connect_stream(
            &state.pools,
            OpenUpstreamQpxExtendedConnectInput {
                req_head: &req_head,
                sanitized_headers: &sanitized_headers,
                proxy_name: proxy_name.as_str(),
                upstream: proxy.as_ref(),
                verify_upstream,
                trust: listener_trust.as_deref(),
                protocol: qpx_h3::Protocol::Other(protocol_name),
                enable_datagram: datagrams.is_some(),
                timeout_dur: upstream_timeout,
            },
        )
        .await
    }
    .await
    {
        Ok(upstream) => {
            if let Some(selected) = proxy.as_ref().and_then(|p| p.selected.as_ref()) {
                selected.mark_http_response(upstream.response.status(), started.elapsed());
            }
            upstream
        }
        Err(err) => {
            if let Some(selected) = proxy.as_ref().and_then(|p| p.selected.as_ref()) {
                selected.mark_connect_error();
            }
            warn!(error = ?err, "forward HTTP/3 qpx-h3 extended CONNECT establish failed");
            let response = finalize_h3_connect_owner_response(
                proxy_name.as_str(),
                crate::forward::h3::h3_bad_gateway_base_response(
                    state.messages.proxy_error.clone(),
                ),
                response_headers.as_deref(),
            );
            policy_responder
                .send(&mut req_stream, response, DispatchOutcome::Error)
                .await?;
            return Ok(());
        }
    };

    finish_qpx_extended_connect_stream(FinishQpxExtendedConnectInput {
        state: &state,
        selected_plan,
        handler,
        req_stream,
        conn: &conn,
        datagrams,
        upstream,
        proxy_name: proxy_name.as_str(),
        host: host.as_str(),
        response_headers: response_headers.as_deref(),
        audit_path: audit_path.as_deref(),
        matched_rule: matched_rule_name,
        decision_service_policy_id: decision_service_policy_id.as_deref(),
        log_context: &log_context,
        tunnel_idle_timeout,
        websocket_protocols,
        connect_ip_policies,
    })
    .await
}

struct FinishQpxExtendedConnectInput<'a> {
    state: &'a crate::runtime::RuntimeState,
    selected_plan: &'a crate::runtime::ExecutionPlan,
    handler: &'a ForwardQpxHandler,
    req_stream: qpx_h3::RequestStream,
    conn: &'a qpx_h3::ConnectionInfo,
    datagrams: Option<qpx_h3::StreamDatagrams>,
    upstream: qpx_h3::ExtendedConnectStream,
    proxy_name: &'a str,
    host: &'a str,
    response_headers: Option<&'a qpx_core::rules::CompiledHeaderControl>,
    audit_path: Option<&'a str>,
    matched_rule: Option<&'a str>,
    decision_service_policy_id: Option<&'a str>,
    log_context: &'a qpx_observability::access_log::RequestLogContext,
    tunnel_idle_timeout: Duration,
    websocket_protocols: Option<Vec<String>>,
    connect_ip_policies: Option<ConnectIpRelayPolicies>,
}

struct ConnectIpRelayPolicies {
    downstream: qpx_http::connect_ip::ConnectIpPacketPolicy,
    upstream: qpx_http::connect_ip::ConnectIpPacketPolicy,
    max_capsule_buffer_bytes: usize,
    idle_timeout: Duration,
}

fn build_connect_ip_relay_policies(cfg: &ConnectIpConfig) -> Result<ConnectIpRelayPolicies> {
    let sources = cfg
        .allowed_source_cidrs
        .iter()
        .map(|value| value.parse())
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let destinations = cfg
        .allowed_destination_cidrs
        .iter()
        .map(|value| value.parse())
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(ConnectIpRelayPolicies {
        downstream: qpx_http::connect_ip::ConnectIpPacketPolicy::new(
            sources.clone(),
            destinations.clone(),
            usize::from(cfg.mtu),
        )?,
        upstream: qpx_http::connect_ip::ConnectIpPacketPolicy::new(
            destinations,
            sources,
            usize::from(cfg.mtu),
        )?,
        max_capsule_buffer_bytes: cfg.max_capsule_buffer_bytes,
        idle_timeout: crate::runtime::clamped_seconds_duration(cfg.idle_timeout_secs),
    })
}

async fn finish_qpx_extended_connect_stream(
    input: FinishQpxExtendedConnectInput<'_>,
) -> Result<()> {
    let FinishQpxExtendedConnectInput {
        state,
        selected_plan,
        handler,
        mut req_stream,
        conn,
        datagrams,
        upstream,
        proxy_name,
        host,
        response_headers,
        audit_path,
        matched_rule,
        decision_service_policy_id,
        log_context,
        tunnel_idle_timeout,
        websocket_protocols,
        connect_ip_policies,
    } = input;
    let qpx_h3::ExtendedConnectStream {
        interim,
        response,
        request_stream: upstream_stream,
        datagrams: upstream_datagrams,
        driver,
        datagram_task,
        ..
    } = upstream;
    if let Some(offered) = websocket_protocols.as_deref() {
        crate::http::protocol::websocket::validate_extended_connect_websocket_response(
            response.status(),
            response.headers(),
            offered,
        )?;
    }
    if connect_ip_policies.is_some()
        && response.status().is_success()
        && !capsule_protocol_enabled(response.headers())
    {
        return Err(anyhow!(
            "successful upstream CONNECT-IP response requires Capsule-Protocol: ?1"
        ));
    }
    let h3_timeout = Duration::from_millis(state.plan.limits.timeouts.h3_read_timeout_ms.max(1));
    for interim in interim {
        let (parts, ()) = interim.into_parts();
        let interim =
            crate::upstream::raw_http1::InterimResponseHead::new(parts.status, parts.headers);
        let interim = crate::http3::codec::sanitize_interim_response_for_h3(interim)?;
        timeout(h3_timeout, req_stream.send_response_head(&interim))
            .await
            .map_err(|_| anyhow!("qpx-h3 interim response send timed out"))??;
    }
    if !response.status().is_success() {
        let response = upstream_qpx_extended_connect_error_response(
            response,
            upstream_stream,
            proxy_name,
            response_headers,
            h3_timeout,
        )?;
        send_qpx_extended_connect_error_response(
            &mut req_stream,
            response,
            state,
            selected_plan,
            h3_timeout,
        )
        .await?;
        super::abort_owned_h3_driver_tasks(datagram_task, driver).await;
        return Ok(());
    }

    let established = finalize_h3_connect_head_response(
        response,
        proxy_name,
        response_headers,
        "QPX HTTP/3 extended CONNECT response",
    )?;
    timeout(h3_timeout, req_stream.send_response_head(&established))
        .await
        .map_err(|_| anyhow!("qpx-h3 CONNECT response head send timed out"))??;
    emit_h3_connect_audit(
        &H3ConnectAuditContext {
            state,
            listener_name: handler.listener_name.as_ref(),
            remote_ip: conn.remote_addr.ip(),
            host,
            path: audit_path,
            outcome: crate::http::dispatch::DispatchOutcome::Allow,
            matched_rule,
            decision_service_policy_id,
            log_context,
        },
        http::StatusCode::OK.as_u16(),
    );
    let relay = if let Some(policies) = connect_ip_policies {
        relay_qpx_connect_ip_stream_chained(ChainedConnectIpRelay {
            downstream: req_stream,
            downstream_datagrams: datagrams,
            upstream: upstream_stream,
            upstream_datagrams,
            downstream_policy: policies.downstream,
            upstream_policy: policies.upstream,
            max_capsule_buffer_bytes: policies.max_capsule_buffer_bytes,
            idle_timeout: policies.idle_timeout,
        })
        .await
    } else {
        relay_qpx_extended_connect_stream(
            req_stream,
            datagrams,
            upstream_stream,
            upstream_datagrams,
            tunnel_idle_timeout,
        )
        .await
    };
    if let Err(err) = relay {
        warn!(error = ?err, "forward HTTP/3 qpx-h3 extended CONNECT relay failed");
    }
    super::abort_owned_h3_driver_tasks(datagram_task, driver).await;
    Ok(())
}

#[cfg(test)]
mod tests;
