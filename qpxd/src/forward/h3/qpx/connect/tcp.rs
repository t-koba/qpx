//! HTTP/3 CONNECT-TCP relay for the `qpx-h3` stack.
//!
//! Draft: `draft-ietf-httpbis-connect-tcp-18` (this relay is the HTTP/3 path;
//! HTTP/2 ingress relays through `crate::forward::connect`). DATA (0x08)
//! carries stream bytes, FINAL_DATA (0x09) carries final bytes and maps to
//! TCP FIN. Duplicate FINAL_DATA, DATA after FINAL_DATA, and truncated
//! capsules reset the stream.

use super::super::{ForwardQpxHandler, h3_body_read_timeout};
use super::ConnectPolicyResponder;
use super::prepare::PreparedQpxConnect;
use crate::forward::h3::connect::finalize_h3_connect_owner_response;
use crate::forward::h3::connect::tcp::{
    ConnectTcpReceiveDecoder, encode_connect_tcp_data, encode_connect_tcp_final_data,
    open_direct_connect_tcp_stream,
};
use crate::forward::h3::connect::{H3ConnectAuditContext, build_h3_connect_success_head};
use crate::forward::request::resolve_upstream;
use crate::http::dispatch::DispatchOutcome;
use crate::http::protocol::common::blocked_response as blocked;

use crate::rate_limit::TransportScope;
use anyhow::{Result, anyhow};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Duration, timeout, timeout_at};
use tracing::warn;

pub(super) async fn run_connect_tcp_relay(
    handler: &ForwardQpxHandler,
    prepared: PreparedQpxConnect,
    mut req_stream: qpx_h3::RequestStream,
    conn: qpx_h3::ConnectionInfo,
) -> Result<()> {
    let state = handler.runtime.state();
    let proxy_name = state.plan.identity.proxy_name.to_string();
    let connect_tcp_cfg = handler.connect_tcp.clone();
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
        mut rate_limit_context,
        original_incremental,
        ..
    } = prepared;
    let selected_plan = state
        .plan
        .ingress_edge_execution_plan(handler.listener_name.as_ref(), matched_rule.as_deref())
        .ok_or_else(|| anyhow!("compiled qpx-h3 CONNECT-TCP execution plan not found"))?;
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
        qpx_core::config::ActionKind::Tunnel
            | qpx_core::config::ActionKind::Direct
            | qpx_core::config::ActionKind::Proxy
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

    let upstream = match resolve_upstream(&action, &state, handler.listener_name.as_ref()) {
        Ok(upstream) => upstream,
        Err(err) => {
            warn!(error = ?err, "forward HTTP/3 qpx-h3 CONNECT-TCP upstream resolution failed");
            policy_responder
                .send_proxy_error(
                    &mut req_stream,
                    proxy_name.as_str(),
                    response_headers.as_deref(),
                )
                .await?;
            return Ok(());
        }
    };
    rate_limit_context.upstream = upstream
        .as_ref()
        .map(|u| u.endpoint().cache_key().to_string())
        .or_else(|| Some(format!("{host}:{port}")));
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

    let tcp: crate::upstream::connect::TunnelIo = if let Some(upstream) = upstream {
        match crate::upstream::connect::connect_tunnel_target(
            &host,
            port,
            Some(&upstream),
            proxy_name.as_str(),
            upstream_timeout,
            state.plan.limits.timeouts.connect_handshake_timeout(),
        )
        .await
        {
            Ok(tunnel) => tunnel.io,
            Err(err) => {
                warn!(error = ?err, "forward HTTP/3 qpx-h3 CONNECT-TCP upstream tunnel failed");
                policy_responder
                    .send_proxy_error(
                        &mut req_stream,
                        proxy_name.as_str(),
                        response_headers.as_deref(),
                    )
                    .await?;
                return Ok(());
            }
        }
    } else {
        match open_direct_connect_tcp_stream(
            &host,
            port,
            upstream_timeout,
            &connect_tcp_cfg.allowed_destination_cidrs,
        )
        .await
        {
            Ok(Some(stream)) => Box::new(stream),
            Ok(None) => {
                let response = finalize_h3_connect_owner_response(
                    proxy_name.as_str(),
                    blocked(state.messages.blocked.as_str()),
                    response_headers.as_deref(),
                );
                policy_responder
                    .send(&mut req_stream, response, DispatchOutcome::Block)
                    .await?;
                return Ok(());
            }
            Err(err) => {
                warn!(error = ?err, "forward HTTP/3 direct CONNECT-TCP setup failed");
                policy_responder
                    .send_proxy_error(
                        &mut req_stream,
                        proxy_name.as_str(),
                        response_headers.as_deref(),
                    )
                    .await?;
                return Ok(());
            }
        }
    };

    let established = build_h3_connect_success_head(
        proxy_name.as_str(),
        &http::Method::CONNECT,
        true,
        response_headers.as_deref(),
        "QPX HTTP/3 CONNECT-TCP response",
    )?;
    timeout(h3_body_read_timeout(&handler.runtime), async {
        req_stream.send_response_head(&established).await
    })
    .await
    .map_err(|_| anyhow!("qpx-h3 CONNECT-TCP response head send timed out"))??;
    crate::forward::h3::connect::emit_h3_connect_audit(
        &H3ConnectAuditContext {
            state: &state,
            listener_name: handler.listener_name.as_ref(),
            remote_ip: conn.remote_addr.ip(),
            host: host.as_str(),
            path: audit_path.as_deref(),
            outcome: DispatchOutcome::Allow,
            matched_rule: matched_rule_name,
            decision_service_policy_id: decision_service_policy_id.as_deref(),
            log_context: &log_context,
        },
        http::StatusCode::OK.as_u16(),
    );

    if let Err(err) = relay_qpx_connect_tcp_stream(
        req_stream,
        tcp,
        &connect_tcp_cfg,
        rate_limit_context,
        request_limits,
    )
    .await
    {
        warn!(error = ?err, "forward HTTP/3 qpx-h3 CONNECT-TCP relay failed");
    }
    Ok(())
}

async fn relay_qpx_connect_tcp_stream(
    req_stream: qpx_h3::RequestStream,
    tcp: crate::upstream::connect::TunnelIo,
    cfg: &qpx_core::config::ConnectTcpConfig,
    rate_limit_ctx: crate::rate_limit::RateLimitContext,
    request_limits: crate::rate_limit::AppliedRateLimits,
) -> Result<()> {
    let (mut req_send, mut req_recv) = req_stream.split();
    let (mut tcp_read, mut tcp_write) = tokio::io::split(tcp);
    let idle_timeout = crate::runtime::clamped_seconds_duration(cfg.idle_timeout_secs);
    let mut idle_deadline = crate::runtime::tokio_deadline_after(idle_timeout);
    // Bounded streaming receive path (draft-18 §3.1): very large DATA/FINAL_DATA
    // capsules are forwarded without waiting for the full capsule.
    let mut decoder = ConnectTcpReceiveDecoder::new();
    let mut client_eof = false;
    let mut server_eof = false;
    let mut tcp_write_closed = false;
    let mut tcp_buf = vec![0u8; 16 * 1024];

    // Draft-18 §4 violations and abrupt closures reset with H3_CONNECT_ERROR,
    // never H3_MESSAGE_ERROR, and never as clean FIN.
    let reset_stream = |req_send: &mut qpx_h3::RequestSendStream,
                        req_recv: &mut qpx_h3::RequestRecvStream| {
        req_send.abort_connect_stream();
        req_recv.abort_connect_stream();
    };

    loop {
        if client_eof && server_eof {
            break;
        }
        tokio::select! {
            biased;
            _ = tokio::time::sleep_until(idle_deadline) => {
                reset_stream(&mut req_send, &mut req_recv);
                return Err(anyhow!("CONNECT-TCP idle timeout"));
            }
            recv = req_recv.recv_data(), if !client_eof => {
                let chunk = match recv {
                    Ok(chunk) => chunk,
                    Err(err) => {
                        reset_stream(&mut req_send, &mut req_recv);
                        return Err(anyhow!(err.to_string()));
                    }
                };
                match chunk {
                    Some(chunk) => {
                        let feed = match decoder.feed(chunk) {
                            Ok(feed) => feed,
                            Err(err) => {
                                reset_stream(&mut req_send, &mut req_recv);
                                return Err(err);
                            }
                        };
                        let fin_completed = feed.fin_completed;
                        let result = with_connect_tcp_idle_deadline(idle_deadline, async {
                            for data in feed.writes {
                                apply_tcp_bandwidth(
                                    &rate_limit_ctx,
                                    &request_limits,
                                    data.len(),
                                )
                                .await?;
                                tcp_write.write_all(data.as_ref()).await?;
                            }
                            if fin_completed && !tcp_write_closed {
                                tcp_write.shutdown().await?;
                            }
                            Ok::<(), anyhow::Error>(())
                        })
                        .await;
                        if let Err(err) = result {
                            reset_stream(&mut req_send, &mut req_recv);
                            return Err(err);
                        }
                        if fin_completed {
                            tcp_write_closed = true;
                        }
                        idle_deadline = crate::runtime::tokio_deadline_after(idle_timeout);
                    }
                    None => {
                        // Clean H3 FIN: truncated header/payload or absence of
                        // FINAL_DATA is abrupt closure (draft-18 §4).
                        if let Err(err) = decoder.check_eof() {
                            reset_stream(&mut req_send, &mut req_recv);
                            return Err(err);
                        }
                        client_eof = true;
                        idle_deadline = crate::runtime::tokio_deadline_after(idle_timeout);
                    }
                }
            }
            read = tcp_read.read(&mut tcp_buf), if !server_eof => {
                match read {
                    Ok(0) => {
                        let result = with_connect_tcp_idle_deadline(idle_deadline, async {
                            let fin = encode_connect_tcp_final_data(&[])?;
                            req_send.send_data(fin).await?;
                            req_send.finish().await?;
                            Ok::<(), anyhow::Error>(())
                        })
                        .await;
                        if let Err(err) = result {
                            reset_stream(&mut req_send, &mut req_recv);
                            return Err(err);
                        }
                        server_eof = true;
                        idle_deadline = crate::runtime::tokio_deadline_after(idle_timeout);
                    }
                    Ok(n) => {
                        let result = with_connect_tcp_idle_deadline(idle_deadline, async {
                            apply_tcp_bandwidth(&rate_limit_ctx, &request_limits, n).await?;
                            let data = encode_connect_tcp_data(&tcp_buf[..n])?;
                            req_send.send_data(data).await?;
                            Ok::<(), anyhow::Error>(())
                        })
                        .await;
                        if let Err(err) = result {
                            reset_stream(&mut req_send, &mut req_recv);
                            return Err(err);
                        }
                        idle_deadline = crate::runtime::tokio_deadline_after(idle_timeout);
                    }
                    Err(err) => {
                        // Abrupt TCP closure maps to H3_CONNECT_ERROR, never clean FIN.
                        reset_stream(&mut req_send, &mut req_recv);
                        return Err(err.into());
                    }
                }
            }
        }
    }
    Ok(())
}

async fn with_connect_tcp_idle_deadline<T>(
    deadline: tokio::time::Instant,
    operation: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    timeout_at(deadline, operation)
        .await
        .map_err(|_| anyhow!("CONNECT-TCP idle timeout"))?
}

async fn apply_tcp_bandwidth(
    ctx: &crate::rate_limit::RateLimitContext,
    limits: &crate::rate_limit::AppliedRateLimits,
    bytes: usize,
) -> Result<()> {
    let delay = limits
        .reserve_bytes(ctx, bytes as u64)
        .map_err(|_| anyhow!("CONNECT-TCP bandwidth quota exceeded"))?;
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn blocked_tcp_write_is_canceled_at_idle_deadline() {
        let (mut writer, _reader) = tokio::io::duplex(1);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(5);
        let result = with_connect_tcp_idle_deadline(deadline, async {
            writer.write_all(&[0u8; 1024]).await?;
            Ok(())
        })
        .await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("idle timeout"));
    }
}
