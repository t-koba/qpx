use super::session::SharedSessionIndex;
use super::{
    TransparentUdpSession, TransparentUdpSessionInit, UNSPECIFIED_V4, UNSPECIFIED_V6,
    spawn_transparent_udp_relay,
};
use crate::http::dispatch::{DispatchOutcome, ProxyKind};
use crate::policy_context::{
    AuditRecord, DecisionServiceEnforcement, DecisionServiceInput, DecisionServiceMode,
    emit_audit_log, enforce_decision_service, prepare_decision_service_allow,
};
use crate::rate_limit::{AppliedRateLimits, RateLimitContext, TransportScope};
use crate::runtime::Runtime;
use crate::transparent::destination::ConnectTarget;
use anyhow::{Result, anyhow};
use qpx_core::config::ActionKind;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::time::{Duration, Instant, timeout};

mod rule_eval;

use self::rule_eval::{UdpRuleEvaluation, prepare_udp_rule_evaluation};

pub(super) struct NewUdpSessionContext<'a> {
    pub(super) listener_socket: Arc<UdpSocket>,
    pub(super) sessions: Arc<SharedSessionIndex>,
    pub(super) session_id: u64,
    pub(super) listener_name: &'a str,
    pub(super) runtime: Runtime,
    pub(super) client_addr: SocketAddr,
    pub(super) original_target: Option<SocketAddr>,
    pub(super) packet: &'a [u8],
    pub(super) run_started: Instant,
    pub(super) idle_timeout: Duration,
}

struct StartUdpSessionInput<'a> {
    listener_socket: Arc<UdpSocket>,
    sessions: Arc<SharedSessionIndex>,
    session_id: u64,
    client_addr: SocketAddr,
    connect_target: ConnectTarget,
    original_target: Option<SocketAddr>,
    matched_rule: Option<&'a str>,
    rate_limit_profile: Option<String>,
    request_limits: AppliedRateLimits,
    rate_limit_ctx: RateLimitContext,
    concurrency_permits: crate::rate_limit::ConcurrencyPermits,
    packet: &'a [u8],
    run_started: Instant,
    idle_timeout: Duration,
    upstream_timeout: Duration,
}

pub(super) async fn handle_new_udp_session(ctx: NewUdpSessionContext<'_>) -> Result<&'static str> {
    let NewUdpSessionContext {
        listener_socket,
        sessions,
        session_id,
        listener_name,
        runtime,
        client_addr,
        original_target,
        packet,
        run_started,
        idle_timeout,
    } = ctx;
    let state = runtime.state();
    let base_plan = state
        .plan
        .ingress_edge_execution_plan(listener_name, None)
        .ok_or_else(|| anyhow!("listener plan not found"))?;
    let effective_policy = base_plan.policy_context.clone();
    let engine = state.policy.rule_engine_for_listener(listener_name)?;

    let UdpRuleEvaluation {
        connect_target,
        host_for_match_owned,
        authority,
        identity,
        sni,
        outcome,
        request_limit_ctx,
        mut request_limits,
    } = match prepare_udp_rule_evaluation(
        &state,
        engine,
        listener_name,
        client_addr,
        original_target,
        packet,
        base_plan.destination_resolution.as_ref(),
    )? {
        Some(evaluation) => evaluation,
        None => return Ok("blocked"),
    };

    let auth_required = outcome.auth.map(|a| !a.require.is_empty()).unwrap_or(false);
    if auth_required || matches!(outcome.action.kind, ActionKind::Block) {
        let log_context = identity.to_log_context(outcome.matched_rule, None, None);
        emit_audit_log(
            &state,
            AuditRecord {
                kind: ProxyKind::Transparent,
                name: listener_name,
                remote_ip: client_addr.ip(),
                host: host_for_match_owned.as_deref(),
                sni: sni.as_deref(),
                method: None,
                path: None,
                outcome: DispatchOutcome::Block,
                status: None,
                matched_rule: outcome.matched_rule,
                matched_route: None,
                decision_service_policy_id: None,
            },
            &log_context,
        );
        return Ok("blocked");
    }

    let decision_service = enforce_decision_service(
        &state,
        &effective_policy,
        DecisionServiceInput {
            mode: DecisionServiceMode::TransparentUdp,
            proxy_kind: ProxyKind::Transparent,
            proxy_name: state.plan.identity.proxy_name.as_ref(),
            scope_name: listener_name,
            remote_ip: client_addr.ip(),
            dst_port: Some(connect_target.port()),
            host: host_for_match_owned.as_deref(),
            sni: sni.as_deref(),
            method: None,
            path: None,
            uri: None,
            matched_rule: outcome.matched_rule,
            matched_route: None,
            action: Some(outcome.action),
            headers: None,
            identity: &identity,
        },
    )
    .await?;
    let decision_service_policy_id = decision_service.policy_id().map(str::to_owned);
    let decision_service_policy_tags = decision_service.policy_tags().to_vec();
    let rate_limit_profile;
    let mut log_context = identity.to_log_context(
        outcome.matched_rule,
        None,
        decision_service_policy_id.as_deref(),
    );
    log_context.policy_tags = decision_service_policy_tags;
    let emit_decision_audit = |audit_outcome| {
        emit_audit_log(
            &state,
            AuditRecord {
                kind: ProxyKind::Transparent,
                name: listener_name,
                remote_ip: client_addr.ip(),
                host: host_for_match_owned.as_deref(),
                sni: sni.as_deref(),
                method: None,
                path: None,
                outcome: audit_outcome,
                status: None,
                matched_rule: outcome.matched_rule,
                matched_route: None,
                decision_service_policy_id: decision_service_policy_id.as_deref(),
            },
            &log_context,
        );
    };
    let mut action = outcome.action.clone();
    let timeout_override = match decision_service {
        DecisionServiceEnforcement::Continue(allow) => {
            let allow =
                prepare_decision_service_allow(allow, DecisionServiceMode::TransparentUdp, None)?;
            if request_limits
                .merge_profile_and_check(
                    &state.policy.rate_limiters,
                    allow.rate_limit_profile.as_deref(),
                    TransportScope::Udp,
                    &request_limit_ctx,
                    1,
                )?
                .is_some()
            {
                return Ok("blocked");
            }
            rate_limit_profile = allow.rate_limit_profile.clone();
            allow.apply_action_overrides(&mut action);
            allow.timeout_override
        }
        DecisionServiceEnforcement::Deny(_) => {
            emit_decision_audit(DispatchOutcome::DecisionServiceDeny);
            return Ok("blocked");
        }
    };

    if matches!(
        action.kind,
        ActionKind::Inspect | ActionKind::Respond | ActionKind::Block
    ) {
        emit_decision_audit(DispatchOutcome::Block);
        return Ok("blocked");
    }

    let rate_limit_ctx = RateLimitContext::from_identity(
        client_addr.ip(),
        &identity,
        outcome.matched_rule,
        Some(authority.as_str()),
    );
    let concurrency_permits = match request_limits.acquire_concurrency(&rate_limit_ctx) {
        Some(permits) => permits,
        None => return Ok("blocked"),
    };
    let upstream_timeout = timeout_override.unwrap_or_else(|| {
        Duration::from_millis(state.plan.limits.timeouts.upstream_http_timeout_ms)
    });
    let started = start_udp_session(StartUdpSessionInput {
        listener_socket,
        sessions,
        session_id,
        client_addr,
        connect_target,
        original_target,
        matched_rule: outcome.matched_rule,
        rate_limit_profile,
        request_limits,
        rate_limit_ctx,
        concurrency_permits,
        packet,
        run_started,
        idle_timeout,
        upstream_timeout,
    })
    .await?;
    if !started {
        return Ok("blocked");
    }
    emit_decision_audit(DispatchOutcome::Allow);
    Ok("tunneled")
}

async fn start_udp_session(input: StartUdpSessionInput<'_>) -> Result<bool> {
    let udp = connect_udp_target(&input.connect_target, input.upstream_timeout).await?;
    if targets_listener(&input.listener_socket, &udp)? {
        return Ok(false);
    }
    let Ok(delay) = apply_udp_bandwidth_controls(
        &input.rate_limit_ctx,
        &input.request_limits,
        input.packet.len() as u64,
    ) else {
        return Ok(false);
    };
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    udp.send(input.packet).await?;
    let session = Arc::new(TransparentUdpSession::new(TransparentUdpSessionInit {
        socket: udp,
        client_addr: input.client_addr,
        original_target: input.original_target,
        matched_rule: input.matched_rule.map(str::to_string),
        rate_limit_profile: input.rate_limit_profile,
        seen_ms: input.run_started.elapsed().as_millis() as u64,
        limits: input.request_limits,
        rate_limit_ctx: input.rate_limit_ctx,
        concurrency_permits: input.concurrency_permits,
    }));
    input.sessions.insert(input.session_id, session.clone());
    input
        .sessions
        .observe_client_packet(input.session_id, input.packet);
    let relay_task = spawn_transparent_udp_relay(
        input.listener_socket,
        &input.sessions,
        input.session_id,
        session.clone(),
        input.idle_timeout,
        input.run_started,
    );
    session.relay_task.attach(relay_task);
    Ok(true)
}

async fn connect_udp_target(target: &ConnectTarget, timeout_dur: Duration) -> Result<UdpSocket> {
    let addr = match target {
        ConnectTarget::Socket(addr) => *addr,
        ConnectTarget::HostPort(host, port) => {
            timeout(timeout_dur, tokio::net::lookup_host((host.as_str(), *port)))
                .await??
                .next()
                .ok_or_else(|| anyhow!("no UDP target address resolved for {}:{}", host, port))?
        }
    };
    let udp = UdpSocket::bind(if addr.is_ipv4() {
        UNSPECIFIED_V4
    } else {
        UNSPECIFIED_V6
    })
    .await?;
    timeout(timeout_dur, udp.connect(addr)).await??;
    Ok(udp)
}

// Check the actual peer after DNS and routing, before sending any packet.
// A wildcard bind receives concrete local destinations, not the wildcard IP.
pub(super) fn targets_listener(
    listener: &UdpSocket,
    upstream: &UdpSocket,
) -> std::io::Result<bool> {
    let bound = listener.local_addr()?;
    let peer = upstream.peer_addr()?;
    if peer.port() != bound.port() {
        return Ok(false);
    }
    let ip = peer.ip().to_canonical();
    if !bound.ip().is_unspecified() {
        return Ok(ip == bound.ip().to_canonical());
    }
    if bound.is_ipv4() != ip.is_ipv4()
        && (bound.is_ipv4() || socket2::SockRef::from(listener).only_v6()?)
    {
        return Ok(false);
    }
    Ok(ip.is_loopback() || ip == upstream.local_addr()?.ip().to_canonical())
}

pub(super) fn apply_udp_bandwidth_controls(
    ctx: &RateLimitContext,
    limits: &AppliedRateLimits,
    bytes: u64,
) -> Result<Duration, ()> {
    limits.reserve_bytes(ctx, bytes)
}
