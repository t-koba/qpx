#[cfg(test)]
use super::quic::extract_quic_client_hello_info;
use crate::http::metrics as http_metrics;
use crate::runtime::Runtime;
use crate::server::control::SidecarControl;
use crate::udp_session_handoff::{
    ExportedQuicConnectionId, TransparentUdpListenerRestore, TransparentUdpSessionRestore,
    UdpSessionRestoreState,
};
use anyhow::{Context, Result, anyhow};
use futures_util::{StreamExt, stream::FuturesUnordered};
use qpx_core::config::IngressEdgeConfig;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::{Duration, Instant};
use tracing::{info, warn};

mod dispatch;
mod scheduler;
mod session;
use self::dispatch::{NewUdpSessionContext, apply_udp_bandwidth_controls, handle_new_udp_session};
use self::scheduler::{DatagramScheduler, PendingDatagram};
use self::session::{SharedSessionIndex, TransparentUdpSession, TransparentUdpSessionInit};
use super::udp_socket::{bind_udp_listener, recv_transparent_datagram};

const UNSPECIFIED_V4: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
const UNSPECIFIED_V6: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);

pub(super) async fn run_transparent_udp_listener(
    listener: IngressEdgeConfig,
    runtime: Runtime,
    shutdown: watch::Receiver<SidecarControl>,
    inherited_socket: Option<std::net::UdpSocket>,
    restore: Option<TransparentUdpListenerRestore>,
    export_sink: Arc<Mutex<UdpSessionRestoreState>>,
) -> Result<()> {
    let listen_addr: SocketAddr = listener
        .http3
        .as_ref()
        .and_then(|cfg| cfg.listen.clone())
        .unwrap_or_else(|| listener.listen.clone())
        .parse()?;
    let socket = Arc::new(match inherited_socket {
        Some(socket) => {
            socket
                .set_nonblocking(true)
                .context("failed to set inherited transparent UDP socket nonblocking")?;
            UdpSocket::from_std(socket)
                .context("failed to adopt inherited transparent UDP socket")?
        }
        None => bind_udp_listener(listen_addr, runtime.state().plan.limits.general.reuse_port)?,
    });
    let sessions = Arc::new(SharedSessionIndex::new());
    let idle_timeout = Duration::from_millis(
        runtime
            .state()
            .plan
            .limits
            .timeouts
            .tunnel_idle_timeout_ms
            .max(1),
    );
    let run_started = restore
        .as_ref()
        .map(|state| run_started_from_exported_elapsed(state.exported_elapsed_ms))
        .unwrap_or_else(Instant::now);
    let listener_name = listener.name.clone();

    info!(
        listener = %listener.name,
        addr = %listen_addr,
        "transparent UDP/QUIC listener starting"
    );

    let mut next_session_id = 1u64;
    if let Some(restore) = restore {
        next_session_id = restore_transparent_udp_sessions(
            listener_name.as_str(),
            socket.clone(),
            sessions.clone(),
            &runtime,
            restore,
            idle_timeout,
            run_started,
        )
        .await?;
    }
    let mut buf = vec![0u8; 65535];
    let stopped = SidecarControl::run_udp_until_stop(shutdown, async {
        // Keep lane futures inside the cancellable loop so their session Arcs
        // are gone before the upgrade drain tries to unwrap each session.
        let udp_limits = runtime.state().plan.limits.transparent_udp;
        let mut scheduler = DatagramScheduler::new(
            udp_limits.max_active_lanes,
            udp_limits.max_pending_datagrams,
            udp_limits.max_pending_per_lane,
        );
        let mut in_flight = FuturesUnordered::new();

        loop {
            tokio::select! {
                recv = recv_transparent_datagram(socket.as_ref(), &mut buf) => {
                    let (n, client_addr, original_target) = match recv {
                        Ok(packet) => packet,
                        Err(err) if crate::udp_bindings::retry_listener_receive(&err) => continue,
                        Err(err) => return err,
                    };
                    let started = std::time::Instant::now();
                    if !scheduler.enqueue(client_addr, original_target, &buf[..n], started) {
                        record_udp_result(&runtime, "overloaded", started);
                    }
                }
                Some((lane, result, started)) = in_flight.next(), if !in_flight.is_empty() => {
                    scheduler.complete(lane);
                    record_udp_result(&runtime, result, started);
                }
            }

            while let Some((lane, datagram)) = scheduler.take_ready() {
                let started = datagram.received_at;
                let session_id = next_session_id;
                next_session_id = next_session_id.wrapping_add(1);
                let listener_socket = socket.clone();
                let sessions = sessions.clone();
                let listener_name = listener_name.clone();
                let runtime = runtime.clone();
                in_flight.push(async move {
                    let result = process_pending_datagram(PendingUdpDatagramContext {
                        listener_socket,
                        sessions,
                        session_id,
                        listener_name,
                        runtime,
                        datagram,
                        run_started,
                        idle_timeout,
                    })
                    .await;
                    (lane, result, started)
                });
            }
        }
    })
    .await;
    drain_transparent_udp_sessions(
        listener_name.as_str(),
        listen_addr,
        sessions,
        run_started,
        matches!(stopped, Ok(SidecarControl::ExportForUpgrade)),
        export_sink.as_ref(),
    )
    .await?;
    stopped?;
    Ok(())
}

struct PendingUdpDatagramContext {
    listener_socket: Arc<UdpSocket>,
    sessions: Arc<SharedSessionIndex>,
    session_id: u64,
    listener_name: String,
    runtime: Runtime,
    datagram: PendingDatagram,
    run_started: Instant,
    idle_timeout: Duration,
}

async fn process_pending_datagram(ctx: PendingUdpDatagramContext) -> &'static str {
    let PendingUdpDatagramContext {
        listener_socket,
        sessions,
        session_id: new_session_id,
        listener_name,
        runtime,
        datagram,
        run_started,
        idle_timeout,
    } = ctx;
    let PendingDatagram {
        client_addr,
        original_target,
        packet,
        ..
    } = datagram;
    if let Some((session_id, session)) =
        sessions.find_session_for_client_packet(client_addr, original_target, &packet)
    {
        session.mark_seen(run_started.elapsed().as_millis() as u64);
        if let Ok(delay) = apply_udp_bandwidth_controls(
            &session.rate_limit_ctx,
            &session.limits,
            packet.len() as u64,
        ) {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if !delay.is_zero() && sessions.session(session_id).is_none() {
                "blocked"
            } else if let Err(err) = session.socket.send(&packet).await {
                warn!(
                    error = ?err,
                    client = %client_addr,
                    target = ?session.socket.peer_addr().ok(),
                    "transparent UDP upstream send failed"
                );
                if let Some(session) = sessions.remove_session(session_id) {
                    session.relay_task.abort();
                }
                "error"
            } else {
                if original_target.is_none() {
                    sessions.observe_client_packet(session_id, &packet);
                }
                "tunneled"
            }
        } else {
            "blocked"
        }
    } else {
        match handle_new_udp_session(NewUdpSessionContext {
            listener_socket,
            sessions,
            session_id: new_session_id,
            listener_name: listener_name.as_str(),
            runtime,
            client_addr,
            original_target,
            packet: &packet,
            run_started,
            idle_timeout,
        })
        .await
        {
            Ok(result) => result,
            Err(err) => {
                warn!(error = ?err, "transparent UDP session setup failed");
                "error"
            }
        }
    }
}

fn record_udp_result(runtime: &Runtime, result: &'static str, started: std::time::Instant) {
    let state = runtime.state();
    http_metrics::transparent_request(&state.observability.metric_names, result, started.elapsed());
}

fn run_started_from_exported_elapsed(exported_elapsed_ms: u64) -> Instant {
    Instant::now()
        .checked_sub(Duration::from_millis(exported_elapsed_ms))
        .unwrap_or_else(Instant::now)
}

async fn drain_transparent_udp_sessions(
    listener_name: &str,
    listen_addr: SocketAddr,
    sessions: Arc<SharedSessionIndex>,
    run_started: Instant,
    export: bool,
    export_sink: &Mutex<UdpSessionRestoreState>,
) -> Result<()> {
    let drained = sessions.drain_all();
    for (_, session) in &drained {
        session.relay_task.abort();
    }
    for (_, session) in &drained {
        session
            .relay_task
            .join()
            .await
            .map_err(|err| anyhow!("transparent UDP relay join failed: {err}"))?;
    }
    if export && !drained.is_empty() {
        let exported_elapsed_ms = run_started.elapsed().as_millis() as u64;
        let mut restored = Vec::with_capacity(drained.len());
        for (session_id, session) in drained {
            let session = Arc::try_unwrap(session)
                .map_err(|_| anyhow!("transparent UDP session still shared after drain"))?;
            restored.push(TransparentUdpSessionRestore {
                session_id,
                upstream_local_addr: session
                    .socket
                    .local_addr()
                    .context("failed to resolve transparent UDP upstream local addr")?,
                upstream_peer_addr: session
                    .socket
                    .peer_addr()
                    .context("failed to resolve transparent UDP upstream peer addr")?,
                client_addr: session.client_addr,
                last_seen_ms: session.last_seen_ms(),
                client_cid_len: session.cid_state.client_cid_len(),
                server_cid_len: session.cid_state.server_cid_len(),
                cids: session
                    .cid_state
                    .snapshot_cids()
                    .into_iter()
                    .map(|cid| ExportedQuicConnectionId {
                        len: cid.len,
                        bytes: cid.bytes,
                    })
                    .collect(),
                socket: session.socket.into_std()?,
                original_target: session.original_target,
                matched_rule: session.matched_rule,
                rate_limit_profile: session.rate_limit_profile,
                rate_limit_ctx: session.rate_limit_ctx,
            });
        }
        export_sink
            .lock()
            .map_err(|_| anyhow!("transparent export lock poisoned"))?
            .insert_transparent(
                listener_name.to_string(),
                TransparentUdpListenerRestore {
                    listen: listen_addr.to_string(),
                    exported_elapsed_ms,
                    sessions: restored,
                },
            );
    }
    Ok(())
}

async fn restore_transparent_udp_sessions(
    listener_name: &str,
    listener_socket: Arc<UdpSocket>,
    sessions: Arc<SharedSessionIndex>,
    runtime: &Runtime,
    restore: TransparentUdpListenerRestore,
    idle_timeout: Duration,
    run_started: Instant,
) -> Result<u64> {
    let mut next_session_id = 1u64;
    for restored in restore.sessions {
        restored
            .socket
            .set_nonblocking(true)
            .context("failed to set restored transparent UDP session nonblocking")?;
        let socket = UdpSocket::from_std(restored.socket)
            .context("failed to adopt restored transparent UDP session socket")?;
        if crate::udp_bindings::targets_listener(&listener_socket, &socket)? {
            continue;
        }
        let state = runtime.state();
        let selected_plan = state
            .plan
            .ingress_edge_execution_plan(listener_name, restored.matched_rule.as_deref())
            .ok_or_else(|| anyhow!("compiled transparent UDP execution plan not found"))?;
        let limits = state.policy.rate_limiters.collect_plan_with_profile(
            &selected_plan.rate_limits,
            restored.rate_limit_profile.as_deref(),
            crate::rate_limit::TransportScope::Udp,
        )?;
        let concurrency_permits = limits
            .acquire_concurrency(&restored.rate_limit_ctx)
            .ok_or_else(|| anyhow!("failed to reacquire transparent UDP concurrency permit"))?;
        let session = Arc::new(TransparentUdpSession::new(TransparentUdpSessionInit {
            socket,
            client_addr: restored.client_addr,
            original_target: restored.original_target,
            matched_rule: restored.matched_rule,
            rate_limit_profile: restored.rate_limit_profile,
            seen_ms: restored.last_seen_ms,
            limits,
            rate_limit_ctx: restored.rate_limit_ctx,
            concurrency_permits,
        }));
        session
            .cid_state
            .set_client_cid_len_if_some(restored.client_cid_len);
        session
            .cid_state
            .set_server_cid_len_if_some(restored.server_cid_len);
        let cids = restored
            .cids
            .into_iter()
            .map(|cid| session::QuicConnectionId {
                len: cid.len,
                bytes: cid.bytes,
            })
            .collect::<Vec<_>>();
        sessions.insert_restored(restored.session_id, session.clone(), cids);
        let relay_task = spawn_transparent_udp_relay(
            listener_socket.clone(),
            &sessions,
            restored.session_id,
            session.clone(),
            idle_timeout,
            run_started,
        );
        session.relay_task.attach(relay_task);
        next_session_id = next_session_id.max(restored.session_id.wrapping_add(1));
    }
    Ok(next_session_id)
}

fn spawn_transparent_udp_relay(
    listener_socket: Arc<UdpSocket>,
    sessions: &Arc<SharedSessionIndex>,
    session_id: u64,
    session: Arc<TransparentUdpSession>,
    idle_timeout: Duration,
    run_started: Instant,
) -> tokio::task::JoinHandle<()> {
    let sessions = Arc::downgrade(sessions);
    tokio::spawn(async move {
        // One timer covers receive, pacing and send. Only recheck activity
        // at the previous deadline, not on every packet.
        let idle = async {
            loop {
                let age = run_started
                    .elapsed()
                    .saturating_sub(Duration::from_millis(session.last_seen_ms()));
                if age >= idle_timeout {
                    break;
                }
                tokio::time::sleep(idle_timeout - age).await;
            }
        };
        let relay = async {
            let mut buf = vec![0u8; 65535];
            while let Ok(n) = session.socket.recv(&mut buf).await {
                session.mark_seen(run_started.elapsed().as_millis() as u64);
                let Ok(delay) = apply_udp_bandwidth_controls(
                    &session.rate_limit_ctx,
                    &session.limits,
                    n as u64,
                ) else {
                    break;
                };
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                if session.original_target.is_none() {
                    let Some(index) = sessions.upgrade() else {
                        break;
                    };
                    index.observe_upstream_packet(session_id, &buf[..n]);
                }
                if listener_socket
                    .send_to(&buf[..n], session.client_addr)
                    .await
                    .is_err()
                {
                    break;
                }
            }
        };
        tokio::select! {
            biased;
            _ = idle => {},
            _ = relay => {},
        }
        if let Some(index) = sessions.upgrade() {
            index.remove_session(session_id);
        }
    })
}

#[cfg(test)]
mod tests;
