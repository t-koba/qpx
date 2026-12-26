use super::super::{
    ReloadableReverse, record_reverse_connection_filter_block, reverse_quic_connection_filter_match,
};
use crate::server::control::SidecarControl;
use crate::udp_session_handoff::{
    ExportedQuicConnectionId, ReversePassthroughListenerRestore, ReversePassthroughSessionRestore,
    UdpSessionRestoreState,
};
use crate::udp_socket_handoff::duplicate_tokio_udp_socket;
use anyhow::{Result, anyhow};
use qpx_core::config::ReverseHttp3Config;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Duration, Instant, MissedTickBehavior};

mod index;

use self::index::{PassthroughSession, QuicConnectionId, SessionTouch, SharedSessionIndex};

const UNSPECIFIED_V4: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
const UNSPECIFIED_V6: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);

pub(crate) struct Http3PassthroughRuntime {
    pub(crate) reverse: ReloadableReverse,
    pub(crate) upstream_resolve_timeout: Duration,
    pub(crate) shutdown: watch::Receiver<SidecarControl>,
    pub(crate) listener_socket: std::net::UdpSocket,
    pub(crate) restore: Option<ReversePassthroughListenerRestore>,
    pub(crate) export_sink: Arc<Mutex<UdpSessionRestoreState>>,
}

struct PassthroughRelayContext {
    listener: Arc<UdpSocket>,
    sessions: Arc<SharedSessionIndex>,
    session_id: u64,
    upstream: Arc<UdpSocket>,
    client_addr: SocketAddr,
    touch_tx: mpsc::Sender<SessionTouch>,
    idle_timeout: Duration,
    run_started: Instant,
    max_amplification: u64,
}

fn instant_to_millis(start: Instant, now: Instant) -> u64 {
    now.duration_since(start).as_millis() as u64
}

fn queue_session_touch(
    touch_tx: &mpsc::Sender<SessionTouch>,
    session_id: u64,
    session: &PassthroughSession,
    seen_ms: u64,
) {
    if session.should_queue_touch(seen_ms) {
        let _ = touch_tx.try_send(SessionTouch {
            seen_ms,
            session_id,
        });
    }
}

pub(crate) async fn run_http3_passthrough(
    listen_addr: SocketAddr,
    upstreams: Vec<String>,
    cfg: &ReverseHttp3Config,
    runtime: Http3PassthroughRuntime,
) -> Result<()> {
    let Http3PassthroughRuntime {
        reverse,
        upstream_resolve_timeout,
        mut shutdown,
        listener_socket,
        restore,
        export_sink,
    } = runtime;
    let mut upstream_addrs = Vec::with_capacity(upstreams.len());
    for upstream in upstreams {
        // Packet relay has no dial to stagger; flatten every resolved
        // address so sessions spread over the upstream's whole answer.
        upstream_addrs.extend(
            crate::upstream::origin::resolve_upstream_socket_addrs(
                &upstream,
                443,
                upstream_resolve_timeout,
            )
            .await?,
        );
    }
    if upstream_addrs.is_empty() {
        return Err(anyhow!(
            "reverse HTTP/3 passthrough requires at least one upstream"
        ));
    }
    listener_socket.set_nonblocking(true)?;
    let listener = Arc::new(UdpSocket::from_std(listener_socket)?);
    let sessions = Arc::new(SharedSessionIndex::new());
    let max_sessions = cfg.passthrough_max_sessions.max(1);
    let (touch_tx, touch_rx) =
        mpsc::channel::<SessionTouch>(max_sessions.saturating_mul(2).max(64));
    let idle_timeout = Duration::from_secs(cfg.passthrough_idle_timeout_secs.max(1));
    let idle_timeout_ms = idle_timeout.as_millis() as u64;
    let max_new_per_sec = cfg.passthrough_max_new_sessions_per_sec.max(1);
    let min_client_bytes = cfg.passthrough_min_client_bytes.max(1);
    let max_amplification = cfg.passthrough_max_amplification.max(1) as u64;
    let mut next_session_id = 1u64;
    let run_started = restore
        .as_ref()
        .map(|state| run_started_from_exported_elapsed(state.exported_elapsed_ms))
        .unwrap_or_else(Instant::now);

    let mut cleanup = tokio::time::interval(Duration::from_secs(1));
    cleanup.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let mut buf = vec![0u8; 65535];
    if let Some(restore) = restore {
        next_session_id = restore_passthrough_sessions(
            listener.clone(),
            sessions.clone(),
            &touch_tx,
            restore,
            idle_timeout,
            run_started,
            max_amplification,
        )
        .await?;
    }
    let mut ctx = PassthroughPacketContext {
        listener: listener.clone(),
        sessions: sessions.clone(),
        touch_tx,
        touch_rx,
        upstream_addrs,
        rr_counter: 0,
        max_sessions,
        idle_timeout,
        max_new_per_sec,
        min_client_bytes,
        max_amplification,
        run_started,
        new_window_start: Instant::now(),
        new_sessions_in_window: 0,
        next_session_id,
    };
    let stopped = loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                let stop_mode = if changed.is_err() {
                    SidecarControl::Stop
                } else {
                    *shutdown.borrow()
                };
                if stop_mode.should_stop() {
                    break Ok(stop_mode.should_export());
                }
            },
            _ = cleanup.tick() => {
                cleanup_sessions(&sessions, &mut ctx.touch_rx, run_started, idle_timeout_ms);
            },
            recv = listener.recv_from(&mut buf) => {
                let (n, client_addr) = match recv {
                    Ok(packet) => packet,
                    Err(err) if crate::udp_bindings::retry_listener_receive(&err) => continue,
                    Err(err) => break Err(err),
                };
                let payload = &buf[..n];
                if let Some((stage, matched_rule, sni)) = reverse_quic_connection_filter_match(
                    &reverse, client_addr, listen_addr.port(), payload,
                ) {
                    record_reverse_connection_filter_block(
                        &reverse, client_addr, listen_addr.port(), stage,
                        matched_rule.as_str(), sni.as_deref(),
                    );
                    continue;
                }
                if let Err(err) = handle_client_packet(&mut ctx, client_addr, payload).await {
                    tracing::debug!(error = %err, "reverse QUIC upstream datagram failed");
                }
            },
        }
    };
    drain_passthrough_sessions(
        reverse.name.as_ref(),
        listen_addr,
        sessions,
        run_started,
        matches!(stopped, Ok(true)),
        export_sink.as_ref(),
    )
    .await?;
    stopped?;
    Ok(())
}

fn cleanup_sessions(
    sessions: &SharedSessionIndex,
    touch_rx: &mut mpsc::Receiver<SessionTouch>,
    run_started: Instant,
    idle_timeout_ms: u64,
) {
    let now_ms = instant_to_millis(run_started, Instant::now());
    sessions.drain_session_touches(touch_rx);
    let expired = sessions.evict_expired(now_ms, idle_timeout_ms);
    for session in expired {
        session.relay_task.abort();
    }
}

struct PassthroughPacketContext {
    listener: Arc<UdpSocket>,
    sessions: Arc<SharedSessionIndex>,
    touch_tx: mpsc::Sender<SessionTouch>,
    touch_rx: mpsc::Receiver<SessionTouch>,
    upstream_addrs: Vec<SocketAddr>,
    rr_counter: usize,
    max_sessions: usize,
    idle_timeout: Duration,
    max_new_per_sec: u64,
    min_client_bytes: usize,
    max_amplification: u64,
    run_started: Instant,
    new_window_start: Instant,
    new_sessions_in_window: u64,
    next_session_id: u64,
}

async fn handle_client_packet(
    ctx: &mut PassthroughPacketContext,
    client_addr: SocketAddr,
    payload: &[u8],
) -> std::io::Result<()> {
    let now = Instant::now();
    let now_ms = instant_to_millis(ctx.run_started, now);
    if let Some((id, session)) = ctx
        .sessions
        .find_session_for_client_packet(client_addr, payload)
    {
        session.mark_client_seen(now_ms, payload.len() as u64);
        queue_session_touch(&ctx.touch_tx, id, session.as_ref(), now_ms);
        if ctx
            .sessions
            .client_packet_needs_index_update(id, session.as_ref(), payload)
        {
            ctx.sessions.observe_client_packet(id, payload);
        }
        if let Err(err) = session.socket.send(payload).await {
            if let Some(removed) = ctx.sessions.remove_session(id) {
                removed.relay_task.abort();
            }
            return Err(err);
        }
        return Ok(());
    }
    if payload.len() < ctx.min_client_bytes {
        return Ok(());
    }
    if now.duration_since(ctx.new_window_start) >= Duration::from_secs(1) {
        ctx.new_window_start = now;
        ctx.new_sessions_in_window = 0;
    }
    if ctx.new_sessions_in_window >= ctx.max_new_per_sec {
        return Ok(());
    }
    // Charge attempts even if the backend is unreachable.
    ctx.new_sessions_in_window += 1;
    let upstream_addr = ctx.upstream_addrs[ctx.rr_counter];
    ctx.rr_counter = (ctx.rr_counter + 1) % ctx.upstream_addrs.len();
    let bind_addr = if upstream_addr.is_ipv4() {
        UNSPECIFIED_V4
    } else {
        UNSPECIFIED_V6
    };
    let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
    socket.connect(upstream_addr).await?;
    // Only this loop admits sessions. Don't evict a live peer or start a
    // reply task until the first datagram has been accepted by the socket.
    socket.send(payload).await?;
    ctx.sessions.drain_session_touches(&mut ctx.touch_rx);
    while ctx.sessions.session_count() >= ctx.max_sessions {
        let Some(evicted) = ctx.sessions.evict_oldest() else {
            break;
        };
        evicted.relay_task.abort();
    }
    let session_id = ctx.next_session_id;
    ctx.next_session_id = ctx.next_session_id.wrapping_add(1);
    let session = Arc::new(PassthroughSession::new(
        socket.clone(),
        client_addr,
        now_ms,
        payload.len() as u64,
        0,
    ));
    ctx.sessions.insert_new(session_id, session.clone());
    ctx.sessions.observe_client_packet(session_id, payload);
    session
        .relay_task
        .attach(spawn_passthrough_upstream_relay(PassthroughRelayContext {
            listener: ctx.listener.clone(),
            sessions: ctx.sessions.clone(),
            session_id,
            upstream: socket,
            client_addr,
            touch_tx: ctx.touch_tx.clone(),
            idle_timeout: ctx.idle_timeout,
            run_started: ctx.run_started,
            max_amplification: ctx.max_amplification,
        }));
    Ok(())
}

fn run_started_from_exported_elapsed(exported_elapsed_ms: u64) -> Instant {
    Instant::now()
        .checked_sub(Duration::from_millis(exported_elapsed_ms))
        .unwrap_or_else(Instant::now)
}

async fn drain_passthrough_sessions(
    reverse_name: &str,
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
            .map_err(|err| anyhow!("reverse h3 passthrough relay join failed: {err}"))?;
    }
    if export && !drained.is_empty() {
        let exported_elapsed_ms = run_started.elapsed().as_millis() as u64;
        let mut restored = Vec::with_capacity(drained.len());
        for (session_id, session) in drained {
            restored.push(ReversePassthroughSessionRestore {
                session_id,
                upstream_local_addr: session
                    .socket
                    .local_addr()
                    .map_err(|err| anyhow!("failed to resolve passthrough local addr: {err}"))?,
                upstream_peer_addr: session
                    .socket
                    .peer_addr()
                    .map_err(|err| anyhow!("failed to resolve passthrough peer addr: {err}"))?,
                socket: duplicate_tokio_udp_socket(session.socket.as_ref())?,
                client_addr: session.client_addr,
                last_seen_ms: session.last_seen_ms(),
                bytes_in: session.bytes_in(),
                bytes_out: session.bytes_out(),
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
            });
        }
        export_sink
            .lock()
            .map_err(|_| anyhow!("reverse passthrough export lock poisoned"))?
            .insert_reverse_passthrough(
                reverse_name.to_string(),
                ReversePassthroughListenerRestore {
                    listen: listen_addr.to_string(),
                    exported_elapsed_ms,
                    sessions: restored,
                },
            );
    }
    Ok(())
}

async fn restore_passthrough_sessions(
    listener: Arc<UdpSocket>,
    sessions: Arc<SharedSessionIndex>,
    touch_tx: &mpsc::Sender<SessionTouch>,
    restore: ReversePassthroughListenerRestore,
    idle_timeout: Duration,
    run_started: Instant,
    max_amplification: u64,
) -> Result<u64> {
    let mut next_session_id = 1u64;
    for restored in restore.sessions {
        restored.socket.set_nonblocking(true).map_err(|err| {
            anyhow!("failed to set restored passthrough session nonblocking: {err}")
        })?;
        let socket = Arc::new(
            UdpSocket::from_std(restored.socket)
                .map_err(|err| anyhow!("failed to adopt restored passthrough session: {err}"))?,
        );
        let session = Arc::new(PassthroughSession::new(
            socket.clone(),
            restored.client_addr,
            restored.last_seen_ms,
            restored.bytes_in,
            restored.bytes_out,
        ));
        session
            .cid_state
            .set_client_cid_len_if_some(restored.client_cid_len);
        session
            .cid_state
            .set_server_cid_len_if_some(restored.server_cid_len);
        let cids = restored
            .cids
            .into_iter()
            .map(|cid| QuicConnectionId {
                len: cid.len,
                bytes: cid.bytes,
            })
            .collect::<Vec<_>>();
        sessions.insert_restored(restored.session_id, session.clone(), cids);
        let relay_task = spawn_passthrough_upstream_relay(PassthroughRelayContext {
            listener: listener.clone(),
            sessions: sessions.clone(),
            session_id: restored.session_id,
            upstream: socket,
            client_addr: restored.client_addr,
            touch_tx: touch_tx.clone(),
            idle_timeout,
            run_started,
            max_amplification,
        });
        session.relay_task.attach(relay_task);
        next_session_id = next_session_id.max(restored.session_id.wrapping_add(1));
    }
    Ok(next_session_id)
}

fn spawn_passthrough_upstream_relay(ctx: PassthroughRelayContext) -> JoinHandle<()> {
    let PassthroughRelayContext {
        listener,
        sessions,
        session_id,
        upstream,
        client_addr,
        touch_tx,
        idle_timeout,
        run_started,
        max_amplification,
    } = ctx;
    tokio::spawn(async move {
        let mut recv_buf = vec![0u8; 65535];
        loop {
            let Ok(Ok(n)) = tokio::time::timeout(idle_timeout, upstream.recv(&mut recv_buf)).await
            else {
                break;
            };
            let now_ms = instant_to_millis(run_started, Instant::now());
            let (allowed, needs_index_update) = {
                match sessions.session(session_id) {
                    Some(session) => {
                        session.mark_upstream_seen(now_ms);
                        queue_session_touch(&touch_tx, session_id, session.as_ref(), now_ms);
                        let allowed =
                            session.try_reserve_upstream_bytes(n as u64, max_amplification);
                        let needs_index_update = allowed
                            && sessions.upstream_packet_needs_index_update(
                                session_id,
                                session.as_ref(),
                                &recv_buf[..n],
                            );
                        (allowed, needs_index_update)
                    }
                    None => (false, false),
                }
            };
            if !allowed {
                continue;
            }
            if needs_index_update {
                sessions.observe_upstream_packet(session_id, &recv_buf[..n]);
            }
            if listener.send_to(&recv_buf[..n], client_addr).await.is_err() {
                break;
            }
        }
        let _ = sessions.remove_session(session_id);
    })
}

#[cfg(test)]
mod tests;
