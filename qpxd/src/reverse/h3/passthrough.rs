use super::super::{
    ReloadableReverse, record_reverse_connection_filter_block, reverse_quic_connection_filter_match,
};
use crate::server::control::SidecarControl;
use crate::udp_session_handoff::{
    ReversePassthroughListenerRestore, ReversePassthroughSessionRestore, UdpSessionRestoreState,
};
use anyhow::{Result, anyhow};
use qpx_core::config::ReverseHttp3Config;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::net::UdpSocket;
use tokio::sync::watch;

use tokio::time::{Duration, Instant, MissedTickBehavior};

mod index;

use self::index::{PassthroughSession, SharedSessionIndex};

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

pub(crate) async fn run_http3_passthrough(
    listen_addr: SocketAddr,
    upstreams: Vec<String>,
    cfg: &ReverseHttp3Config,
    runtime: Http3PassthroughRuntime,
) -> Result<()> {
    let Http3PassthroughRuntime {
        reverse,
        upstream_resolve_timeout,
        shutdown,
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
    let sessions = Arc::new(SharedSessionIndex::default());
    let max_sessions = cfg.passthrough_max_sessions.max(1);
    let idle_timeout_ms = cfg
        .passthrough_idle_timeout_secs
        .max(1)
        .saturating_mul(1000);
    let max_new_per_sec = cfg.passthrough_max_new_sessions_per_sec.max(1);
    let min_client_bytes = cfg.passthrough_min_client_bytes.max(1);
    let max_amplification = cfg.passthrough_max_amplification.max(1) as u64;
    let run_started = restore
        .as_ref()
        .map(|state| run_started_from_exported_elapsed(state.exported_elapsed_ms))
        .unwrap_or_else(Instant::now);

    let mut cleanup = tokio::time::interval(Duration::from_secs(1));
    cleanup.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let mut buf = vec![0u8; 65535];
    if let Some(restore) = restore {
        for restored in restore.sessions {
            restored.socket.set_nonblocking(true)?;
            let socket = UdpSocket::from_std(restored.socket)?;
            if crate::udp_bindings::targets_listener(&listener, &socket)? {
                continue;
            }
            let session = Arc::new(PassthroughSession::new(
                socket,
                restored.client_addr,
                restored.last_seen_ms,
                restored.bytes_in,
                restored.bytes_out,
            ));
            start_relay(
                &listener,
                &sessions,
                session,
                run_started,
                max_amplification,
            );
        }
    }
    let mut ctx = PassthroughPacketContext {
        listener: listener.clone(),
        sessions: sessions.clone(),
        upstream_addrs,
        rr_counter: 0,
        max_sessions,
        max_new_per_sec,
        min_client_bytes,
        max_amplification,
        run_started,
        new_window_start: Instant::now(),
        new_sessions_in_window: 0,
    };
    let stopped = SidecarControl::run_udp_until_stop(shutdown, async {
        loop {
            tokio::select! {
                biased;
                _ = cleanup.tick() => {
                    let now = run_started.elapsed().as_millis() as u64;
                    sessions.evict(max_sessions, now.saturating_sub(idle_timeout_ms));
                },
                recv = listener.recv_from(&mut buf) => {
                    let (n, client_addr) = match recv {
                        Ok(packet) => packet,
                        Err(err) if crate::udp_bindings::retry_listener_receive(&err) => continue,
                        Err(err) => return err,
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
        }
    })
    .await;
    drain_passthrough_sessions(
        reverse.name.as_ref(),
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

struct PassthroughPacketContext {
    listener: Arc<UdpSocket>,
    sessions: Arc<SharedSessionIndex>,
    upstream_addrs: Vec<SocketAddr>,
    rr_counter: usize,
    max_sessions: usize,
    max_new_per_sec: u64,
    min_client_bytes: usize,
    max_amplification: u64,
    run_started: Instant,
    new_window_start: Instant,
    new_sessions_in_window: u64,
}

async fn handle_client_packet(
    ctx: &mut PassthroughPacketContext,
    client_addr: SocketAddr,
    payload: &[u8],
) -> std::io::Result<()> {
    let now = Instant::now();
    let now_ms = now.duration_since(ctx.run_started).as_millis() as u64;
    if let Some(session) = ctx.sessions.session(client_addr) {
        session.mark_client_seen(now_ms, payload.len() as u64);
        if let Err(err) = session.socket.send(payload).await {
            ctx.sessions.remove(&session);
            session.relay_task.abort();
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
    let socket = UdpSocket::bind(bind_addr).await?;
    socket.connect(upstream_addr).await?;
    if crate::udp_bindings::targets_listener(&ctx.listener, &socket)? {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "HTTP/3 passthrough upstream points back to the listener",
        ));
    }
    // Only this loop admits sessions. Don't evict a live peer or start a
    // reply task until the first datagram has been accepted by the socket.
    socket.send(payload).await?;
    ctx.sessions.evict(ctx.max_sessions - 1, 0);
    let session = Arc::new(PassthroughSession::new(
        socket,
        client_addr,
        now_ms,
        payload.len() as u64,
        0,
    ));
    start_relay(
        &ctx.listener,
        &ctx.sessions,
        session,
        ctx.run_started,
        ctx.max_amplification,
    );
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
    for session in &drained {
        session.relay_task.abort();
    }
    for session in &drained {
        session
            .relay_task
            .join()
            .await
            .map_err(|err| anyhow!("reverse h3 passthrough relay join failed: {err}"))?;
    }
    if export && !drained.is_empty() {
        let exported_elapsed_ms = run_started.elapsed().as_millis() as u64;
        let mut restored = Vec::with_capacity(drained.len());
        for session in drained {
            let session = Arc::try_unwrap(session)
                .map_err(|_| anyhow!("passthrough session still shared after drain"))?;
            restored.push(ReversePassthroughSessionRestore {
                upstream_local_addr: session
                    .socket
                    .local_addr()
                    .map_err(|err| anyhow!("failed to resolve passthrough local addr: {err}"))?,
                upstream_peer_addr: session
                    .socket
                    .peer_addr()
                    .map_err(|err| anyhow!("failed to resolve passthrough peer addr: {err}"))?,
                client_addr: session.client_addr,
                last_seen_ms: session.last_seen_ms(),
                bytes_in: session.bytes_in(),
                bytes_out: session.bytes_out(),
                socket: session.socket.into_std()?,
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

fn start_relay(
    listener: &Arc<UdpSocket>,
    sessions: &Arc<SharedSessionIndex>,
    session: Arc<PassthroughSession>,
    run_started: Instant,
    max_amplification: u64,
) {
    sessions.insert(session.clone());
    let listener = listener.clone();
    let sessions = Arc::downgrade(sessions);
    let relay = session.clone();
    session.relay_task.attach(tokio::spawn(async move {
        let mut buf = vec![0; 65535];
        while let Ok(n) = relay.socket.recv(&mut buf).await {
            if !relay.try_reserve_upstream_bytes(n as u64, max_amplification) {
                continue;
            }
            relay.mark_upstream_seen(run_started.elapsed().as_millis() as u64);
            if listener
                .send_to(&buf[..n], relay.client_addr)
                .await
                .is_err()
            {
                break;
            }
        }
        if let Some(index) = sessions.upgrade() {
            index.remove(&relay);
        }
    }));
}

#[cfg(test)]
mod tests;
