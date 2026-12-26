mod metrics;
mod packet_pool;
mod poller;
mod queue;
mod rate_limiter;

use super::endpoint::{QuinnEndpointSocket, QuinnUdpIngressFilter};
use super::frame::{BrokerFrame, InjectedPacket, OwnedTransmit, datagrams_for_transmit};
use super::routing::{SharedRouteState, is_quic_long_header};
use super::stream::{QuinnBrokerStream, TokioQuinnBrokerStream, tokio_broker_stream_from_std};
use super::tasks::{broker_writer_loop, local_remote_reader_loop, remote_broker_reader_loop};
use anyhow::{Result, anyhow};
use arc_swap::ArcSwapOption;
use bytes::Bytes;
use packet_pool::{PacketBufferPool, pooled_bytes_from_slice};
use poller::{SocketPoller, poll_injected_packets};
use queue::{
    EnqueueFailure, allow_source_datagram, enqueue_broker_frame, enqueue_injected_packet,
    packet_from_bytes, record_broker_drop,
};
use quinn::{AsyncUdpSocket, UdpPoller};
use rate_limiter::ShardedDatagramRateLimiter;
use std::fmt;
use std::io::{ErrorKind, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;

use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const BROKER_RECV_QUEUE_CAPACITY: usize = 4096;
const BROKER_FRAME_QUEUE_CAPACITY: usize = 4096;
const BROKER_SOURCE_RATE_SHARDS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QuinnBrokerKind {
    Forward,
    ReverseTerminate,
}

// Only endpoint and control handles own the task. The task may retain the
// socket state across awaits, but never the handle that stops it.
#[derive(Debug)]
pub(super) struct Broker<T> {
    state: Arc<T>,
    task: tokio::task::JoinHandle<()>,
}

impl<T> Drop for Broker<T> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone)]
pub(crate) struct LocalQuinnBrokerHandle {
    pub(super) kind: QuinnBrokerKind,
    pub(super) name: String,
    pub(super) socket: Arc<Broker<LocalBrokerSocket>>,
}

impl LocalQuinnBrokerHandle {
    pub(crate) fn detach_remote(&self) {
        self.socket.state.remote.store(None);
    }
}

pub(super) fn new_local_broker_socket(
    name: &str,
    kind: QuinnBrokerKind,
    std_socket: std::net::UdpSocket,
    filter: Arc<dyn QuinnUdpIngressFilter>,
) -> Result<(QuinnEndpointSocket, LocalQuinnBrokerHandle)> {
    std_socket.set_nonblocking(true)?;
    let state = Arc::new(LocalBrokerSocket::new(std_socket, filter)?);
    let task = tokio::spawn(state.clone().receive());
    let socket = Arc::new(Broker { state, task });
    Ok((
        QuinnEndpointSocket::new(socket.clone()),
        LocalQuinnBrokerHandle {
            kind,
            name: name.to_string(),
            socket,
        },
    ))
}

pub(super) fn new_remote_broker_socket(
    std_socket: std::net::UdpSocket,
    inherited_stream: QuinnBrokerStream,
    filter: Arc<dyn QuinnUdpIngressFilter>,
) -> Result<QuinnEndpointSocket> {
    std_socket.set_nonblocking(true)?;
    let _ = std_socket.local_addr()?;
    let state = Arc::new(RemoteBrokerSocket::new(std_socket, filter)?);
    let stream = tokio_broker_stream_from_std(inherited_stream)?;
    let (writer, frames) = mpsc::channel(BROKER_FRAME_QUEUE_CAPACITY);
    state.outbound_writer.store(Some(Arc::new(writer)));
    let task = tokio::spawn(state.clone().receive(stream, frames));
    Ok(QuinnEndpointSocket::new(Arc::new(Broker { state, task })))
}

// UdpSocketState can enable GRO. recv_from would discard the stride and
// present multiple datagrams as one to the ingress filter and QUIC router.
async fn receive_datagrams(
    io: &UdpSocket,
    state: &quinn::udp::UdpSocketState,
    mut handle: impl FnMut(SocketAddr, &[u8]),
) {
    let mut scratch = vec![0; u16::MAX as usize];
    loop {
        let mut meta = [quinn::udp::RecvMeta::default()];
        let received = io
            .async_io(Interest::READABLE, || {
                state.recv(io.into(), &mut [IoSliceMut::new(&mut scratch)], &mut meta)
            })
            .await;
        match received {
            Err(_) => return,
            Ok(0) => continue,
            Ok(_) => {
                let [packet] = meta;
                for segment in scratch[..packet.len].chunks(packet.stride.max(1)) {
                    handle(packet.addr, segment);
                }
            }
        }
    }
}

struct Attachment {
    route: Arc<SharedRouteState>,
    writer: mpsc::Sender<BrokerFrame>,
    _stop: tokio::sync::oneshot::Sender<()>,
}

pub(super) struct LocalBrokerSocket {
    io: Arc<UdpSocket>,
    inner: Arc<quinn::udp::UdpSocketState>,
    recv_tx: mpsc::Sender<InjectedPacket>,
    recv_rx: Mutex<mpsc::Receiver<InjectedPacket>>,
    source_limiter: ShardedDatagramRateLimiter,
    packet_pool: Arc<PacketBufferPool>,
    filter: Arc<dyn QuinnUdpIngressFilter>,
    local_route: SharedRouteState,
    remote: ArcSwapOption<Attachment>,
}

impl fmt::Debug for LocalBrokerSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalBrokerSocket").finish_non_exhaustive()
    }
}

impl LocalBrokerSocket {
    fn new(
        std_socket: std::net::UdpSocket,
        filter: Arc<dyn QuinnUdpIngressFilter>,
    ) -> Result<Self> {
        let io = Arc::new(UdpSocket::from_std(std_socket)?);
        let inner = quinn::udp::UdpSocketState::new((&*io).into())?;
        let (recv_tx, recv_rx) = mpsc::channel(BROKER_RECV_QUEUE_CAPACITY);
        Ok(Self {
            io,
            inner: Arc::new(inner),
            recv_tx,
            recv_rx: Mutex::new(recv_rx),
            source_limiter: ShardedDatagramRateLimiter::new(BROKER_SOURCE_RATE_SHARDS),
            packet_pool: Arc::new(PacketBufferPool::new(512)),
            filter,
            local_route: SharedRouteState::default(),
            remote: ArcSwapOption::empty(),
        })
    }

    async fn receive(self: Arc<Self>) {
        receive_datagrams(&self.io, &self.inner, |addr, packet| {
            if !self.filter.allow(addr, packet) {
                return;
            }
            // Established 1-RTT traffic bypasses the per-source handshake
            // flood cap; handshakes and unknown peers stay limited below.
            // Bounded queues and QUIC flow control still bound bypassed flows.
            let peer = self.remote.load();
            let route = peer.as_ref().map(|p| p.route.as_ref());
            if !should_bypass_source_limit(&self.local_route, route, addr, packet)
                && !allow_source_datagram(&self.source_limiter, addr, "local")
            {
                return;
            }
            match decide_inbound_route(&self.local_route, route, addr, packet) {
                RouteDecision::Drop => return,
                RouteDecision::Local => {}
                RouteDecision::Remote => {
                    if let Some(peer) = peer.as_ref() {
                        if peer.route.inbound_update_needed(addr, packet) {
                            peer.route.observe_inbound(addr, packet);
                        }
                        let writer = &peer.writer;
                        if writer.capacity() == 0 {
                            record_broker_drop("remote_broker", "queue_full");
                            return;
                        }
                        let payload = pooled_bytes_from_slice(self.packet_pool.clone(), packet);
                        match enqueue_broker_frame(
                            writer,
                            BrokerFrame::InboundDatagram(packet_from_bytes(addr, payload)),
                            "remote_broker",
                        ) {
                            Ok(()) | Err(EnqueueFailure::Full) => return,
                            Err(EnqueueFailure::Closed) => {
                                self.remote.compare_and_swap(peer, None);
                            }
                        }
                    }
                }
            }
            self.observe_local_inbound(addr, packet);
            enqueue_received(
                &self.recv_tx,
                &self.packet_pool,
                addr,
                packet,
                "local_endpoint",
            );
        })
        .await;
    }

    fn observe_local_inbound(&self, addr: SocketAddr, packet: &[u8]) {
        if !self.local_route.inbound_update_needed(addr, packet) {
            return;
        }
        self.local_route.observe_inbound(addr, packet);
    }
}

impl Broker<LocalBrokerSocket> {
    #[cfg(unix)]
    pub(super) fn attach_remote(&self, stream: QuinnBrokerStream) -> Result<()> {
        let tokio_stream = tokio_broker_stream_from_std(stream)?;
        self.attach_remote_tokio(tokio_stream)
    }

    pub(super) fn attach_remote_tokio(&self, tokio_stream: TokioQuinnBrokerStream) -> Result<()> {
        let (read_half, write_half) = tokio::io::split(tokio_stream);
        let (writer, frames) = mpsc::channel(BROKER_FRAME_QUEUE_CAPACITY);
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let route = Arc::new(SharedRouteState::default());
        let peer = Arc::new(Attachment {
            route: route.clone(),
            writer,
            _stop: stop,
        });
        let state = &self.state;
        if state
            .remote
            .compare_and_swap(&None::<Arc<Attachment>>, Some(peer.clone()))
            .is_some()
        {
            return Err(anyhow!("QUIC broker remote is already attached"));
        }
        // Detach drops the stop sender, including while either IPC half is
        // blocked. A retiring reader must not detach a later handoff.
        let peer = Arc::downgrade(&peer);
        let io = state.io.clone();
        let inner = state.inner.clone();
        let state = Arc::downgrade(state);
        tokio::spawn(async move {
            tokio::select! {
                _ = stopped => return,
                _ = broker_writer_loop(write_half, frames) => {},
                _ = local_remote_reader_loop(route, io, inner, read_half) => {},
            }
            if let (Some(state), Some(peer)) = (state.upgrade(), peer.upgrade()) {
                state.remote.compare_and_swap(&peer, None);
            }
        });
        Ok(())
    }
}

pub(super) struct RemoteBrokerSocket {
    io: Arc<UdpSocket>,
    inner: quinn::udp::UdpSocketState,
    recv_tx: mpsc::Sender<InjectedPacket>,
    recv_rx: Mutex<mpsc::Receiver<InjectedPacket>>,
    source_limiter: ShardedDatagramRateLimiter,
    packet_pool: Arc<PacketBufferPool>,
    filter: Arc<dyn QuinnUdpIngressFilter>,
    outbound_writer: ArcSwapOption<mpsc::Sender<BrokerFrame>>,
}

impl fmt::Debug for RemoteBrokerSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteBrokerSocket").finish_non_exhaustive()
    }
}

impl RemoteBrokerSocket {
    fn new(
        std_socket: std::net::UdpSocket,
        filter: Arc<dyn QuinnUdpIngressFilter>,
    ) -> Result<Self> {
        let io = Arc::new(UdpSocket::from_std(std_socket)?);
        let inner = quinn::udp::UdpSocketState::new((&*io).into())?;
        let (recv_tx, recv_rx) = mpsc::channel(BROKER_RECV_QUEUE_CAPACITY);
        Ok(Self {
            io,
            inner,
            recv_tx,
            recv_rx: Mutex::new(recv_rx),
            source_limiter: ShardedDatagramRateLimiter::new(BROKER_SOURCE_RATE_SHARDS),
            packet_pool: Arc::new(PacketBufferPool::new(512)),
            filter,
            outbound_writer: ArcSwapOption::from(None),
        })
    }

    async fn receive(
        self: Arc<Self>,
        stream: TokioQuinnBrokerStream,
        frames: mpsc::Receiver<BrokerFrame>,
    ) {
        {
            let (read_half, write_half) = tokio::io::split(stream);

            tokio::select! {
                _ = broker_writer_loop(write_half, frames) => {},
                _ = remote_broker_reader_loop(&self, read_half) => {},
            }
            self.outbound_writer.store(None);
        }
        receive_datagrams(&self.io, &self.inner, |addr, packet| {
            if !self.filter.allow(addr, packet) {
                return;
            }
            // Fail-closed: direct mode has no route state to distinguish
            // established peers, so the per-source handshake cap still
            // applies to every datagram here.
            if !allow_source_datagram(&self.source_limiter, addr, "remote_direct") {
                return;
            }
            enqueue_received(
                &self.recv_tx,
                &self.packet_pool,
                addr,
                packet,
                "remote_endpoint",
            );
        })
        .await;
    }

    pub(super) fn enqueue_injected_packet(&self, packet: InjectedPacket, queue: &'static str) {
        enqueue_injected_packet(&self.recv_tx, packet, queue);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RouteDecision {
    Local,
    Remote,
    Drop,
}

fn decide_inbound_route(
    local_route: &SharedRouteState,
    remote_route: Option<&SharedRouteState>,
    addr: SocketAddr,
    packet: &[u8],
) -> RouteDecision {
    let Some(remote_route) = remote_route else {
        return RouteDecision::Local;
    };
    // CID-first: known connection IDs route to their owner before any
    // address fallback, prioritizing the child/new generation so child CIDs
    // shadow parent address entries and old sessions keep parent affinity.
    if remote_route.matches_cid(packet) {
        return RouteDecision::Remote;
    }
    if local_route.matches_cid(packet) {
        return RouteDecision::Local;
    }
    // Fresh handshakes (Initial/long header with unknown CID) go to the
    // child even when the peer address is already known on the parent, so a
    // new connection from an old peer socket reaches the new generation.
    if crate::transparent::quic::looks_like_quic_initial(packet) || is_quic_long_header(packet) {
        return RouteDecision::Remote;
    }
    // Address fallback preserves old-session affinity for non-handshake
    // traffic; truly unknown peers fail closed below.
    if local_route.matches_addr(addr) {
        return RouteDecision::Local;
    }
    if remote_route.matches_addr(addr) {
        return RouteDecision::Remote;
    }
    RouteDecision::Drop
}

impl AsyncUdpSocket for Broker<LocalBrokerSocket> {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(SocketPoller::new(self.state.io.clone(), false))
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        for packet in datagrams_for_transmit(transmit) {
            if self
                .state
                .local_route
                .outbound_update_needed(transmit.destination, packet)
            {
                self.state
                    .local_route
                    .observe_outbound(transmit.destination, packet);
            }
        }
        self.state.io.try_io(Interest::WRITABLE, || {
            self.state.inner.send((&*self.state.io).into(), transmit)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        poll_injected_packets(&self.state.recv_rx, cx, bufs, meta)
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.state.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.state.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.state.inner.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}

impl AsyncUdpSocket for Broker<RemoteBrokerSocket> {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let immediate = self.state.outbound_writer.load().is_some();
        Box::pin(SocketPoller::new(self.state.io.clone(), immediate))
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        if let Some(writer) = self.state.outbound_writer.load_full() {
            if writer.capacity() == 0 {
                record_broker_drop("outbound_broker", "queue_full");
                return Err(std::io::Error::new(
                    ErrorKind::WouldBlock,
                    "broker frame queue is full",
                ));
            }
            enqueue_broker_frame(
                &writer,
                BrokerFrame::OutboundTransmit(OwnedTransmit {
                    destination: transmit.destination,
                    ecn: transmit.ecn,
                    contents: self.state.owned_transmit_contents(transmit.contents),
                    segment_size: transmit.segment_size,
                    src_ip: transmit.src_ip,
                }),
                "outbound_broker",
            )
            .map_err(|err| match err {
                EnqueueFailure::Closed => {
                    std::io::Error::new(ErrorKind::BrokenPipe, "broker closed")
                }
                EnqueueFailure::Full => {
                    std::io::Error::new(ErrorKind::WouldBlock, "broker frame queue is full")
                }
            })?;
            return Ok(());
        }
        self.state.io.try_io(Interest::WRITABLE, || {
            self.state.inner.send((&*self.state.io).into(), transmit)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        poll_injected_packets(&self.state.recv_rx, cx, bufs, meta)
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.state.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.state.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.state.inner.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}

fn should_bypass_source_limit(
    local_route: &SharedRouteState,
    remote_route: Option<&SharedRouteState>,
    _addr: SocketAddr,
    packet: &[u8],
) -> bool {
    // Handshake/long-header traffic (including QUIC Initials) always stays
    // under the per-source cap, even from a known address, so a single known
    // peer cannot flood new handshakes without bound.
    if crate::transparent::quic::looks_like_quic_initial(packet) || is_quic_long_header(packet) {
        return false;
    }
    // CID-only: a known address alone must not bypass, or a known peer
    // could flood unknown CIDs uncapped. Migration still bypasses because
    // the CID itself is known.
    if local_route.matches_cid(packet) {
        return true;
    }
    remote_route.is_some_and(|route| route.matches_cid(packet))
}

fn enqueue_received(
    tx: &mpsc::Sender<InjectedPacket>,
    pool: &Arc<PacketBufferPool>,
    addr: SocketAddr,
    packet: &[u8],
    queue: &'static str,
) {
    if tx.capacity() == 0 {
        record_broker_drop(queue, "queue_full");
        return;
    }
    let payload = pooled_bytes_from_slice(pool.clone(), packet);
    enqueue_injected_packet(tx, packet_from_bytes(addr, payload), queue);
}

impl RemoteBrokerSocket {
    fn owned_transmit_contents(&self, payload: &[u8]) -> Bytes {
        pooled_bytes_from_slice(self.packet_pool.clone(), payload)
    }
}

#[cfg(test)]
mod tests;
