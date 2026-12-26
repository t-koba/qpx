//! CONNECT-UDP stream relaying for qpx-h3.

use super::*;
use tokio::time::{Instant, timeout_at};

// RFC 9298 §5: the UDP length field includes the eight-byte header.
const MAX_UDP_PAYLOAD: usize = u16::MAX as usize - 8;

#[cfg(unix)]
const MESSAGE_TOO_LARGE: i32 = libc::EMSGSIZE;
#[cfg(windows)]
const MESSAGE_TOO_LARGE: i32 = windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE;

struct UdpBandwidth {
    ctx: RateLimitContext,
    limits: AppliedRateLimits,
}

impl UdpBandwidth {
    async fn charge(&self, bytes: usize, deadline: Instant) -> Result<()> {
        let delay = self
            .limits
            .reserve_bytes(&self.ctx, bytes as u64)
            .map_err(|_| anyhow!("CONNECT-UDP bandwidth quota exceeded"))?;
        if !delay.is_zero() {
            timeout_at(deadline, tokio::time::sleep(delay))
                .await
                .map_err(|_| anyhow!("CONNECT-UDP bandwidth wait timed out"))?;
        }
        Ok(())
    }

    async fn relay_chunk(
        &self,
        send: &mut qpx_h3::RequestSendStream,
        bytes: Bytes,
        deadline: Instant,
    ) -> Result<()> {
        // The previous chunk may have ended in the middle of a capsule.
        if let Err(err) = self.charge(bytes.len(), deadline).await {
            send.abort_connect_stream();
            return Err(err);
        }
        send_tunnel_data(send, deadline, [bytes]).await
    }

    async fn forward(&self, udp: &UdpSocket, packet: &[u8], deadline: Instant) -> Result<()> {
        self.charge(packet.len(), deadline).await?;
        match timeout_at(deadline, udp.send(packet))
            .await
            .map_err(|_| anyhow!("CONNECT-UDP socket write timed out"))?
        {
            Ok(_) => Ok(()),
            // A legal payload can still exceed the target path MTU.
            Err(err) if err.raw_os_error() == Some(MESSAGE_TOO_LARGE) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

pub(in crate::forward::h3::qpx) async fn relay_qpx_connect_udp_stream(
    req_stream: qpx_h3::RequestStream,
    udp: UdpSocket,
    connect_udp_cfg: ConnectUdpConfig,
    mut datagrams: Option<qpx_h3::StreamDatagrams>,
    rate_limit_ctx: RateLimitContext,
    request_limits: AppliedRateLimits,
) -> Result<()> {
    let (mut req_send, mut req_recv) = req_stream.split();
    let mut req_chunks = Box::pin(req_recv.chunks());
    let bandwidth = UdpBandwidth {
        ctx: rate_limit_ctx,
        limits: request_limits,
    };
    let idle_timeout = crate::runtime::clamped_seconds_duration(connect_udp_cfg.idle_timeout_secs);
    let idle_deadline = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle_deadline);

    let mut capsule_buf = CapsuleBuffer::new();
    let datagram_prefix = datagrams
        .as_ref()
        .map(|datagrams| datagrams.sender.datagram_prefix());
    let mut udp_buf = BytesMut::new();
    let mut req_eof = false;

    let malformed = 'relay: loop {
        tokio::select! {
            _ = &mut idle_deadline => break None,
            recv = req_chunks.try_next(), if !req_eof => {
                match recv? {
                    Some(chunk) => {
                        if let Err(err) = capsule_buf.push(chunk, connect_udp_cfg.max_capsule_buffer_bytes) {
                            break Some(err);
                        }
                        while let Some((kind, payload)) = capsule_buf.take_next()? {
                            if kind != 0 { continue; }
                            let Some(packet) = decode_connect_udp_payload(&payload) else { continue };
                            if packet.len() > MAX_UDP_PAYLOAD {
                                break 'relay Some(anyhow!("CONNECT-UDP payload exceeds UDP length limit"));
                            }
                            bandwidth.forward(&udp, packet, idle_deadline.deadline()).await?;
                        }
                        idle_deadline
                            .as_mut()
                            .reset(crate::runtime::tokio_deadline_after(idle_timeout));
                    }
                    None => {
                        if let Err(err) = capsule_buf.ensure_complete() {
                            break Some(err);
                        }
                        // The client FIN only closes its send direction: UDP
                        // responses and datagrams still flow to the client.
                        req_eof = true;
                    }
                }
            }
            payload = super::super::recv_stream_datagram(&mut datagrams) => {
                let Some(payload) = payload else {
                    datagrams = None;
                    continue;
                };
                // The client FIN closed its send direction: RFC 9297 2.1
                // forbids further DATAGRAMs there. Drop them before decoding,
                // accounting or UDP delivery; the response half stays open.
                if req_eof {
                    continue;
                }
                // A QUIC DATAGRAM already fits inside a UDP packet.
                let Some(packet) = decode_connect_udp_payload(&payload) else { continue };
                bandwidth.forward(&udp, packet, idle_deadline.deadline()).await?;
                idle_deadline
                    .as_mut()
                    .reset(crate::runtime::tokio_deadline_after(idle_timeout));
            }
            recv = recv_connect_udp_response(&udp, &mut udp_buf, datagram_prefix.as_ref()) => {
                // A connected socket can report a previous send's path MTU
                // error here. It is neither a response nor new activity.
                let (datagram_payload, stream_payload) = match recv {
                    Err(err) if err.raw_os_error() == Some(MESSAGE_TOO_LARGE) => continue,
                    other => other?,
                };
                let payload_len = stream_payload.len();
                bandwidth.charge(payload_len, idle_deadline.deadline()).await?;
                let mut sent = false;
                if let Some(datagrams) = datagrams.as_mut()
                    && datagrams
                        .sender
                        .send_prefixed_datagram(datagram_payload, payload_len)
                        .is_ok()
                {
                    sent = true;
                }
                if !sent {
                    let header = encode_datagram_capsule_context_header(payload_len)?;
                    send_tunnel_data(&mut req_send, idle_deadline.deadline(), [header, stream_payload]).await?;
                }
                idle_deadline
                    .as_mut()
                    .reset(crate::runtime::tokio_deadline_after(idle_timeout));
            }
        }
    };
    if let Some(err) = malformed {
        req_send.abort_message_stream();
        drop(req_chunks);
        req_recv.abort_message_stream();
        return Err(err);
    }

    timeout(idle_timeout, req_send.finish())
        .await
        .map_err(|_| anyhow!("qpx-h3 CONNECT-UDP finish timed out"))??;
    Ok(())
}

// Keep a full receive window for every packet. Splitting the backing storage
// would shrink the next recv_buf and could silently truncate its datagram.
pub(super) async fn recv_connect_udp_response(
    udp: &UdpSocket,
    udp_buf: &mut BytesMut,
    datagram_prefix: Option<&Bytes>,
) -> std::io::Result<(Bytes, Bytes)> {
    udp_buf.clear();
    if let Some(prefix) = datagram_prefix {
        udp_buf.extend_from_slice(prefix);
    }
    udp_buf.extend_from_slice(&[0]); // CONNECT-UDP context ID
    let offset = udp_buf.len();
    udp_buf.reserve(MAX_UDP_PAYLOAD);
    udp.recv_buf(udp_buf).await?;
    // Only the received bytes should remain pinned in the QUIC send queue.
    let datagram = Bytes::copy_from_slice(udp_buf);
    let payload = datagram.slice(offset..);
    Ok((datagram, payload))
}

pub(in crate::forward::h3::qpx) async fn relay_qpx_connect_udp_stream_chained(
    downstream: qpx_h3::RequestStream,
    mut downstream_datagrams: Option<qpx_h3::StreamDatagrams>,
    upstream: qpx_h3::RequestStream,
    mut upstream_datagrams: Option<qpx_h3::StreamDatagrams>,
    connect_udp_cfg: ConnectUdpConfig,
    rate_limit_ctx: RateLimitContext,
    request_limits: AppliedRateLimits,
) -> Result<()> {
    let (mut downstream_send, mut downstream_recv) = downstream.split();
    let mut downstream_chunks = std::pin::pin!(downstream_recv.chunks());
    let (mut upstream_send, mut upstream_recv) = upstream.split();
    let mut upstream_chunks = std::pin::pin!(upstream_recv.chunks());
    let bandwidth = UdpBandwidth {
        ctx: rate_limit_ctx,
        limits: request_limits,
    };
    let idle_timeout = crate::runtime::clamped_seconds_duration(connect_udp_cfg.idle_timeout_secs);
    let idle_deadline = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle_deadline);
    let mut upstream_datagram_scratch = BytesMut::new();
    let mut downstream_datagram_scratch = BytesMut::new();
    let mut downstream_eof = false;
    let mut upstream_eof = false;
    let mut upstream_send_finished = false;
    let mut downstream_send_finished = false;

    loop {
        if downstream_eof && upstream_eof {
            break;
        }
        tokio::select! {
            _ = &mut idle_deadline => {
                break;
            }
            recv = downstream_chunks.try_next(), if !downstream_eof => {
                match recv? {
                    Some(bytes) => {
                        bandwidth.relay_chunk(&mut upstream_send, bytes, idle_deadline.deadline()).await?;
                        idle_deadline
                            .as_mut()
                            .reset(crate::runtime::tokio_deadline_after(idle_timeout));
                    }
                    None => {
                        downstream_eof = true;
                        if !upstream_send_finished {
                            let _ = timeout(idle_timeout, upstream_send.finish()).await;
                            upstream_send_finished = true;
                        }
                    }
                }
            }
            recv = upstream_chunks.try_next(), if !upstream_eof => {
                match recv? {
                    Some(bytes) => {
                        bandwidth.relay_chunk(&mut downstream_send, bytes, idle_deadline.deadline()).await?;
                        idle_deadline
                            .as_mut()
                            .reset(crate::runtime::tokio_deadline_after(idle_timeout));
                    }
                    None => {
                        upstream_eof = true;
                        if !downstream_send_finished {
                            let _ = timeout(idle_timeout, downstream_send.finish()).await;
                            downstream_send_finished = true;
                        }
                    }
                }
            }
            down_payload = super::super::recv_stream_datagram(&mut downstream_datagrams) => {
                let Some(payload) = down_payload else {
                    downstream_datagrams = None;
                    continue;
                };
                // The downstream FIN finished our upstream send half; RFC 9297
                // 2.1 closes DATAGRAMs in that direction as well. Drop them
                // silently without disturbing the surviving half.
                if upstream_send_finished {
                    continue;
                }
                bandwidth.charge(payload.len(), idle_deadline.deadline()).await?;
                relay_datagram(payload, &mut upstream_datagrams, &mut upstream_datagram_scratch,
                    &mut upstream_send, idle_deadline.deadline()).await?;
                idle_deadline
                    .as_mut()
                    .reset(crate::runtime::tokio_deadline_after(idle_timeout));
            }
            up_payload = super::super::recv_stream_datagram(&mut upstream_datagrams) => {
                let Some(payload) = up_payload else {
                    upstream_datagrams = None;
                    continue;
                };
                // The upstream FIN finished our downstream send half, so
                // DATAGRAMs in that direction are dropped before accounting.
                if downstream_send_finished {
                    continue;
                }
                bandwidth.charge(payload.len(), idle_deadline.deadline()).await?;
                relay_datagram(payload, &mut downstream_datagrams, &mut downstream_datagram_scratch,
                    &mut downstream_send, idle_deadline.deadline()).await?;
                idle_deadline
                    .as_mut()
                    .reset(crate::runtime::tokio_deadline_after(idle_timeout));
            }
        }
    }

    if !upstream_send_finished {
        let _ = timeout(idle_timeout, upstream_send.finish()).await;
    }
    if !downstream_send_finished {
        let _ = timeout(idle_timeout, downstream_send.finish()).await;
    }
    Ok(())
}
