//! CONNECT-UDP stream relaying for qpx-h3.

use super::*;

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
    let idle_timeout = crate::runtime::clamped_seconds_duration(connect_udp_cfg.idle_timeout_secs);
    let idle_deadline = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle_deadline);

    let mut capsule_buf = CapsuleBuffer::new();
    let datagram_prefix = datagrams
        .as_ref()
        .map(|datagrams| datagrams.sender.datagram_prefix());
    let datagram_prefix_len = datagram_prefix.as_ref().map_or(0, Bytes::len);
    let mut udp_buf = BytesMut::with_capacity(65_536 + datagram_prefix_len + 1);
    if let Some(prefix) = datagram_prefix.as_ref() {
        udp_buf.extend_from_slice(prefix.as_ref());
    }
    udp_buf.extend_from_slice(&[0]); // CONNECT-UDP context id = 0
    let mut req_eof = false;

    loop {
        tokio::select! {
            _ = &mut idle_deadline => {
                break;
            }
            recv = req_chunks.try_next(), if !req_eof => {
                match recv? {
                    Some(chunk) => {
                        capsule_buf.push(chunk, connect_udp_cfg.max_capsule_buffer_bytes)?;
                        forward_udp_capsules(&mut capsule_buf, &udp, &rate_limit_ctx, &request_limits).await?;
                        idle_deadline
                            .as_mut()
                            .reset(crate::runtime::tokio_deadline_after(idle_timeout));
                    }
                    None => {
                        if let Err(err) = capsule_buf.ensure_complete() {
                            req_send.abort_message_stream();
                            drop(req_chunks);
                        req_recv.abort_message_stream();
                            return Err(err);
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
                let Some(datagram_payload) = decode_connect_udp_payload(payload.as_ref()) else {
                    continue;
                };
                apply_connect_udp_bandwidth_controls(
                    &rate_limit_ctx,
                    &request_limits,
                    datagram_payload.len(),
                )
                .await?;
                udp.send(datagram_payload).await?;
                idle_deadline
                    .as_mut()
                    .reset(crate::runtime::tokio_deadline_after(idle_timeout));
            }
            recv = recv_connect_udp_response(&udp, &mut udp_buf, datagram_prefix.as_ref()) => {
                let (datagram_payload, stream_payload) = recv?;
                let payload_len = stream_payload.len();
                apply_connect_udp_bandwidth_controls(&rate_limit_ctx, &request_limits, payload_len).await?;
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
                    timeout(idle_timeout, req_send.send_data(header))
                        .await
                        .map_err(|_| anyhow!("qpx-h3 CONNECT-UDP capsule send timed out"))??;
                    timeout(
                        idle_timeout,
                        req_send.send_data(stream_payload),
                    )
                    .await
                    .map_err(|_| anyhow!("qpx-h3 CONNECT-UDP capsule payload send timed out"))??;
                }
                idle_deadline
                    .as_mut()
                    .reset(crate::runtime::tokio_deadline_after(idle_timeout));
            }
        }
    }

    timeout(idle_timeout, req_send.finish())
        .await
        .map_err(|_| anyhow!("qpx-h3 CONNECT-UDP finish timed out"))??;
    Ok(())
}

// recv_buf appends to the stream prefix and context ID already in the buffer.
// A zero-byte receive is a UDP datagram, not EOF: emit its framing and restore
// the entire prefix for the next response just as for a nonempty datagram.
pub(super) async fn recv_connect_udp_response(
    udp: &UdpSocket,
    udp_buf: &mut BytesMut,
    datagram_prefix: Option<&Bytes>,
) -> std::io::Result<(Bytes, Bytes)> {
    let read_len = udp.recv_buf(udp_buf).await?;
    let prefix_len = datagram_prefix.map_or(0, Bytes::len);
    let datagram_payload = udp_buf.split_to(prefix_len + read_len + 1).freeze();
    let stream_payload = datagram_payload.slice(prefix_len + 1..);
    if udp_buf.capacity() < 65_536 + prefix_len + 1 {
        udp_buf.reserve(65_536 + prefix_len + 1 - udp_buf.capacity());
    }
    if let Some(prefix) = datagram_prefix {
        udp_buf.extend_from_slice(prefix);
    }
    udp_buf.extend_from_slice(&[0]);
    Ok((datagram_payload, stream_payload))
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
                        apply_connect_udp_bandwidth_controls(
                            &rate_limit_ctx,
                            &request_limits,
                            bytes.len(),
                        )
                        .await?;
                        timeout(idle_timeout, upstream_send.send_data(bytes))
                            .await
                            .map_err(|_| anyhow!("qpx-h3 CONNECT-UDP upstream DATA send timed out"))??;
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
                        apply_connect_udp_bandwidth_controls(
                            &rate_limit_ctx,
                            &request_limits,
                            bytes.len(),
                        )
                        .await?;
                        timeout(idle_timeout, downstream_send.send_data(bytes))
                            .await
                            .map_err(|_| anyhow!("qpx-h3 CONNECT-UDP downstream DATA send timed out"))??;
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
                let fallback = payload.clone();
                apply_connect_udp_bandwidth_controls(
                    &rate_limit_ctx,
                    &request_limits,
                    fallback.len(),
                )
                .await?;
                let mut sent = false;
                if let Some(datagrams) = upstream_datagrams.as_mut()
                    && datagrams
                        .sender
                        .send_unprefixed_datagram_with_scratch(payload, &mut upstream_datagram_scratch)
                        .is_ok()
                {
                    sent = true;
                }
                if !sent {
                    let header = encode_datagram_capsule_header(fallback.len())?;
                    timeout(idle_timeout, upstream_send.send_data(header))
                        .await
                        .map_err(|_| anyhow!("qpx-h3 CONNECT-UDP upstream capsule send timed out"))??;
                    timeout(idle_timeout, upstream_send.send_data(fallback))
                        .await
                        .map_err(|_| anyhow!("qpx-h3 CONNECT-UDP upstream capsule payload send timed out"))??;
                }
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
                let fallback = payload.clone();
                apply_connect_udp_bandwidth_controls(
                    &rate_limit_ctx,
                    &request_limits,
                    fallback.len(),
                )
                .await?;
                let mut sent = false;
                if let Some(datagrams) = downstream_datagrams.as_mut()
                    && datagrams
                        .sender
                        .send_unprefixed_datagram_with_scratch(payload, &mut downstream_datagram_scratch)
                        .is_ok()
                {
                    sent = true;
                }
                if !sent {
                    let header = encode_datagram_capsule_header(fallback.len())?;
                    timeout(idle_timeout, downstream_send.send_data(header))
                        .await
                        .map_err(|_| anyhow!("qpx-h3 CONNECT-UDP downstream capsule send timed out"))??;
                    timeout(idle_timeout, downstream_send.send_data(fallback))
                        .await
                        .map_err(|_| anyhow!("qpx-h3 CONNECT-UDP downstream capsule payload send timed out"))??;
                }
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
