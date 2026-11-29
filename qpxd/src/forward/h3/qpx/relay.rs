use super::super::connect::{apply_connect_udp_bandwidth_controls, forward_udp_capsules};
use crate::http3::capsule::{
    CapsuleBuffer, decode_connect_udp_payload, decode_quic_varint, encode_capsule_header,
    encode_datagram_capsule_context_header, encode_datagram_capsule_header,
};
use crate::rate_limit::{AppliedRateLimits, RateLimitContext};
use anyhow::{Result, anyhow};
use bytes::{Bytes, BytesMut};
use qpx_core::config::ConnectUdpConfig;
use qpx_http::connect_ip::{
    ADDRESS_ASSIGN_CAPSULE, ADDRESS_REQUEST_CAPSULE, ConnectIpPacketPolicy,
    ROUTE_ADVERTISEMENT_CAPSULE, decode_ip_prefix_records, decode_ip_routes,
};
use tokio::net::UdpSocket;
use tokio::time::{Duration, timeout};
use tracing::warn;

pub(super) async fn relay_qpx_extended_connect_stream(
    downstream: qpx_h3::RequestStream,
    mut downstream_datagrams: Option<qpx_h3::StreamDatagrams>,
    upstream: qpx_h3::RequestStream,
    mut upstream_datagrams: Option<qpx_h3::StreamDatagrams>,
    idle_timeout: Duration,
) -> Result<()> {
    let (downstream_send, downstream_recv) = downstream.split();
    let (upstream_send, upstream_recv) = upstream.split();
    let activity = crate::tunnel::TunnelActivity::new();
    let stream_relay = crate::tunnel::relay_tunnel(
        downstream_recv,
        downstream_send,
        upstream_recv,
        upstream_send,
        crate::tunnel::TunnelPolicy::h3(Some(idle_timeout), "qpx_extended_connect", "unknown")
            .with_activity(activity.clone()),
    );
    let datagram_relay = async {
        let mut upstream_datagram_scratch = BytesMut::new();
        let mut downstream_datagram_scratch = BytesMut::new();
        loop {
            tokio::select! {
                down_payload = super::recv_stream_datagram(&mut downstream_datagrams) => {
                    let Some(payload) = down_payload else {
                        break;
                    };
                    if let Some(datagrams) = upstream_datagrams.as_mut()
                        && let Err(err) = datagrams
                            .sender
                            .send_unprefixed_datagram_with_scratch(payload, &mut upstream_datagram_scratch)
                    {
                        warn!(error = ?err, "forward HTTP/3 qpx-h3 upstream datagram send failed");
                    }
                    activity.touch();
                }
                up_payload = super::recv_stream_datagram(&mut upstream_datagrams) => {
                    let Some(payload) = up_payload else {
                        break;
                    };
                    if let Some(datagrams) = downstream_datagrams.as_mut()
                        && let Err(err) = datagrams
                            .sender
                            .send_unprefixed_datagram_with_scratch(payload, &mut downstream_datagram_scratch)
                    {
                        warn!(error = ?err, "forward HTTP/3 qpx-h3 downstream datagram send failed");
                    }
                    activity.touch();
                }
            }
        }
        Ok::<(), anyhow::Error>(())
    };
    tokio::select! {
        result = stream_relay => {
            let _stats = result?;
        }
        result = datagram_relay => {
            result?;
        }
    }
    Ok(())
}

pub(super) struct ChainedConnectIpRelay {
    pub downstream: qpx_h3::RequestStream,
    pub downstream_datagrams: Option<qpx_h3::StreamDatagrams>,
    pub upstream: qpx_h3::RequestStream,
    pub upstream_datagrams: Option<qpx_h3::StreamDatagrams>,
    pub downstream_policy: ConnectIpPacketPolicy,
    pub upstream_policy: ConnectIpPacketPolicy,
    pub max_capsule_buffer_bytes: usize,
    pub idle_timeout: Duration,
}

pub(super) async fn relay_qpx_connect_ip_stream_chained(
    input: ChainedConnectIpRelay,
) -> Result<()> {
    let ChainedConnectIpRelay {
        downstream,
        mut downstream_datagrams,
        upstream,
        mut upstream_datagrams,
        downstream_policy,
        upstream_policy,
        max_capsule_buffer_bytes,
        idle_timeout,
    } = input;
    let (mut downstream_send, mut downstream_recv) = downstream.split();
    let (mut upstream_send, mut upstream_recv) = upstream.split();
    let mut downstream_capsules = CapsuleBuffer::new();
    let mut upstream_capsules = CapsuleBuffer::new();
    let mut downstream_scratch = BytesMut::new();
    let mut upstream_scratch = BytesMut::new();
    let mut downstream_eof = false;
    let mut upstream_eof = false;
    let mut downstream_send_finished = false;
    let mut upstream_send_finished = false;
    let deadline = tokio::time::sleep(idle_timeout);
    tokio::pin!(deadline);
    loop {
        if downstream_eof && upstream_eof {
            break;
        }
        tokio::select! {
            _ = &mut deadline => break,
            chunk = downstream_recv.recv_data(), if !downstream_eof => {
                let Some(chunk) = chunk? else {
                    if let Err(err) = downstream_capsules.ensure_complete() {
                        // Reset the malformed leg and cancel reading the peer response.
                        downstream_send.abort_message_stream();
                        downstream_recv.abort_message_stream();
                        upstream_recv.stop_receiving_request_body();
                        return Err(err);
                    }
                    downstream_eof = true;
                    if !upstream_send_finished {
                        let _ = upstream_send.finish().await;
                        upstream_send_finished = true;
                    }
                    continue;
                };
                downstream_capsules.push(chunk, max_capsule_buffer_bytes)?;
                while let Some((capsule_type, payload)) = downstream_capsules.take_next()? {
                    validate_connect_ip_capsule(capsule_type, &payload, &downstream_policy)?;
                    upstream_send.send_data(encode_capsule_header(capsule_type, payload.len())?).await?;
                    if !payload.is_empty() {
                        upstream_send.send_data(payload).await?;
                    }
                }
                deadline.as_mut().reset(crate::runtime::tokio_deadline_after(idle_timeout));
            }
            chunk = upstream_recv.recv_data(), if !upstream_eof => {
                let Some(chunk) = chunk? else {
                    if let Err(err) = upstream_capsules.ensure_complete() {
                        // Reset the malformed leg and cancel reading the peer request.
                        upstream_send.abort_message_stream();
                        upstream_recv.abort_message_stream();
                        downstream_recv.stop_receiving_request_body();
                        return Err(err);
                    }
                    upstream_eof = true;
                    if !downstream_send_finished {
                        let _ = downstream_send.finish().await;
                        downstream_send_finished = true;
                    }
                    continue;
                };
                upstream_capsules.push(chunk, max_capsule_buffer_bytes)?;
                while let Some((capsule_type, payload)) = upstream_capsules.take_next()? {
                    validate_connect_ip_capsule(capsule_type, &payload, &upstream_policy)?;
                    downstream_send.send_data(encode_capsule_header(capsule_type, payload.len())?).await?;
                    if !payload.is_empty() {
                        downstream_send.send_data(payload).await?;
                    }
                }
                deadline.as_mut().reset(crate::runtime::tokio_deadline_after(idle_timeout));
            }
            payload = super::recv_stream_datagram(&mut downstream_datagrams) => {
                let Some(payload) = payload else {
                    downstream_datagrams = None;
                    continue;
                };
                // The downstream FIN finished our upstream send half. RFC 9297
                // closes DATAGRAMs in that direction as well: drop them
                // silently without disturbing the surviving half.
                if upstream_send_finished {
                    continue;
                }
                validate_connect_ip_datagram(&payload, &downstream_policy)?;
                if let Some(datagrams) = upstream_datagrams.as_mut() {
                    datagrams.sender.send_unprefixed_datagram_with_scratch(payload, &mut upstream_scratch)?;
                } else {
                    let header = encode_datagram_capsule_header(payload.len())?;
                    upstream_send.send_data(header).await?;
                    upstream_send.send_data(payload).await?;
                }
                deadline.as_mut().reset(crate::runtime::tokio_deadline_after(idle_timeout));
            }
            payload = super::recv_stream_datagram(&mut upstream_datagrams) => {
                let Some(payload) = payload else {
                    upstream_datagrams = None;
                    continue;
                };
                // The upstream FIN finished our downstream send half, so
                // DATAGRAMs in that direction are dropped before validation.
                if downstream_send_finished {
                    continue;
                }
                validate_connect_ip_datagram(&payload, &upstream_policy)?;
                if let Some(datagrams) = downstream_datagrams.as_mut() {
                    datagrams.sender.send_unprefixed_datagram_with_scratch(payload, &mut downstream_scratch)?;
                } else {
                    let header = encode_datagram_capsule_header(payload.len())?;
                    downstream_send.send_data(header).await?;
                    downstream_send.send_data(payload).await?;
                }
                deadline.as_mut().reset(crate::runtime::tokio_deadline_after(idle_timeout));
            }
        }
    }
    if !upstream_send_finished {
        let _ = upstream_send.finish().await;
    }
    if !downstream_send_finished {
        let _ = downstream_send.finish().await;
    }
    Ok(())
}

pub(super) async fn relay_qpx_connect_ip_device(
    req_stream: qpx_h3::RequestStream,
    mut datagrams: Option<qpx_h3::StreamDatagrams>,
    device: crate::connect_ip::SystemIpDevice,
    downstream_policy: ConnectIpPacketPolicy,
    upstream_policy: ConnectIpPacketPolicy,
    max_capsule_buffer_bytes: usize,
    idle_timeout: Duration,
) -> Result<()> {
    let (mut req_send, mut req_recv) = req_stream.split();
    let (mut device_reader, mut device_writer) = device.split();
    let mut capsules = CapsuleBuffer::new();
    let mut datagram_scratch = BytesMut::new();
    let mut packet = vec![0u8; 65_535];
    let mut req_eof = false;
    let mut device_eof = false;
    let deadline = tokio::time::sleep(idle_timeout);
    tokio::pin!(deadline);
    loop {
        if req_eof && device_eof {
            break;
        }
        tokio::select! {
            _ = &mut deadline => break,
            chunk = req_recv.recv_data(), if !req_eof => {
                let Some(chunk) = chunk? else {
                    if let Err(err) = capsules.ensure_complete() {
                        req_send.abort_message_stream();
                        req_recv.abort_message_stream();
                        return Err(err);
                    }
                    req_eof = true;
                    continue;
                };
                capsules.push(chunk, max_capsule_buffer_bytes)?;
                while let Some((capsule_type, payload)) = capsules.take_next()? {
                    validate_connect_ip_capsule(capsule_type, &payload, &downstream_policy)?;
                    if capsule_type == 0 {
                        let (_, offset) = decode_quic_varint(&payload)
                            .ok_or_else(|| anyhow!("CONNECT-IP capsule context is invalid"))?;
                        device_writer.send_packet(&payload[offset..]).await?;
                    } else if capsule_type == ADDRESS_REQUEST_CAPSULE {
                        let assignments = decode_ip_prefix_records(&payload, true)?;
                        let payload = qpx_http::connect_ip::encode_ip_prefix_records(&assignments)?;
                        req_send
                            .send_data(encode_capsule_header(
                                ADDRESS_ASSIGN_CAPSULE,
                                payload.len(),
                            )?)
                            .await?;
                        req_send.send_data(Bytes::from(payload)).await?;
                    }
                }
                deadline.as_mut().reset(crate::runtime::tokio_deadline_after(idle_timeout));
            }
            payload = super::recv_stream_datagram(&mut datagrams) => {
                let Some(payload) = payload else {
                    datagrams = None;
                    continue;
                };
                // The request FIN closes the client-to-device direction: its
                // DATAGRAMs are dropped before validation or device delivery.
                if req_eof {
                    continue;
                }
                validate_connect_ip_datagram(&payload, &downstream_policy)?;
                let (_, offset) = decode_quic_varint(&payload)
                    .ok_or_else(|| anyhow!("CONNECT-IP datagram context is invalid"))?;
                device_writer.send_packet(&payload[offset..]).await?;
                deadline.as_mut().reset(crate::runtime::tokio_deadline_after(idle_timeout));
            }
            read = device_reader.recv_packet(&mut packet), if !device_eof => {
                let read = read?;
                if read == 0 {
                    device_eof = true;
                    let _ = req_send.finish().await;
                    continue;
                }
                upstream_policy.validate(&packet[..read])?;
                let mut payload = BytesMut::with_capacity(read + 1);
                payload.extend_from_slice(&[0]);
                payload.extend_from_slice(&packet[..read]);
                let payload = payload.freeze();
                let mut sent = false;
                if let Some(datagrams) = datagrams.as_mut()
                    && datagrams
                        .sender
                        .send_unprefixed_datagram_with_scratch(payload.clone(), &mut datagram_scratch)
                        .is_ok()
                {
                    sent = true;
                }
                if !sent {
                    req_send.send_data(encode_datagram_capsule_header(payload.len())?).await?;
                    req_send.send_data(payload).await?;
                }
                deadline.as_mut().reset(crate::runtime::tokio_deadline_after(idle_timeout));
            }
        }
    }
    if !device_eof {
        let _ = req_send.finish().await;
    }
    Ok(())
}

fn validate_connect_ip_datagram(payload: &[u8], policy: &ConnectIpPacketPolicy) -> Result<()> {
    let (context_id, offset) = decode_quic_varint(payload)
        .ok_or_else(|| anyhow!("CONNECT-IP datagram has an invalid context ID"))?;
    if context_id != 0 || offset >= payload.len() {
        return Err(anyhow!("CONNECT-IP datagram context must be zero"));
    }
    policy.validate(&payload[offset..])?;
    Ok(())
}

fn validate_connect_ip_capsule(
    capsule_type: u64,
    payload: &[u8],
    policy: &ConnectIpPacketPolicy,
) -> Result<()> {
    match capsule_type {
        0 => validate_connect_ip_datagram(payload, policy),
        ADDRESS_ASSIGN_CAPSULE | ADDRESS_REQUEST_CAPSULE => {
            let records =
                decode_ip_prefix_records(payload, capsule_type == ADDRESS_REQUEST_CAPSULE)?;
            if records
                .iter()
                .any(|record| !policy.allows_source_prefix(record.address, record.prefix_len))
            {
                return Err(anyhow!(
                    "CONNECT-IP address assignment is outside the source CIDR policy"
                ));
            }
            Ok(())
        }
        ROUTE_ADVERTISEMENT_CAPSULE => {
            let routes = decode_ip_routes(payload)?;
            if routes
                .iter()
                .any(|route| !policy.allows_destination_range(route.start, route.end))
            {
                return Err(anyhow!(
                    "CONNECT-IP route advertisement is outside the destination CIDR policy"
                ));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub(super) async fn relay_qpx_connect_udp_stream(
    req_stream: qpx_h3::RequestStream,
    udp: UdpSocket,
    connect_udp_cfg: ConnectUdpConfig,
    mut datagrams: Option<qpx_h3::StreamDatagrams>,
    rate_limit_ctx: RateLimitContext,
    request_limits: AppliedRateLimits,
) -> Result<()> {
    let (mut req_send, mut req_recv) = req_stream.split();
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
            recv = req_recv.recv_data(), if !req_eof => {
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
                            req_recv.abort_message_stream();
                            return Err(err);
                        }
                        // The client FIN only closes its send direction: UDP
                        // responses and datagrams still flow to the client.
                        req_eof = true;
                    }
                }
            }
            payload = super::recv_stream_datagram(&mut datagrams) => {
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
async fn recv_connect_udp_response(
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

pub(super) async fn relay_qpx_connect_udp_stream_chained(
    downstream: qpx_h3::RequestStream,
    mut downstream_datagrams: Option<qpx_h3::StreamDatagrams>,
    upstream: qpx_h3::RequestStream,
    mut upstream_datagrams: Option<qpx_h3::StreamDatagrams>,
    connect_udp_cfg: ConnectUdpConfig,
    rate_limit_ctx: RateLimitContext,
    request_limits: AppliedRateLimits,
) -> Result<()> {
    let (mut downstream_send, mut downstream_recv) = downstream.split();
    let (mut upstream_send, mut upstream_recv) = upstream.split();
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
            recv = downstream_recv.recv_data(), if !downstream_eof => {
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
            recv = upstream_recv.recv_data(), if !upstream_eof => {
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
            down_payload = super::recv_stream_datagram(&mut downstream_datagrams) => {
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
            up_payload = super::recv_stream_datagram(&mut upstream_datagrams) => {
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

#[cfg(test)]
mod connect_ip_tests {
    use super::*;
    use qpx_http::connect_ip::{
        IpPrefixRecord, IpRouteRecord, encode_ip_prefix_records, encode_ip_routes,
    };

    fn policy() -> ConnectIpPacketPolicy {
        ConnectIpPacketPolicy::new(
            vec!["192.0.2.0/24".parse().unwrap()],
            vec!["198.51.100.0/24".parse().unwrap()],
            1280,
        )
        .unwrap()
    }

    #[test]
    fn connect_ip_relay_validates_datagram_packet_policy() {
        let mut payload = vec![0, 0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0];
        payload.extend_from_slice(&[192, 0, 2, 1, 198, 51, 100, 2]);
        assert!(validate_connect_ip_datagram(&payload, &policy()).is_ok());
        payload[18] = 113;
        assert!(validate_connect_ip_datagram(&payload, &policy()).is_err());
    }

    #[test]
    fn connect_ip_relay_bounds_assignment_and_route_capsules() {
        let assignment = encode_ip_prefix_records(&[IpPrefixRecord {
            request_id: 1,
            address: "192.0.2.0".parse().unwrap(),
            prefix_len: 24,
        }])
        .unwrap();
        assert!(
            validate_connect_ip_capsule(ADDRESS_ASSIGN_CAPSULE, &assignment, &policy()).is_ok()
        );
        let oversized_assignment = encode_ip_prefix_records(&[IpPrefixRecord {
            request_id: 2,
            address: "192.0.2.0".parse().unwrap(),
            prefix_len: 23,
        }])
        .unwrap();
        assert!(
            validate_connect_ip_capsule(ADDRESS_ASSIGN_CAPSULE, &oversized_assignment, &policy())
                .is_err()
        );
        let route = encode_ip_routes(&[IpRouteRecord {
            start: "198.51.100.1".parse().unwrap(),
            end: "198.51.100.254".parse().unwrap(),
            protocol: 0,
        }])
        .unwrap();
        assert!(
            validate_connect_ip_capsule(ROUTE_ADVERTISEMENT_CAPSULE, &route, &policy()).is_ok()
        );
        let denied = encode_ip_routes(&[IpRouteRecord {
            start: "203.0.113.1".parse().unwrap(),
            end: "203.0.113.2".parse().unwrap(),
            protocol: 0,
        }])
        .unwrap();
        assert!(
            validate_connect_ip_capsule(ROUTE_ADVERTISEMENT_CAPSULE, &denied, &policy()).is_err()
        );
        let crossing = encode_ip_routes(&[IpRouteRecord {
            start: "198.51.100.254".parse().unwrap(),
            end: "198.51.101.1".parse().unwrap(),
            protocol: 0,
        }])
        .unwrap();
        assert!(
            validate_connect_ip_capsule(ROUTE_ADVERTISEMENT_CAPSULE, &crossing, &policy()).is_err()
        );
    }
}

#[cfg(test)]
mod connect_udp_tests {
    use super::*;

    async fn empty_then_nonempty_response(prefix: Option<Bytes>) {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.connect(upstream.local_addr().unwrap()).await.unwrap();
        upstream.connect(udp.local_addr().unwrap()).await.unwrap();

        let mut framing = prefix.clone().unwrap_or_default().to_vec();
        framing.push(0); // CONNECT-UDP context ID
        let mut udp_buf = BytesMut::with_capacity(65_536 + framing.len());
        udp_buf.extend_from_slice(&framing);
        let mut responses = Vec::new();
        let mut capsules = CapsuleBuffer::new();
        for payload in [b"".as_slice(), b"next response"] {
            upstream.send(payload).await.unwrap();
            let response = timeout(
                Duration::from_secs(2),
                recv_connect_udp_response(&udp, &mut udp_buf, prefix.as_ref()),
            )
            .await
            .expect("UDP response should not be skipped")
            .unwrap();
            assert_eq!(udp_buf.as_ref(), framing);
            // Exercise the same Capsule fallback encoder and payload used by
            // the relay, including fallback after a prefixed DATAGRAM fails.
            let header = encode_datagram_capsule_context_header(response.1.len()).unwrap();
            capsules.push(header, 65_536).unwrap();
            capsules.push(response.1.clone(), 65_536).unwrap();
            responses.push(response);
        }

        for ((datagram, stream_payload), expected) in
            responses.iter().zip([b"".as_slice(), b"next response"])
        {
            let mut expected_datagram = framing.clone();
            expected_datagram.extend_from_slice(expected);
            assert_eq!(datagram.as_ref(), expected_datagram);
            assert_eq!(stream_payload.as_ref(), expected);
            let (capsule_type, capsule_payload) = capsules.take_next().unwrap().unwrap();
            assert_eq!(capsule_type, 0);
            let mut expected_capsule = vec![0];
            expected_capsule.extend_from_slice(expected);
            assert_eq!(capsule_payload.as_ref(), expected_capsule);
        }
        assert!(capsules.take_next().unwrap().is_none());
        capsules.ensure_complete().unwrap();
    }

    #[tokio::test]
    async fn connect_udp_empty_response_one_byte_prefix() {
        empty_then_nonempty_response(Some(Bytes::from_static(&[0x01]))).await;
    }

    #[tokio::test]
    async fn connect_udp_empty_response_two_byte_prefix() {
        empty_then_nonempty_response(Some(Bytes::from_static(&[0x40, 0x40]))).await;
    }

    #[tokio::test]
    async fn connect_udp_empty_response_capsule_only() {
        empty_then_nonempty_response(None).await;
    }
}

#[cfg(test)]
mod capsule_eof_tests;
