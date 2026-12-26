use super::super::connect::{apply_connect_udp_bandwidth_controls, forward_udp_capsules};
use crate::http3::capsule::{
    CapsuleBuffer, decode_connect_udp_payload, decode_quic_varint, encode_capsule_header,
    encode_datagram_capsule_context_header, encode_datagram_capsule_header,
};
use crate::rate_limit::{AppliedRateLimits, RateLimitContext};
use crate::tunnel::TunnelHalf;
use anyhow::{Result, anyhow};
use bytes::{Bytes, BytesMut};
use futures_util::TryStreamExt;
use qpx_core::config::ConnectUdpConfig;
use qpx_http::connect_ip::{
    ADDRESS_ASSIGN_CAPSULE, ADDRESS_REQUEST_CAPSULE, ConnectIpPacketPolicy,
    ROUTE_ADVERTISEMENT_CAPSULE, decode_ip_prefix_records, decode_ip_routes,
};
use tokio::net::UdpSocket;
use tokio::time::{Duration, timeout};
use tracing::warn;
mod connect_udp;
pub(super) use connect_udp::*;

// RFC 9297: only convert an incoming QUIC DATAGRAM to a capsule on a
// capsule-only hop. Reliable retries would hide path MTU loss from the peer.
async fn relay_datagram(
    payload: Bytes,
    datagrams: &mut Option<qpx_h3::StreamDatagrams>,
    scratch: &mut BytesMut,
    send: &mut qpx_h3::RequestSendStream,
    deadline: tokio::time::Instant,
) -> Result<()> {
    let Some(datagrams) = datagrams else {
        let header = encode_datagram_capsule_header(payload.len())?;
        return send_tunnel_data(send, deadline, [header, payload]).await;
    };
    match datagrams
        .sender
        .send_unprefixed_datagram_with_scratch(payload, scratch)
    {
        Err(qpx_h3::H3Error::Backend(err))
            if matches!(
                err.downcast_ref::<quinn::SendDatagramError>(),
                Some(quinn::SendDatagramError::TooLarge)
            ) =>
        {
            Ok(())
        }
        result => result.map_err(Into::into),
    }
}

// A capsule header and its payload share the relay's existing idle budget.
// Never let Quinn implicitly finish a stream halfway through a capsule.
async fn send_tunnel_data<const N: usize>(
    send: &mut qpx_h3::RequestSendStream,
    deadline: tokio::time::Instant,
    parts: [Bytes; N],
) -> Result<()> {
    let write = async {
        for part in parts {
            if !part.is_empty() {
                send.send_data(part).await?;
            }
        }
        Ok(())
    };
    tokio::time::timeout_at(deadline, write)
        .await
        .unwrap_or_else(|_| {
            send.abort_connect_stream();
            Err(anyhow!("HTTP/3 tunnel DATA send timed out"))
        })
}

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
    let mut downstream_chunks = Box::pin(downstream_recv.chunks());
    let (mut upstream_send, mut upstream_recv) = upstream.split();
    let mut upstream_chunks = Box::pin(upstream_recv.chunks());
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
            chunk = downstream_chunks.try_next(), if !downstream_eof => {
                let Some(chunk) = chunk? else {
                    if let Err(err) = downstream_capsules.ensure_complete() {
                        // Reset the malformed leg and cancel reading the peer response.
                        downstream_send.abort_message_stream();
                        drop((downstream_chunks, upstream_chunks));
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
                    if !forward_ip_capsule(capsule_type, &payload, &downstream_policy, &upstream_policy)? {
                        continue;
                    }
                    let header = encode_capsule_header(capsule_type, payload.len())?;
                    send_tunnel_data(&mut upstream_send, deadline.deadline(), [header, payload]).await?;
                }
                deadline.as_mut().reset(crate::runtime::tokio_deadline_after(idle_timeout));
            }
            chunk = upstream_chunks.try_next(), if !upstream_eof => {
                let Some(chunk) = chunk? else {
                    if let Err(err) = upstream_capsules.ensure_complete() {
                        // Reset the malformed leg and cancel reading the peer request.
                        upstream_send.abort_message_stream();
                        drop((downstream_chunks, upstream_chunks));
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
                    if !forward_ip_capsule(capsule_type, &payload, &upstream_policy, &downstream_policy)? {
                        continue;
                    }
                    let header = encode_capsule_header(capsule_type, payload.len())?;
                    send_tunnel_data(&mut downstream_send, deadline.deadline(), [header, payload]).await?;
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
                if ip_packet(&payload, &downstream_policy)?.is_none() {
                    continue;
                }
                relay_datagram(payload, &mut upstream_datagrams, &mut upstream_scratch,
                    &mut upstream_send, deadline.deadline()).await?;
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
                if ip_packet(&payload, &upstream_policy)?.is_none() {
                    continue;
                }
                relay_datagram(payload, &mut downstream_datagrams, &mut downstream_scratch,
                    &mut downstream_send, deadline.deadline()).await?;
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
    mut device: crate::connect_ip::SystemIpDevice,
    downstream_policy: ConnectIpPacketPolicy,
    upstream_policy: ConnectIpPacketPolicy,
    max_capsule_buffer_bytes: usize,
    idle_timeout: Duration,
) -> Result<()> {
    let (mut req_send, mut req_recv) = req_stream.split();
    let mut req_chunks = Box::pin(req_recv.chunks());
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
            chunk = req_chunks.try_next(), if !req_eof => {
                let Some(chunk) = chunk? else {
                    if let Err(err) = capsules.ensure_complete() {
                        req_send.abort_message_stream();
                        drop(req_chunks);
                        req_recv.abort_message_stream();
                        return Err(err);
                    }
                    req_eof = true;
                    continue;
                };
                capsules.push(chunk, max_capsule_buffer_bytes)?;
                while let Some((capsule_type, payload)) = capsules.take_next()? {
                    if capsule_type == ADDRESS_REQUEST_CAPSULE {
                        let payload = local_address_assignment(&payload, &downstream_policy)?;
                        let header = encode_capsule_header(ADDRESS_ASSIGN_CAPSULE, payload.len())?;
                        send_tunnel_data(&mut req_send, deadline.deadline(), [header, Bytes::from(payload)]).await?;
                        continue;
                    }
                    if capsule_type == 0 {
                        deliver_ip_packet(&mut device, &payload, &downstream_policy, deadline.deadline()).await?;
                    } else {
                        validate_ip_control(capsule_type, &payload, &downstream_policy, &upstream_policy)?;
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
                if !deliver_ip_packet(&mut device, &payload, &downstream_policy, deadline.deadline()).await? {
                    continue;
                }
                deadline.as_mut().reset(crate::runtime::tokio_deadline_after(idle_timeout));
            }
            read = device.recv_packet(&mut packet), if !device_eof => {
                let read = read?;
                if read == 0 {
                    device_eof = true;
                    let _ = req_send.finish().await;
                    continue;
                }
                if upstream_policy.validate(&packet[..read]).is_err() {
                    continue;
                }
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
                    let header = encode_datagram_capsule_header(payload.len())?;
                    send_tunnel_data(&mut req_send, deadline.deadline(), [header, payload]).await?;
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

// RFC 9484 §§6–7: a missing Context ID is malformed, but an unknown
// context or a packet failing forwarding checks only loses that datagram.
fn ip_packet<'a>(payload: &'a [u8], policy: &ConnectIpPacketPolicy) -> Result<Option<&'a [u8]>> {
    let (context, offset) = decode_quic_varint(payload)
        .ok_or_else(|| anyhow!("CONNECT-IP datagram has an invalid context ID"))?;
    let packet = &payload[offset..];
    Ok((context == 0 && policy.validate(packet).is_ok()).then_some(packet))
}

async fn deliver_ip_packet(
    device: &mut crate::connect_ip::SystemIpDevice,
    payload: &[u8],
    policy: &ConnectIpPacketPolicy,
    deadline: tokio::time::Instant,
) -> Result<bool> {
    let Some(packet) = ip_packet(payload, policy)? else {
        return Ok(false);
    };
    tokio::time::timeout_at(deadline, device.send_packet(packet))
        .await
        .map_err(|_| anyhow!("CONNECT-IP device write timed out"))??;
    Ok(true)
}

fn forward_ip_capsule(
    capsule_type: u64,
    payload: &[u8],
    sender: &ConnectIpPacketPolicy,
    recipient: &ConnectIpPacketPolicy,
) -> Result<bool> {
    if capsule_type == 0 {
        return Ok(ip_packet(payload, sender)?.is_some());
    }
    validate_ip_control(capsule_type, payload, sender, recipient)?;
    Ok(true)
}

fn host_prefix(address: std::net::IpAddr) -> u8 {
    if address.is_ipv4() { 32 } else { 128 }
}

fn local_address_assignment(payload: &[u8], policy: &ConnectIpPacketPolicy) -> Result<Vec<u8>> {
    let mut records = decode_ip_prefix_records(payload, true)?;
    for record in &mut records {
        // No dynamic allocator: confirm explicit permitted prefixes only.
        // RFC 9484 §4.7.2 requires a matching refusal for every other ID.
        if record.address.is_unspecified()
            || !policy.allows_source_prefix(record.address, record.prefix_len)
        {
            record.address = match record.address {
                std::net::IpAddr::V4(_) => [0; 4].into(),
                std::net::IpAddr::V6(_) => [0; 16].into(),
            };
            record.prefix_len = host_prefix(record.address);
        }
    }
    Ok(qpx_http::connect_ip::encode_ip_prefix_records(&records)?)
}

fn validate_ip_control(
    capsule_type: u64,
    payload: &[u8],
    sender: &ConnectIpPacketPolicy,
    recipient: &ConnectIpPacketPolicy,
) -> Result<()> {
    // Assignments and routes describe packets the recipient can originate.
    match capsule_type {
        ADDRESS_ASSIGN_CAPSULE | ADDRESS_REQUEST_CAPSULE => {
            let request = capsule_type == ADDRESS_REQUEST_CAPSULE;
            let policy = if request { sender } else { recipient };
            for record in decode_ip_prefix_records(payload, request)? {
                // Wildcard requests and explicit refusals confer no address.
                if record.address.is_unspecified()
                    && record.request_id != 0
                    && (request || record.prefix_len == host_prefix(record.address))
                {
                    continue;
                }
                if !policy.allows_source_prefix(record.address, record.prefix_len) {
                    return Err(anyhow!(
                        "CONNECT-IP address prefix is outside the source CIDR policy"
                    ));
                }
            }
            Ok(())
        }
        ROUTE_ADVERTISEMENT_CAPSULE => {
            let routes = decode_ip_routes(payload)?;
            if routes
                .iter()
                .any(|route| !recipient.allows_destination_range(route.start, route.end))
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

#[cfg(test)]
mod connect_ip_tests {
    use super::*;
    use qpx_http::connect_ip::{IpRouteRecord, encode_ip_routes};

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
        assert!(ip_packet(&payload, &policy()).unwrap().is_some());
        payload[18] = 113;
        assert!(ip_packet(&payload, &policy()).unwrap().is_none());
    }

    #[test]
    fn connect_ip_relay_bounds_assignment_and_route_capsules() {
        let reverse = ConnectIpPacketPolicy::new(
            vec!["198.51.100.0/24".parse().unwrap()],
            vec!["192.0.2.0/24".parse().unwrap()],
            1280,
        )
        .unwrap();
        let client = policy();
        let accepts =
            |kind, data: &[u8]| validate_ip_control(kind, data, &reverse, &client).is_ok();
        // Explicit permitted prefix, wildcard, and out-of-policy preference.
        let requested = [
            1, 4, 192, 0, 2, 0, 24, 2, 4, 0, 0, 0, 0, 24, 3, 4, 203, 0, 113, 0, 24,
        ];
        let reply = local_address_assignment(&requested, &client).unwrap();
        assert_eq!(
            reply,
            [
                1, 4, 192, 0, 2, 0, 24, 2, 4, 0, 0, 0, 0, 32, 3, 4, 0, 0, 0, 0, 32
            ]
        );
        assert!(
            validate_ip_control(ADDRESS_REQUEST_CAPSULE, &requested[..14], &client, &reverse)
                .is_ok()
        );
        assert!(accepts(ADDRESS_ASSIGN_CAPSULE, &reply));
        assert!(!accepts(ADDRESS_ASSIGN_CAPSULE, &requested[7..14]));
        assert!(!accepts(ADDRESS_ASSIGN_CAPSULE, &[1, 4, 192, 0, 2, 0, 23]));

        for (start, end, allowed) in [
            ("198.51.100.1", "198.51.100.254", true),
            ("203.0.113.1", "203.0.113.2", false),
            ("198.51.100.254", "198.51.101.1", false),
        ] {
            let route = encode_ip_routes(&[IpRouteRecord {
                start: start.parse().unwrap(),
                end: end.parse().unwrap(),
                protocol: 0,
            }])
            .unwrap();
            assert_eq!(accepts(ROUTE_ADVERTISEMENT_CAPSULE, &route), allowed);
        }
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
mod tests;
