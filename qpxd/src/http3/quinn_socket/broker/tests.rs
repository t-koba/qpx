use super::RouteDecision;
use super::SharedRouteState;
use super::decide_inbound_route;
use super::rate_limiter::ShardedDatagramRateLimiter;
use super::should_bypass_source_limit;
use std::net::SocketAddr;

fn test_addr(ip_last: u8, port: u16) -> SocketAddr {
    SocketAddr::from(([198, 51, 100, ip_last], port))
}

fn long_header_packet(dcid: &[u8], scid: &[u8]) -> Vec<u8> {
    let mut packet = vec![0xC0, 0x00, 0x00, 0x00, 0x01, dcid.len() as u8];
    packet.extend_from_slice(dcid);
    packet.push(scid.len() as u8);
    packet.extend_from_slice(scid);
    packet.extend_from_slice(&[0u8; 16]);
    packet
}

fn short_header_packet(dcid: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x40];
    packet.extend_from_slice(dcid);
    packet
}

#[test]
fn established_short_header_bypasses_while_handshake_and_unknown_stay_limited() {
    let local = SharedRouteState::default();
    let addr = test_addr(1, 5000);
    let dcid = [1u8, 2, 3, 4];
    let scid = [5u8, 6, 7, 8];

    // First inbound Initial learns addr, CID, and server CID length.
    local.observe_inbound(addr, &long_header_packet(&dcid, &scid));

    // Healthy established 1-RTT burst from the known addr/CID bypasses.
    assert!(should_bypass_source_limit(
        &local,
        None,
        addr,
        &short_header_packet(&dcid),
    ));

    // New handshake (long header) from the same known address stays limited.
    assert!(!should_bypass_source_limit(
        &local,
        None,
        addr,
        &long_header_packet(&[9u8, 9, 9, 9], &scid),
    ));

    // Unknown peer short-header with unknown CID stays limited.
    let unknown = test_addr(2, 6000);
    assert!(!should_bypass_source_limit(
        &local,
        None,
        unknown,
        &short_header_packet(&[9u8, 9, 9, 9]),
    ));

    // Known address with unknown CID stays limited: address alone must
    // not bypass, or a known peer could flood unknown CIDs uncapped.
    assert!(!should_bypass_source_limit(
        &local,
        None,
        addr,
        &short_header_packet(&[9u8, 9, 9, 9]),
    ));

    // Same CID from a migrated address still matches as established.
    let migrated = test_addr(3, 7000);
    assert!(should_bypass_source_limit(
        &local,
        None,
        migrated,
        &short_header_packet(&dcid),
    ));
}

#[test]
fn remote_route_bypass_requires_active_remote() {
    let local = SharedRouteState::default();
    let remote = SharedRouteState::default();
    let addr = test_addr(4, 8000);
    let dcid = [11u8, 12, 13, 14];
    let scid = [15u8, 16, 17, 18];
    remote.observe_inbound(addr, &long_header_packet(&dcid, &scid));

    assert!(should_bypass_source_limit(
        &local,
        Some(&remote),
        addr,
        &short_header_packet(&dcid),
    ));
    // Fail-closed: stale remote knowledge must not bypass once detached.
    assert!(!should_bypass_source_limit(
        &local,
        None,
        addr,
        &short_header_packet(&dcid),
    ));
}

#[test]
fn established_burst_avoids_cap_while_unknown_handshake_flood_is_capped() {
    let local = SharedRouteState::default();
    let limiter = ShardedDatagramRateLimiter::new(32);

    let established_addr = test_addr(5, 9000);
    let dcid = [21u8, 22, 23, 24];
    let scid = [25u8, 26, 27, 28];
    local.observe_inbound(established_addr, &long_header_packet(&dcid, &scid));
    let established_packet = short_header_packet(&dcid);

    // Healthy burst: 600 established 1-RTT datagrams never hit the limiter.
    let mut established_limited = 0usize;
    for _ in 0..600 {
        if !should_bypass_source_limit(&local, None, established_addr, &established_packet)
            && !limiter.allow(established_addr)
        {
            established_limited += 1;
        }
    }
    assert_eq!(established_limited, 0);

    // Unknown-peer handshake flood: nothing bypasses, limiter caps at 512/window.
    let unknown_addr = test_addr(6, 9100);
    let handshake_packet = long_header_packet(&[31u8, 32, 33, 34], &[35u8, 36, 37, 38]);
    let mut allowed = 0usize;
    let mut limited = 0usize;
    for _ in 0..600 {
        assert!(!should_bypass_source_limit(
            &local,
            None,
            unknown_addr,
            &handshake_packet,
        ));
        if limiter.allow(unknown_addr) {
            allowed += 1;
        } else {
            limited += 1;
        }
    }
    assert_eq!(allowed, 512);
    assert_eq!(limited, 88);
}

#[test]
fn upgrade_handoff_prefers_child_cid_and_routes_fresh_initial_to_child() {
    let local = SharedRouteState::default();
    let remote = SharedRouteState::default();
    // Single UDP client socket shared by the established parent
    // connection and the new child connection (TEST-NET-2, synthetic).
    let client_addr = test_addr(7, 9200);
    let parent_dcid = [0xA1u8, 0xA2, 0xA3, 0xA4];
    let parent_scid = [0xB1u8, 0xB2, 0xB3, 0xB4];
    let child_dcid = [0xC1u8, 0xC2, 0xC3, 0xC4];
    let child_scid = [0xD1u8, 0xD2, 0xD3, 0xD4];

    // Established parent session on the client socket.
    local.observe_inbound(client_addr, &long_header_packet(&parent_dcid, &parent_scid));
    // New child connection from the same socket; the child table also
    // knows the same peer address, so the child CID must shadow the
    // parent address entry.
    remote.observe_inbound(client_addr, &long_header_packet(&child_dcid, &child_scid));

    // Old session affinity: known parent CID stays on the parent even
    // though the address is known on both generations.
    assert_eq!(
        decide_inbound_route(
            &local,
            Some(&remote),
            client_addr,
            &short_header_packet(&parent_dcid),
        ),
        RouteDecision::Local
    );
    // Known parent CID in a long-header retransmit also stays local,
    // proving CID precedes the handshake fallback.
    assert_eq!(
        decide_inbound_route(
            &local,
            Some(&remote),
            client_addr,
            &long_header_packet(&parent_dcid, &parent_scid),
        ),
        RouteDecision::Local
    );
    // Child CID shadows the parent address entry (short header proves
    // the CID path, not the long-header fallback).
    assert_eq!(
        decide_inbound_route(
            &local,
            Some(&remote),
            client_addr,
            &short_header_packet(&child_dcid),
        ),
        RouteDecision::Remote
    );
    // Fresh Initial with an unknown CID from the old peer socket reaches
    // the new generation instead of sticking to the parent address.
    let fresh_dcid = [0xE1u8, 0xE2, 0xE3, 0xE4];
    let fresh_scid = [0xF1u8, 0xF2, 0xF3, 0xF4];
    assert_eq!(
        decide_inbound_route(
            &local,
            Some(&remote),
            client_addr,
            &long_header_packet(&fresh_dcid, &fresh_scid),
        ),
        RouteDecision::Remote
    );
    // Truly unknown short-header traffic fails closed.
    let unknown_addr = test_addr(8, 9300);
    let unknown_cid = [0x11u8, 0x22, 0x33, 0x44];
    assert_eq!(
        decide_inbound_route(
            &local,
            Some(&remote),
            unknown_addr,
            &short_header_packet(&unknown_cid),
        ),
        RouteDecision::Drop
    );
    // Unknown-peer handshakes still go to the child for acceptance.
    assert_eq!(
        decide_inbound_route(
            &local,
            Some(&remote),
            unknown_addr,
            &long_header_packet(&fresh_dcid, &fresh_scid),
        ),
        RouteDecision::Remote
    );
    // Without an attached child everything stays local.
    assert_eq!(
        decide_inbound_route(&local, None, client_addr, &short_header_packet(&child_dcid),),
        RouteDecision::Local
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn segmented_udp_preserves_destination_and_ecn_at_endpoint() -> anyhow::Result<()> {
    use quinn::udp::{EcnCodepoint, RecvMeta, Transmit, UdpSocketState};
    use std::io::IoSliceMut;
    use std::sync::Arc;

    let rx = std::net::UdpSocket::bind("0.0.0.0:0")?;
    let destination = SocketAddr::from(([127, 0, 0, 1], rx.local_addr()?.port()));
    let (endpoint, _control) = super::new_local_broker_socket(
        "test",
        super::QuinnBrokerKind::Forward,
        rx,
        Arc::new(super::super::endpoint::NoopQuinnUdpIngressFilter),
    )?;
    let socket = endpoint.as_async_socket();
    let tx = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let sender = UdpSocketState::new((&tx).into())?;
    let segmented = sender.max_gso_segments() >= 2;
    let ecn = EcnCodepoint::from_bits(0b10);
    sender.try_send(
        (&tx).into(),
        &Transmit {
            destination,
            ecn,
            contents: if segmented { &[1; 2100] } else { &[1; 1200] },
            segment_size: segmented.then_some(1200),
            src_ip: None,
        },
    )?;
    for expected in [1200, 900].into_iter().take(if segmented { 2 } else { 1 }) {
        let mut data = [0; 1472];
        let mut meta = [RecvMeta::default()];
        let receive = std::future::poll_fn(|cx| {
            socket.poll_recv(cx, &mut [IoSliceMut::new(&mut data)], &mut meta)
        });
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(3), receive).await??,
            1
        );
        assert_eq!(meta[0].len, expected);
        assert_eq!(meta[0].stride, expected);
        assert_eq!(meta[0].dst_ip, Some(destination.ip()));
        assert_eq!(meta[0].ecn, ecn);
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn retiring_brokers_release_ports_even_with_open_handoff() -> anyhow::Result<()> {
    use super::super::endpoint::NoopQuinnUdpIngressFilter;
    use std::net::UdpSocket;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    let parent = UdpSocket::bind("127.0.0.1:0")?;
    let child = UdpSocket::bind("127.0.0.1:0")?;
    let addresses = [parent.local_addr()?, child.local_addr()?];
    let filter = Arc::new(NoopQuinnUdpIngressFilter);
    let (local, control) = super::new_local_broker_socket(
        "test",
        super::QuinnBrokerKind::Forward,
        parent,
        filter.clone(),
    )?;
    let (a, b) = UnixStream::pair()?;
    a.set_nonblocking(true)?;
    b.set_nonblocking(true)?;
    control.socket.attach_remote(a)?;
    let remote = super::new_remote_broker_socket(child, b, filter)?;
    tokio::task::yield_now().await;
    drop(local);
    assert!(UdpSocket::bind(addresses[0]).is_err());
    drop((control, remote));
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        for address in addresses {
            while UdpSocket::bind(address).is_err() {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        }
    })
    .await?;
    Ok(())
}
