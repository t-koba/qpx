use super::*;
use crate::http3::quinn_socket::routing::ROUTE_STATE_TTL;
use std::time::Duration;

#[derive(Clone, Copy)]
enum Traffic {
    InboundLong,
    InboundShort,
    OutboundLong,
}

fn long_packet(value: u64) -> Vec<u8> {
    let cid = value.to_be_bytes();
    let mut packet = vec![0xc0, 0, 0, 0, 1, cid.len() as u8];
    packet.extend_from_slice(&cid);
    packet.push(cid.len() as u8);
    packet.extend_from_slice(&cid);
    packet
}

fn cid(value: u64) -> QuicConnectionId {
    parse_quic_long_header(&long_packet(value))
        .unwrap()
        .dcid
        .unwrap()
}

fn packet(traffic: Traffic, value: u64) -> Vec<u8> {
    if matches!(traffic, Traffic::InboundShort) {
        let mut packet = vec![0x40];
        packet.extend_from_slice(&value.to_be_bytes());
        packet
    } else {
        long_packet(value)
    }
}

fn update_needed(
    state: &SharedRouteState,
    traffic: Traffic,
    addr: SocketAddr,
    packet: &[u8],
    now: Instant,
) -> bool {
    match traffic {
        Traffic::InboundLong | Traffic::InboundShort => {
            state.inbound_update_needed_at(addr, packet, now)
        }
        Traffic::OutboundLong => state.outbound_update_needed_at(addr, packet, now),
    }
}

fn observe(
    state: &SharedRouteState,
    traffic: Traffic,
    addr: SocketAddr,
    packet: &[u8],
    now: Instant,
) {
    match traffic {
        Traffic::InboundLong | Traffic::InboundShort => {
            state.observe_inbound_at(addr, packet, now);
        }
        Traffic::OutboundLong => state.observe_outbound_at(addr, packet, now),
    }
}

fn assert_active_routes_survive_pruning(traffic: Traffic) {
    let state = SharedRouteState::default();
    let start = state.clock_origin;
    let active_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    // Deterministically force unrelated inserts to prune both active shards.
    let peers: Vec<_> = (4434..=65535)
        .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
        .filter(|addr| state.addr_shard_idx(*addr) == state.addr_shard_idx(active_addr))
        .take(2)
        .collect();
    let cids: Vec<_> = (2..10000)
        .filter(|value| state.cid_shard_idx(cid(*value)) == state.cid_shard_idx(cid(1)))
        .take(2)
        .collect();
    assert_eq!(peers.len(), 2);
    assert_eq!(cids.len(), 2);
    // Seed long headers so the short-header path knows the server CID length.
    for (addr, value) in [(active_addr, 1), (peers[0], cids[0])] {
        let packet = long_packet(value);
        assert!(state.inbound_update_needed_at(addr, &packet, start));
        state.observe_inbound_at(addr, &packet, start);
    }
    let active_packet = packet(traffic, 1);
    assert!(!update_needed(
        &state,
        traffic,
        active_addr,
        &active_packet,
        start
    ));
    for tick in 1..=3 {
        let now = start + ROUTE_STATE_REFRESH_INTERVAL * tick;
        assert!(!update_needed(
            &state,
            traffic,
            active_addr,
            &active_packet,
            now - Duration::from_nanos(1),
        ));
        assert!(update_needed(
            &state,
            traffic,
            active_addr,
            &active_packet,
            now
        ));
        observe(&state, traffic, active_addr, &active_packet, now);
        assert!(!update_needed(
            &state,
            traffic,
            active_addr,
            &active_packet,
            now
        ));
    }
    let last_refresh = start + ROUTE_STATE_REFRESH_INTERVAL * 3;
    let churn = long_packet(cids[1]);
    let now = last_refresh + Duration::from_secs(1);
    assert!(now.duration_since(start) > ROUTE_STATE_TTL);
    assert!(state.inbound_update_needed_at(peers[1], &churn, now));
    state.observe_inbound_at(peers[1], &churn, now);
    assert!(state.matches_addr(active_addr));
    assert!(state.matches_cid(&active_packet));
    assert!(!state.matches_addr(peers[0]));
    assert!(!state.matches_cid(&long_packet(cids[0])));
    let migrated_addr: SocketAddr = "192.0.2.1:4433".parse().unwrap();
    assert!(!state.matches_addr(migrated_addr));
    assert!(
        state.matches_cid(&active_packet),
        "CID affinity survives tuple migration"
    );

    // Once traffic stops, a later same-shard insertion still expires the route.
    let expired = last_refresh + ROUTE_STATE_TTL + Duration::from_secs(1);
    assert!(state.inbound_update_needed_at(peers[1], &churn, expired));
    state.observe_inbound_at(peers[1], &churn, expired);
    assert!(!state.matches_addr(active_addr));
    assert!(!state.matches_cid(&active_packet));
}

#[test]
fn inbound_long_active_routes_survive_same_shard_pruning() {
    assert_active_routes_survive_pruning(Traffic::InboundLong);
}

#[test]
fn inbound_short_active_routes_survive_same_shard_pruning() {
    assert_active_routes_survive_pruning(Traffic::InboundShort);
}

#[test]
fn outbound_long_active_routes_survive_same_shard_pruning() {
    assert_active_routes_survive_pruning(Traffic::OutboundLong);
}

#[test]
fn stale_cid_requests_refresh_even_when_address_is_fresh() {
    for traffic in [
        Traffic::InboundLong,
        Traffic::InboundShort,
        Traffic::OutboundLong,
    ] {
        let state = SharedRouteState::default();
        let start = state.clock_origin;
        let addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        state.observe_inbound_at(addr, &long_packet(1), start);
        let now = start + ROUTE_STATE_REFRESH_INTERVAL;
        state.insert_addr(addr, now);
        assert!(!state.addr_update_needed(addr, state.seconds_since_origin(now)));
        let packet = packet(traffic, 1);
        assert!(update_needed(&state, traffic, addr, &packet, now));
        observe(&state, traffic, addr, &packet, now);
        assert!(!update_needed(&state, traffic, addr, &packet, now));
    }
}

#[test]
fn stale_address_requests_refresh_without_a_cid() {
    for traffic in [Traffic::InboundLong, Traffic::OutboundLong] {
        let state = SharedRouteState::default();
        let start = state.clock_origin;
        let addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        assert!(update_needed(&state, traffic, addr, &[], start));
        observe(&state, traffic, addr, &[], start);
        assert!(!update_needed(&state, traffic, addr, &[], start));
        let now = start + ROUTE_STATE_REFRESH_INTERVAL;
        assert!(update_needed(&state, traffic, addr, &[], now));
        observe(&state, traffic, addr, &[], now);
        assert!(!update_needed(&state, traffic, addr, &[], now));
    }
}
