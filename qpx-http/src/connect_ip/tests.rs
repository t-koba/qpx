use super::*;

#[test]
fn address_records_round_trip_and_reject_host_bits() {
    let records = vec![
        IpPrefixRecord {
            request_id: 7,
            address: "192.0.2.0".parse().unwrap(),
            prefix_len: 24,
        },
        IpPrefixRecord {
            request_id: 8,
            address: "2001:db8::".parse().unwrap(),
            prefix_len: 32,
        },
    ];
    let encoded = encode_ip_prefix_records(&records).unwrap();
    assert_eq!(decode_ip_prefix_records(&encoded, true).unwrap(), records);
    assert!(
        encode_ip_prefix_records(&[IpPrefixRecord {
            request_id: 1,
            address: "192.0.2.1".parse().unwrap(),
            prefix_len: 24
        }])
        .is_err()
    );
}

#[test]
fn route_records_round_trip_and_validate_ranges() {
    let routes = vec![IpRouteRecord {
        start: "192.0.2.1".parse().unwrap(),
        end: "192.0.2.254".parse().unwrap(),
        protocol: 6,
    }];
    let encoded = encode_ip_routes(&routes).unwrap();
    assert_eq!(decode_ip_routes(&encoded).unwrap(), routes);
    assert!(
        encode_ip_routes(&[IpRouteRecord {
            start: "2001:db8::1".parse().unwrap(),
            end: "192.0.2.1".parse().unwrap(),
            protocol: 0
        }])
        .is_err()
    );
}

#[test]
fn packet_policy_enforces_ip_lengths_mtu_and_cidrs() {
    let policy = ConnectIpPacketPolicy::new(
        vec!["192.0.2.0/24".parse().unwrap()],
        vec!["198.51.100.0/24".parse().unwrap()],
        1280,
    )
    .unwrap();
    let mut packet = vec![0u8; 20];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&20u16.to_be_bytes());
    packet[9] = 1;
    packet[12..16].copy_from_slice(&[192, 0, 2, 10]);
    packet[16..20].copy_from_slice(&[198, 51, 100, 20]);
    let validated = policy.validate(&packet).unwrap();
    assert_eq!(validated.source, "192.0.2.10".parse::<IpAddr>().unwrap());
    assert_eq!(
        validated.destination,
        "198.51.100.20".parse::<IpAddr>().unwrap()
    );
    packet[16..20].copy_from_slice(&[203, 0, 113, 1]);
    assert_eq!(
        policy.validate(&packet),
        Err(ConnectIpCodecError::PolicyDenied)
    );
    packet[2..4].copy_from_slice(&21u16.to_be_bytes());
    assert_eq!(
        policy.validate(&packet),
        Err(ConnectIpCodecError::InvalidPacket)
    );
}

#[test]
fn destination_range_can_span_adjacent_allowed_cidrs() {
    let policy = ConnectIpPacketPolicy::new(
        vec!["192.0.2.0/24".parse().unwrap()],
        vec![
            "198.51.100.0/25".parse().unwrap(),
            "198.51.100.128/25".parse().unwrap(),
        ],
        1280,
    )
    .unwrap();

    assert!(policy.allows_destination_range(
        "198.51.100.126".parse().unwrap(),
        "198.51.100.129".parse().unwrap(),
    ));
    assert!(!policy.allows_destination_range(
        "198.51.100.126".parse().unwrap(),
        "203.0.113.1".parse().unwrap(),
    ));
}
