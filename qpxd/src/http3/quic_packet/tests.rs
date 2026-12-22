use super::*;

fn long_packet(first: u8, version: u32, dcid_len: u8, scid_len: u8) -> Vec<u8> {
    let mut packet = vec![first];
    packet.extend(version.to_be_bytes());
    for (len, byte) in [(dcid_len, 0x42), (scid_len, 0x24)] {
        packet.push(len);
        packet.extend(vec![byte; len as usize]);
    }
    packet
}

#[test]
fn packet_cid_observations_preserve_directional_lengths() {
    let client_packet = long_packet(0xc0, 1, 3, 2);
    let client = observe_client_quic_packet(&client_packet, None);
    let client_header = parse_quic_long_header(&client_packet).unwrap();
    assert_eq!(
        client.connection_ids,
        [client_header.dcid, client_header.scid]
    );
    assert_eq!(client.client_cid_len, Some(2));
    assert_eq!(client.server_cid_len, None);

    let upstream_packet = long_packet(0xc0, 1, 3, 2);
    let upstream = observe_upstream_quic_packet(&upstream_packet, None);
    let upstream_header = parse_quic_long_header(&upstream_packet).unwrap();
    assert_eq!(
        upstream.connection_ids,
        [upstream_header.dcid, upstream_header.scid]
    );
    assert_eq!(upstream.client_cid_len, Some(3));
    assert_eq!(upstream.server_cid_len, Some(2));

    let zero_scid_packet = long_packet(0xc0, 1, 3, 0);
    let zero_scid = observe_client_quic_packet(&zero_scid_packet, None);
    assert_eq!(zero_scid.client_cid_len, None);
}

#[test]
fn short_packet_cid_observations_require_the_opposite_direction_length() {
    let packet = [0x40, 0xa1, 0xb2, 0xc3];
    let client = observe_client_quic_packet(&packet, Some(2));
    assert_eq!(client.connection_ids[0], parse_quic_short_dcid(&packet, 2));
    assert_eq!(client.connection_ids[1], None);
    assert_eq!(client.client_cid_len, None);
    assert_eq!(client.server_cid_len, None);
    assert_eq!(
        observe_client_quic_packet(&packet, None).connection_ids,
        [None, None]
    );

    let upstream = observe_upstream_quic_packet(&packet, Some(3));
    assert_eq!(
        upstream.connection_ids[0],
        parse_quic_short_dcid(&packet, 3)
    );
    assert_eq!(upstream.connection_ids[1], None);
    assert_eq!(upstream.client_cid_len, None);
    assert_eq!(upstream.server_cid_len, None);
    assert_eq!(
        observe_upstream_quic_packet(&packet, None).connection_ids,
        [None, None]
    );
}

#[test]
fn upstream_index_update_preserves_directional_reads_and_owner_checks() {
    use std::cell::RefCell;

    let packet = long_packet(0xc0, 1, 3, 2);
    let reads = RefCell::new(Vec::new());
    assert!(!upstream_packet_needs_cid_index_update(
        &packet,
        7,
        || {
            reads.borrow_mut().push("server");
            Some(2)
        },
        || {
            reads.borrow_mut().push("client");
            Some(3)
        },
        |_| Some(7),
    ));
    assert_eq!(*reads.borrow(), ["server", "client"]);

    assert!(upstream_packet_needs_cid_index_update(
        &packet,
        7,
        || Some(1),
        || panic!("client CID length is not read after server mismatch"),
        |_| Some(7),
    ));
    assert!(upstream_packet_needs_cid_index_update(
        &packet,
        7,
        || Some(2),
        || None,
        |_| Some(7),
    ));
    assert!(upstream_packet_needs_cid_index_update(
        &packet,
        7,
        || Some(2),
        || Some(3),
        |_| Some(8),
    ));

    let short_packet = [0x40, 0x42, 0x24];
    assert!(!upstream_packet_needs_cid_index_update(
        &short_packet,
        7,
        || panic!("server CID length is not read for short headers"),
        || Some(2),
        |_| Some(7),
    ));
    assert!(upstream_packet_needs_cid_index_update(
        &short_packet,
        7,
        || panic!("server CID length is not read for short headers"),
        || Some(2),
        |_| Some(8),
    ));
    assert!(!upstream_packet_needs_cid_index_update(
        &short_packet,
        7,
        || panic!("server CID length is not read for short headers"),
        || None,
        |_| Some(8),
    ));
}

#[test]
fn client_index_update_preserves_lazy_directional_reads_and_owner_checks() {
    use std::cell::{Cell, RefCell};

    let packet = long_packet(0xc0, 1, 3, 2);
    let reads = RefCell::new(Vec::new());
    let owners = RefCell::new(Vec::new());
    assert!(!client_packet_needs_cid_index_update(
        &packet,
        7,
        || {
            reads.borrow_mut().push("client");
            Some(2)
        },
        || panic!("server CID length is not read for long headers"),
        |cid| {
            owners.borrow_mut().push(cid);
            Some(7)
        },
    ));
    assert_eq!(*reads.borrow(), ["client"]);
    assert_eq!(owners.borrow().len(), 2);

    assert!(client_packet_needs_cid_index_update(
        &packet,
        7,
        || Some(1),
        || panic!("server CID length is not read for long headers"),
        |_| panic!("CID ownership is not read after client length mismatch"),
    ));

    let zero_scid_packet = long_packet(0xc0, 1, 3, 0);
    let owner_calls = Cell::new(0);
    assert!(!client_packet_needs_cid_index_update(
        &zero_scid_packet,
        7,
        || panic!("client CID length is not read for a zero-length SCID"),
        || panic!("server CID length is not read for long headers"),
        |_| {
            owner_calls.set(owner_calls.get() + 1);
            Some(7)
        },
    ));
    assert_eq!(owner_calls.get(), 1);

    let short_packet = [0x40, 0x42, 0x24];
    assert!(!client_packet_needs_cid_index_update(
        &short_packet,
        7,
        || panic!("client CID length is not read for short headers"),
        || Some(2),
        |_| Some(7),
    ));
    assert!(client_packet_needs_cid_index_update(
        &short_packet,
        7,
        || panic!("client CID length is not read for short headers"),
        || Some(2),
        |_| Some(8),
    ));
    assert!(!client_packet_needs_cid_index_update(
        &short_packet,
        7,
        || panic!("client CID length is not read for short headers"),
        || None,
        |_| panic!("CID ownership is not read without a server CID length"),
    ));
    assert!(!client_packet_needs_cid_index_update(
        &short_packet[..2],
        7,
        || panic!("client CID length is not read for short headers"),
        || Some(2),
        |_| panic!("CID ownership is not read for a malformed short header"),
    ));
}

#[test]
fn connection_id_len_bits_cover_every_u8_value() {
    for len in u8::MIN..=u8::MAX {
        let expected = if (1..=MAX_CONNECTION_ID_LEN).contains(&len) {
            Some(1u32 << len)
        } else {
            None
        };
        assert_eq!(connection_id_len_bit(len), expected, "CID length {len}");
    }
}

#[test]
fn cid_parser_preserves_header_and_length_boundaries() {
    for (first, version, dcid_len, scid_len, accepted) in [
        (0x80, 0, 0, 0, true),
        (0xc0, u32::MAX, 1, 20, true),
        (0x7f, 1, 1, 1, false),
        (0x80, 1, 21, 0, false),
        (0x80, 1, 0, 21, false),
    ] {
        let packet = long_packet(first, version, dcid_len, scid_len);
        let parsed = parse_quic_long_header(&packet);
        assert_eq!(parsed.is_some(), accepted);
        if let Some(parsed) = parsed {
            assert_eq!((parsed.dcid_len, parsed.scid_len), (dcid_len, scid_len));
            assert_eq!(parsed.dcid.is_some(), dcid_len != 0);
            assert_eq!(parsed.scid.is_some(), scid_len != 0);
        }
    }

    assert!(parse_quic_long_header(&[0x80; 5]).is_none());
    assert!(parse_quic_long_header(&long_packet(0x80, 1, 1, 1)[..6]).is_none());
    for (first, len, accepted) in [
        (0x40, 0, false),
        (0x40, 1, true),
        (0x40, 20, true),
        (0x40, 21, false),
        (0x40, 255, false),
        (0x80, 1, false),
    ] {
        let mut packet = vec![first];
        packet.resize(1 + len as usize, 0xaa);
        assert_eq!(parse_quic_short_dcid(&packet, len).is_some(), accepted);
    }
    assert!(parse_quic_short_dcid(&[0x40, 0xaa], 2).is_none());
    assert!(!is_quic_long_header(&[]));
    assert!(!is_quic_long_header(&[0x40]));
    assert!(is_quic_long_header(&[0x80]));
}
