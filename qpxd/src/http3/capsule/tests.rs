use crate::http3::capsule::*;

#[test]
fn capsule_buffer_limit_rejects_growth_past_cap() {
    let mut buf = CapsuleBuffer::new();
    buf.push(Bytes::from_static(&[1, 2, 3]), 4)
        .expect("within cap");
    assert!(buf.push(Bytes::from_static(&[4, 5]), 4).is_err());
}

#[test]
fn capsule_completion_accepts_empty_stream() {
    let buf = CapsuleBuffer::new();
    assert!(buf.ensure_complete().is_ok());
}

#[test]
fn capsule_completion_accepts_drained_complete_capsules() {
    let mut buf = CapsuleBuffer::new();
    // An unknown, empty capsule followed by a DATAGRAM capsule.
    buf.push(Bytes::from_static(&[37, 0, 0, 2, 0, 42]), 1024)
        .unwrap();
    assert_eq!(buf.take_next().unwrap(), Some((37, Bytes::new())));
    assert_eq!(
        buf.take_next().unwrap(),
        Some((0, Bytes::from_static(&[0, 42])))
    );
    assert!(buf.take_next().unwrap().is_none());
    assert!(buf.ensure_complete().is_ok());
}

#[test]
fn capsule_completion_rejects_truncated_type() {
    for encoded_type in [
        &[0x40, 0][..],
        &[0x80, 0, 0, 0],
        &[0xc0, 0, 0, 0, 0, 0, 0, 0],
    ] {
        for end in 1..encoded_type.len() {
            let mut buf = CapsuleBuffer::new();
            buf.push(Bytes::copy_from_slice(&encoded_type[..end]), 1024)
                .unwrap();
            assert!(buf.take_next().unwrap().is_none());
            assert!(buf.ensure_complete().is_err());
        }
    }
}

#[test]
fn capsule_completion_rejects_truncated_length() {
    for encoded_len in [
        &[0][..],
        &[0x40, 0],
        &[0x80, 0, 0, 0],
        &[0xc0, 0, 0, 0, 0, 0, 0, 0],
    ] {
        for end in 0..encoded_len.len() {
            let mut buf = CapsuleBuffer::new();
            buf.push(Bytes::from_static(&[0]), 1024).unwrap();
            buf.push(Bytes::copy_from_slice(&encoded_len[..end]), 1024)
                .unwrap();
            assert!(buf.take_next().unwrap().is_none());
            assert!(buf.ensure_complete().is_err());
        }
    }
}

#[test]
fn capsule_completion_rejects_truncated_value() {
    for end in 2..4 {
        let mut buf = CapsuleBuffer::new();
        buf.push(Bytes::from_static(&[0, 2, 0, 42]).slice(..end), 1024)
            .unwrap();
        assert!(buf.take_next().unwrap().is_none());
        assert!(buf.ensure_complete().is_err());
    }
}

#[test]
fn capsule_completion_accepts_fragmented_arrival() {
    // Both header varints and the value arrive a byte at a time.
    let capsule = [0x40, 37, 0x40, 3, 1, 2, 3];
    let mut buf = CapsuleBuffer::new();
    for (idx, byte) in capsule.into_iter().enumerate() {
        buf.push(Bytes::copy_from_slice(&[byte]), 1024).unwrap();
        let next = buf.take_next().unwrap();
        if idx + 1 < capsule.len() {
            assert!(next.is_none());
            assert!(buf.ensure_complete().is_err());
        } else {
            assert_eq!(next, Some((37, Bytes::from_static(&[1, 2, 3]))));
            assert!(buf.take_next().unwrap().is_none());
            assert!(buf.ensure_complete().is_ok());
        }
    }
}

#[test]
fn capsule_completion_rejects_residue_after_complete_capsule() {
    for residue in [&[0x40][..], &[0], &[0, 0x40], &[0, 2, 0], &[0, 3, 0, 42]] {
        for fragmented in [false, true] {
            let mut buf = CapsuleBuffer::new();
            let mut bytes = vec![37, 0];
            bytes.extend_from_slice(residue);
            if fragmented {
                for byte in bytes {
                    buf.push(Bytes::copy_from_slice(&[byte]), 1024).unwrap();
                }
            } else {
                buf.push(Bytes::from(bytes), 1024).unwrap();
            }
            assert_eq!(buf.take_next().unwrap(), Some((37, Bytes::new())));
            assert!(buf.take_next().unwrap().is_none());
            assert!(buf.ensure_complete().is_err());
        }
    }
}

#[test]
fn quic_varint_roundtrip_samples() {
    let samples = [
        0u64,
        63,
        64,
        16_383,
        16_384,
        1_073_741_823,
        1_073_741_824,
        4_611_686_018_427_387_903,
    ];
    for value in samples {
        let mut encoded = Vec::new();
        encode_quic_varint(value, &mut encoded).expect("encode");
        let (decoded, consumed) = decode_quic_varint(&encoded).expect("decode");
        assert_eq!(decoded, value);
        assert_eq!(consumed, encoded.len());
    }
}

#[test]
fn datagram_capsule_encode_decode_roundtrip() {
    let payload = b"hello-udp";
    let capsule = encode_datagram_capsule(payload).expect("capsule");
    let mut buf = CapsuleBuffer::new();
    buf.push(capsule, 1024).expect("push");
    let (capsule_type, value) = buf.take_next().expect("parse").expect("one");
    assert_eq!(capsule_type, 0);
    assert!(buf.is_empty());
    let (context_id, offset) = decode_quic_varint(value.as_ref()).expect("context");
    assert_eq!(context_id, 0);
    assert_eq!(&value[offset..], payload);
}

#[test]
fn datagram_capsule_split_payload_only_copies_when_needed() {
    let payload = b"split-payload";
    let capsule = encode_datagram_capsule(payload).expect("capsule");
    let split = capsule.len() - 3;
    let mut buf = CapsuleBuffer::new();
    buf.push(capsule.slice(..split), 1024).expect("first");
    assert!(buf.take_next().expect("partial").is_none());
    buf.push(capsule.slice(split..), 1024).expect("second");
    let (_, value) = buf.take_next().expect("parse").expect("one");
    let (_, offset) = decode_quic_varint(value.as_ref()).expect("context");
    assert_eq!(&value[offset..], payload);
    assert!(buf.is_empty());
}
#[cfg(feature = "http3")]
#[test]
fn connect_udp_payload_requires_context_zero_and_accepts_empty_payload() {
    assert_eq!(decode_connect_udp_payload(&[0, 1, 2]), Some(&[1, 2][..]));
    assert_eq!(decode_connect_udp_payload(&[0]), Some(&[][..]));
    assert_eq!(decode_connect_udp_payload(&[1, 2]), None);
    assert_eq!(decode_connect_udp_payload(&[]), None);
}
