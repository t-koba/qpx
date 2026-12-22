use super::*;

#[test]
fn default_template_parses_tcp_target() {
    let uri: ::http::Uri = "https://proxy.example/.well-known/masque/tcp/example.com/443/"
        .parse()
        .unwrap();
    assert_eq!(
        parse_connect_tcp_target(&uri, None).unwrap(),
        ("example.com".to_string(), 443)
    );
    validate_connect_tcp_scheme(&uri, None).unwrap();
}

#[test]
fn default_template_rejects_query_and_wrong_scheme() {
    let uri: ::http::Uri = "https://proxy.example/.well-known/masque/tcp/example.com/443/?x=1"
        .parse()
        .unwrap();
    assert!(parse_connect_tcp_target(&uri, None).is_err());
    let uri: ::http::Uri = "http://proxy.example/.well-known/masque/tcp/example.com/443/"
        .parse()
        .unwrap();
    assert!(validate_connect_tcp_scheme(&uri, None).is_err());
}

#[test]
fn query_target_form_is_not_accepted_without_a_template() {
    for uri in [
        "https://proxy.example/tcp?target_host=192.0.2.1&target_port=80",
        "https://proxy.example/tcp?h=192.0.2.1&p=80",
        "https://proxy.example/tcp?target_host=one.example&target_host=two.example&target_port=80",
    ] {
        let uri: ::http::Uri = uri.parse().unwrap();
        assert!(parse_connect_tcp_target(&uri, None).is_err());
    }
}

#[test]
fn custom_template_is_strict() {
    let template = "https://proxy.example/tcp/{target_host}/{target_port}";
    let uri: ::http::Uri = "https://proxy.example/tcp/example.com/443".parse().unwrap();
    assert_eq!(
        parse_connect_tcp_target(&uri, Some(template)).unwrap(),
        ("example.com".to_string(), 443)
    );
    let bad: ::http::Uri = "https://proxy.example/other/example.com/443"
        .parse()
        .unwrap();
    assert!(parse_connect_tcp_target(&bad, Some(template)).is_err());
    let wrong_scheme: ::http::Uri = "http://proxy.example/tcp/example.com/443".parse().unwrap();
    assert!(validate_connect_tcp_scheme(&wrong_scheme, Some(template)).is_err());
}

#[test]
fn host_validation_rejects_userinfo_and_port() {
    assert!(validate_connect_host("user@example.com", ConnectTargetKind::Tcp).is_err());
    assert!(validate_connect_host("example.com:443", ConnectTargetKind::Tcp).is_err());
    assert!(validate_connect_host("", ConnectTargetKind::Tcp).is_err());
    assert!(validate_connect_host("2001:db8::1", ConnectTargetKind::Tcp).is_ok());
    assert_eq!(
        validate_connect_host("[2001:db8::1]", ConnectTargetKind::Tcp).unwrap(),
        "2001:db8::1"
    );
}

#[test]
fn port_zero_is_rejected() {
    assert!(parse_connect_port("0", ConnectTargetKind::Tcp).is_err());
    assert_eq!(
        parse_connect_port("443", ConnectTargetKind::Tcp).unwrap(),
        443
    );
}

#[test]
fn encoded_capsules_are_accepted_by_the_live_decoder() {
    let mut decoder = ConnectTcpReceiveDecoder::new();
    let data = encode_connect_tcp_data(b"hello").unwrap();
    let feed = decoder.feed(data).unwrap();
    assert_eq!(feed.writes.len(), 1);
    assert_eq!(&feed.writes[0][..], b"hello");
    assert!(!feed.fin_completed);

    let final_data = encode_connect_tcp_final_data(b"bye").unwrap();
    let feed = decoder.feed(final_data).unwrap();
    assert_eq!(feed.writes.len(), 1);
    assert_eq!(&feed.writes[0][..], b"bye");
    assert!(feed.fin_completed);
    decoder.check_eof().unwrap();
}

#[test]
fn protocol_token_matches_case_insensitively() {
    assert!(is_connect_tcp_protocol_token("connect-tcp"));
    assert!(is_connect_tcp_protocol_token("CONNECT-TCP"));
    assert!(!is_connect_tcp_protocol_token("connect-udp"));
}

fn connect_tcp_header_for(capsule_type: u64, len: u64) -> Bytes {
    let mut out = Vec::new();
    encode_quic_varint(capsule_type, &mut out).unwrap();
    encode_quic_varint(len, &mut out).unwrap();
    Bytes::from(out)
}

#[test]
fn streaming_decoder_header_split_boundaries() {
    // Header varints split at every byte boundary, including multi-byte
    // lengths (2-byte and 4-byte QUIC varints).
    for len in [0u64, 10, 64, 1000, 16_384] {
        let header = connect_tcp_header_for(CONNECT_TCP_DATA_CAPSULE, len);
        // Feed header one byte at a time: no output until header complete.
        let mut decoder = ConnectTcpReceiveDecoder::new();
        for (idx, byte) in header.iter().enumerate() {
            let feed = decoder
                .feed(Bytes::copy_from_slice(std::slice::from_ref(byte)))
                .unwrap();
            assert!(feed.writes.is_empty(), "len={len} split at {idx}");
            assert!(!feed.fin_completed);
        }
        // Header complete; payload still pending.
        assert!(decoder.check_eof().is_err());
        // Feed payload in two chunks and verify streaming.
        let payload = vec![0xABu8; len as usize];
        let mid = payload.len() / 2;
        let first = decoder
            .feed(Bytes::copy_from_slice(&payload[..mid]))
            .unwrap();
        assert_eq!(first.writes.iter().map(|b| b.len()).sum::<usize>(), mid);
        let second = decoder
            .feed(Bytes::copy_from_slice(&payload[mid..]))
            .unwrap();
        assert_eq!(
            second.writes.iter().map(|b| b.len()).sum::<usize>(),
            payload.len() - mid
        );
        assert!(!second.fin_completed);
    }
    // Unknown capsule type with 2-byte varint split across chunks.
    let mut decoder = ConnectTcpReceiveDecoder::new();
    let mut header = Vec::new();
    encode_quic_varint(0x4000, &mut header).unwrap();
    encode_quic_varint(3, &mut header).unwrap();
    for byte in header {
        let feed = decoder.feed(Bytes::copy_from_slice(&[byte])).unwrap();
        assert!(feed.writes.is_empty());
    }
    let feed = decoder.feed(Bytes::from_static(b"xyz")).unwrap();
    assert!(feed.writes.is_empty());
    assert!(!feed.fin_completed);
}

#[test]
fn streaming_decoder_large_capsule_streams_without_max() {
    // Draft-18 §3.1: very large DATA capsules are valid and must be
    // forwarded without waiting for the full capsule. A capsule far larger
    // than any configured max (here 1024) streams incrementally.
    const CONFIGURED_MAX: usize = 1024;
    let len = CONFIGURED_MAX * 8;
    let header = connect_tcp_header_for(CONNECT_TCP_DATA_CAPSULE, len as u64);
    let mut decoder = ConnectTcpReceiveDecoder::new();
    let feed = decoder.feed(header).unwrap();
    assert!(feed.writes.is_empty());
    let payload = vec![0x5Au8; len];
    let mut total = 0usize;
    for chunk in payload.chunks(211) {
        let feed = decoder.feed(Bytes::copy_from_slice(chunk)).unwrap();
        let n: usize = feed.writes.iter().map(|b| b.len()).sum();
        assert_eq!(n, chunk.len());
        // Each feed yields promptly without waiting for the full capsule.
        total += n;
    }
    assert_eq!(total, len);
    // DATA alone is not EOF: FINAL_DATA still required.
    assert!(decoder.check_eof().is_err());
    // Complete with empty FINAL_DATA split across H3 chunks.
    let fin_header = connect_tcp_header_for(CONNECT_TCP_FINAL_DATA_CAPSULE, 0);
    assert_eq!(fin_header.len(), 2);
    let feed = decoder.feed(fin_header.slice(..1)).unwrap();
    assert!(!feed.fin_completed);
    let feed = decoder.feed(fin_header.slice(1..)).unwrap();
    assert!(feed.fin_completed);
    assert!(decoder.is_client_finished());
    decoder.check_eof().unwrap();
}

#[test]
fn streaming_decoder_skips_unknown_incrementally() {
    let mut decoder = ConnectTcpReceiveDecoder::new();
    // Unknown capsule (0x9999) with 5-byte payload split across chunks.
    let header = connect_tcp_header_for(0x9999, 5);
    let feed = decoder.feed(header).unwrap();
    assert!(feed.writes.is_empty());
    let feed = decoder.feed(Bytes::from_static(b"he")).unwrap();
    assert!(feed.writes.is_empty());
    assert!(!feed.fin_completed);
    let feed = decoder.feed(Bytes::from_static(b"llo")).unwrap();
    assert!(feed.writes.is_empty());
    // Followed by valid DATA in the same chunk as unknown tail is handled
    // incrementally; here feed DATA separately.
    let data_header = connect_tcp_header_for(CONNECT_TCP_DATA_CAPSULE, 2);
    let mut combined = Vec::new();
    combined.extend_from_slice(&data_header);
    combined.extend_from_slice(b"ok");
    let feed = decoder.feed(Bytes::from(combined)).unwrap();
    assert_eq!(feed.writes.len(), 1);
    assert_eq!(&feed.writes[0][..], b"ok");
}

#[test]
fn streaming_decoder_final_data_payload_and_fin() {
    let mut decoder = ConnectTcpReceiveDecoder::new();
    let header = connect_tcp_header_for(CONNECT_TCP_FINAL_DATA_CAPSULE, 4);
    // Split header and payload across chunks.
    let feed = decoder.feed(header.slice(..1)).unwrap();
    assert!(!feed.fin_completed);
    let feed = decoder.feed(header.slice(1..)).unwrap();
    assert!(!feed.fin_completed);
    assert!(decoder.is_client_finished());
    let feed = decoder.feed(Bytes::from_static(b"ab")).unwrap();
    assert_eq!(feed.writes.len(), 1);
    assert_eq!(&feed.writes[0][..], b"ab");
    assert!(!feed.fin_completed);
    let feed = decoder.feed(Bytes::from_static(b"cd")).unwrap();
    assert_eq!(&feed.writes[0][..], b"cd");
    assert!(feed.fin_completed);
    decoder.check_eof().unwrap();
    // Empty FINAL_DATA completes immediately.
    let mut empty = ConnectTcpReceiveDecoder::new();
    let header = connect_tcp_header_for(CONNECT_TCP_FINAL_DATA_CAPSULE, 0);
    let feed = empty.feed(header).unwrap();
    assert!(feed.writes.is_empty());
    assert!(feed.fin_completed);
    empty.check_eof().unwrap();
}

#[test]
fn streaming_decoder_rejects_duplicate_and_follow_on() {
    // Duplicate FINAL_DATA.
    let mut decoder = ConnectTcpReceiveDecoder::new();
    let fin = connect_tcp_header_for(CONNECT_TCP_FINAL_DATA_CAPSULE, 0);
    assert!(decoder.feed(fin.clone()).unwrap().fin_completed);
    assert!(decoder.feed(fin).is_err());
    // DATA after FINAL_DATA (header split still errors).
    let mut decoder = ConnectTcpReceiveDecoder::new();
    let fin = connect_tcp_header_for(CONNECT_TCP_FINAL_DATA_CAPSULE, 0);
    decoder.feed(fin).unwrap();
    let data = connect_tcp_header_for(CONNECT_TCP_DATA_CAPSULE, 1);
    assert!(decoder.feed(data.slice(..1)).unwrap().writes.is_empty());
    // Second byte completes the invalid header.
    assert!(decoder.feed(data.slice(1..)).is_err());
    // DATA after FINAL_DATA with payload in same chunk also errors.
    let mut decoder = ConnectTcpReceiveDecoder::new();
    decoder
        .feed(connect_tcp_header_for(CONNECT_TCP_FINAL_DATA_CAPSULE, 0))
        .unwrap();
    let mut bad = Vec::new();
    bad.extend_from_slice(&connect_tcp_header_for(CONNECT_TCP_DATA_CAPSULE, 3));
    bad.extend_from_slice(b"abc");
    assert!(decoder.feed(Bytes::from(bad)).is_err());
}

#[test]
fn streaming_decoder_truncation_is_abrupt() {
    // Truncated header at EOF.
    let mut decoder = ConnectTcpReceiveDecoder::new();
    let header = connect_tcp_header_for(CONNECT_TCP_DATA_CAPSULE, 10);
    decoder.feed(header.slice(..1)).unwrap();
    assert!(decoder.check_eof().is_err());
    // Truncated payload at EOF.
    let mut decoder = ConnectTcpReceiveDecoder::new();
    let header = connect_tcp_header_for(CONNECT_TCP_DATA_CAPSULE, 10);
    decoder.feed(header).unwrap();
    decoder.feed(Bytes::from_static(b"12345")).unwrap();
    assert!(decoder.check_eof().is_err());
    // Missing FINAL_DATA (only DATA, stream FIN) is abrupt.
    let mut decoder = ConnectTcpReceiveDecoder::new();
    let header = connect_tcp_header_for(CONNECT_TCP_DATA_CAPSULE, 2);
    let mut full = Vec::new();
    full.extend_from_slice(&header);
    full.extend_from_slice(b"hi");
    decoder.feed(Bytes::from(full)).unwrap();
    assert!(decoder.check_eof().is_err());
    // Truncated FINAL_DATA payload.
    let mut decoder = ConnectTcpReceiveDecoder::new();
    let header = connect_tcp_header_for(CONNECT_TCP_FINAL_DATA_CAPSULE, 4);
    decoder.feed(header).unwrap();
    decoder.feed(Bytes::from_static(b"ab")).unwrap();
    assert!(decoder.check_eof().is_err());
}

#[cfg(feature = "auth-basic")]
#[test]
fn connect_tcp_auth_uses_authorization_and_ignores_proxy_authorization() {
    use http::HeaderValue;
    use qpx_core::http_message::{Headers, OrdinaryHeaderName};

    let authorization = OrdinaryHeaderName::try_from(http::header::AUTHORIZATION).unwrap();
    let proxy_authorization =
        OrdinaryHeaderName::try_from(http::header::PROXY_AUTHORIZATION).unwrap();
    let mut headers = Headers::new();
    headers.insert(
        authorization.clone(),
        HeaderValue::from_static("Basic dXNlcjpwYXNz"),
    );
    headers.insert(
        proxy_authorization.clone(),
        HeaderValue::from_static("Basic ignored"),
    );

    let mapped = connect_tcp_auth_headers(&headers).unwrap();
    assert_eq!(
        mapped.get(&proxy_authorization),
        Some(&HeaderValue::from_static("Basic dXNlcjpwYXNz"))
    );
    assert_eq!(
        headers.get(&authorization),
        Some(&HeaderValue::from_static("Basic dXNlcjpwYXNz"))
    );
}

#[cfg(feature = "auth-basic")]
#[test]
fn connect_tcp_auth_does_not_select_ambiguous_authorization_fields() {
    use http::HeaderValue;
    use qpx_core::http_message::{Headers, OrdinaryHeaderName};

    let authorization = OrdinaryHeaderName::try_from(http::header::AUTHORIZATION).unwrap();
    let proxy_authorization =
        OrdinaryHeaderName::try_from(http::header::PROXY_AUTHORIZATION).unwrap();
    let mut headers = Headers::new();
    headers.append(authorization.clone(), HeaderValue::from_static("Basic one"));
    headers.append(authorization, HeaderValue::from_static("Basic two"));
    headers.insert(
        proxy_authorization.clone(),
        HeaderValue::from_static("Basic ignored"),
    );

    let mapped = connect_tcp_auth_headers(&headers).unwrap();
    assert!(mapped.get(&proxy_authorization).is_none());
}

#[test]
fn capsule_protocol_must_be_true_when_present() {
    use qpx_core::http_message::OrdinaryHeaderName;

    let name = OrdinaryHeaderName::try_from("capsule-protocol").unwrap();
    let mut headers = Headers::new();
    // Absent is valid (recommended, not required).
    validate_connect_tcp_capsule_protocol(&headers).unwrap();
    headers.insert(name.clone(), http::HeaderValue::from_static("?1"));
    validate_connect_tcp_capsule_protocol(&headers).unwrap();
    headers.insert(name.clone(), http::HeaderValue::from_static("?0"));
    assert!(validate_connect_tcp_capsule_protocol(&headers).is_err());
}

#[test]
fn streaming_decoder_no_whole_capsule_buffering() {
    // Payload is yielded before the capsule completes: after feeding half
    // of a large DATA capsule, writes are already available and internal
    // state holds only counters, not payload.
    let mut decoder = ConnectTcpReceiveDecoder::new();
    let len = 4096u64;
    decoder
        .feed(connect_tcp_header_for(CONNECT_TCP_DATA_CAPSULE, len))
        .unwrap();
    let first = vec![0x11u8; 2048];
    let feed = decoder.feed(Bytes::from(first)).unwrap();
    assert_eq!(feed.writes.iter().map(|b| b.len()).sum::<usize>(), 2048);
    // Bounded state: header fully consumed, only remaining counter held.
    assert_eq!(decoder.header_len, 0);
    assert_eq!(decoder.active_remaining, 2048);
    assert!(decoder.active_type.is_some());
    let second = vec![0x22u8; 2048];
    let feed = decoder.feed(Bytes::from(second)).unwrap();
    assert_eq!(feed.writes.iter().map(|b| b.len()).sum::<usize>(), 2048);
    assert_eq!(decoder.active_remaining, 0);
    assert!(decoder.active_type.is_none());
}
