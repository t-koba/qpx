use super::*;

fn https_rdata(priority: u16, params: &[(u16, &[u8])], trailing: &[u8]) -> Vec<u8> {
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&priority.to_be_bytes());
    rdata.push(0);
    for (key, value) in params {
        rdata.extend_from_slice(&key.to_be_bytes());
        rdata.extend_from_slice(&(value.len() as u16).to_be_bytes());
        rdata.extend_from_slice(value);
    }
    rdata.extend_from_slice(trailing);
    rdata
}

fn response_with_https_rdatalist(rdatas: Vec<(u32, Vec<u8>)>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x1234u16.to_be_bytes());
    out.extend_from_slice(&0x8180u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(rdatas.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    encode_dns_name("service.example", &mut out).expect("encode query name");
    out.extend_from_slice(&DNS_TYPE_HTTPS.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    for (ttl, rdata) in rdatas {
        out.extend_from_slice(&0xc00cu16.to_be_bytes());
        out.extend_from_slice(&DNS_TYPE_HTTPS.to_be_bytes());
        out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&rdata);
    }
    out
}

fn alpn_h3_value() -> Vec<u8> {
    vec![2, b'h', b'3']
}

#[test]
fn https_answers_follow_compressed_cname_and_its_lifetime() -> Result<()> {
    let rdata = https_rdata(1, &[(1, &alpn_h3_value())], &[]);
    let mut response = response_with_https_rdatalist(vec![(30, rdata.clone())]);
    // Replace the owner of the first HTTPS answer with an unrelated name.
    let first = parse_dns_name(&response, 12)?.1 + 4;
    response.splice(first..first + 2, *b"\x05other\xc0\x14");
    response[7] = 3;
    // service.example CNAME cdn.example (suffix points into the question).
    response.extend_from_slice(b"\xc0\x0c\0\x05\0\x01\0\0\0\x07\0\x06\x03cdn\xc0\x14");
    response.extend_from_slice(b"\x03CDN\xc0\x14\0\x41\0\x01\0\0\0\x1e");
    response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    response.extend_from_slice(&rdata);
    let records = parse_https_records(&response)?;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].owner_name, "CDN.example");
    assert_eq!(records[0].ttl_secs, 7);
    Ok(())
}

#[test]
fn https_parser_accepts_valid_port_and_ignores_unknown_keys() -> Result<()> {
    let rdata = https_rdata(
        1,
        &[
            (1, &alpn_h3_value()),
            (3, &443u16.to_be_bytes()),
            (65001, &[9, 8, 7]),
        ],
        &[],
    );
    let response = response_with_https_rdatalist(vec![(30, rdata)]);
    let records = parse_https_records(response.as_slice())?;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].port, Some(443));
    assert_eq!(records[0].alpn, vec![b"h3".to_vec()]);
    assert!(records[0].svc_param_keys.contains(&65001));
    Ok(())
}

#[test]
fn https_parser_validates_no_default_alpn() -> Result<()> {
    let alpn = alpn_h3_value();
    let mandatory = 2u16.to_be_bytes();
    let empty: &[u8] = &[];
    for (params, expected_mandatory) in [
        (vec![(1, alpn.as_slice()), (2, empty)], Vec::new()),
        (
            vec![(0, mandatory.as_slice()), (1, alpn.as_slice()), (2, empty)],
            vec![2],
        ),
    ] {
        let rdata = https_rdata(1, &params, &[]);
        let records =
            parse_https_records(response_with_https_rdatalist(vec![(30, rdata)]).as_slice())?;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].alpn, vec![b"h3".to_vec()]);
        assert!(records[0].svc_param_keys.contains(&2));
        assert_eq!(records[0].mandatory, expected_mandatory);
    }

    for malformed in [
        https_rdata(1, &[(1, &alpn_h3_value()), (2, &[1])], &[]),
        https_rdata(1, &[(2, &[])], &[]),
    ] {
        assert!(
            parse_https_records(response_with_https_rdatalist(vec![(30, malformed)]).as_slice())
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn https_parser_keeps_h3_alongside_non_utf8_alpn_id() -> Result<()> {
    let alpn = [1, 0xff, 2, b'h', b'3'];
    let rdata = https_rdata(1, &[(1, &alpn)], &[]);
    let response = response_with_https_rdatalist(vec![(30, rdata)]);
    let records = parse_https_records(response.as_slice())?;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].alpn, vec![vec![0xff], b"h3".to_vec()]);
    Ok(())
}

#[test]
fn https_parser_rejects_invalid_port_lengths() -> Result<()> {
    for value in [Vec::new(), vec![0x12], vec![1, 2, 3]] {
        let rdata = https_rdata(1, &[(1, &alpn_h3_value()), (3, &value)], &[]);
        let response = response_with_https_rdatalist(vec![(30, rdata)]);
        assert!(
            parse_https_records(response.as_slice()).is_err(),
            "port length {} must invalidate the RRset",
            value.len()
        );
    }
    Ok(())
}

#[test]
fn https_parser_rejects_trailing_bytes() -> Result<()> {
    for len in 1..=3usize {
        let trailing = vec![0u8; len];
        let rdata = https_rdata(1, &[(1, &alpn_h3_value())], &trailing);
        let response = response_with_https_rdatalist(vec![(30, rdata)]);
        assert!(
            parse_https_records(response.as_slice()).is_err(),
            "{len} trailing byte(s) must invalidate the RRset"
        );
    }
    Ok(())
}

#[test]
fn https_parser_rejects_mixed_valid_and_malformed_rrset() -> Result<()> {
    let valid = https_rdata(1, &[(1, &alpn_h3_value())], &[]);
    let malformed = https_rdata(1, &[(1, &alpn_h3_value()), (3, &[0x12])], &[]);
    let response = response_with_https_rdatalist(vec![(30, valid), (30, malformed)]);
    assert!(parse_https_records(response.as_slice()).is_err());
    Ok(())
}

#[test]
fn https_parser_rejects_malformed_known_formats() -> Result<()> {
    // RDATA too short.
    let short = vec![0x00, 0x01];
    let response = response_with_https_rdatalist(vec![(30, short)]);
    assert!(parse_https_records(response.as_slice()).is_err());

    // Outer keys not strictly increasing, including duplicates.
    for params in [
        vec![(3, vec![0x1b, 0xbb]), (1, alpn_h3_value())],
        vec![(1, alpn_h3_value()), (1, alpn_h3_value())],
    ] {
        let refs = params
            .iter()
            .map(|(k, v)| (*k, v.as_slice()))
            .collect::<Vec<_>>();
        let rdata = https_rdata(1, &refs, &[]);
        let response = response_with_https_rdatalist(vec![(30, rdata)]);
        assert!(parse_https_records(response.as_slice()).is_err());
    }

    // key 4 empty or wrong width.
    for value in [Vec::new(), vec![1, 2, 3], vec![1, 2, 3, 4, 5]] {
        let rdata = https_rdata(1, &[(1, &alpn_h3_value()), (4, &value)], &[]);
        let response = response_with_https_rdatalist(vec![(30, rdata)]);
        assert!(parse_https_records(response.as_slice()).is_err());
    }

    // key 6 empty or wrong width.
    for value in [Vec::new(), vec![0u8; 15], vec![0u8; 17]] {
        let rdata = https_rdata(1, &[(1, &alpn_h3_value()), (6, &value)], &[]);
        let response = response_with_https_rdatalist(vec![(30, rdata)]);
        assert!(parse_https_records(response.as_slice()).is_err());
    }

    // key 1 empty, zero-length id, or truncated id.
    for value in [Vec::new(), vec![0], vec![2, b'h'], vec![5, b'h', b'3']] {
        let rdata = https_rdata(1, &[(1, &value)], &[]);
        let response = response_with_https_rdatalist(vec![(30, rdata)]);
        assert!(parse_https_records(response.as_slice()).is_err());
    }

    // key 0 empty, odd length, or not strictly increasing.
    for value in [
        Vec::new(),
        vec![0x00],
        vec![0x00, 0x01, 0x00, 0x01],
        vec![0x00, 0x03, 0x00, 0x01],
    ] {
        let rdata = https_rdata(1, &[(0, &value), (1, &alpn_h3_value())], &[]);
        let response = response_with_https_rdatalist(vec![(30, rdata)]);
        assert!(parse_https_records(response.as_slice()).is_err());
    }
    Ok(())
}

#[test]
fn https_parser_keeps_compatible_filtering_for_well_formed_records() -> Result<()> {
    // Well-formed mandatory referencing an unsupported key is skipped, not a parse error.
    let mut mandatory = Vec::new();
    mandatory.extend_from_slice(&65000u16.to_be_bytes());
    let rdata = https_rdata(1, &[(0, &mandatory), (1, &alpn_h3_value())], &[]);
    let response = response_with_https_rdatalist(vec![(30, rdata)]);
    assert!(parse_https_records(response.as_slice())?.is_empty());

    // Well-formed mandatory referencing a missing key is skipped, not a parse error.
    let mut missing = Vec::new();
    missing.extend_from_slice(&3u16.to_be_bytes());
    let rdata = https_rdata(1, &[(0, &missing), (1, &alpn_h3_value())], &[]);
    let response = response_with_https_rdatalist(vec![(30, rdata)]);
    assert!(parse_https_records(response.as_slice())?.is_empty());
    Ok(())
}

#[test]
fn https_alias_ignores_svcparam_values() -> Result<()> {
    let mut rdata = 0u16.to_be_bytes().to_vec();
    encode_dns_name("alias.example", &mut rdata)?;
    rdata.extend_from_slice(&3u16.to_be_bytes()); // key 3: port
    rdata.extend_from_slice(&2u16.to_be_bytes());
    rdata.extend_from_slice(&8443u16.to_be_bytes());
    let response = response_with_https_rdatalist(vec![(30, rdata)]);

    let records = parse_https_records(response.as_slice())?;
    assert_eq!(records.len(), 1, "SvcParams must be ignored in AliasMode");
    assert_eq!(records[0].target.as_deref(), Some("alias.example"));
    assert_eq!(records[0].port, None);
    Ok(())
}
