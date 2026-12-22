use super::*;

#[test]
fn algorithms_match_the_six_runtime_supported_choices() {
    for name in ["ES256", "ES384", "RS256", "RS384", "RS512", "EdDSA"] {
        assert_eq!(DpopAlgorithm::parse(name).unwrap().as_str(), name);
    }
    for name in ["ES512", "PS256", "PS384", "PS512", "HS256", "none"] {
        assert_eq!(
            DpopAlgorithm::parse(name),
            Err(DpopError::UnsupportedAlgorithm(name.into()))
        );
    }
}

fn valid_jwk() -> Value {
    serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": encode_base64url(&[1u8; 32]),
        "y": encode_base64url(&[2u8; 32]),
    })
}

fn compact_segment(value: &Value) -> String {
    encode_base64url(&serde_json::to_vec(value).expect("JSON segment"))
}

fn valid_proof(payload: Value) -> String {
    let header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": valid_jwk(),
    });
    format!(
        "{}.{}.{}",
        compact_segment(&header),
        compact_segment(&payload),
        encode_base64url(&[0u8; 64])
    )
}

fn valid_context() -> DpopValidationContext<'static> {
    DpopValidationContext {
        method: "GET",
        request_uri: "https://example.test/resource?cache=1",
        access_token: None,
        expected_jkt: None,
        expected_nonce: None,
        now: 1_700_000_000,
    }
}

fn valid_payload() -> Value {
    serde_json::json!({
        "htm": "GET",
        "htu": "https://example.test/resource",
        "iat": 1_700_000_000,
        "jti": "proof-1",
    })
}

#[test]
fn sha256_matches_standard_vector() {
    assert_eq!(
        encode_base64url(&sha256(b"abc")),
        "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
    );
}

#[test]
fn base64url_rejects_non_canonical_tail_bits() {
    assert!(decode_base64url("Zg").is_ok());
    assert!(decode_base64url("Zh").is_err());
    assert!(decode_base64url("Zg=").is_err());
    assert!(decode_base64url("a").is_err());
}

#[test]
fn strict_json_rejects_duplicate_members() {
    assert!(parse_json_object(br#"{"typ":"dpop+jwt","typ":"JWT"}"#).is_err());
}

#[test]
fn proof_claims_are_parsed_and_normalized() {
    let proof = parse_proof(
        valid_proof(valid_payload()).as_str(),
        &valid_context(),
        DpopPolicy::default(),
    )
    .expect("proof should parse");
    assert_eq!(proof.algorithm, DpopAlgorithm::Es256);
    assert_eq!(proof.htm, "GET");
    assert_eq!(proof.htu, "https://example.test/resource");
    assert_eq!(proof.jti, "proof-1");
    assert_eq!(proof.signature().len(), 64);
    assert_eq!(proof.signing_input().split(|byte| *byte == b'.').count(), 2);
}

#[test]
fn duplicate_dpop_headers_are_rejected_before_parsing() {
    let mut request = http::Request::new(());
    let headers = request.headers_mut();
    headers.append("dpop", http::HeaderValue::from_static("a.b.c"));
    headers.append("dpop", http::HeaderValue::from_static("d.e.f"));
    assert_eq!(
        extract_dpop_header(crate::http_message::Request::from_http(request).headers()),
        Err(DpopError::DuplicateHeader)
    );
}

#[test]
fn dpop_header_preserves_cardinality_and_opaque_bytes() {
    type Case<'a> = (&'a [&'a [u8]], Result<&'a str, DpopError>);
    let cases: &[Case<'_>] = &[
        (&[], Err(DpopError::MissingHeader)),
        (&[b"", b"a.b.c"], Err(DpopError::DuplicateHeader)),
        (&[b"\xff", b"a.b.c"], Err(DpopError::DuplicateHeader)),
        (
            &[b"\xff"],
            Err(DpopError::MalformedProof("header is not ASCII")),
        ),
        (
            &[b""],
            Err(DpopError::MalformedProof("header contains whitespace")),
        ),
        (
            &[b" a.b.c"],
            Err(DpopError::MalformedProof("header contains whitespace")),
        ),
        (
            &[b"a.b.c "],
            Err(DpopError::MalformedProof("header contains whitespace")),
        ),
        (
            &[b"a.b.\tc"],
            Err(DpopError::MalformedProof("header contains whitespace")),
        ),
        // No trimming, splitting or joining of proof bytes.
        (&[b"a.b.c,d.e.f"], Ok("a.b.c,d.e.f")),
        (&[b"a.b.c"], Ok("a.b.c")),
    ];
    for (values, expected) in cases {
        let mut request = http::Request::new(());
        for value in *values {
            request
                .headers_mut()
                .append(DPOP_HEADER, http::HeaderValue::from_bytes(value).unwrap());
        }
        let request = crate::http_message::Request::from_http(request);
        assert_eq!(extract_dpop_header(request.headers()), *expected);
    }
    let mut request = http::Request::new(());
    request.headers_mut().insert(
        DPOP_HEADER,
        http::HeaderValue::from_str(&"a".repeat(MAX_PROOF_BYTES + 1)).unwrap(),
    );
    let request = crate::http_message::Request::from_http(request);
    let token = extract_dpop_header(request.headers()).unwrap();
    assert_eq!(
        parse_proof(token, &valid_context(), DpopPolicy::default()),
        Err(DpopError::ProofTooLarge)
    );
}

#[test]
fn proof_rejects_query_in_htu_claim() {
    let mut payload = valid_payload();
    payload["htu"] = Value::String("https://example.test/resource?cache=1".to_string());
    assert_eq!(
        parse_proof(
            valid_proof(payload).as_str(),
            &valid_context(),
            DpopPolicy::default()
        ),
        Err(DpopError::TargetMismatch)
    );
}

#[test]
fn access_token_requires_both_ath_and_cnf_jkt() {
    let jwk = valid_jwk();
    let jkt = DpopJwk::Ec {
        crv: "P-256".to_string(),
        x: jwk["x"].as_str().expect("x").to_string(),
        y: jwk["y"].as_str().expect("y").to_string(),
        x_bytes: vec![1; 32],
        y_bytes: vec![2; 32],
    }
    .thumbprint();
    let context = DpopValidationContext {
        method: "GET",
        request_uri: "https://example.test/resource?cache=1",
        access_token: Some("access-token"),
        expected_jkt: Some(jkt.as_str()),
        expected_nonce: None,
        now: 1_700_000_000,
    };
    assert_eq!(
        parse_proof(
            valid_proof(valid_payload()).as_str(),
            &context,
            DpopPolicy::default()
        ),
        Err(DpopError::InvalidClaim("ath"))
    );
}

#[test]
fn dpop_jwk_thumbprint_is_stable_and_canonical() {
    let key = DpopJwk::Ec {
        crv: "P-256".to_string(),
        x: "f83OJ3D2xF4mY8N3r4p8hJpR9e7q0K3YcCjK8h6sE3I".to_string(),
        y: "x_FEzRu9uK4V7H2C9qY0h0L3K5j4P3Q6xJ2mP3sK7qU".to_string(),
        x_bytes: vec![1; 32],
        y_bytes: vec![2; 32],
    };
    assert_eq!(key.thumbprint().len(), 43);
    assert!(
        key.thumbprint()
            .bytes()
            .all(|byte| { matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_') })
    );
}

#[test]
fn jwk_rejects_private_material_and_wrong_curve() {
    let private = serde_json::json!({
        "kty": "EC", "crv": "P-256", "x": "AQ", "y": "Ag", "d": "Aw"
    });
    assert!(matches!(parse_jwk(&private), Err(DpopError::InvalidJwk(_))));
    let wrong_curve = serde_json::json!({
        "kty": "OKP", "crv": "X25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    });
    assert!(matches!(
        parse_jwk(&wrong_curve),
        Err(DpopError::InvalidJwk(_))
    ));
}

#[test]
fn normalize_htu_drops_request_query_but_rejects_claim_query() {
    assert_eq!(
        normalize_htu("https://EXAMPLE.test:443/path?x=1", true).unwrap(),
        "https://example.test/path"
    );
    assert!(normalize_htu("https://example.test/path?x=1", false).is_err());
}

#[test]
fn policy_requires_positive_age_and_uses_wide_time_arithmetic() {
    assert!(DpopPolicy::new(0, 1).is_err());
    let policy = DpopPolicy::new(u64::MAX, u64::MAX).expect("large configured policy");
    assert_eq!(validate_iat(0, 0, policy), Ok(()));
}

#[test]
fn access_token_hash_is_rfc9449_shape() {
    let hash = access_token_hash("access-token").unwrap();
    assert_eq!(hash.len(), 43);
    assert_eq!(decode_base64url(hash.as_str()).unwrap().len(), 32);
}

#[test]
fn algorithm_key_matching_is_strict() {
    let key = DpopJwk::Ec {
        crv: "P-256".to_string(),
        x: "AQ".to_string(),
        y: "Ag".to_string(),
        x_bytes: vec![1],
        y_bytes: vec![2],
    };
    assert!(DpopAlgorithm::Es256.matches_key(&key));
    assert!(!DpopAlgorithm::Es384.matches_key(&key));
    assert!(!DpopAlgorithm::Rs256.matches_key(&key));
}
