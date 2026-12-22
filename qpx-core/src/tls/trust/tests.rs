use super::*;

#[test]
fn compiled_trust_matches_pin_and_dns() {
    let trust = CompiledUpstreamTlsTrust::from_config(Some(&UpstreamTlsTrustConfig {
        pin_sha256: vec!["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into()],
        issuer: Vec::new(),
        san_dns: vec!["*.example.com".into()],
        san_uri: Vec::new(),
        client_cert: None,
        client_key: None,
    }))
    .expect("compile trust")
    .expect("trust present");
    let cert = UpstreamCertificateInfo {
        present: true,
        subject: None,
        issuer: None,
        san_dns: vec!["api.example.com".into()],
        san_uri: Vec::new(),
        fingerprint_sha256: Some(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
        ),
    };
    trust
        .validate_certificate("api.example.com", &cert)
        .expect("trust should accept matching cert");
}

#[test]
fn compiled_trust_rejects_mismatch() {
    let trust = CompiledUpstreamTlsTrust::from_config(Some(&UpstreamTlsTrustConfig {
        pin_sha256: Vec::new(),
        issuer: vec!["CN=Expected".into()],
        san_dns: Vec::new(),
        san_uri: Vec::new(),
        client_cert: None,
        client_key: None,
    }))
    .expect("compile trust")
    .expect("trust present");
    let cert = UpstreamCertificateInfo {
        present: true,
        subject: None,
        issuer: Some("CN=Other".into()),
        san_dns: Vec::new(),
        san_uri: Vec::new(),
        fingerprint_sha256: None,
    };
    assert!(trust.validate_certificate("example.com", &cert).is_err());
}

fn cert_with_dns(names: &[&str]) -> UpstreamCertificateInfo {
    UpstreamCertificateInfo {
        present: true,
        subject: None,
        issuer: None,
        san_dns: names.iter().map(|name| (*name).to_owned()).collect(),
        san_uri: Vec::new(),
        fingerprint_sha256: None,
    }
}

fn cert_with_issuer(issuer: &str) -> UpstreamCertificateInfo {
    UpstreamCertificateInfo {
        present: true,
        subject: None,
        issuer: Some(issuer.to_owned()),
        san_dns: Vec::new(),
        san_uri: Vec::new(),
        fingerprint_sha256: None,
    }
}

fn cert_with_uri(uris: &[&str]) -> UpstreamCertificateInfo {
    UpstreamCertificateInfo {
        present: true,
        subject: None,
        issuer: None,
        san_dns: Vec::new(),
        san_uri: uris.iter().map(|uri| (*uri).to_owned()).collect(),
        fingerprint_sha256: None,
    }
}

#[test]
fn trust_regex_preserves_uppercase_escape_class_for_san_dns() {
    let trust = compile(&UpstreamTlsTrustConfig {
        san_dns: vec![r"re:^\D+$".into()],
        ..Default::default()
    });
    // `\D` must keep matching non-digits; lowercasing it to `\d`
    // would reverse both outcomes below.
    assert!(
        trust
            .validate_certificate("peer", &cert_with_dns(&["proxy"]))
            .is_ok()
    );
    assert!(
        trust
            .validate_certificate("peer", &cert_with_dns(&["123"]))
            .is_err()
    );
}

#[test]
fn trust_regex_preserves_uppercase_escape_class_for_text_constraints() {
    let trust = compile(&UpstreamTlsTrustConfig {
        issuer: vec![r"re:^CN=\D+$".into()],
        ..Default::default()
    });
    assert!(
        trust
            .validate_certificate("peer", &cert_with_issuer("CN=External-CA"))
            .is_ok()
    );
    assert!(
        trust
            .validate_certificate("peer", &cert_with_issuer("CN=12345"))
            .is_err()
    );

    let trust = compile(&UpstreamTlsTrustConfig {
        san_uri: vec![r"RE:^spiffe://trust/\S+$".into()],
        ..Default::default()
    });
    assert!(
        trust
            .validate_certificate("peer", &cert_with_uri(&["spiffe://trust/workload"]))
            .is_ok()
    );
    assert!(
        trust
            .validate_certificate("peer", &cert_with_uri(&["spiffe://trust/has space"]))
            .is_err()
    );
}

#[test]
fn trust_regex_matches_case_insensitively_with_trailing_dot() {
    let trust = compile(&UpstreamTlsTrustConfig {
        san_dns: vec![r"re:^api\.example\.com$".into()],
        ..Default::default()
    });
    assert!(
        trust
            .validate_certificate("peer", &cert_with_dns(&["API.EXAMPLE.COM"]))
            .is_ok()
    );
    assert!(
        trust
            .validate_certificate("peer", &cert_with_dns(&["API.EXAMPLE.COM."]))
            .is_ok()
    );
    assert!(
        trust
            .validate_certificate("peer", &cert_with_dns(&["other.example.com"]))
            .is_err()
    );
}

fn compile(raw: &UpstreamTlsTrustConfig) -> Arc<CompiledUpstreamTlsTrust> {
    CompiledUpstreamTlsTrust::from_config(Some(raw))
        .expect("compile trust")
        .expect("trust present")
}

#[test]
fn pool_key_distinguishes_uri_alternatives_with_different_validation() {
    let combined = compile(&UpstreamTlsTrustConfig {
        san_uri: vec!["spiffe://a,spiffe://b".into()],
        ..Default::default()
    });
    let alternatives = compile(&UpstreamTlsTrustConfig {
        san_uri: vec!["spiffe://a".into(), "spiffe://b".into()],
        ..Default::default()
    });
    let cert = UpstreamCertificateInfo {
        present: true,
        san_uri: vec!["spiffe://a".into()],
        ..Default::default()
    };
    assert!(combined.validate_certificate("example.com", &cert).is_err());
    assert!(
        alternatives
            .validate_certificate("example.com", &cert)
            .is_ok()
    );
    assert_ne!(combined.pool_key(), alternatives.pool_key());
}

#[test]
fn pool_key_distinguishes_pattern_list_and_category_boundaries() {
    for (combined, alternatives) in [
        (vec!["a,b"], vec!["a", "b"]),
        (vec!["*.a,*.b"], vec!["*.a", "*.b"]),
        (vec!["a*,b*"], vec!["a*", "b*"]),
        (vec!["re:a,re:b"], vec!["re:a", "re:b"]),
        (vec!["a;suffix=b"], vec!["a", "*.b;suffix="]),
    ] {
        let combined = PatternSet::compile_domain(
            &combined.into_iter().map(str::to_owned).collect::<Vec<_>>(),
        )
        .unwrap();
        let alternatives = PatternSet::compile_domain(
            &alternatives
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert_ne!(combined.pool_key(), alternatives.pool_key());
    }
    let combined = compile(&UpstreamTlsTrustConfig {
        pin_sha256: vec!["a,b".into()],
        ..Default::default()
    });
    let alternatives = compile(&UpstreamTlsTrustConfig {
        pin_sha256: vec!["a".into(), "b".into()],
        ..Default::default()
    });
    assert_ne!(combined.pool_key(), alternatives.pool_key());
}

#[test]
fn pool_key_distinguishes_top_level_and_client_path_boundaries() {
    let first = compile(&UpstreamTlsTrustConfig {
        san_uri: vec!["spiffe://a".into()],
        client_cert: Some("cert|client_key=extra".into()),
        client_key: Some("key".into()),
        ..Default::default()
    });
    let second = compile(&UpstreamTlsTrustConfig {
        san_uri: vec!["spiffe://a".into()],
        client_cert: Some("cert".into()),
        client_key: Some("extra|client_key=key".into()),
        ..Default::default()
    });
    assert_ne!(first.pool_key(), second.pool_key());

    let first = compile(&UpstreamTlsTrustConfig {
        issuer: vec!["a;suffix=;glob=;regex=|san_dns=exact=b".into()],
        ..Default::default()
    });
    let second = compile(&UpstreamTlsTrustConfig {
        issuer: vec!["a".into()],
        san_dns: vec!["b;suffix=;glob=;regex=|san_dns=exact=".into()],
        ..Default::default()
    });
    assert_ne!(first.pool_key(), second.pool_key());

    let raw = UpstreamTlsTrustConfig {
        san_uri: vec!["spiffe://a".into()],
        ..Default::default()
    };
    let absent = compile(&raw);
    let present = compile(&UpstreamTlsTrustConfig {
        client_cert: Some(String::new()),
        client_key: Some(String::new()),
        ..raw
    });
    assert_ne!(absent.pool_key(), present.pool_key());
}

#[test]
fn pool_key_preserves_normalized_reordering_equivalence() {
    let mut raw = UpstreamTlsTrustConfig {
        pin_sha256: vec![" BB ".into(), "aa".into()],
        issuer: vec![
            "CN=B".into(),
            "cn=a".into(),
            "cn=*".into(),
            "re:cn=.*".into(),
        ],
        san_dns: vec![
            "B.EXAMPLE.".into(),
            "a.example".into(),
            "*.b.example".into(),
            "*.a.example".into(),
            "b*.example".into(),
            "a*.example".into(),
            "re:b.*".into(),
            "re:a.*".into(),
        ],
        san_uri: vec![
            "SPIFFE://B".into(),
            "spiffe://a".into(),
            "spiffe://b*".into(),
            "spiffe://a*".into(),
            "re:spiffe://b.*".into(),
            "re:spiffe://a.*".into(),
        ],
        client_cert: Some("cert".into()),
        client_key: Some("key".into()),
    };
    let first = compile(&raw);
    for values in [
        &mut raw.pin_sha256,
        &mut raw.issuer,
        &mut raw.san_dns,
        &mut raw.san_uri,
    ] {
        values.reverse();
        for value in values {
            *value = value.trim().trim_end_matches('.').to_ascii_lowercase();
        }
    }
    assert_eq!(first.pool_key(), compile(&raw).pool_key());
}
