use super::*;

#[cfg(unix)]
#[tokio::test]
async fn missing_http01_challenge_leaks_provisioned_token() {
    qpx_core::tls::init_rustls_crypto_provider().unwrap();
    let mut fixture = CertFixture::new();
    let ca = FakeAcmeCa::start(&fixture.0.certs_dir);
    fixture.0.directory_url = ca.directory_url.clone();
    fixture.0.challenge = "http-01".to_string();
    let account = ca.account().await;

    let err = ensure_certificate(&fixture.0, &account, TEST_SNI)
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("no http-01 challenge for authorization"),
        "unexpected error: {err:#}"
    );
    assert!(
        fixture.0.tokens.get("MDEyMzQ1Njc4OWFiY2RlZg").is_none(),
        "http-01 token was not cleaned up after the missing-challenge error"
    );
}

#[test]
fn tls_alpn01_challenge_cert_contains_acme_extension() {
    let digest = [7u8; 32];
    let cert = tls_alpn01_challenge_cert("acme.example", &digest).expect("cert");
    let der = cert.cert.first().expect("leaf");
    let (_, parsed) = x509_parser::parse_x509_certificate(der.as_ref()).expect("x509");
    let ext = parsed
        .extensions()
        .iter()
        .find(|ext| ext.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
        .expect("acme extension");
    assert!(ext.critical);
    assert!(
        ext.value.contains(&7),
        "extension should contain challenge digest"
    );
}
