use super::*;
use http::HeaderValue;

fn certificate_pair() -> (Vec<u8>, Vec<u8>) {
    let end_entity = rcgen::generate_simple_self_signed(vec!["client.example".to_owned()])
        .expect("generate end-entity certificate");
    let intermediate = rcgen::generate_simple_self_signed(vec!["ca.example".to_owned()])
        .expect("generate intermediate certificate");
    (
        end_entity.cert.der().to_vec(),
        intermediate.cert.der().to_vec(),
    )
}

#[test]
fn empty_peer_certificates_still_require_valid_limits() {
    let limits = ClientCertLimits {
        max_field_bytes: 0,
        ..ClientCertLimits::default()
    };

    assert!(matches!(
        ClientCertificateHeaders::from_peer_certificates(&[], false, &limits),
        Err(ClientCertError::InvalidLimits)
    ));
    assert_eq!(
        ClientCertificateHeaders::from_peer_certificates(&[], false, &ClientCertLimits::default()),
        Ok(None)
    );
}

#[test]
fn encodes_rfc9440_certificate_fields() {
    let (end_entity, intermediate) = certificate_pair();
    let limits = ClientCertLimits::default();
    let prepared =
        ClientCertificateHeaders::encode(&end_entity, std::slice::from_ref(&intermediate), &limits)
            .expect("encode RFC 9440 fields");
    assert_eq!(prepared.client_cert.as_bytes()[0], b':');
    assert!(prepared.client_cert_chain.is_some());
}

#[test]
fn policy_is_opt_in_and_sanitizes_untrusted_fields() {
    let (end_entity, _) = certificate_pair();
    let mut headers = Headers::new();
    headers.insert(client_cert_name(), HeaderValue::from_static(":ZmFrZTo:"));
    headers.insert(
        client_cert_chain_name(),
        HeaderValue::from_static(":ZmFrZTo:"),
    );
    ClientCertPolicy::default()
        .apply(&mut headers, Some(std::slice::from_ref(&end_entity)))
        .expect("disabled policy sanitizes fields");
    assert!(!headers.contains_key(&client_cert_name()));
    assert!(!headers.contains_key(&client_cert_chain_name()));
}

#[test]
fn enabled_policy_rejects_inbound_field_injection() {
    let (end_entity, _) = certificate_pair();
    let mut headers = Headers::new();
    headers.insert(client_cert_name(), HeaderValue::from_static(":ZmFrZTo:"));
    let error = ClientCertPolicy::enabled()
        .apply(&mut headers, Some(std::slice::from_ref(&end_entity)))
        .expect_err("inbound RFC 9440 field must be rejected");
    assert!(matches!(error, ClientCertError::InboundHeader { .. }));
    assert!(headers.contains_key(&client_cert_name()));
}

#[test]
fn policy_removes_fields_when_mtls_was_not_negotiated() {
    let mut headers = Headers::new();
    headers.insert(client_cert_name(), HeaderValue::from_static(":ZmFrZTo:"));
    let mut policy = ClientCertPolicy::enabled();
    policy.reject_inbound = false;
    policy
        .apply(&mut headers, None)
        .expect("policy sanitizes request without mTLS");
    assert!(!headers.contains_key(&client_cert_name()));
    assert!(!headers.contains_key(&client_cert_chain_name()));
}

#[test]
fn rejects_invalid_der_and_duplicate_end_entity() {
    let limits = ClientCertLimits::default();
    assert!(matches!(
        ClientCertificateHeaders::encode(b"not-a-certificate", &[], &limits),
        Err(ClientCertError::InvalidCertificate)
    ));
    let (end_entity, _) = certificate_pair();
    assert!(matches!(
        ClientCertificateHeaders::encode(&end_entity, std::slice::from_ref(&end_entity), &limits,),
        Err(ClientCertError::DuplicateEndEntity)
    ));
}

#[test]
fn enforces_encoded_header_limits() {
    let (end_entity, _) = certificate_pair();
    let limits = ClientCertLimits::new(end_entity.len(), 1, 8, 16);
    assert!(matches!(
        ClientCertificateHeaders::encode(&end_entity, &[], &limits),
        Err(ClientCertError::FieldTooLarge {
            field: "Client-Cert",
            ..
        })
    ));
}
