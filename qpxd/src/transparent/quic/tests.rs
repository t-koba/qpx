use crate::http3::capsule::encode_quic_varint;
use crate::tls::sniff::extract_client_hello_info_from_handshake;
use crate::transparent::quic::*;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use std::sync::Arc;

#[derive(Debug)]
struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

#[test]
fn extract_quic_client_hello_info_parses_metadata() {
    let (packet, hs) = build_client_initial("example.com", Some(b"h3"));
    let raw = extract_client_hello_info_from_handshake(&hs).expect("raw handshake");
    assert_eq!(raw.sni.as_deref(), Some("example.com"));
    let protected = parse_protected_initial_header(&packet).expect("protected header");
    let suite = initial_suite().expect("initial suite");
    let keys = Keys::initial(
        protected.version,
        suite,
        suite.quic.expect("quic suite"),
        protected.destination_cid,
        Side::Server,
    );
    let sample_len = keys.remote.header.sample_len();
    let sample_start = protected.packet_number_offset + 4;
    let sample_end = sample_start + sample_len;
    let mut first = packet[0];
    let mut pn = [0u8; 4];
    pn.copy_from_slice(&packet[protected.packet_number_offset..protected.packet_number_offset + 4]);
    keys.remote
        .header
        .decrypt_in_place(&packet[sample_start..sample_end], &mut first, &mut pn)
        .expect("header decrypt");
    let pn_len = 1 + usize::from(first & 0x03);
    let header_len = protected.packet_number_offset + pn_len;
    let packet_end = protected.packet_number_offset + protected.payload_len;
    let mut ciphertext = packet[header_len..packet_end].to_vec();
    let mut header = packet[..header_len].to_vec();
    header[0] = first;
    header[protected.packet_number_offset..header_len].copy_from_slice(&pn[..pn_len]);
    let decrypted = keys
        .remote
        .packet
        .decrypt_in_place(
            decode_packet_number(&pn[..pn_len]),
            header.as_slice(),
            ciphertext.as_mut_slice(),
        )
        .expect("payload decrypt");
    let crypto = collect_crypto_payload(decrypted).expect("crypto payload");
    let from_crypto =
        extract_client_hello_info_from_handshake(crypto.as_ref()).expect("crypto handshake");
    assert_eq!(from_crypto.sni.as_deref(), Some("example.com"));
    let info = extract_quic_client_hello_info(&packet).expect("metadata");
    assert_eq!(info.sni.as_deref(), Some("example.com"));
    assert_eq!(info.alpn.as_deref(), Some("h3"));
    assert_eq!(info.tls_version.as_deref(), Some("tls1.3"));
    assert!(info.ja3.is_some());
    assert!(info.ja4.is_some());
}

fn build_client_initial(server_name: &str, alpn: Option<&[u8]>) -> (Vec<u8>, Vec<u8>) {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut client = ClientConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    if let Some(alpn) = alpn {
        client.alpn_protocols = vec![alpn.to_vec()];
    }

    let mut hs = Vec::new();
    let mut conn = rustls::quic::ClientConnection::new(
        Arc::new(client),
        Version::V1,
        ServerName::try_from(server_name)
            .expect("server name")
            .to_owned(),
        Vec::new(),
    )
    .expect("quic client");
    let _ = conn.write_hs(&mut hs);

    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let scid = [0x01, 0x02, 0x03, 0x04];
    let suite = initial_suite().expect("tls13 suite");
    let keys = Keys::initial(
        Version::V1,
        suite,
        suite.quic.expect("quic"),
        &dcid,
        Side::Client,
    );

    let mut plaintext = Vec::new();
    encode_quic_varint(0x06, &mut plaintext).expect("crypto type");
    encode_quic_varint(0, &mut plaintext).expect("crypto offset");
    encode_quic_varint(hs.len() as u64, &mut plaintext).expect("crypto length");
    plaintext.extend_from_slice(&hs);
    while plaintext.len() < 1180 {
        plaintext.push(0);
    }

    let packet_number = [0u8];
    let mut header = vec![0xc0];
    header.extend_from_slice(&QUIC_V1.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(&dcid);
    header.push(scid.len() as u8);
    header.extend_from_slice(&scid);
    encode_quic_varint(0, &mut header).expect("token length");
    encode_quic_varint(
        (packet_number.len() + plaintext.len() + 16) as u64,
        &mut header,
    )
    .expect("packet length");
    let pn_offset = header.len();
    header.extend_from_slice(&packet_number);

    let mut ciphertext = plaintext;
    let tag = keys
        .local
        .packet
        .encrypt_in_place(0, &header, ciphertext.as_mut_slice())
        .expect("encrypt");
    ciphertext.extend_from_slice(tag.as_ref());

    let mut packet = header;
    packet.extend_from_slice(&ciphertext);

    let sample_len = keys.local.header.sample_len();
    let sample_start = pn_offset + 4;
    let sample_end = sample_start + sample_len;
    let mut first = packet[0];
    let mut pn = packet[pn_offset..pn_offset + packet_number.len()].to_vec();
    keys.local
        .header
        .encrypt_in_place(
            &packet[sample_start..sample_end],
            &mut first,
            pn.as_mut_slice(),
        )
        .expect("header protect");
    packet[0] = first;
    packet[pn_offset..pn_offset + packet_number.len()].copy_from_slice(&pn);
    (packet, hs)
}
