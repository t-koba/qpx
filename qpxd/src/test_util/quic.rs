//! QUIC test fixtures shared by the transparent QUIC/UDP and reverse HTTP/3 test modules.
use crate::http3::capsule::encode_quic_varint;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::quic::{Keys, Version};
use rustls::{CipherSuite, ClientConfig, DigitallySignedStruct, Error, Side, SignatureScheme};
use std::sync::Arc;

const QUIC_V1: u32 = 0x0000_0001;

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
    ) -> std::result::Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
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

fn initial_suite() -> &'static rustls::Tls13CipherSuite {
    rustls::crypto::aws_lc_rs::default_provider()
        .cipher_suites
        .iter()
        .find_map(|suite| match (suite.suite(), suite.tls13()) {
            (CipherSuite::TLS13_AES_128_GCM_SHA256, Some(tls13)) if tls13.quic.is_some() => {
                Some(tls13)
            }
            _ => None,
        })
        .expect("quic tls13 suite")
}

pub(crate) fn client_initial(server_name: &str, alpn: Option<&[u8]>) -> (Vec<u8>, Vec<u8>) {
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
    let suite = initial_suite();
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
