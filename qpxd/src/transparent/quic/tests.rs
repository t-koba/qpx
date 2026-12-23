use crate::tls::sniff::extract_client_hello_info_from_handshake;
use crate::transparent::quic::*;
use crate::transparent::tests_support::client_initial;

#[test]
fn extract_quic_client_hello_info_parses_metadata() {
    let (packet, hs) = client_initial("example.com", Some(b"h3"));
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
