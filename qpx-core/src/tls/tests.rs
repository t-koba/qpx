use super::ca::load_or_generate_ca;
use rustls::CertificateCompressionAlgorithm;
use rustls::compress::{CertCompressor, CertDecompressor};
use std::sync::Arc;

#[test]
fn qpx_default_rustls_provider_prefers_hybrid_post_quantum_key_exchange() {
    crate::tls::init_rustls_crypto_provider().expect("crypto provider");
    let provider = rustls::crypto::CryptoProvider::get_default().expect("default provider");
    let client = super::client_config_builder().expect("client builder");
    let server = super::server_config_builder().expect("server builder");
    for selected in [client.crypto_provider(), server.crypto_provider()] {
        assert!(std::sync::Arc::ptr_eq(provider, selected));
    }
    assert_eq!(
        provider.kx_groups.first().map(|group| group.name()),
        Some(rustls::NamedGroup::X25519MLKEM768),
        "the default TLS profile should prefer hybrid X25519+ML-KEM-768"
    );
    assert_eq!(
        provider.kx_groups.get(1).map(|group| group.name()),
        Some(rustls::NamedGroup::secp384r1),
        "the TLS 1.3 client should offer its preferred classical share after the hybrid share"
    );
}

#[test]
fn mitm_resolver_prewarm_populates_certificate_cache() {
    crate::tls::init_rustls_crypto_provider().expect("crypto provider");
    let dir = tempfile::tempdir().expect("tempdir");
    let ca = load_or_generate_ca(dir.path()).expect("ca");
    let mitm = ca.mitm_config().expect("mitm");

    assert!(mitm.resolver.prewarm_server_name("example.com"));
    assert!(mitm.resolver.prewarm_server_name("example.com"));
}

#[test]
fn mitm_resolver_cached_lookup_does_not_issue_on_miss() {
    crate::tls::init_rustls_crypto_provider().expect("crypto provider");
    let dir = tempfile::tempdir().expect("tempdir");
    let ca = load_or_generate_ca(dir.path()).expect("ca");
    let mitm = ca.mitm_config().expect("mitm");

    assert!(mitm.resolver.cached_server_name("example.com").is_none());
    assert!(mitm.resolver.prewarm_server_name("example.com"));
    assert!(mitm.resolver.cached_server_name("example.com").is_some());
}

#[test]
fn tls_server_configs_disable_early_data() {
    crate::tls::init_rustls_crypto_provider().expect("crypto provider");
    let dir = tempfile::tempdir().expect("tempdir");
    let ca = load_or_generate_ca(dir.path()).expect("ca");
    let tcp = crate::tls::build_server_config(
        crate::tls::load_cert_chain(&ca.cert_path()).expect("TCP certificate"),
        crate::tls::load_private_key(&ca.key_path()).expect("TCP private key"),
    )
    .expect("TCP server config");
    assert_eq!(
        tcp.max_early_data_size, 0,
        "TCP server config must keep RFC 8470 early data disabled"
    );

    let mitm = ca.mitm_config().expect("mitm");
    assert_eq!(
        mitm.server_config.max_early_data_size, 0,
        "MITM server config must keep RFC 8470 early data disabled"
    );
}

#[test]
fn tls_configs_advertise_brotli_certificate_compression_only() {
    crate::tls::init_rustls_crypto_provider().expect("crypto provider");
    let dir = tempfile::tempdir().expect("tempdir");
    let ca = load_or_generate_ca(dir.path()).expect("ca");
    let mitm = ca.mitm_config().expect("mitm");
    let client = ca.client_config(true).expect("client");

    let compressors: Vec<_> = mitm
        .server_config
        .cert_compressors
        .iter()
        .map(|compressor| CertCompressor::algorithm(*compressor))
        .collect();
    assert!(
        compressors.contains(&CertificateCompressionAlgorithm::Brotli),
        "server configs must compress TLS 1.3 certificate chains with brotli"
    );
    assert!(
        compressors
            .iter()
            .all(|algorithm| *algorithm == CertificateCompressionAlgorithm::Brotli),
        "only brotli certificate compression is enabled; other peers get an uncompressed chain"
    );

    let decompressors: Vec<_> = client
        .cert_decompressors
        .iter()
        .map(|decompressor| CertDecompressor::algorithm(*decompressor))
        .collect();
    assert!(
        decompressors.contains(&CertificateCompressionAlgorithm::Brotli),
        "client configs must accept brotli-compressed TLS 1.3 certificate chains"
    );
    assert!(
        decompressors
            .iter()
            .all(|algorithm| *algorithm == CertificateCompressionAlgorithm::Brotli),
        "clients must not advertise certificate algorithms other than brotli"
    );
}

/// Extracts the key_share group ids from the first TLS record of a
/// ClientHello flight (bounds-checked; used to observe the client's
/// first-flight shares directly on the wire).
fn client_hello_key_share_groups(record: &[u8]) -> Vec<u16> {
    fn u16_at(bytes: &[u8], pos: usize) -> u16 {
        u16::from_be_bytes([bytes[pos], bytes[pos + 1]])
    }
    assert_eq!(record.first(), Some(&22), "expected a handshake record");
    let hs = &record[5..];
    assert_eq!(hs.first(), Some(&1), "expected a ClientHello handshake");
    let mut pos = 4 + 2 + 32; // handshake header + legacy_version + random
    let session_id_len = hs[pos] as usize;
    pos += 1 + session_id_len;
    let cipher_suites_len = u16_at(hs, pos) as usize;
    pos += 2 + cipher_suites_len;
    let compression_len = hs[pos] as usize;
    pos += 1 + compression_len;
    let extensions_len = u16_at(hs, pos) as usize;
    pos += 2;
    let extensions_end = pos + extensions_len;
    while pos + 4 <= extensions_end {
        let extension_type = u16_at(hs, pos);
        let extension_len = u16_at(hs, pos + 2) as usize;
        let data_start = pos + 4;
        let data_end = data_start + extension_len;
        if extension_type == 51 {
            // key_share: u16 list length, then (group, key length, key).
            let mut entry = data_start + 2;
            let entries_end = data_start + u16_at(hs, data_start) as usize;
            let mut groups = Vec::new();
            while entry + 4 <= entries_end {
                groups.push(u16_at(hs, entry));
                entry += 4 + u16_at(hs, entry + 2) as usize;
            }
            return groups;
        }
        pos = data_end;
    }
    Vec::new()
}

#[test]
fn tls13_client_sends_p384_share_to_classical_only_peer_without_hello_retry() {
    crate::tls::init_rustls_crypto_provider().expect("crypto provider");
    let dir = tempfile::tempdir().expect("tempdir");
    let ca = load_or_generate_ca(dir.path()).expect("ca");

    // The qpx-built client config (NoVerifier only skips chain checks; the
    // key-exchange configuration under test comes from the qpx builder).
    let client_config = ca.client_config(false).expect("client config");

    // Peer restricted to the classical P-384 group: no hybrid groups, so a
    // client that only proves provider order but sends no usable first
    // share would need a HelloRetryRequest (a second client flight).
    let default_provider = rustls::crypto::CryptoProvider::get_default()
        .expect("default provider")
        .clone();
    let mut peer_provider = (*default_provider).clone();
    peer_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP384R1];
    let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(peer_provider))
        .with_safe_default_protocol_versions()
        .expect("server versions")
        .with_no_client_auth()
        .with_single_cert(
            crate::tls::load_cert_chain(&ca.cert_path()).expect("certificate"),
            crate::tls::load_private_key(&ca.key_path()).expect("private key"),
        )
        .expect("server config");

    let server_name = rustls::pki_types::ServerName::try_from("example.com").expect("server name");
    let mut client = rustls::ClientConnection::new(client_config, server_name).expect("client");
    let mut server = rustls::ServerConnection::new(Arc::new(server_config)).expect("server");

    // Shuttle handshake flights in memory, observing the client's first
    // flight and counting how many flights the client sends in total.
    let mut first_flight = None;
    let mut client_flights = 0_usize;
    for _ in 0..16 {
        let mut out = Vec::new();
        client.write_tls(&mut out).expect("client write");
        if !out.is_empty() {
            // Only a plaintext handshake record carrying a ClientHello
            // counts here: the client's later Finished flight is an
            // encrypted record and must not look like a retry flight.
            let is_client_hello = out.first() == Some(&22) && out.get(5) == Some(&1);
            if is_client_hello {
                client_flights += 1;
                if first_flight.is_none() {
                    first_flight = Some(out.clone());
                }
            }
            server.read_tls(&mut &out[..]).expect("server read");
            server.process_new_packets().expect("server packets");
        }
        let mut out = Vec::new();
        server.write_tls(&mut out).expect("server write");
        if !out.is_empty() {
            client.read_tls(&mut &out[..]).expect("client read");
            client.process_new_packets().expect("client packets");
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    assert!(!client.is_handshaking(), "client handshake completes");
    assert!(!server.is_handshaking(), "server handshake completes");
    assert_eq!(
        client_flights, 1,
        "a first-flight P-384 share avoids a HelloRetryRequest second ClientHello"
    );
    let groups = client_hello_key_share_groups(first_flight.as_deref().expect("first flight"));
    assert!(
        groups.contains(&0x0018),
        "first ClientHello key_share must include secp384r1 (0x0018), got {groups:?}"
    );
    let negotiated = |name: Option<&'static dyn rustls::crypto::SupportedKxGroup>| {
        name.map(|group| group.name())
    };
    assert_eq!(
        negotiated(client.negotiated_key_exchange_group()),
        Some(rustls::NamedGroup::secp384r1),
        "the negotiated group must be the classical P-384 group"
    );
    assert_eq!(
        negotiated(server.negotiated_key_exchange_group()),
        Some(rustls::NamedGroup::secp384r1),
        "both sides must agree on the P-384 group"
    );
}
