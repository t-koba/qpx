use super::ca::load_or_generate_ca;
use rustls::CertificateCompressionAlgorithm;
use rustls::compress::{CertCompressor, CertDecompressor};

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
