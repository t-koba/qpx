//! Client-side TLS handshake builder over the shared `BoxTlsStream` abstraction,
//! with rustls and native-tls backends selected by crate features.
use anyhow::Result;
use qpx_core::tls::CompiledUpstreamTlsTrust;
use qpx_core::tls::UpstreamCertificateInfo;
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
use qpx_core::tls::extract_upstream_certificate_info;
use tokio::io::{AsyncRead, AsyncWrite};

/// Object-safe async byte stream usable as a TLS transport.
pub trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T> IoStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}
/// Boxed TLS transport stream.
pub type BoxTlsStream = Box<dyn IoStream>;

/// Performs a client TLS handshake with ALPN `http/1.1` over `stream` for
/// `domain`, returning the TLS stream and the peer certificate info.
///
/// `verify` controls certificate chain verification and `trust` adds compiled
/// trust anchors, pins and optional client authentication.
///
/// Fails if the handshake fails, the domain is not a valid server name, trust
/// validation rejects the peer certificate, or no TLS backend feature is
/// enabled.
pub async fn connect_client_http1<S>(
    domain: &str,
    stream: S,
    verify: bool,
    trust: Option<&CompiledUpstreamTlsTrust>,
) -> Result<(BoxTlsStream, UpstreamCertificateInfo)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    imp::connect_client_http1(domain, stream, verify, trust).await
}

/// Performs a client TLS handshake offering ALPN `h2` then `http/1.1` over
/// `stream` for `domain`.
///
/// Returns the TLS stream, whether `h2` was negotiated, and the peer
/// certificate info. `verify` controls chain verification and `trust` adds
/// compiled trust anchors, pins and optional client authentication.
///
/// Fails if the handshake fails, the domain is not a valid server name, trust
/// validation rejects the peer certificate, or no TLS backend feature is
/// enabled.
pub async fn connect_client_h2_h1<S>(
    domain: &str,
    stream: S,
    verify: bool,
    trust: Option<&CompiledUpstreamTlsTrust>,
) -> Result<(BoxTlsStream, bool, UpstreamCertificateInfo)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    imp::connect_client_h2_h1(domain, stream, verify, trust).await
}

/// Performs a client TLS handshake for `domain` with no ALPN and returns the
/// peer certificate info from the discarded connection.
///
/// `verify` controls chain verification and `trust` adds compiled trust
/// anchors, pins and optional client authentication.
///
/// Fails if the handshake fails, the domain is not a valid server name, trust
/// validation rejects the peer certificate, or no TLS backend feature is
/// enabled.
pub async fn preview_client_certificate<S>(
    domain: &str,
    stream: S,
    verify: bool,
    trust: Option<&CompiledUpstreamTlsTrust>,
) -> Result<UpstreamCertificateInfo>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    imp::preview_client_certificate(domain, stream, verify, trust).await
}

#[cfg(feature = "tls-rustls")]
mod imp {
    use crate::tls::builder::*;
    use std::net::IpAddr;
    use std::sync::Arc;

    #[derive(Debug)]
    struct NoVerifier;

    impl rustls::client::danger::ServerCertVerifier for NoVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error>
        {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            qpx_core::tls::supported_verify_schemes()
        }
    }

    pub async fn connect_client_http1<S>(
        domain: &str,
        stream: S,
        verify: bool,
        trust: Option<&CompiledUpstreamTlsTrust>,
    ) -> Result<(BoxTlsStream, UpstreamCertificateInfo)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let connector = tokio_rustls::TlsConnector::from(client_config(
            &[b"http/1.1".as_slice()],
            verify,
            trust,
        )?);
        let server_name = server_name_for_host(domain)?;
        let tls = connector.connect(server_name, stream).await?;
        let cert = peer_certificate_info(&tls);
        enforce_trust(domain, trust, &cert)?;
        Ok((Box::new(tls), cert))
    }

    pub async fn connect_client_h2_h1<S>(
        domain: &str,
        stream: S,
        verify: bool,
        trust: Option<&CompiledUpstreamTlsTrust>,
    ) -> Result<(BoxTlsStream, bool, UpstreamCertificateInfo)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let connector = tokio_rustls::TlsConnector::from(client_config(
            &[b"h2".as_slice(), b"http/1.1".as_slice()],
            verify,
            trust,
        )?);
        let server_name = server_name_for_host(domain)?;
        let tls = connector.connect(server_name, stream).await?;
        let cert = peer_certificate_info(&tls);
        enforce_trust(domain, trust, &cert)?;
        let negotiated_h2 = tls
            .get_ref()
            .1
            .alpn_protocol()
            .map(|value| value == b"h2")
            .unwrap_or(false);
        Ok((Box::new(tls), negotiated_h2, cert))
    }

    pub async fn preview_client_certificate<S>(
        domain: &str,
        stream: S,
        verify: bool,
        trust: Option<&CompiledUpstreamTlsTrust>,
    ) -> Result<UpstreamCertificateInfo>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let connector = tokio_rustls::TlsConnector::from(client_config(&[], verify, trust)?);
        let server_name = server_name_for_host(domain)?;
        let tls = connector.connect(server_name, stream).await?;
        let cert = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|cert| extract_upstream_certificate_info(Some(cert.as_ref())))
            .unwrap_or_default();
        enforce_trust(domain, trust, &cert)?;
        Ok(cert)
    }

    fn client_config(
        alpn: &[&[u8]],
        verify: bool,
        trust: Option<&CompiledUpstreamTlsTrust>,
    ) -> Result<Arc<rustls::ClientConfig>> {
        let mut client_cert_chain = None;
        let mut client_key = None;
        if let Some(client_auth) = trust.and_then(CompiledUpstreamTlsTrust::client_auth) {
            client_cert_chain = Some(qpx_core::tls::load_cert_chain(client_auth.cert_path())?);
            client_key = Some(qpx_core::tls::load_private_key(client_auth.key_path())?);
        }
        let mut config =
            (*qpx_core::tls::build_client_config(None, client_cert_chain, client_key, !verify)?)
                .clone();
        if !verify {
            config
                .dangerous()
                .set_certificate_verifier(Arc::new(NoVerifier));
        }
        if alpn.is_empty() {
            config.alpn_protocols.clear();
        } else {
            config.alpn_protocols = alpn.iter().map(|value| value.to_vec()).collect();
        }
        Ok(Arc::new(config))
    }

    fn peer_certificate_info<S>(tls: &tokio_rustls::client::TlsStream<S>) -> UpstreamCertificateInfo
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        tls.get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|cert| extract_upstream_certificate_info(Some(cert.as_ref())))
            .unwrap_or_default()
    }

    fn enforce_trust(
        domain: &str,
        trust: Option<&CompiledUpstreamTlsTrust>,
        cert: &UpstreamCertificateInfo,
    ) -> Result<()> {
        if let Some(trust) = trust {
            trust.validate_certificate(domain, cert)?;
        }
        Ok(())
    }

    fn server_name_for_host(host: &str) -> Result<rustls::pki_types::ServerName<'static>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(rustls::pki_types::ServerName::IpAddress(ip.into()));
        }
        rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| anyhow::anyhow!("invalid server name for TLS: {}", host))
    }
}

#[cfg(all(not(feature = "tls-rustls"), feature = "tls-native"))]
mod imp {
    use crate::tls::builder::*;

    pub async fn connect_client_http1<S>(
        domain: &str,
        stream: S,
        verify: bool,
        trust: Option<&CompiledUpstreamTlsTrust>,
    ) -> Result<(BoxTlsStream, UpstreamCertificateInfo)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let connector = native_connector(&["http/1.1"], verify, trust)?;
        let tls = connector.connect(domain, stream).await?;
        let cert = peer_certificate_info(tls.get_ref())?;
        enforce_trust(domain, trust, &cert)?;
        Ok((Box::new(tls), cert))
    }

    pub async fn connect_client_h2_h1<S>(
        domain: &str,
        stream: S,
        verify: bool,
        trust: Option<&CompiledUpstreamTlsTrust>,
    ) -> Result<(BoxTlsStream, bool, UpstreamCertificateInfo)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let connector = native_connector(&["h2", "http/1.1"], verify, trust)?;
        let tls = connector.connect(domain, stream).await?;
        let cert = peer_certificate_info(tls.get_ref())?;
        enforce_trust(domain, trust, &cert)?;
        let negotiated_h2 = tls
            .get_ref()
            .negotiated_alpn()
            .ok()
            .flatten()
            .map(|value| value == b"h2")
            .unwrap_or(false);
        Ok((Box::new(tls), negotiated_h2, cert))
    }

    pub async fn preview_client_certificate<S>(
        domain: &str,
        stream: S,
        verify: bool,
        trust: Option<&CompiledUpstreamTlsTrust>,
    ) -> Result<UpstreamCertificateInfo>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let connector = native_connector(&[], verify, trust)?;
        let tls = connector.connect(domain, stream).await?;
        let cert = peer_certificate_info(tls.get_ref())?;
        enforce_trust(domain, trust, &cert)?;
        Ok(cert)
    }

    fn native_connector(
        alpn: &[&str],
        verify: bool,
        trust: Option<&CompiledUpstreamTlsTrust>,
    ) -> Result<tokio_native_tls::TlsConnector> {
        if trust
            .and_then(CompiledUpstreamTlsTrust::client_auth)
            .is_some_and(|client_auth| client_auth.is_configured())
        {
            return Err(anyhow::anyhow!(
                "upstream TLS client certificates require the tls-rustls backend"
            ));
        }
        let mut builder = native_tls::TlsConnector::builder();
        if !verify {
            builder.danger_accept_invalid_certs(true);
            builder.danger_accept_invalid_hostnames(true);
        }
        if !alpn.is_empty() {
            builder.request_alpns(alpn);
        }
        Ok(tokio_native_tls::TlsConnector::from(builder.build()?))
    }

    fn peer_certificate_info<S>(
        stream: &native_tls::TlsStream<S>,
    ) -> Result<UpstreamCertificateInfo>
    where
        S: std::io::Read + std::io::Write,
    {
        let cert = stream
            .peer_certificate()?
            .and_then(|cert| cert.to_der().ok());
        Ok(extract_upstream_certificate_info(cert.as_deref()))
    }

    fn enforce_trust(
        domain: &str,
        trust: Option<&CompiledUpstreamTlsTrust>,
        cert: &UpstreamCertificateInfo,
    ) -> Result<()> {
        if let Some(trust) = trust {
            trust.validate_certificate(domain, cert)?;
        }
        Ok(())
    }
}

#[cfg(not(any(feature = "tls-rustls", feature = "tls-native")))]
mod imp {
    use crate::tls::builder::*;

    pub async fn connect_client_http1<S>(
        _domain: &str,
        _stream: S,
        _verify: bool,
        _trust: Option<&CompiledUpstreamTlsTrust>,
    ) -> Result<(BoxTlsStream, UpstreamCertificateInfo)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Err(anyhow::anyhow!(
            "TLS client connect requires either feature tls-rustls or tls-native"
        ))
    }

    pub async fn connect_client_h2_h1<S>(
        _domain: &str,
        _stream: S,
        _verify: bool,
        _trust: Option<&CompiledUpstreamTlsTrust>,
    ) -> Result<(BoxTlsStream, bool, UpstreamCertificateInfo)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Err(anyhow::anyhow!(
            "TLS client connect requires either feature tls-rustls or tls-native"
        ))
    }

    pub async fn preview_client_certificate<S>(
        _domain: &str,
        _stream: S,
        _verify: bool,
        _trust: Option<&CompiledUpstreamTlsTrust>,
    ) -> Result<UpstreamCertificateInfo>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Err(anyhow::anyhow!(
            "TLS certificate preview requires either feature tls-rustls or tls-native"
        ))
    }
}

#[cfg(all(test, feature = "tls-rustls"))]
mod tests {
    use super::*;
    use qpx_core::config::UpstreamTlsTrustConfig;
    use qpx_core::tls::extract_upstream_certificate_info;
    use rcgen::generate_simple_self_signed;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::sync::Arc;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::Duration;
    use tokio_rustls::TlsAcceptor;

    async fn spawn_tls_server(host: &str) -> (std::net::SocketAddr, String) {
        qpx_core::tls::init_rustls_crypto_provider().expect("crypto provider");
        let certified =
            generate_simple_self_signed(vec![host.to_string()]).expect("self-signed cert");
        let cert_der = certified.cert.der().clone();
        let fingerprint = extract_upstream_certificate_info(Some(cert_der.as_ref()))
            .fingerprint_sha256
            .expect("fingerprint");
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let mut config = qpx_core::tls::server_config_builder()
            .expect("TLS builder")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key)
            .expect("server config");
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let _tls = acceptor.accept(stream).await.expect("tls accept");
            tokio::time::sleep(Duration::from_millis(20)).await;
        });
        (addr, fingerprint)
    }

    #[tokio::test]
    async fn connect_client_http1_accepts_matching_pin() {
        qpx_core::tls::init_rustls_crypto_provider().expect("crypto provider");
        let (addr, fingerprint) = spawn_tls_server("example.com").await;
        let trust = CompiledUpstreamTlsTrust::from_config(Some(&UpstreamTlsTrustConfig {
            pin_sha256: vec![fingerprint],
            issuer: Vec::new(),
            san_dns: Vec::new(),
            san_uri: Vec::new(),
            client_cert: None,
            client_key: None,
        }))
        .expect("compile trust")
        .expect("trust present");
        let stream = TcpStream::connect(addr).await.expect("connect");
        connect_client_http1("example.com", stream, false, Some(trust.as_ref()))
            .await
            .expect("TLS connect should succeed");
    }

    #[tokio::test]
    async fn connect_client_http1_rejects_pin_mismatch() {
        qpx_core::tls::init_rustls_crypto_provider().expect("crypto provider");
        let (addr, _) = spawn_tls_server("example.com").await;
        let trust = CompiledUpstreamTlsTrust::from_config(Some(&UpstreamTlsTrustConfig {
            pin_sha256: vec![
                "0000000000000000000000000000000000000000000000000000000000000000".into(),
            ],
            issuer: Vec::new(),
            san_dns: Vec::new(),
            san_uri: Vec::new(),
            client_cert: None,
            client_key: None,
        }))
        .expect("compile trust")
        .expect("trust present");
        let stream = TcpStream::connect(addr).await.expect("connect");
        let err =
            match connect_client_http1("example.com", stream, false, Some(trust.as_ref())).await {
                Ok(_) => panic!("pin mismatch should fail"),
                Err(err) => err,
            };
        assert!(err.to_string().contains("pin mismatch"));
    }
}
