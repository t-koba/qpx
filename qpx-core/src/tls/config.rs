use anyhow::{Context, anyhow};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, ConfigBuilder, RootCertStore, ServerConfig, WantsVerifier};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use webpki_roots::TLS_SERVER_ROOTS;

use super::TlsResult as Result;
use super::ca::CaStore;

pub(super) fn crypto_provider() -> Result<Arc<CryptoProvider>> {
    if let Some(provider) = CryptoProvider::get_default() {
        return Ok(provider.clone());
    }
    // A concurrent initializer may win; always use the installed provider.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    CryptoProvider::get_default()
        .cloned()
        .ok_or_else(|| anyhow!("failed to install the default rustls crypto provider").into())
}

/// Signature schemes advertised when certificate verification is delegated to the
/// caller (upstream `verify: false`). Every no-verification client uses this one list.
pub fn supported_verify_schemes() -> Vec<rustls::SignatureScheme> {
    vec![
        rustls::SignatureScheme::RSA_PSS_SHA256,
        rustls::SignatureScheme::RSA_PSS_SHA384,
        rustls::SignatureScheme::RSA_PSS_SHA512,
        rustls::SignatureScheme::RSA_PKCS1_SHA256,
        rustls::SignatureScheme::RSA_PKCS1_SHA384,
        rustls::SignatureScheme::RSA_PKCS1_SHA512,
        rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
        rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
        rustls::SignatureScheme::ED25519,
    ]
}

/// Starts a client config with the process provider and rustls safe protocol defaults.
pub fn client_config_builder() -> Result<ConfigBuilder<ClientConfig, WantsVerifier>> {
    Ok(ClientConfig::builder_with_provider(crypto_provider()?)
        .with_safe_default_protocol_versions()?)
}

/// Starts a server config with the process provider and rustls safe protocol defaults.
pub fn server_config_builder() -> Result<ConfigBuilder<ServerConfig, WantsVerifier>> {
    Ok(ServerConfig::builder_with_provider(crypto_provider()?)
        .with_safe_default_protocol_versions()?)
}

impl CaStore {
    /// Builds a client config using the generated MITM CA trust material.
    pub fn client_config(&self, verify: bool) -> Result<Arc<ClientConfig>> {
        let mut root = RootCertStore::empty();
        root.extend(TLS_SERVER_ROOTS.iter().cloned());
        let mut config = client_config_builder()?
            .with_root_certificates(root)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        if verify {
            Ok(Arc::new(config))
        } else {
            config
                .dangerous()
                .set_certificate_verifier(Arc::new(NoVerifier));
            Ok(Arc::new(config))
        }
    }
}

#[derive(Debug)]
struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        supported_verify_schemes()
    }
}
/// Loads a PEM certificate chain from disk.
pub fn load_cert_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let data = fs::read(path).with_context(|| format!("failed to read cert {}", path.display()))?;
    let certs = CertificateDer::pem_slice_iter(&data)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| anyhow!("invalid cert {}: {e}", path.display()))?;
    if certs.is_empty() {
        return Err(anyhow!("no certificate found in {}", path.display()).into());
    }
    Ok(certs)
}

/// Loads the last PEM private key from disk.
pub fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let data = fs::read(path).with_context(|| format!("failed to read key {}", path.display()))?;
    let mut keys = PrivateKeyDer::pem_slice_iter(&data)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| anyhow!("invalid key {}: {e}", path.display()))?;
    Ok(keys
        .pop()
        .ok_or_else(|| anyhow!("no private key found in {}", path.display()))?)
}

/// Builds a rustls server config for HTTP/2 and HTTP/1.1.
pub fn build_server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>> {
    let mut config = server_config_builder()?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)?;
    // Explicit fail-closed: RFC 8470 early data stays disabled on TCP listeners.
    // rustls defaults to 0 today; pin it so an upstream default change cannot
    // silently enable 0-RTT without the Early-Data/425 gateway relay.
    config.max_early_data_size = 0;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Builds a rustls client config with optional CA and client certificate.
pub fn build_client_config(
    ca_cert: Option<&Path>,
    client_cert_chain: Option<Vec<CertificateDer<'static>>>,
    client_key: Option<PrivateKeyDer<'static>>,
    insecure_skip_verify: bool,
) -> Result<Arc<ClientConfig>> {
    let mut root = RootCertStore::empty();
    if let Some(path) = ca_cert {
        let certs = load_cert_chain(path)?;
        let (added, _) = root.add_parsable_certificates(certs);
        if added == 0 {
            return Err(anyhow!("no CA certs loaded from {}", path.display()).into());
        }
    } else {
        root.extend(TLS_SERVER_ROOTS.iter().cloned());
    }

    let builder = client_config_builder()?.with_root_certificates(root);
    let mut config = match (client_cert_chain, client_key) {
        (Some(chain), Some(key)) => builder
            .with_client_auth_cert(chain, key)
            .map_err(|_| anyhow!("invalid client certificate/key"))?,
        (None, None) => builder.with_no_client_auth(),
        _ => {
            return Err(anyhow!("client_cert_chain and client_key must be set together").into());
        }
    };
    if insecure_skip_verify {
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(NoVerifier));
    }
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::NoVerifier;

    #[test]
    fn no_verifier_advertises_tls13_rsa_pss_schemes() {
        use rustls::SignatureScheme;
        use rustls::client::danger::ServerCertVerifier as _;

        let schemes = NoVerifier.supported_verify_schemes();
        for scheme in [
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
        ] {
            assert!(schemes.contains(&scheme), "missing {scheme:?}");
        }
    }
}
