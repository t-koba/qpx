use anyhow::{Result, anyhow};
use qpx_core::config::ReverseEdgeConfig;
use qpx_core::tls::{load_cert_chain, load_private_key};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

pub(crate) fn build_reverse_tls_config(
    reverse: &ReverseEdgeConfig,
) -> Result<quinn::rustls::ServerConfig> {
    let tls = reverse
        .tls
        .as_ref()
        .ok_or_else(|| anyhow!("reverse TLS config required for HTTP/3 terminate"))?;
    if tls.certificates.is_empty() {
        return Err(anyhow!(
            "at least one certificate is required for HTTP/3 terminate"
        ));
    }
    let resolver = Arc::new(QuicSniResolver::new(tls)?);

    let provider = quinn::rustls::crypto::aws_lc_rs::default_provider();
    let base = quinn::rustls::ServerConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])
        .map_err(|_| anyhow!("failed to configure TLS versions for HTTP/3"))?;
    let tls_config = if let Some(client_ca) = tls
        .client_ca
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        use quinn::rustls::RootCertStore;
        use quinn::rustls::server::WebPkiClientVerifier;
        let certs = load_cert_chain(Path::new(client_ca))?;
        let mut roots = RootCertStore::empty();
        let (added, _) = roots.add_parsable_certificates(certs);
        if added == 0 {
            return Err(anyhow!("no client CA certs loaded from {}", client_ca));
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(
            roots.into(),
            base.crypto_provider().clone(),
        )
        .build()
        .map_err(|_| anyhow!("invalid reverse.tls.client_ca"))?;
        base.with_client_cert_verifier(verifier)
    } else {
        base.with_no_client_auth()
    }
    .with_cert_resolver(resolver);
    Ok(tls_config)
}

#[derive(Debug)]
struct QuicSniResolver {
    certs: HashMap<String, Arc<quinn::rustls::sign::CertifiedKey>>,
    acme_snis: std::collections::HashSet<String>,
}

impl QuicSniResolver {
    fn new(tls: &qpx_core::config::ReverseTlsConfig) -> Result<Self> {
        let mut certs = HashMap::new();
        let mut acme_snis = std::collections::HashSet::new();
        for cert in &tls.certificates {
            if let Some((cert_path, key_path)) = crate::reverse::tls::certificate_file_paths(cert)?
            {
                let chain = load_cert_chain(cert_path)?;
                let key = load_private_key(key_path)?;
                let signing_key = quinn::rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
                    .map_err(|_| anyhow!("unsupported key"))?;
                let certified =
                    Arc::new(quinn::rustls::sign::CertifiedKey::new(chain, signing_key));
                certs.insert(cert.sni.to_ascii_lowercase(), certified);
            } else {
                acme_snis.insert(cert.sni.to_ascii_lowercase());
            }
        }
        Ok(Self { certs, acme_snis })
    }
}

impl quinn::rustls::server::ResolvesServerCert for QuicSniResolver {
    fn resolve(
        &self,
        client_hello: quinn::rustls::server::ClientHello<'_>,
    ) -> Option<Arc<quinn::rustls::sign::CertifiedKey>> {
        let name = client_hello.server_name()?.to_ascii_lowercase();
        if let Some(key) = self.certs.get(&name) {
            return Some(key.clone());
        }
        if self.acme_snis.contains(&name) {
            #[cfg(feature = "acme")]
            {
                return qpx_acme::quic_cert_store().and_then(|store| store.get(&name));
            }
            #[cfg(not(feature = "acme"))]
            {
                return None;
            }
        }
        let wildcard = crate::reverse::tls::wildcard_sni_for_name(&name)?;
        if let Some(key) = self.certs.get(&wildcard) {
            return Some(key.clone());
        }
        if self.acme_snis.contains(&wildcard) {
            #[cfg(feature = "acme")]
            {
                return qpx_acme::quic_cert_store().and_then(|store| store.get(&wildcard));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qpx_core::config::{ReverseTlsConfig, TlsCertConfig};
    use quinn::rustls::client::ClientConfig;
    use quinn::rustls::server::{Acceptor, ResolvesServerCert};
    use quinn::rustls::{ClientConnection, RootCertStore};
    use std::fs;

    fn resolve_for_sni(
        resolver: &QuicSniResolver,
        name: &str,
    ) -> Option<Arc<quinn::rustls::sign::CertifiedKey>> {
        let provider = quinn::rustls::crypto::aws_lc_rs::default_provider();
        let config = ClientConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&quinn::rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let mut connection = ClientConnection::new(
            Arc::new(config),
            quinn::rustls::pki_types::ServerName::try_from(name.to_owned()).unwrap(),
        )
        .unwrap();
        let mut wire = Vec::new();
        connection.write_tls(&mut wire).unwrap();
        let mut acceptor = Acceptor::default();
        acceptor.read_tls(&mut wire.as_slice()).unwrap();
        let accepted = acceptor.accept().unwrap().expect("complete ClientHello");
        resolver.resolve(accepted.client_hello())
    }

    #[test]
    fn wildcard_certificate_selects_for_h3_one_label_sni() {
        let directory = tempfile::tempdir().unwrap();
        let cert_path = directory.path().join("cert.pem");
        let key_path = directory.path().join("key.pem");
        let pair = rcgen::generate_simple_self_signed(vec!["*.example.test".to_owned()]).unwrap();
        fs::write(&cert_path, pair.cert.pem()).unwrap();
        fs::write(&key_path, pair.signing_key.serialize_pem()).unwrap();
        let tls = ReverseTlsConfig {
            certificates: vec![TlsCertConfig {
                sni: "*.example.test".to_owned(),
                pkcs12: None,
                pkcs12_password_env: None,
                cert: Some(cert_path.to_str().unwrap().to_owned()),
                key: Some(key_path.to_str().unwrap().to_owned()),
            }],
            client_ca: None,
        };
        let resolver = QuicSniResolver::new(&tls).unwrap();
        let selected =
            resolve_for_sni(&resolver, "shop.example.test").expect("wildcard certificate");
        assert_eq!(selected.cert[0].as_ref(), pair.cert.der().as_ref());
        assert!(resolve_for_sni(&resolver, "example.test").is_none());
        assert!(resolve_for_sni(&resolver, "a.shop.example.test").is_none());
    }
}
