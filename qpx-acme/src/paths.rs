//! Certificate paths, private directories and safe ACME material writes.

use anyhow::{Result, anyhow};
use qpx_core::tls::load_cert_chain;
use rustls::pki_types::CertificateDer;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) fn read_leaf_validity(cert_path: &Path) -> Result<(SystemTime, SystemTime)> {
    let chain = load_cert_chain(cert_path)?;
    leaf_validity(&chain, &cert_path.display().to_string())
}

pub(crate) fn leaf_validity(
    chain: &[CertificateDer<'static>],
    context: &str,
) -> Result<(SystemTime, SystemTime)> {
    let der = chain
        .first()
        .ok_or_else(|| anyhow!("no certificate found for {context}"))?;
    let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref())
        .map_err(|e| anyhow!("invalid x509 for {context}: {e:?}"))?;
    let not_before = cert.validity().not_before.to_datetime().unix_timestamp();
    let not_after = cert.validity().not_after.to_datetime().unix_timestamp();
    if not_before < 0 || not_after < 0 {
        return Err(anyhow!("invalid x509 validity for {context}"));
    }
    Ok((
        UNIX_EPOCH + Duration::from_secs(not_before as u64),
        UNIX_EPOCH + Duration::from_secs(not_after as u64),
    ))
}

pub(crate) fn sanitize_sni(sni: &str) -> String {
    sni.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

pub(crate) fn ensure_dir(path: &Path) -> Result<()> {
    qpx_core::secure_dir::ensure_private_dir(path, "ACME")?;
    Ok(())
}

pub(crate) fn write_bytes_file(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    use std::io::Write;

    let mut file = qpx_core::secure_file::open_secure_output_file(path)
        .map_err(|err| anyhow!("failed to open ACME material {}: {err}", path.display()))?;
    file.write_all(contents)?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    Ok(())
}
