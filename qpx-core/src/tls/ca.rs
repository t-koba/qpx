use anyhow::anyhow;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::TlsResult as Result;

/// Local MITM CA material and issuer state.
#[derive(Clone)]
pub struct CaStore {
    pub(super) issuer: Arc<Issuer<'static, KeyPair>>,
    pub(super) ca_pem: String,
    pub(super) ca_key_pem: String,
    pub(super) ca_der: Vec<u8>,
    state_dir: PathBuf,
}

/// Loads an existing CA from `state_dir` or generates and stores a new one.
pub fn load_or_generate_ca(state_dir: &Path) -> Result<CaStore> {
    ensure_private_state_dir(state_dir)?;
    let cert_path = state_dir.join("ca.crt");
    let key_path = state_dir.join("ca.key");
    if cert_path.exists() && key_path.exists() {
        ensure_path_not_symlink(&cert_path, "ca cert")?;
        ensure_path_not_symlink(&key_path, "ca key")?;
        enforce_private_key_permissions(&key_path)?;
        let ca_pem = fs::read_to_string(&cert_path)?;
        let ca_key_pem = fs::read_to_string(&key_path)?;
        let key_pair = KeyPair::from_pem(&ca_key_pem)?;
        let issuer = Issuer::from_ca_cert_pem(&ca_pem, key_pair)?;
        let ca_der = {
            let mut certs = CertificateDer::pem_slice_iter(ca_pem.as_bytes())
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| anyhow!("invalid CA pem: {e}"))?;
            certs.pop().ok_or_else(|| anyhow!("no CA cert found"))?
        };
        return Ok(CaStore {
            issuer: Arc::new(issuer),
            ca_pem,
            ca_key_pem,
            ca_der: ca_der.to_vec(),
            state_dir: state_dir.to_path_buf(),
        });
    }

    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "qpx Proxy CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let now = time::OffsetDateTime::from(std::time::SystemTime::now());
    let not_before = now.date();
    let not_after = (now + time::Duration::days(365 * 10)).date();
    params.not_before = rcgen::date_time_ymd(
        not_before.year(),
        not_before.month() as u8,
        not_before.day(),
    );
    params.not_after =
        rcgen::date_time_ymd(not_after.year(), not_after.month() as u8, not_after.day());

    let key_pair = KeyPair::generate()?;
    let ca_cert = params.self_signed(&key_pair)?;
    let ca_pem = ca_cert.pem();
    let ca_key_pem = key_pair.serialize_pem();
    write_cert_file(&cert_path, &ca_pem)?;
    write_private_key_file(&key_path, &ca_key_pem)?;
    let ca_der = ca_cert.der().to_vec();
    let issuer = Issuer::new(params, key_pair);
    Ok(CaStore {
        issuer: Arc::new(issuer),
        ca_pem,
        ca_key_pem,
        ca_der,
        state_dir: state_dir.to_path_buf(),
    })
}

/// Rewrites CA certificate and key files and returns their paths.
pub fn write_ca_files(state_dir: &Path) -> Result<(PathBuf, PathBuf)> {
    let ca = load_or_generate_ca(state_dir)?;
    let cert_path = ca.cert_path();
    let key_path = ca.key_path();
    write_cert_file(&cert_path, &ca.ca_pem)?;
    write_private_key_file(&key_path, &ca.ca_key_pem)?;
    Ok((cert_path, key_path))
}

#[cfg(unix)]
fn write_cert_file(path: &Path, contents: &str) -> Result<()> {
    write_text_file(path, contents, 0o644)
}

#[cfg(not(unix))]
fn write_cert_file(path: &Path, contents: &str) -> Result<()> {
    write_text_file(path, contents, false)
}

#[cfg(unix)]
fn write_private_key_file(path: &Path, contents: &str) -> Result<()> {
    write_text_file(path, contents, 0o600)?;
    enforce_private_key_permissions(path)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private_key_file(path: &Path, contents: &str) -> Result<()> {
    write_text_file(path, contents, true)?;
    enforce_private_key_permissions(path)?;
    Ok(())
}

#[cfg(unix)]
fn write_text_file(path: &Path, contents: &str, mode: u32) -> Result<()> {
    use std::io::Write;

    let mut file =
        crate::secure_file::open_secure_output_file(path).map_err(|err| anyhow!("{err}"))?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(windows)]
fn write_text_file(path: &Path, contents: &str, owner_only_acl: bool) -> Result<()> {
    use anyhow::Context as _;
    use std::io::Write;

    ensure_path_not_symlink(path, "MITM CA material")?;
    let mut file = match open_windows_ca_material(path, false) {
        Ok(file) => {
            crate::secure_file::validate_windows_secure_file_handle(&file, path)
                .map_err(|err| anyhow!("{err}"))?;
            file
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            open_windows_ca_material(path, true)
                .with_context(|| format!("failed to create MITM CA material {}", path.display()))?
        }
        Err(err) => {
            return Err(
                anyhow!("failed to open MITM CA material {}: {err}", path.display()).into(),
            );
        }
    };
    crate::secure_file::validate_windows_secure_file_handle(&file, path)
        .map_err(|err| anyhow!("{err}"))?;
    if owner_only_acl {
        crate::secure_file::apply_owner_only_acl(&file, path).map_err(|err| anyhow!("{err}"))?;
    }
    file.set_len(0)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    if owner_only_acl {
        crate::secure_file::apply_owner_only_acl(&file, path).map_err(|err| anyhow!("{err}"))?;
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn write_text_file(path: &Path, _contents: &str) -> Result<()> {
    Err(anyhow!(
        "refusing to write MITM CA material on this platform: private ACL and reparse-point protection is not implemented: {}",
        path.display()
    ))
}

#[cfg(unix)]
fn enforce_private_key_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    ensure_path_not_symlink(path, "ca key")?;
    let file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    crate::secure_file::validate_secure_file_handle(&file, path).map_err(|err| anyhow!("{err}"))?;
    let metadata = file.metadata()?;
    let mode = metadata.permissions().mode() & 0o777;
    if mode != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(windows)]
fn enforce_private_key_permissions(path: &Path) -> Result<()> {
    ensure_path_not_symlink(path, "ca key")?;
    let file = open_windows_ca_material(path, false)?;
    crate::secure_file::validate_windows_secure_file_handle(&file, path)
        .map_err(|err| anyhow!("{err}"))?;
    crate::secure_file::apply_owner_only_acl(&file, path).map_err(|err| anyhow!("{err}"))?;
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn enforce_private_key_permissions(path: &Path) -> Result<()> {
    Err(anyhow!(
        "refusing to use MITM CA private key on this platform: private ACL and reparse-point protection is not implemented: {}",
        path.display()
    )
    .into())
}

fn ensure_path_not_symlink(path: &Path, label: &str) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(anyhow!("{label} path must not be a symlink: {}", path.display()).into());
    }
    Ok(())
}

fn ensure_private_state_dir(path: &Path) -> Result<()> {
    // The CA key is only trusted where qpx implements private directory
    // semantics; an unknown platform must fail closed rather than silently
    // keep the key readable by others.
    #[cfg(not(any(unix, windows)))]
    {
        return Err(anyhow!(
            "refusing to use MITM state directory on this platform: private ACL and reparse-point protection is not implemented: {}",
            path.display()
        )
        .into());
    }
    #[cfg(any(unix, windows))]
    {
        crate::secure_dir::ensure_private_dir(path, "MITM state dir")
            .map_err(anyhow::Error::from)?;
        Ok(())
    }
}

#[cfg(windows)]
fn open_windows_ca_material(path: &Path, create_new: bool) -> std::io::Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, WRITE_DAC,
    };

    let mut options = fs::OpenOptions::new();
    options
        .read(true)
        .write(true)
        .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | WRITE_DAC);
    if create_new {
        options.create_new(true);
    }
    options.open(path)
}

impl CaStore {
    /// State directory holding `ca.crt` and `ca.key`.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Path to the CA certificate file.
    pub fn cert_path(&self) -> PathBuf {
        self.state_dir().join("ca.crt")
    }

    /// Path to the CA private key file.
    pub fn key_path(&self) -> PathBuf {
        self.state_dir().join("ca.key")
    }

    /// Issues a leaf server certificate signed by this CA.
    pub fn issue_server_cert(
        &self,
        subject_alt_names: &[String],
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
        let mut sans: Vec<String> = subject_alt_names
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if sans.is_empty() {
            sans.push("localhost".to_string());
        }

        let mut params = CertificateParams::new(sans.clone())?;
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, sans[0].clone());
        let key_pair = KeyPair::generate()?;
        let leaf = params.signed_by(&key_pair, self.issuer.as_ref())?;
        let chain = vec![
            leaf.der().clone(),
            CertificateDer::from(self.ca_der.clone()),
        ];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        Ok((chain, key))
    }
}
