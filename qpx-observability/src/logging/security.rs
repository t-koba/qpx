use std::path::Path;

use anyhow::Result;
#[cfg(not(unix))]
use anyhow::anyhow;

pub(super) fn ensure_private_log_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        qpx_core::secure_dir::ensure_private_dir(path, "log")?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        // Policy stays at the call site: the shared owner validates the
        // directory chain, but this platform has no private ACL or
        // reparse-point protection implemented.
        Err(anyhow!(
            "refusing file logging on this platform: private ACL and reparse-point protection is not implemented"
        ))
    }
}
