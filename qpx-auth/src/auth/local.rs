use qpx_core::config::LocalUser;
use zeroize::Zeroize;

use super::util::sha256_digest;

#[derive(Debug, Clone)]
pub(super) struct LocalPasswordDigest(pub(super) [u8; 32]);

impl Drop for LocalPasswordDigest {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Debug, Clone)]
pub(super) struct LocalUserEntry {
    pub(super) password_digest: LocalPasswordDigest,
}

impl LocalUserEntry {
    pub(super) fn from_config(user: &LocalUser) -> Self {
        Self {
            password_digest: LocalPasswordDigest(sha256_digest(user.password.as_bytes())),
        }
    }
}
