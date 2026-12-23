use anyhow::{Result, anyhow};
use std::collections::HashSet;

use crate::config::types::AuthConfig;

pub(in crate::config::validate) fn validate_auth_config(auth: &AuthConfig) -> Result<()> {
    let mut local_usernames = HashSet::new();
    for user in &auth.users {
        if user.username.trim().is_empty() {
            return Err(anyhow!("auth.users[].username must not be empty"));
        }
        if !local_usernames.insert(user.username.clone()) {
            return Err(anyhow!("duplicate auth.users username: {}", user.username));
        }
        if user.password.trim().is_empty() {
            return Err(anyhow!(
                "auth.users {} password must not be empty",
                user.username
            ));
        }
    }
    Ok(())
}
