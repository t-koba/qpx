//! Structured response fields from draft-ietf-httpapi-ratelimit-headers.
//!
//! The wire names follow draft-12: a service limit carries `a` (available
//! quota) and optionally `w` (effective window); a policy carries `q`, `w`,
//! `qu` and `pk`.

use anyhow::{Result, anyhow};
use http::HeaderValue;

const MAX_STRUCTURED_INTEGER: u64 = 999_999_999_999_999;

#[derive(Debug, Clone, PartialEq, Eq)]
/// One `RateLimit-Policy` list member describing a service limit.
pub struct RateLimitPolicyField {
    /// Policy name, serialized as a Structured Fields String.
    pub name: String,
    /// Quota available in the window (`q`).
    pub quota: u64,
    /// Window length in seconds (`w`), at least 1.
    pub window_seconds: u64,
    /// Optional quota unit (`qu`).
    pub quota_unit: Option<String>,
    /// Optional partition key emitted as a `pk` byte sequence.
    pub partition_key: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// One `RateLimit` list member reporting the current limit state.
pub struct RateLimitField {
    /// Policy name this state belongs to.
    pub name: String,
    /// Remaining quota in the current window (`a`).
    pub remaining: u64,
    /// Optional seconds until the current window resets (`w`).
    pub reset_seconds: Option<u64>,
    /// Optional partition key emitted as a `pk` byte sequence.
    pub partition_key: Option<Vec<u8>>,
}

impl RateLimitPolicyField {
    /// Serializes the policy as a `RateLimit-Policy` list member.
    ///
    /// Rejects a zero window, values beyond the Structured Fields integer
    /// range, and non-visible-ASCII strings.
    pub fn to_header_value(&self) -> Result<HeaderValue> {
        validate_integer(self.quota, "quota")?;
        validate_integer(self.window_seconds, "window")?;
        if self.window_seconds == 0 {
            return Err(anyhow!("RateLimit window must be >= 1"));
        }
        let mut value = serialize_string(self.name.as_str())?;
        value.push_str(";q=");
        value.push_str(self.quota.to_string().as_str());
        value.push_str(";w=");
        value.push_str(self.window_seconds.to_string().as_str());
        if let Some(unit) = self.quota_unit.as_deref() {
            value.push_str(";qu=");
            value.push_str(serialize_string(unit)?.as_str());
        }
        append_partition_key(&mut value, self.partition_key.as_deref());
        HeaderValue::from_str(value.as_str()).map_err(Into::into)
    }
}

impl RateLimitField {
    /// Serializes the state as a `RateLimit` list member.
    ///
    /// Rejects values beyond the Structured Fields integer range and
    /// non-visible-ASCII strings.
    pub fn to_header_value(&self) -> Result<HeaderValue> {
        validate_integer(self.remaining, "remaining quota")?;
        if let Some(reset) = self.reset_seconds {
            validate_integer(reset, "reset window")?;
        }
        let mut value = serialize_string(self.name.as_str())?;
        value.push_str(";a=");
        value.push_str(self.remaining.to_string().as_str());
        if let Some(reset) = self.reset_seconds {
            value.push_str(";w=");
            value.push_str(reset.to_string().as_str());
        }
        append_partition_key(&mut value, self.partition_key.as_deref());
        HeaderValue::from_str(value.as_str()).map_err(Into::into)
    }
}

fn validate_integer(value: u64, name: &str) -> Result<()> {
    if value > MAX_STRUCTURED_INTEGER {
        return Err(anyhow!("RateLimit {name} exceeds Structured Fields range"));
    }
    Ok(())
}

fn serialize_string(value: &str) -> Result<String> {
    if !value.is_ascii() || value.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(anyhow!("RateLimit string must contain visible ASCII only"));
    }
    let mut serialized = String::with_capacity(value.len() + 2);
    serialized.push('"');
    for character in value.chars() {
        if matches!(character, '"' | '\\') {
            serialized.push('\\');
        }
        serialized.push(character);
    }
    serialized.push('"');
    Ok(serialized)
}

fn append_partition_key(output: &mut String, partition_key: Option<&[u8]>) {
    use base64::Engine as _;
    let Some(partition_key) = partition_key else {
        return;
    };
    output.push_str(";pk=:");
    base64::engine::general_purpose::STANDARD.encode_string(partition_key, output);
    output.push(':');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_policy_field() {
        let value = RateLimitPolicyField {
            name: "per-user".to_string(),
            quota: 100,
            window_seconds: 60,
            quota_unit: Some("requests".to_string()),
            partition_key: Some(b"tenant:42".to_vec()),
        }
        .to_header_value()
        .expect("RateLimit-Policy");
        assert_eq!(
            value,
            "\"per-user\";q=100;w=60;qu=\"requests\";pk=:dGVuYW50OjQy:"
        );
    }

    #[test]
    fn rejects_zero_policy_window() {
        let mut policy = RateLimitPolicyField {
            name: "per-user".to_string(),
            quota: 100,
            window_seconds: 0,
            quota_unit: None,
            partition_key: None,
        };
        assert!(policy.to_header_value().is_err());

        policy.window_seconds = 1;
        assert_eq!(policy.to_header_value().unwrap(), "\"per-user\";q=100;w=1");
    }

    #[test]
    fn serializes_current_limit_field() {
        let value = RateLimitField {
            name: "per-user".to_string(),
            remaining: 42,
            reset_seconds: Some(30),
            partition_key: None,
        }
        .to_header_value()
        .expect("RateLimit");
        assert_eq!(value, "\"per-user\";a=42;w=30");
    }

    #[test]
    fn rejects_values_outside_structured_integer_range() {
        let error = RateLimitField {
            name: "default".to_string(),
            remaining: MAX_STRUCTURED_INTEGER + 1,
            reset_seconds: None,
            partition_key: None,
        }
        .to_header_value()
        .expect_err("out of range value");
        assert!(error.to_string().contains("Structured Fields range"));
    }
}
