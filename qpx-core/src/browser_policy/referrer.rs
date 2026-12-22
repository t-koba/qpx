use super::*;

/// Referrer-Policy tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ReferrerPolicyDirective {
    /// Never send a referrer.
    #[serde(rename = "no-referrer")]
    NoReferrer,
    /// Send the full referrer except on downgrade.
    #[serde(rename = "no-referrer-when-downgrade")]
    NoReferrerWhenDowngrade,
    /// Send only the origin.
    Origin,
    /// Send the origin cross-origin and full URL same-origin.
    #[serde(rename = "origin-when-cross-origin")]
    OriginWhenCrossOrigin,
    /// Send a referrer only same-origin.
    #[serde(rename = "same-origin")]
    SameOrigin,
    /// Send a strict origin referrer.
    #[serde(rename = "strict-origin")]
    StrictOrigin,
    /// Send strict origin cross-origin and full URL same-origin.
    #[serde(rename = "strict-origin-when-cross-origin")]
    StrictOriginWhenCrossOrigin,
    /// Send the full URL in all contexts.
    #[serde(rename = "unsafe-url")]
    UnsafeUrl,
}

impl fmt::Display for ReferrerPolicyDirective {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NoReferrer => "no-referrer",
            Self::NoReferrerWhenDowngrade => "no-referrer-when-downgrade",
            Self::Origin => "origin",
            Self::OriginWhenCrossOrigin => "origin-when-cross-origin",
            Self::SameOrigin => "same-origin",
            Self::StrictOrigin => "strict-origin",
            Self::StrictOriginWhenCrossOrigin => "strict-origin-when-cross-origin",
            Self::UnsafeUrl => "unsafe-url",
        })
    }
}

impl FromStr for ReferrerPolicyDirective {
    type Err = BrowserPolicyError;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "no-referrer" => Ok(Self::NoReferrer),
            "no-referrer-when-downgrade" => Ok(Self::NoReferrerWhenDowngrade),
            "origin" => Ok(Self::Origin),
            "origin-when-cross-origin" => Ok(Self::OriginWhenCrossOrigin),
            "same-origin" => Ok(Self::SameOrigin),
            "strict-origin" => Ok(Self::StrictOrigin),
            "strict-origin-when-cross-origin" => Ok(Self::StrictOriginWhenCrossOrigin),
            "unsafe-url" => Ok(Self::UnsafeUrl),
            _ => Err(invalid(REFERRER_POLICY, "unknown directive")),
        }
    }
}

/// A parsed Referrer-Policy list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferrerPolicy {
    directives: Vec<ReferrerPolicyDirective>,
    serialized: String,
}

impl ReferrerPolicy {
    /// Parses a comma-separated Referrer-Policy list.
    pub fn parse(value: &str) -> Result<Self> {
        let mut directives = Vec::new();
        for item in value.split(',') {
            let item = item.trim();
            if item.is_empty() {
                return Err(invalid(REFERRER_POLICY, "empty directive"));
            }
            let directive: ReferrerPolicyDirective = item.parse()?;
            if directives.contains(&directive) {
                return Err(BrowserPolicyError::Duplicate {
                    field: REFERRER_POLICY,
                    value: directive.to_string(),
                });
            }
            directives.push(directive);
        }
        if directives.is_empty() {
            return Err(invalid(REFERRER_POLICY, "policy must not be empty"));
        }
        let serialized = directives
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        Ok(Self {
            directives,
            serialized,
        })
    }

    /// Returns the policy list in order of user-agent preference.
    pub fn directives(&self) -> &[ReferrerPolicyDirective] {
        &self.directives
    }

    /// Returns the canonical field value.
    pub fn as_str(&self) -> &str {
        &self.serialized
    }

    /// Replaces upstream Referrer-Policy and applies this policy.
    pub fn apply(&self, headers: &mut HeaderMap) {
        remove_header(headers, REFERRER_POLICY);
        insert_header(headers, REFERRER_POLICY, self.as_str());
    }
}
