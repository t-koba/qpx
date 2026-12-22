use super::*;

/// Cross-Origin-Opener-Policy values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CoopValue {
    /// Do not isolate the browsing context group.
    #[serde(rename = "unsafe-none")]
    UnsafeNone,
    /// Isolate unless opened by a same-origin-allow-popups context.
    #[serde(rename = "same-origin-allow-popups")]
    SameOriginAllowPopups,
    /// Isolate the browsing context group.
    #[serde(rename = "same-origin")]
    SameOrigin,
    /// Isolate while allowing controlled opener popups.
    #[serde(rename = "noopener-allow-popups")]
    NoopenerAllowPopups,
}

impl fmt::Display for CoopValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnsafeNone => "unsafe-none",
            Self::SameOriginAllowPopups => "same-origin-allow-popups",
            Self::SameOrigin => "same-origin",
            Self::NoopenerAllowPopups => "noopener-allow-popups",
        })
    }
}

/// A parsed Cross-Origin-Opener-Policy value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossOriginOpenerPolicy {
    value: CoopValue,
    report_to: Option<String>,
}

impl CrossOriginOpenerPolicy {
    /// Parses COOP and its optional `report-to` parameter.
    pub fn parse(value: &str) -> Result<Self> {
        let (value, report_to) = parse_policy_parameter(value, CROSS_ORIGIN_OPENER_POLICY)?;
        let value = match value {
            "unsafe-none" => CoopValue::UnsafeNone,
            "same-origin-allow-popups" => CoopValue::SameOriginAllowPopups,
            "same-origin" => CoopValue::SameOrigin,
            "noopener-allow-popups" => CoopValue::NoopenerAllowPopups,
            _ => return Err(invalid(CROSS_ORIGIN_OPENER_POLICY, "unknown policy value")),
        };
        Ok(Self { value, report_to })
    }

    /// Returns the COOP value.
    pub fn value(&self) -> CoopValue {
        self.value
    }

    /// Returns the optional Reporting-Endpoints name.
    pub fn report_to(&self) -> Option<&str> {
        self.report_to.as_deref()
    }

    /// Replaces upstream COOP and applies this policy.
    pub fn apply(&self, headers: &mut HeaderMap) {
        remove_header(headers, CROSS_ORIGIN_OPENER_POLICY);
        insert_header(
            headers,
            CROSS_ORIGIN_OPENER_POLICY,
            self.serialize().as_str(),
        );
    }

    pub(super) fn serialize(&self) -> String {
        serialize_policy_parameter(self.value.to_string().as_str(), self.report_to.as_deref())
    }
}

/// Cross-Origin-Embedder-Policy values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CoepValue {
    /// Do not require cross-origin resource policy.
    #[serde(rename = "unsafe-none")]
    UnsafeNone,
    /// Require CORP or CORS for cross-origin resources.
    #[serde(rename = "require-corp")]
    RequireCorp,
    /// Use credentialless cross-origin fetches.
    Credentialless,
}

impl fmt::Display for CoepValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnsafeNone => "unsafe-none",
            Self::RequireCorp => "require-corp",
            Self::Credentialless => "credentialless",
        })
    }
}

/// A parsed Cross-Origin-Embedder-Policy value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossOriginEmbedderPolicy {
    value: CoepValue,
    report_to: Option<String>,
}

impl CrossOriginEmbedderPolicy {
    /// Parses COEP and its optional `report-to` parameter.
    pub fn parse(value: &str) -> Result<Self> {
        let (value, report_to) = parse_policy_parameter(value, CROSS_ORIGIN_EMBEDDER_POLICY)?;
        let value = match value {
            "unsafe-none" => CoepValue::UnsafeNone,
            "require-corp" => CoepValue::RequireCorp,
            "credentialless" => CoepValue::Credentialless,
            _ => {
                return Err(invalid(
                    CROSS_ORIGIN_EMBEDDER_POLICY,
                    "unknown policy value",
                ));
            }
        };
        Ok(Self { value, report_to })
    }

    /// Returns the COEP value.
    pub fn value(&self) -> CoepValue {
        self.value
    }

    /// Returns the optional Reporting-Endpoints name.
    pub fn report_to(&self) -> Option<&str> {
        self.report_to.as_deref()
    }

    /// Replaces upstream COEP and applies this policy.
    pub fn apply(&self, headers: &mut HeaderMap) {
        remove_header(headers, CROSS_ORIGIN_EMBEDDER_POLICY);
        insert_header(
            headers,
            CROSS_ORIGIN_EMBEDDER_POLICY,
            self.serialize().as_str(),
        );
    }

    pub(super) fn serialize(&self) -> String {
        serialize_policy_parameter(self.value.to_string().as_str(), self.report_to.as_deref())
    }
}

fn parse_policy_parameter<'a>(
    value: &'a str,
    field: &'static str,
) -> Result<(&'a str, Option<String>)> {
    let mut parts = value.split(';');
    let primary = parts
        .next()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid(field, "policy value is empty"))?;
    if !is_ascii_token(primary) {
        return Err(invalid(field, "primary policy value is not a token"));
    }
    let mut report_to = None;
    for raw_param in parts {
        let (name, raw_value) = raw_param
            .trim()
            .split_once('=')
            .ok_or_else(|| invalid(field, "parameter must contain '='"))?;
        if name.trim() != "report-to" || report_to.is_some() {
            return Err(if report_to.is_some() {
                BrowserPolicyError::Duplicate {
                    field,
                    value: name.trim().to_string(),
                }
            } else {
                invalid(field, "unknown parameter")
            });
        }
        let raw_value = raw_value.trim();
        if !raw_value.starts_with('"') || !raw_value.ends_with('"') || raw_value.len() < 2 {
            return Err(invalid(
                field,
                "report-to parameter must be a quoted endpoint name",
            ));
        }
        let inner = &raw_value[1..raw_value.len() - 1];
        if inner.contains('"') || inner.contains('\\') {
            return Err(invalid(field, "report-to parameter contains an escape"));
        }
        // HTML Standard sections 7.1.3.1/7.1.4.1: report-to names a
        // Reporting-Endpoints entry; it is not dereferenced as a URL.
        if !is_sf_key(inner) {
            return Err(invalid(
                field,
                "report-to parameter is not an endpoint name",
            ));
        }
        report_to = Some(inner.to_string());
    }
    Ok((primary, report_to))
}

fn serialize_policy_parameter(primary: &str, report_to: Option<&str>) -> String {
    match report_to {
        Some(endpoint) => format!("{primary}; report-to=\"{endpoint}\""),
        None => primary.to_string(),
    }
}

/// Cross-Origin-Resource-Policy values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CorpValue {
    /// Allow resources only to same-origin documents.
    #[serde(rename = "same-origin")]
    SameOrigin,
    /// Allow resources to same-site documents.
    #[serde(rename = "same-site")]
    SameSite,
    /// Allow resources cross-origin.
    #[serde(rename = "cross-origin")]
    CrossOrigin,
}

impl fmt::Display for CorpValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::SameOrigin => "same-origin",
            Self::SameSite => "same-site",
            Self::CrossOrigin => "cross-origin",
        })
    }
}

/// A parsed Cross-Origin-Resource-Policy value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrossOriginResourcePolicy {
    value: CorpValue,
}

impl CrossOriginResourcePolicy {
    /// Parses CORP.
    pub fn parse(value: &str) -> Result<Self> {
        let value = match value.trim() {
            "same-origin" => CorpValue::SameOrigin,
            "same-site" => CorpValue::SameSite,
            "cross-origin" => CorpValue::CrossOrigin,
            _ => {
                return Err(invalid(
                    CROSS_ORIGIN_RESOURCE_POLICY,
                    "unknown policy value",
                ));
            }
        };
        Ok(Self { value })
    }

    /// Returns the CORP value.
    pub fn value(&self) -> CorpValue {
        self.value
    }

    /// Replaces upstream CORP and applies this policy.
    pub fn apply(&self, headers: &mut HeaderMap) {
        remove_header(headers, CROSS_ORIGIN_RESOURCE_POLICY);
        insert_header(
            headers,
            CROSS_ORIGIN_RESOURCE_POLICY,
            self.value.to_string().as_str(),
        );
    }
}
