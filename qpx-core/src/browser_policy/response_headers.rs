use super::*;

/// The only valid X-Content-Type-Options value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentTypeOptions;

impl ContentTypeOptions {
    /// Parses `nosniff`.
    pub fn parse(value: &str) -> Result<Self> {
        if !value.trim().eq_ignore_ascii_case("nosniff") {
            return Err(invalid(X_CONTENT_TYPE_OPTIONS, "only nosniff is valid"));
        }
        Ok(Self)
    }

    /// Replaces upstream X-Content-Type-Options and applies `nosniff`.
    pub fn apply(&self, headers: &mut HeaderMap) {
        remove_header(headers, X_CONTENT_TYPE_OPTIONS);
        insert_header(headers, X_CONTENT_TYPE_OPTIONS, "nosniff");
    }
}

/// A parsed Origin-Agent-Cluster boolean value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OriginAgentCluster {
    enabled: bool,
}

impl OriginAgentCluster {
    /// Parses `?1` or `?0`.
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim() {
            "?1" => Ok(Self { enabled: true }),
            "?0" => Ok(Self { enabled: false }),
            _ => Err(invalid(ORIGIN_AGENT_CLUSTER, "only ?1 or ?0 is valid")),
        }
    }

    /// Returns whether origin-keyed agent clustering is requested.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Replaces upstream Origin-Agent-Cluster and applies this value.
    pub fn apply(&self, headers: &mut HeaderMap) {
        remove_header(headers, ORIGIN_AGENT_CLUSTER);
        insert_header(
            headers,
            ORIGIN_AGENT_CLUSTER,
            if self.enabled { "?1" } else { "?0" },
        );
    }
}

/// Clear-Site-Data directives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClearSiteDataDirective {
    /// Clear HTTP cache.
    Cache,
    /// Clear cookies and other credentials.
    Cookies,
    /// Clear DOM storage and related data.
    Storage,
    /// Clear execution contexts.
    ExecutionContexts,
    /// Clear client hints.
    ClientHints,
    /// Clear all supported data types.
    Wildcard,
}

impl ClearSiteDataDirective {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "cache" => Ok(Self::Cache),
            "cookies" => Ok(Self::Cookies),
            "storage" => Ok(Self::Storage),
            "executionContexts" => Ok(Self::ExecutionContexts),
            "clientHints" => Ok(Self::ClientHints),
            "*" => Ok(Self::Wildcard),
            _ => Err(invalid(CLEAR_SITE_DATA, "unknown directive")),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Cache => "cache",
            Self::Cookies => "cookies",
            Self::Storage => "storage",
            Self::ExecutionContexts => "executionContexts",
            Self::ClientHints => "clientHints",
            Self::Wildcard => "*",
        }
    }
}

/// A parsed Clear-Site-Data field value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClearSiteData {
    directives: Vec<ClearSiteDataDirective>,
    serialized: String,
}

impl ClearSiteData {
    /// Parses quoted Clear-Site-Data directives.
    pub fn parse(value: &str) -> Result<Self> {
        let mut directives = Vec::new();
        for raw in value.split(',') {
            let raw = raw.trim();
            if raw.len() < 2 || !raw.starts_with('"') || !raw.ends_with('"') {
                return Err(invalid(
                    CLEAR_SITE_DATA,
                    "directive must be a quoted string",
                ));
            }
            let directive = ClearSiteDataDirective::parse(&raw[1..raw.len() - 1])?;
            if directives.contains(&directive) {
                return Err(BrowserPolicyError::Duplicate {
                    field: CLEAR_SITE_DATA,
                    value: directive.as_str().to_string(),
                });
            }
            if directive == ClearSiteDataDirective::Wildcard && !directives.is_empty() {
                return Err(invalid(CLEAR_SITE_DATA, "wildcard cannot be combined"));
            }
            if directives.contains(&ClearSiteDataDirective::Wildcard) {
                return Err(invalid(CLEAR_SITE_DATA, "wildcard cannot be combined"));
            }
            directives.push(directive);
        }
        if directives.is_empty() {
            return Err(invalid(CLEAR_SITE_DATA, "policy must not be empty"));
        }
        let serialized = directives
            .iter()
            .map(|directive| format!("\"{}\"", directive.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        Ok(Self {
            directives,
            serialized,
        })
    }

    /// Returns parsed directives.
    pub fn directives(&self) -> &[ClearSiteDataDirective] {
        &self.directives
    }

    /// Returns the canonical field value.
    pub fn as_str(&self) -> &str {
        &self.serialized
    }

    /// Replaces upstream Clear-Site-Data and applies this policy.
    pub fn apply(&self, headers: &mut HeaderMap) {
        remove_header(headers, CLEAR_SITE_DATA);
        insert_header(headers, CLEAR_SITE_DATA, self.as_str());
    }
}

/// One Reporting-Endpoints dictionary member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportingEndpoint {
    name: String,
    url: String,
}

impl ReportingEndpoint {
    /// Returns the endpoint name.
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// A parsed Reporting-Endpoints structured dictionary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportingEndpoints {
    endpoints: Vec<ReportingEndpoint>,
    serialized: String,
}

impl ReportingEndpoints {
    /// Parses a Reporting-Endpoints dictionary with absolute or origin-relative URLs.
    pub fn parse(value: &str) -> Result<Self> {
        let mut endpoints = Vec::new();
        let mut seen = BTreeSet::new();
        for raw in split_quoted_commas(value, REPORTING_ENDPOINTS)? {
            let (raw_name, raw_url) = raw
                .trim()
                .split_once('=')
                .ok_or_else(|| invalid(REPORTING_ENDPOINTS, "member must contain '='"))?;
            let name = raw_name.trim();
            if !is_sf_key(name) || !seen.insert(name.to_string()) {
                return Err(if seen.contains(name) {
                    BrowserPolicyError::Duplicate {
                        field: REPORTING_ENDPOINTS,
                        value: name.to_string(),
                    }
                } else {
                    invalid(REPORTING_ENDPOINTS, "endpoint name is not a token")
                });
            }
            let raw_url = raw_url.trim();
            if raw_url.len() < 2 || !raw_url.starts_with('"') || !raw_url.ends_with('"') {
                return Err(invalid(REPORTING_ENDPOINTS, "endpoint URL must be quoted"));
            }
            let url = parse_reporting_endpoint_url(&raw_url[1..raw_url.len() - 1])?;
            endpoints.push(ReportingEndpoint {
                name: name.to_string(),
                url,
            });
        }
        if endpoints.is_empty() {
            return Err(invalid(REPORTING_ENDPOINTS, "dictionary must not be empty"));
        }
        let serialized = endpoints
            .iter()
            .map(|endpoint| format!("{}=\"{}\"", endpoint.name, endpoint.url))
            .collect::<Vec<_>>()
            .join(", ");
        Ok(Self {
            endpoints,
            serialized,
        })
    }

    /// Returns reporting endpoints in wire order.
    pub fn endpoints(&self) -> &[ReportingEndpoint] {
        &self.endpoints
    }

    /// Returns the canonical dictionary value.
    pub fn as_str(&self) -> &str {
        &self.serialized
    }

    /// Replaces upstream Reporting-Endpoints and applies this dictionary.
    pub fn apply(&self, headers: &mut HeaderMap) {
        remove_header(headers, REPORTING_ENDPOINTS);
        insert_header(headers, REPORTING_ENDPOINTS, self.as_str());
    }
}

fn split_quoted_commas(value: &str, field: &'static str) -> Result<Vec<String>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (index, character) in value.char_indices() {
        if escaped {
            return Err(invalid(field, "quoted member contains an escape"));
        }
        match character {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ',' if !quoted => {
                parts.push(value[start..index].to_string());
                start = index + 1;
            }
            _ => {}
        }
    }
    if quoted || escaped {
        return Err(invalid(field, "unbalanced quoted member"));
    }
    parts.push(value[start..].to_string());
    Ok(parts)
}

/// Timing-Allow-Origin policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimingAllowOrigin {
    /// Allow every origin.
    Any,
    /// Allow the listed serialized origins.
    Origins(Vec<String>),
}

impl TimingAllowOrigin {
    /// Parses `*` or a comma-separated serialized-origin list (Resource
    /// Timing section 3.5.2). A `*` member is rejected: allow-all is
    /// spelled as a bare `*`.
    pub fn parse(value: &str) -> Result<Self> {
        let value = value.trim();
        if value == "*" {
            return Ok(Self::Any);
        }
        if value.is_empty() {
            return Err(invalid(
                TIMING_ALLOW_ORIGIN,
                "origin list must not be empty",
            ));
        }
        let mut origins = Vec::new();
        for item in value.split(',') {
            let item = item.trim();
            if item.is_empty() {
                return Err(invalid(
                    TIMING_ALLOW_ORIGIN,
                    "origin list contains an empty member",
                ));
            }
            if item == "*" {
                return Err(invalid(
                    TIMING_ALLOW_ORIGIN,
                    "allow-all is spelled as a bare '*'",
                ));
            }
            let origin = parse_origin(item, TIMING_ALLOW_ORIGIN)?;
            if origins.contains(&origin) {
                return Err(BrowserPolicyError::Duplicate {
                    field: TIMING_ALLOW_ORIGIN,
                    value: origin,
                });
            }
            origins.push(origin);
        }
        Ok(Self::Origins(origins))
    }

    /// Returns the canonical field value.
    pub fn as_str(&self) -> String {
        match self {
            Self::Any => "*".to_string(),
            Self::Origins(origins) => origins.join(", "),
        }
    }

    /// Replaces upstream Timing-Allow-Origin and applies this policy.
    pub fn apply(&self, headers: &mut HeaderMap) {
        remove_header(headers, TIMING_ALLOW_ORIGIN);
        insert_header(headers, TIMING_ALLOW_ORIGIN, self.as_str().as_str());
    }
}
