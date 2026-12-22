use super::*;

/// A typed list of client hint field names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHints {
    names: Vec<HeaderName>,
    serialized: String,
}

impl ClientHints {
    /// Parses an RFC 8942 comma-separated field-name list. An explicitly
    /// empty value is a valid empty list (e.g. it clears persisted
    /// Accept-CH hints); it is distinct from an omitted field.
    pub fn parse(value: &str, field: &'static str) -> Result<Self> {
        if value.trim().is_empty() {
            return Ok(Self {
                names: Vec::new(),
                serialized: String::new(),
            });
        }
        let mut names = Vec::new();
        let mut seen = BTreeSet::new();
        for raw in value.split(',') {
            let raw = raw.trim();
            if raw.is_empty() {
                return Err(invalid(field, "empty field name"));
            }
            let name = HeaderName::from_bytes(raw.as_bytes())
                .map_err(|_| invalid(field, "value is not an HTTP field name"))?;
            let key = name.as_str().to_ascii_lowercase();
            if !seen.insert(key) {
                return Err(BrowserPolicyError::Duplicate {
                    field,
                    value: raw.to_string(),
                });
            }
            names.push(name);
        }
        let serialized = names
            .iter()
            .map(|name| name.as_str().to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(", ");
        Ok(Self { names, serialized })
    }

    /// Returns the parsed field names.
    pub fn names(&self) -> &[HeaderName] {
        &self.names
    }

    /// Returns the canonical field value.
    pub fn as_str(&self) -> &str {
        &self.serialized
    }

    pub(super) fn contains(&self, name: &HeaderName) -> bool {
        self.names.iter().any(|candidate| candidate == name)
    }
}

/// A typed `Accept-CH` policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptClientHints(pub(super) ClientHints);

impl AcceptClientHints {
    /// Parses RFC 8942 `Accept-CH`.
    pub fn parse(value: &str) -> Result<Self> {
        Ok(Self(ClientHints::parse(value, ACCEPT_CH)?))
    }

    /// Returns requested client hint field names.
    pub fn names(&self) -> &[HeaderName] {
        self.0.names()
    }

    /// Returns the canonical field value.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Replaces upstream Accept-CH and applies this policy.
    pub fn apply(&self, headers: &mut HeaderMap) {
        remove_header(headers, ACCEPT_CH);
        insert_header(headers, ACCEPT_CH, self.as_str());
    }
}

/// A typed `Critical-CH` policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriticalClientHints(ClientHints);

impl CriticalClientHints {
    /// Parses RFC 8942 `Critical-CH`.
    pub fn parse(value: &str) -> Result<Self> {
        Ok(Self(ClientHints::parse(value, CRITICAL_CH)?))
    }

    /// Returns critical client hint field names.
    pub fn names(&self) -> &[HeaderName] {
        self.0.names()
    }

    /// Returns the canonical field value.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Replaces upstream Critical-CH and applies this policy.
    pub fn apply(&self, headers: &mut HeaderMap) {
        remove_header(headers, CRITICAL_CH);
        insert_header(headers, CRITICAL_CH, self.as_str());
    }
}
