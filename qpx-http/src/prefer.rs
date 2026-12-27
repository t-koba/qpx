//! RFC 7240 Prefer and Preference-Applied field codec.

use http::HeaderValue;
use qpx_core::http_token::is_http_token;
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
/// One parsed RFC 7240 preference.
pub struct Preference {
    /// Lowercased preference token.
    pub token: String,
    /// Optional preference value.
    pub value: Option<String>,
    /// Lowercased preference parameters; valueless parameters map to `None`.
    pub parameters: BTreeMap<String, Option<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
/// Reasons `Prefer` field parsing fails.
pub enum PreferError {
    #[error("Prefer field contains invalid bytes")]
    /// Field value is not ASCII.
    InvalidBytes,
    #[error("Prefer field contains a malformed preference")]
    /// Field contains a malformed or empty preference, a non-token name, or a
    /// duplicate parameter.
    InvalidPreference,
}

/// Parses a `Prefer` field into preferences, keeping the first instance of a
/// duplicate token while still validating later ones.
///
/// Rejects non-ASCII input, malformed pairs, empty preferences, non-token
/// names and duplicate parameters.
pub fn parse_prefer(value: &HeaderValue) -> Result<Vec<Preference>, PreferError> {
    let source = value.to_str().map_err(|_| PreferError::InvalidBytes)?;
    let mut preferences = Vec::new();
    let mut seen = BTreeMap::new();
    for member in
        crate::parameter::split_quoted(source, ',').ok_or(PreferError::InvalidPreference)?
    {
        let components =
            crate::parameter::split_quoted(member, ';').ok_or(PreferError::InvalidPreference)?;
        let first = components
            .first()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .ok_or(PreferError::InvalidPreference)?;
        let (token, value) = parse_pair(first)?;
        let token = token.to_ascii_lowercase();
        let mut parameters = BTreeMap::new();
        for component in components.iter().skip(1) {
            let (name, value) = parse_pair(component.trim())?;
            let name = name.to_ascii_lowercase();
            if parameters.insert(name, value).is_some() {
                return Err(PreferError::InvalidPreference);
            }
        }
        if seen.insert(token.clone(), ()).is_some() {
            // RFC 7240 §2: consider the first instance and ignore later ones.
            continue;
        }
        preferences.push(Preference {
            token,
            value,
            parameters,
        });
    }
    if preferences.is_empty() {
        return Err(PreferError::InvalidPreference);
    }
    Ok(preferences)
}

fn parse_pair(value: &str) -> Result<(&str, Option<String>), PreferError> {
    let (name, value) = match value.split_once('=') {
        Some((name, value)) => (
            name.trim(),
            Some(
                crate::parameter::decode_value(value.trim())
                    .ok_or(PreferError::InvalidPreference)?,
            ),
        ),
        None => (value.trim(), None),
    };
    if !is_http_token(name) {
        return Err(PreferError::InvalidPreference);
    }
    Ok((name, value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wait_and_return_preferences() {
        let parsed = parse_prefer(&HeaderValue::from_static(
            "respond-async, wait=10; handling=strict, return=representation",
        ))
        .unwrap();
        assert_eq!(parsed[0].token, "respond-async");
        assert_eq!(parsed[1].value.as_deref(), Some("10"));
        assert_eq!(parsed[1].parameters["handling"].as_deref(), Some("strict"));
    }

    #[test]
    fn duplicate_preference_still_validates_all_parameters() {
        assert!(parse_prefer(&HeaderValue::from_static("wait=1, WAIT=2; =oops")).is_err());
    }

    #[test]
    fn duplicate_preferences_keep_first() {
        let parsed = parse_prefer(&HeaderValue::from_static("wait=1, WAIT=2, respond-async"))
            .expect("duplicate preference should be ignored");
        let members: Vec<_> = parsed
            .iter()
            .map(|preference| (preference.token.as_str(), preference.value.as_deref()))
            .collect();
        assert_eq!(members, [("wait", Some("1")), ("respond-async", None)]);
    }
}
