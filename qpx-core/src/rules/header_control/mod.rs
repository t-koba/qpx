use crate::config::HeaderControl;
use crate::http_message::{Headers, OrdinaryHeaderName};

use super::Result;

#[derive(Debug, Clone)]
struct CompiledRegexReplace {
    header: http::header::HeaderName,
    pattern: regex::Regex,
    replace: String,
}

/// Parsed and validated request/response header mutation plan.
#[derive(Debug, Clone)]
pub struct CompiledHeaderControl {
    request_set: Vec<(http::header::HeaderName, http::HeaderValue)>,
    request_add: Vec<(http::header::HeaderName, http::HeaderValue)>,
    request_remove: Vec<http::header::HeaderName>,
    request_regex_replace: Vec<CompiledRegexReplace>,
    response_set: Vec<(http::header::HeaderName, http::HeaderValue)>,
    response_add: Vec<(http::header::HeaderName, http::HeaderValue)>,
    response_remove: Vec<http::header::HeaderName>,
    response_regex_replace: Vec<CompiledRegexReplace>,
}

impl CompiledHeaderControl {
    /// Compiles raw config header mutations into typed header names and values.
    pub fn compile(raw: &HeaderControl) -> Result<Self> {
        Ok(Self {
            request_set: compile_header_set(&raw.request_set, "request_set")?,
            request_add: compile_header_set(&raw.request_add, "request_add")?,
            request_remove: compile_header_remove(&raw.request_remove, "request_remove")?,
            request_regex_replace: compile_regex_replace(
                &raw.request_regex_replace,
                "request_regex_replace",
            )?,
            response_set: compile_header_set(&raw.response_set, "response_set")?,
            response_add: compile_header_set(&raw.response_add, "response_add")?,
            response_remove: compile_header_remove(&raw.response_remove, "response_remove")?,
            response_regex_replace: compile_regex_replace(
                &raw.response_regex_replace,
                "response_regex_replace",
            )?,
        })
    }

    /// Returns a new header-control plan with `other` appended after `self`.
    pub fn merged(&self, other: &CompiledHeaderControl) -> Self {
        let mut merged = self.clone();
        merged.request_set.extend(other.request_set.iter().cloned());
        merged.request_add.extend(other.request_add.iter().cloned());
        merged
            .request_remove
            .extend(other.request_remove.iter().cloned());
        merged
            .request_regex_replace
            .extend(other.request_regex_replace.iter().cloned());
        merged
            .response_set
            .extend(other.response_set.iter().cloned());
        merged
            .response_add
            .extend(other.response_add.iter().cloned());
        merged
            .response_remove
            .extend(other.response_remove.iter().cloned());
        merged
            .response_regex_replace
            .extend(other.response_regex_replace.iter().cloned());
        merged
    }

    /// Applies request policy to owned headers without exposing stored values.
    ///
    /// Returns invalid regex replacement names in execution order, including
    /// repetitions. Literal Content-Length set/add values are preserved;
    /// framing validation remains the owner's job.
    pub fn apply_request_owned(&self, headers: &mut Headers) -> Vec<http::header::HeaderName> {
        apply_mutations(
            headers,
            &self.request_set,
            &self.request_add,
            &self.request_remove,
            &self.request_regex_replace,
        )
    }

    /// Applies response policy to owned headers, with the same diagnostics and
    /// literal-value semantics as [`Self::apply_request_owned`].
    pub fn apply_response_owned(&self, headers: &mut Headers) -> Vec<http::header::HeaderName> {
        apply_mutations(
            headers,
            &self.response_set,
            &self.response_add,
            &self.response_remove,
            &self.response_regex_replace,
        )
    }

    /// Number of response `set`/`add` entries, for capacity reservation only.
    pub fn response_reserve_hint(&self) -> usize {
        self.response_set
            .len()
            .saturating_add(self.response_add.len())
    }

    /// Reports whether this plan can modify response headers.
    pub fn has_response_mutations(&self) -> bool {
        !self.response_set.is_empty()
            || !self.response_add.is_empty()
            || !self.response_remove.is_empty()
            || !self.response_regex_replace.is_empty()
    }
}

fn apply_mutations(
    headers: &mut Headers,
    set: &[(http::header::HeaderName, http::HeaderValue)],
    add: &[(http::header::HeaderName, http::HeaderValue)],
    remove: &[http::header::HeaderName],
    regex_replace: &[CompiledRegexReplace],
) -> Vec<http::header::HeaderName> {
    headers.reserve(set.len().saturating_add(add.len()));
    for (name, value) in set {
        if let Ok(name) = OrdinaryHeaderName::try_from(name.clone()) {
            headers.insert(name, value.clone());
        } else {
            headers.set_content_length_value(value.clone());
        }
    }
    for (name, value) in add {
        if let Ok(name) = OrdinaryHeaderName::try_from(name.clone()) {
            headers.append(name, value.clone());
        } else {
            headers.append_content_length_value(value.clone());
        }
    }
    for name in remove {
        if let Ok(name) = OrdinaryHeaderName::try_from(name.clone()) {
            headers.remove(&name);
        } else {
            headers.remove_content_length();
        }
    }
    let mut invalid = Vec::new();
    for replace in regex_replace {
        if headers.replace_header_regex(&replace.header, &replace.pattern, &replace.replace) {
            invalid.push(replace.header.clone());
        }
    }
    invalid
}

fn compile_header_set(
    raw: &std::collections::HashMap<String, String>,
    context: &str,
) -> Result<Vec<(http::header::HeaderName, http::HeaderValue)>> {
    let mut entries: Vec<_> = raw.iter().collect();
    entries.sort_by_key(|(a, _)| *a);
    let mut out = Vec::with_capacity(raw.len());
    let mut seen: std::collections::HashMap<http::header::HeaderName, &str> =
        std::collections::HashMap::new();
    for (raw_name, value) in entries {
        let name = http::header::HeaderName::from_bytes(raw_name.as_bytes())
            .map_err(|_| anyhow::anyhow!("{context}: invalid header name: {raw_name}"))?;
        if let Some(&first) = seen.get(&name) {
            return Err(anyhow::anyhow!(
                "{context}: conflicting header-name aliases \"{first}\" and \"{raw_name}\""
            )
            .into());
        }
        seen.insert(name.clone(), raw_name.as_str());
        let value = http::HeaderValue::from_str(value.as_str())
            .map_err(|_| anyhow::anyhow!("{context}: invalid header value for {name}"))?;
        out.push((name, value));
    }
    Ok(out)
}

fn compile_header_remove(raw: &[String], context: &str) -> Result<Vec<http::header::HeaderName>> {
    let mut out = Vec::with_capacity(raw.len());
    for name in raw {
        let name = http::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| anyhow::anyhow!("{context}: invalid header name: {name}"))?;
        out.push(name);
    }
    Ok(out)
}

fn compile_regex_replace(
    raw: &[crate::config::RegexReplace],
    context: &str,
) -> Result<Vec<CompiledRegexReplace>> {
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let header = http::header::HeaderName::from_bytes(item.header.as_bytes())
            .map_err(|_| anyhow::anyhow!("{context}: invalid header name: {}", item.header))?;
        let pattern = regex::Regex::new(item.pattern.as_str())
            .map_err(|e| anyhow::anyhow!("{context}: invalid regex {}: {}", item.pattern, e))?;
        out.push(CompiledRegexReplace {
            header,
            pattern,
            replace: item.replace.clone(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
