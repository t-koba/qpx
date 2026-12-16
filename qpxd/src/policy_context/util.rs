use http::HeaderName;
use qpx_core::http_message::Headers;
use std::collections::HashMap;

pub(super) fn normalize_string_list(values: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for value in values {
        let value = value.trim();
        if !value.is_empty() && !out.iter().any(|existing| existing == value) {
            out.push(value.to_string());
        }
    }
    out
}

pub(super) fn selected_headers_map(
    headers: Option<&Headers>,
    selected: &[HeaderName],
) -> HashMap<String, Vec<String>> {
    let Some(headers) = headers else {
        return HashMap::new();
    };
    headers.selected_fields_for_serialization(selected)
}
