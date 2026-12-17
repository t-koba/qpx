pub(super) use qpx_core::text_pattern::{
    extract_case_insensitive_regex_pattern as extract_regex_pattern, host_matches_suffix,
    is_exact_pattern,
};

pub(super) fn normalize_regex_pattern(value: &str) -> &str {
    extract_regex_pattern(value).unwrap_or(value)
}
