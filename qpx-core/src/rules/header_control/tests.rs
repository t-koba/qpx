use super::*;
use crate::config::RegexReplace;
use std::collections::HashMap;

fn name(value: &str) -> OrdinaryHeaderName {
    value.try_into().unwrap()
}

fn empty_control() -> HeaderControl {
    HeaderControl {
        request_set: HashMap::new(),
        request_add: HashMap::new(),
        request_remove: Vec::new(),
        request_regex_replace: Vec::new(),
        response_set: HashMap::new(),
        response_add: HashMap::new(),
        response_remove: Vec::new(),
        response_regex_replace: Vec::new(),
    }
}

fn compile(control: &HeaderControl) -> CompiledHeaderControl {
    CompiledHeaderControl::compile(control).expect("compile header control")
}

fn response_control(
    set: Vec<(&str, &str)>,
    add: Vec<(&str, &str)>,
    remove: Vec<&str>,
    regex: Vec<(&str, &str, &str)>,
) -> CompiledHeaderControl {
    let mut raw = empty_control();
    for (name, value) in set {
        raw.response_set.insert(name.to_string(), value.to_string());
    }
    for (name, value) in add {
        raw.response_add.insert(name.to_string(), value.to_string());
    }
    raw.response_remove = remove.into_iter().map(str::to_string).collect();
    raw.response_regex_replace = regex
        .into_iter()
        .map(|(header, pattern, replace)| RegexReplace {
            header: header.to_string(),
            pattern: pattern.to_string(),
            replace: replace.to_string(),
        })
        .collect();
    compile(&raw)
}

fn request_control(
    set: Vec<(&str, &str)>,
    regex: Vec<(&str, &str, &str)>,
) -> CompiledHeaderControl {
    let mut raw = empty_control();
    for (name, value) in set {
        raw.request_set.insert(name.to_string(), value.to_string());
    }
    raw.request_regex_replace = regex
        .into_iter()
        .map(|(header, pattern, replace)| RegexReplace {
            header: header.to_string(),
            pattern: pattern.to_string(),
            replace: replace.to_string(),
        })
        .collect();
    compile(&raw)
}

#[test]
fn regex_without_match_collapses_duplicates() {
    let control = response_control(vec![], vec![], vec![], vec![("x-dup", "zzz", "yyy")]);
    let mut headers = Headers::new();
    headers.append(name("x-dup"), http::HeaderValue::from_static("a"));
    headers.append(name("x-dup"), http::HeaderValue::from_static("a"));
    assert_eq!(headers.get_all(&name("x-dup")).count(), 2);
    let invalid = control.apply_response_owned(&mut headers);
    assert!(invalid.is_empty());
    let values: Vec<_> = headers.get_all(&name("x-dup")).collect();
    assert_eq!(values.len(), 1);
    assert_eq!(values[0], "a");
}

#[test]
fn invalid_first_value_text_skips_silently() {
    let control = response_control(vec![], vec![], vec![], vec![("x-opaque", "a", "b")]);
    let mut headers = Headers::new();
    let opaque = http::HeaderValue::from_bytes(b"\xff").expect("opaque value");
    headers.append(name("x-opaque"), opaque.clone());
    headers.append(name("x-opaque"), http::HeaderValue::from_static("valid"));
    let invalid = control.apply_response_owned(&mut headers);
    assert!(invalid.is_empty());
    let values: Vec<_> = headers.get_all(&name("x-opaque")).collect();
    assert_eq!(values.len(), 2);
    assert_eq!(values[0], &opaque);
    assert_eq!(values[1], "valid");
}

#[test]
fn invalid_generated_value_leaves_header_and_continues() {
    let control = response_control(
        vec![],
        vec![],
        vec![],
        vec![("x-bad", "ok", "bad\nvalue"), ("x-good", "ok", "fine")],
    );
    let mut headers = Headers::new();
    headers.insert(name("x-bad"), http::HeaderValue::from_static("ok"));
    headers.insert(name("x-good"), http::HeaderValue::from_static("ok"));
    let invalid = control.apply_response_owned(&mut headers);
    assert_eq!(invalid, vec!["x-bad"]);
    assert_eq!(headers.get(&name("x-bad")).unwrap(), "ok");
    assert_eq!(headers.get(&name("x-good")).unwrap(), "fine");
}

#[test]
fn repeated_failures_preserve_order_and_repetition() {
    let control = response_control(
        vec![],
        vec![],
        vec![],
        vec![
            ("x-first", "ok", "bad\none"),
            ("x-second", "ok", "bad\ntwo"),
            ("x-first", "ok", "bad\nthree"),
        ],
    );
    let mut headers = Headers::new();
    headers.insert(name("x-first"), http::HeaderValue::from_static("ok"));
    headers.insert(name("x-second"), http::HeaderValue::from_static("ok"));
    let invalid = control.apply_response_owned(&mut headers);
    assert_eq!(invalid.len(), 3);
    assert_eq!(invalid[0], "x-first");
    assert_eq!(invalid[1], "x-second");
    assert_eq!(invalid[2], "x-first");
    assert_eq!(headers.get(&name("x-first")).unwrap(), "ok");
    assert_eq!(headers.get(&name("x-second")).unwrap(), "ok");
}

#[test]
fn later_replacements_see_earlier_results() {
    let control = response_control(
        vec![],
        vec![],
        vec![],
        vec![("x-chain", "foo", "bar"), ("x-chain", "bar", "baz")],
    );
    let mut headers = Headers::new();
    headers.insert(name("x-chain"), http::HeaderValue::from_static("foo"));
    let invalid = control.apply_response_owned(&mut headers);
    assert!(invalid.is_empty());
    assert_eq!(headers.get(&name("x-chain")).unwrap(), "baz");
}

#[test]
fn replacement_expands_captures_for_all_matches() {
    let control = response_control(
        vec![],
        vec![],
        vec![],
        vec![("x-expand", "(mid)", "prefix-$1-suffix")],
    );
    let mut headers = Headers::new();
    headers.insert(name("x-expand"), http::HeaderValue::from_static("mid mid"));
    let invalid = control.apply_response_owned(&mut headers);
    assert!(invalid.is_empty());
    assert_eq!(
        headers.get(&name("x-expand")).unwrap(),
        "prefix-mid-suffix prefix-mid-suffix"
    );
}

#[test]
fn mutation_stages_run_set_add_remove_then_regex() {
    let control = response_control(
        vec![("x-stage", "set"), ("x-remove", "set")],
        vec![("x-stage", "add"), ("x-remove", "add")],
        vec!["x-remove"],
        vec![
            ("x-stage", "set", "regex"),
            ("x-remove", ".*", "reappeared"),
        ],
    );
    let mut headers = Headers::new();
    let invalid = control.apply_response_owned(&mut headers);
    assert!(invalid.is_empty());
    let stage_values: Vec<_> = headers.get_all(&name("x-stage")).collect();
    assert_eq!(stage_values.len(), 1);
    assert_eq!(stage_values[0], "regex");
    assert!(!headers.contains_key(&name("x-remove")));
}

#[test]
fn merged_conflict_prefers_later_set() {
    let base = response_control(vec![("x-merge", "base")], vec![], vec![], vec![]);
    let extra = response_control(vec![("x-merge", "extra")], vec![], vec![], vec![]);
    let merged = base.merged(&extra);
    let mut headers = Headers::new();
    let invalid = merged.apply_response_owned(&mut headers);
    assert!(invalid.is_empty());
    assert_eq!(headers.get(&name("x-merge")).unwrap(), "extra");
}

#[test]
fn merged_keeps_set_before_add_across_plans() {
    let mut base_raw = empty_control();
    base_raw
        .response_add
        .insert("x-cross".to_string(), "base-add".to_string());
    let base = compile(&base_raw);
    let mut extra_raw = empty_control();
    extra_raw
        .response_set
        .insert("x-cross".to_string(), "extra-set".to_string());
    let extra = compile(&extra_raw);
    let merged = base.merged(&extra);
    let mut headers = Headers::new();
    let invalid = merged.apply_response_owned(&mut headers);
    assert!(invalid.is_empty());
    let values: Vec<_> = headers
        .get_all(&name("x-cross"))
        .map(|v| v.to_str().expect("text").to_string())
        .collect();
    assert_eq!(
        values,
        vec!["extra-set".to_string(), "base-add".to_string()]
    );
}

#[test]
fn request_and_response_plans_are_isolated() {
    let mut raw = empty_control();
    raw.request_set
        .insert("x-req".to_string(), "req".to_string());
    raw.response_set
        .insert("x-resp".to_string(), "resp".to_string());
    let control = compile(&raw);
    let mut request_headers = Headers::new();
    let mut response_headers = Headers::new();
    assert!(control.apply_request_owned(&mut request_headers).is_empty());
    assert!(
        control
            .apply_response_owned(&mut response_headers)
            .is_empty()
    );
    assert_eq!(request_headers.get(&name("x-req")).unwrap(), "req");
    assert!(request_headers.get(&name("x-resp")).is_none());
    assert_eq!(response_headers.get(&name("x-resp")).unwrap(), "resp");
    assert!(response_headers.get(&name("x-req")).is_none());
}

#[test]
fn configured_content_length_mutation_applies() {
    let request = request_control(vec![("content-length", "5")], vec![]);
    let mut headers = Headers::new();
    headers.set_content_length(99);
    assert!(request.apply_request_owned(&mut headers).is_empty());
    assert_eq!(headers.declared_content_length(), Ok(Some(5)));

    let response = response_control(vec![("content-length", "7")], vec![], vec![], vec![]);
    let mut response_headers = Headers::new();
    assert!(
        response
            .apply_response_owned(&mut response_headers)
            .is_empty()
    );
    assert_eq!(response_headers.declared_content_length(), Ok(Some(7)));
}

fn assert_case_alias_collision_rejected(insert: fn(&mut HeaderControl, &str, &str)) {
    let mut raw = empty_control();
    insert(&mut raw, "X-Mode", "first");
    insert(&mut raw, "x-mode", "second");
    assert!(CompiledHeaderControl::compile(&raw).is_err());
}

#[test]
fn compile_rejects_case_aliases_in_request_set() {
    assert_case_alias_collision_rejected(|raw, name, value| {
        raw.request_set.insert(name.to_string(), value.to_string());
    });
}

#[test]
fn compile_rejects_case_aliases_in_request_add() {
    assert_case_alias_collision_rejected(|raw, name, value| {
        raw.request_add.insert(name.to_string(), value.to_string());
    });
}

#[test]
fn compile_rejects_case_aliases_in_response_set() {
    assert_case_alias_collision_rejected(|raw, name, value| {
        raw.response_set.insert(name.to_string(), value.to_string());
    });
}

#[test]
fn compile_rejects_case_aliases_in_response_add() {
    assert_case_alias_collision_rejected(|raw, name, value| {
        raw.response_add.insert(name.to_string(), value.to_string());
    });
}
