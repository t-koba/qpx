use super::*;

#[test]
fn ready_fd_decimal_is_allowlisted() {
    let allowlisted = parse_allowlist(Some(OsStr::new("7")), None, None, None);
    assert_eq!(allowlisted, HashSet::from([7]));
}

#[test]
fn malformed_sources_contribute_nothing() {
    let allowlisted = parse_allowlist(
        Some(OsStr::new("not-a-fd")),
        Some(OsStr::new("{oops")),
        Some(OsStr::new("[]")),
        Some(OsStr::new(r#"{"forward_edges": "nope"}"#)),
    );
    assert!(allowlisted.is_empty());
}

#[test]
fn broker_and_binding_manifests_contribute_fds() {
    let brokers =
        r#"{"forward": [{"name": "a", "fd": 11}], "reverse_edges": [{"name": "b", "fd": 12}]}"#;
    let tcp = r#"{"forward_edges": [{"name": "f", "listen": "127.0.0.1:1", "fds": [13, 14]}], "reverse_edge": [], "metrics": {"listen": "127.0.0.1:2", "fd": 15}}"#;
    let udp = r#"{"forward_edges": [{"name": "u", "listen": "127.0.0.1:3", "fd": 16}], "reverse_edge": [{"name": "v", "listen": "127.0.0.1:4", "fd": 17}]}"#;
    let allowlisted = parse_allowlist(
        None,
        Some(OsStr::new(brokers)),
        Some(OsStr::new(tcp)),
        Some(OsStr::new(udp)),
    );
    assert_eq!(allowlisted, HashSet::from([11, 12, 13, 14, 15, 16, 17]));
}

#[test]
fn tcp_acme_single_is_allowlisted_when_present() {
    let tcp = r#"{"forward_edges": [], "reverse_edge": [], "acme_http01": {"listen": "127.0.0.1:5", "fd": 21}}"#;
    let allowlisted = parse_allowlist(None, None, Some(OsStr::new(tcp)), None);
    assert_eq!(allowlisted, HashSet::from([21]));
}

#[test]
fn os_string_ready_value_is_allowlisted() {
    let ready = OsString::from("9");
    let allowlisted = parse_allowlist(Some(&ready), None, None, None);
    assert_eq!(allowlisted, HashSet::from([9]));
}

#[test]
fn udp_session_handoff_file_contributes_session_fds() {
    let contents = r#"{"transparent": [{"name": "t", "listen": "127.0.0.1:1", "sessions": [{"fd": 31}, {"fd": 32}]}], "reverse_passthrough": [{"name": "r", "listen": "127.0.0.1:2", "sessions": [{"fd": 33}]}]}"#;
    assert_eq!(
        parse_udp_session_handoff_fds(contents),
        HashSet::from([31, 32, 33])
    );
}

#[test]
fn udp_session_handoff_malformed_contributes_nothing() {
    assert!(parse_udp_session_handoff_fds("{oops").is_empty());
    assert!(parse_udp_session_handoff_fds("[]").is_empty());
    assert!(parse_udp_session_handoff_fds("{}").is_empty());
}
