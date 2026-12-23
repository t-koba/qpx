use super::*;

#[test]
fn raw_metric_gate_counts_direct_and_qualified_macros() {
    let count = raw_metric_macro_count(
        r#"
            fn emit() {
                counter!("a").increment(1);
                metrics::gauge!("b").set(1.0);
                ::metrics::histogram!("c").record(1.0);
            }
            "#,
    );
    assert_eq!(count, 3);
}

#[test]
fn raw_metric_gate_ignores_comments_and_other_macros() {
    let count = raw_metric_macro_count(
        r#"
            fn emit() {
                // counter!("commented");
                not_counter!("a");
            }
            "#,
    );
    assert_eq!(count, 0);
}

#[test]
fn metric_cardinality_policy_flags_forbidden_labels() {
    let path = Path::new("metrics.rs");
    // Keep this table independent of METRIC_CARDINALITY_FORBIDDEN_LABELS:
    // dropping a label from the policy must fail here instead of silently
    // shrinking the test with it.
    let forbidden = [
        "path",
        "full_path",
        "authority",
        "peer_ip",
        "user_id",
        "user",
        "grpc_service",
        "grpc_method",
        "connect_procedure",
        "header",
        "header_value",
    ];
    assert_eq!(METRIC_CARDINALITY_FORBIDDEN_LABELS, forbidden.as_slice());
    for label in forbidden {
        assert_eq!(
            metric_cardinality_policy_violations_for_file(
                path,
                &format!("match label {{ \"{label}\" => value }}"),
            ),
            [format!("metrics.rs uses forbidden metric label {label}")],
            "{label}"
        );
    }
    assert!(
        metric_cardinality_policy_violations_for_file(
            path,
            r#"
                match label {
                    "route" => allowed,
                    "listener" => a,
                    "protocol" => c,
                    "stage" => d,
                }
                "grpc_method" // documentation alone is ignored
                "#,
        )
        .is_empty()
    );
}
