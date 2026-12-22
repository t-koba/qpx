use super::*;

#[test]
fn expands_query_value_with_percent_encoded_space() {
    let template = UriTemplate::parse("/items{?q}").expect("template");
    let expanded = template
        .expand(|_| Some("a b".to_string()))
        .expect("expand");
    assert_eq!(expanded, "/items?q=a%20b");
}

#[test]
fn reserved_expansions_encode_multibyte_chars_between_percent_triplets() {
    let expanded = UriTemplate::parse("{+value}")
        .expect("template")
        .expand(|_| Some("café%20x%zz".to_string()))
        .expect("expand");
    assert_eq!(expanded, "caf%C3%A9%20x%25zz");
}

#[test]
fn reserved_expansions_preserve_valid_percent_triplets() {
    let values = |name: &str| match name {
        "value" => Some("hello%20world".to_string()),
        "bare" => Some("50%off".to_string()),
        "malformed" => Some("bad%zz".to_string()),
        _ => None,
    };

    let reserved = UriTemplate::parse("{+value}{+bare}{+malformed}")
        .expect("template")
        .expand(values)
        .expect("expand");
    assert_eq!(reserved, "hello%20world50%25offbad%25zz");

    let fragment = UriTemplate::parse("{#value}")
        .expect("template")
        .expand(values)
        .expect("expand");
    assert_eq!(fragment, "#hello%20world");

    let simple = UriTemplate::parse("{value}")
        .expect("template")
        .expand(values)
        .expect("expand");
    assert_eq!(simple, "hello%2520world");
}

#[test]
fn expands_path_and_query_operators() {
    let template =
        UriTemplate::parse("/masque{/target_host,target_port}{?target_host,target_port}")
            .expect("template");
    let expanded = template
        .expand(|name| match name {
            "target_host" => Some("2001:db8::42".to_string()),
            "target_port" => Some("8443".to_string()),
            _ => None,
        })
        .expect("expand");
    assert_eq!(
        expanded,
        "/masque/2001%3Adb8%3A%3A42/8443?target_host=2001%3Adb8%3A%3A42&target_port=8443"
    );
}

#[test]
fn matches_recoverable_and_prefixed_variables() {
    let template =
        UriTemplate::parse("/udp/{target_host}/{target_host:3}/{target_port}").expect("template");
    let matched = template
        .match_scalars("/udp/example.com/exa/443")
        .expect("match");
    assert_eq!(
        matched.get("target_host").map(String::as_str),
        Some("example.com")
    );
    assert_eq!(matched.get("target_port").map(String::as_str), Some("443"));
}

#[test]
fn rejects_prefix_mismatch() {
    let template =
        UriTemplate::parse("/udp/{target_host}/{target_host:3}/{target_port}").expect("template");
    assert!(template.match_scalars("/udp/example.com/foo/443").is_err());
}

#[test]
fn expands_rfc6570_composite_examples() {
    let template = UriTemplate::parse("{/list*}{?keys*}{;empty}").expect("template");
    let expanded = template
        .expand_values(|name| match name {
            "list" => Some(UriTemplateValue::List(vec![
                "red".to_string(),
                "green".to_string(),
                "blue".to_string(),
            ])),
            "keys" => Some(UriTemplateValue::Assoc(vec![
                ("semi".to_string(), Some(";".to_string())),
                ("dot".to_string(), Some(".".to_string())),
                ("comma".to_string(), Some(",".to_string())),
            ])),
            "empty" => Some(UriTemplateValue::Scalar(String::new())),
            _ => None,
        })
        .expect("expand");
    assert_eq!(expanded, "/red/green/blue?semi=%3B&dot=.&comma=%2C;empty");
}

#[test]
fn expands_non_exploded_assoc_and_undefined_values() {
    let template = UriTemplate::parse("{?keys,count,undef}").expect("template");
    let expanded = template
        .expand_values(|name| match name {
            "keys" => Some(UriTemplateValue::Assoc(vec![
                ("semi".to_string(), Some(";".to_string())),
                ("dot".to_string(), Some(".".to_string())),
                ("skip".to_string(), None),
            ])),
            "count" => Some(UriTemplateValue::List(vec![
                "one".to_string(),
                "two".to_string(),
                "three".to_string(),
            ])),
            "undef" => None,
            _ => None,
        })
        .expect("expand");
    assert_eq!(expanded, "?keys=semi,%3B,dot,.&count=one,two,three");
}

#[test]
fn reverse_match_recovers_empty_path_parameter() {
    let template = UriTemplate::parse("/items{;tag}").expect("template");
    let matched = template.match_scalars("/items;tag").expect("match");
    assert_eq!(matched.get("tag").map(String::as_str), Some(""));
}

#[test]
fn reverse_match_rejects_unseparated_path_parameter_value() {
    let template = UriTemplate::parse("/items{;tag}").expect("template");
    assert!(template.match_scalars("/items;tagfoo").is_err());
}
