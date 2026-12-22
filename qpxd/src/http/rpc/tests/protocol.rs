use super::*;

#[test]
fn grpc_path_extracts_service_and_method() {
    assert_eq!(
        extract_service_and_method("/demo.Echo/Say"),
        Some(("demo.Echo", "Say"))
    );
    assert!(extract_service_and_method("/invalid").is_none());
}

#[test]
fn rpc_status_labels_are_normalized_to_fixed_sets() {
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", http::HeaderValue::from_static("9999"));
    assert_eq!(
        extract_grpc_status_and_message(&HeaderMap::new(), Some(&trailers)).0,
        Some("invalid".to_string())
    );
    trailers.insert("grpc-status", http::HeaderValue::from_static("16"));
    assert_eq!(
        extract_grpc_status_and_message(&HeaderMap::new(), Some(&trailers)).0,
        Some("16".to_string())
    );

    let body = Bytes::from_static(br#"{"code":"attacker-controlled","message":"x"}"#);
    assert_eq!(
        extract_connect_status_and_message(Some(&body)).0,
        Some("invalid".to_string())
    );
    let body = Bytes::from_static(br#"{"code":"deadline_exceeded","message":"x"}"#);
    assert_eq!(
        extract_connect_status_and_message(Some(&body)).0,
        Some("deadline_exceeded".to_string())
    );
}

#[test]
fn rpc_protocol_from_content_type_matches_ordered_prefixes() {
    use super::super::protocol::rpc_protocol_from_content_type;
    assert_eq!(
        rpc_protocol_from_content_type("application/grpc-web"),
        Some("grpc_web")
    );
    assert_eq!(
        rpc_protocol_from_content_type("application/grpc-web-text"),
        Some("grpc_web")
    );
    assert_eq!(
        rpc_protocol_from_content_type("application/grpc-web+proto"),
        Some("grpc_web")
    );
    assert_eq!(
        rpc_protocol_from_content_type("application/grpc"),
        Some("grpc")
    );
    assert_eq!(
        rpc_protocol_from_content_type("application/grpc+proto"),
        Some("grpc")
    );
    assert_eq!(
        rpc_protocol_from_content_type("application/connect+json"),
        Some("connect")
    );
    assert_eq!(
        rpc_protocol_from_content_type("application/connect+proto"),
        Some("connect")
    );
}

#[test]
fn rpc_protocol_from_content_type_rejects_unknown_inputs_without_normalizing() {
    use super::super::protocol::rpc_protocol_from_content_type;
    assert_eq!(rpc_protocol_from_content_type("application/json"), None);
    assert_eq!(rpc_protocol_from_content_type(""), None);
    assert_eq!(rpc_protocol_from_content_type("grpc"), None);
    assert_eq!(rpc_protocol_from_content_type("grpc_web"), None);
    assert_eq!(rpc_protocol_from_content_type("connect"), None);
    // No trimming or case folding: inputs are already lowercased upstream.
    assert_eq!(rpc_protocol_from_content_type(" application/grpc"), None);
    assert_eq!(rpc_protocol_from_content_type("Application/grpc"), None);
    assert_eq!(rpc_protocol_from_content_type("APPLICATION/GRPC-WEB"), None);
}

#[test]
fn rpc_protocol_from_content_type_requires_media_type_boundary() {
    use super::super::protocol::rpc_protocol_from_content_type;

    // The base media type and a `+codec` suffix are the only valid shapes.
    assert_eq!(
        rpc_protocol_from_content_type("application/grpc"),
        Some("grpc")
    );
    assert_eq!(
        rpc_protocol_from_content_type("application/grpc+proto"),
        Some("grpc")
    );
    assert_eq!(
        rpc_protocol_from_content_type("application/grpc-web"),
        Some("grpc_web")
    );
    assert_eq!(
        rpc_protocol_from_content_type("application/grpc-web+proto"),
        Some("grpc_web")
    );
    assert_eq!(
        rpc_protocol_from_content_type("application/grpc-web-text"),
        Some("grpc_web")
    );
    assert_eq!(
        rpc_protocol_from_content_type("application/grpc-web-text+proto"),
        Some("grpc_web")
    );

    assert_eq!(
        rpc_protocol_from_content_type("application/grpc-example"),
        None
    );
    assert_eq!(
        rpc_protocol_from_content_type("application/grpc-web-example"),
        None
    );
    assert_eq!(
        rpc_protocol_from_content_type("application/grpc-web-textual"),
        None
    );
    assert_eq!(rpc_protocol_from_content_type("application/grpc+"), None);
    assert_eq!(
        rpc_protocol_from_content_type("application/grpc+proto,json"),
        None
    );
}
