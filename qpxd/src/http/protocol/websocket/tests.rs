use super::{
    is_websocket_upgrade, spawn_upgrade_tunnel, validate_extended_connect_websocket_request,
    validate_extended_connect_websocket_response, websocket_response_expectation,
};
use qpx_core::http_message::{Headers, OrdinaryHeaderName};

fn valid_h1_websocket_headers() -> Headers {
    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from(http::header::UPGRADE.clone()).expect("ordinary field"),
        "websocket".parse().unwrap(),
    );
    headers.insert(
        OrdinaryHeaderName::try_from(http::header::CONNECTION.clone()).expect("ordinary field"),
        "upgrade".parse().unwrap(),
    );
    headers.insert(
        OrdinaryHeaderName::try_from("sec-websocket-version").expect("ordinary field"),
        "13".parse().unwrap(),
    );
    headers.insert(
        OrdinaryHeaderName::try_from("sec-websocket-key").expect("ordinary field"),
        "dGhlIHNhbXBsZSBub25jZQ==".parse().unwrap(),
    );
    headers
}

#[test]
fn websocket_upgrade_accepts_list_and_repeated_connection_fields() {
    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from(http::header::UPGRADE.clone()).expect("ordinary field"),
        "h2c, websocket".parse().unwrap(),
    );
    headers.append(
        OrdinaryHeaderName::try_from(http::header::CONNECTION.clone()).expect("ordinary field"),
        "keep-alive".parse().unwrap(),
    );
    headers.append(
        OrdinaryHeaderName::try_from(http::header::CONNECTION.clone()).expect("ordinary field"),
        "Upgrade".parse().unwrap(),
    );

    headers.insert(
        OrdinaryHeaderName::try_from("sec-websocket-version").expect("ordinary field"),
        "13".parse().unwrap(),
    );
    headers.insert(
        OrdinaryHeaderName::try_from("sec-websocket-key").expect("ordinary field"),
        "dGhlIHNhbXBsZSBub25jZQ==".parse().unwrap(),
    );
    assert!(is_websocket_upgrade(&http::Method::GET, &headers).unwrap());
}

#[test]
fn websocket_upgrade_ignores_empty_subprotocol_list_members() {
    let mut headers = valid_h1_websocket_headers();
    headers.insert(
        OrdinaryHeaderName::try_from("sec-websocket-protocol").unwrap(),
        "chat,, superchat".parse().unwrap(),
    );
    assert!(is_websocket_upgrade(&http::Method::GET, &headers).unwrap());
}

#[test]
fn websocket_upgrade_rejects_empty_subprotocol_list() {
    let mut headers = valid_h1_websocket_headers();
    headers.insert(
        OrdinaryHeaderName::try_from("sec-websocket-protocol").unwrap(),
        " , ".parse().unwrap(),
    );
    assert!(is_websocket_upgrade(&http::Method::GET, &headers).is_err());
}

#[test]
fn websocket_response_expectation_preserves_readable_members_and_omits_empty_values() {
    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from("sec-websocket-key").expect("ordinary field"),
        "key".parse().unwrap(),
    );
    headers.append(
        OrdinaryHeaderName::try_from("sec-websocket-protocol").expect("ordinary field"),
        " chat, superchat ".parse().unwrap(),
    );
    headers.append(
        OrdinaryHeaderName::try_from("sec-websocket-protocol").expect("ordinary field"),
        ", ,".parse().unwrap(),
    );
    headers.append(
        OrdinaryHeaderName::try_from("sec-websocket-protocol").expect("ordinary field"),
        "Chat".parse().unwrap(),
    );
    headers.append(
        OrdinaryHeaderName::try_from("sec-websocket-protocol").expect("ordinary field"),
        http::HeaderValue::from_bytes(b"\xff").unwrap(),
    );

    let (_, protocols) = websocket_response_expectation(&headers).unwrap();
    assert_eq!(protocols, ["chat", "superchat", "Chat"]);
}

#[test]
fn websocket_upgrade_rejects_invalid_key_and_version() {
    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from(http::header::UPGRADE.clone()).expect("ordinary field"),
        "websocket".parse().unwrap(),
    );
    headers.insert(
        OrdinaryHeaderName::try_from(http::header::CONNECTION.clone()).expect("ordinary field"),
        "upgrade".parse().unwrap(),
    );
    headers.insert(
        OrdinaryHeaderName::try_from("sec-websocket-version").expect("ordinary field"),
        "12".parse().unwrap(),
    );
    headers.insert(
        OrdinaryHeaderName::try_from("sec-websocket-key").expect("ordinary field"),
        "invalid".parse().unwrap(),
    );
    assert!(is_websocket_upgrade(&http::Method::GET, &headers).is_err());
}

#[test]
fn extended_connect_websocket_uses_rfc8441_fields() {
    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from("sec-websocket-version").expect("ordinary field"),
        "13".parse().unwrap(),
    );
    headers.insert(
        OrdinaryHeaderName::try_from("sec-websocket-protocol").expect("ordinary field"),
        "chat, superchat".parse().unwrap(),
    );
    let offered = validate_extended_connect_websocket_request("websocket", &headers)
        .unwrap()
        .unwrap();
    let response = http::Response::builder()
        .status(200)
        .header("sec-websocket-protocol", "chat")
        .body(())
        .unwrap();
    validate_extended_connect_websocket_response(response.status(), response.headers(), &offered)
        .unwrap();
}

#[test]
fn extended_connect_websocket_rejects_h1_fields_and_unoffered_protocol() {
    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from("sec-websocket-version").expect("ordinary field"),
        "13".parse().unwrap(),
    );
    headers.insert(
        OrdinaryHeaderName::try_from("sec-websocket-key").expect("ordinary field"),
        "key".parse().unwrap(),
    );
    assert!(validate_extended_connect_websocket_request("websocket", &headers).is_err());

    let response = http::Response::builder()
        .status(200)
        .header("sec-websocket-protocol", "other")
        .body(())
        .unwrap();
    assert!(
        validate_extended_connect_websocket_response(
            response.status(),
            response.headers(),
            &["chat".to_owned()],
        )
        .is_err()
    );
}
#[test]
fn h1_websocket_requires_one_version_field_containing_13() {
    let invalid_versions: Vec<Vec<&str>> = vec![
        vec![],
        vec!["12"],
        vec!["13", "12"],
        vec!["12", "13"],
        vec!["13", "13"],
        vec!["13, 12"],
        vec!["13", ""],
    ];
    for values in &invalid_versions {
        let mut headers = valid_h1_websocket_headers();
        headers.remove(
            &OrdinaryHeaderName::try_from("sec-websocket-version").expect("ordinary field"),
        );
        for value in values {
            headers.append(
                OrdinaryHeaderName::try_from("sec-websocket-version").expect("ordinary field"),
                value.parse().unwrap(),
            );
        }
        assert!(
            is_websocket_upgrade(&http::Method::GET, &headers).is_err(),
            "accepted versions {values:?}"
        );
    }

    let mut headers = valid_h1_websocket_headers();
    headers.append(
        OrdinaryHeaderName::try_from("sec-websocket-version").expect("ordinary field"),
        http::HeaderValue::from_bytes(b"\xff").unwrap(),
    );
    assert!(is_websocket_upgrade(&http::Method::GET, &headers).is_err());

    let mut headers = valid_h1_websocket_headers();
    headers.insert(
        OrdinaryHeaderName::try_from("sec-websocket-version").expect("ordinary field"),
        http::HeaderValue::from_bytes(b" \t13\t ").unwrap(),
    );
    assert!(is_websocket_upgrade(&http::Method::GET, &headers).unwrap());
}

#[test]
fn websocket_subprotocol_offers_are_unique_across_fields_and_lists() {
    let invalid_offers: Vec<Vec<&str>> = vec![
        vec!["chat, chat"],
        vec!["chat", "chat"],
        vec!["chat, superchat", "superchat"],
        vec![" chat\t,chat"],
    ];
    for values in &invalid_offers {
        let mut h1_headers = valid_h1_websocket_headers();
        for value in values {
            h1_headers.append(
                OrdinaryHeaderName::try_from("sec-websocket-protocol").expect("ordinary field"),
                value.parse().unwrap(),
            );
        }
        assert!(
            is_websocket_upgrade(&http::Method::GET, &h1_headers).is_err(),
            "accepted duplicate offers {values:?}"
        );
    }

    let mut h1_headers = valid_h1_websocket_headers();
    h1_headers.append(
        OrdinaryHeaderName::try_from("sec-websocket-protocol").expect("ordinary field"),
        "chat".parse().unwrap(),
    );
    h1_headers.append(
        OrdinaryHeaderName::try_from("sec-websocket-protocol").expect("ordinary field"),
        "superchat".parse().unwrap(),
    );
    assert!(is_websocket_upgrade(&http::Method::GET, &h1_headers).unwrap());

    let mut h1_headers = valid_h1_websocket_headers();
    h1_headers.insert(
        OrdinaryHeaderName::try_from("sec-websocket-protocol").expect("ordinary field"),
        "chat, Chat".parse().unwrap(),
    );
    assert!(is_websocket_upgrade(&http::Method::GET, &h1_headers).unwrap());
}

#[test]
fn extended_connect_requires_one_version_and_unique_ordered_offers() {
    let mut duplicate_version = Headers::new();
    duplicate_version.insert(
        OrdinaryHeaderName::try_from("sec-websocket-version").expect("ordinary field"),
        "13".parse().unwrap(),
    );
    duplicate_version.append(
        OrdinaryHeaderName::try_from("sec-websocket-version").expect("ordinary field"),
        "12".parse().unwrap(),
    );
    assert!(validate_extended_connect_websocket_request("websocket", &duplicate_version).is_err());

    let invalid_offers = [
        vec!["chat, chat"],
        vec!["chat", "chat"],
        vec!["chat, superchat", "superchat"],
        vec![" chat\t,chat"],
    ];
    for values in &invalid_offers {
        let mut headers = Headers::new();
        headers.insert(
            OrdinaryHeaderName::try_from("sec-websocket-version").expect("ordinary field"),
            "13".parse().unwrap(),
        );
        for value in values {
            headers.append(
                OrdinaryHeaderName::try_from("sec-websocket-protocol").expect("ordinary field"),
                value.parse().unwrap(),
            );
        }
        assert!(
            validate_extended_connect_websocket_request("websocket", &headers).is_err(),
            "accepted duplicate offers {values:?}"
        );
    }

    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from("sec-websocket-version").expect("ordinary field"),
        "13".parse().unwrap(),
    );
    headers.append(
        OrdinaryHeaderName::try_from("sec-websocket-protocol").expect("ordinary field"),
        "chat".parse().unwrap(),
    );
    headers.append(
        OrdinaryHeaderName::try_from("sec-websocket-protocol").expect("ordinary field"),
        "superchat".parse().unwrap(),
    );
    assert_eq!(
        validate_extended_connect_websocket_request("websocket", &headers)
            .unwrap()
            .unwrap(),
        ["chat", "superchat"]
    );

    let mut case_distinct = Headers::new();
    case_distinct.insert(
        OrdinaryHeaderName::try_from("sec-websocket-version").expect("ordinary field"),
        "13".parse().unwrap(),
    );
    case_distinct.insert(
        OrdinaryHeaderName::try_from("sec-websocket-protocol").expect("ordinary field"),
        "chat, Chat".parse().unwrap(),
    );
    assert_eq!(
        validate_extended_connect_websocket_request("websocket", &case_distinct)
            .unwrap()
            .unwrap(),
        ["chat", "Chat"]
    );
}

#[test]
fn non_switching_response_does_not_poll_client_upgrade() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::Duration;

    let polled = Arc::new(AtomicBool::new(false));
    let future_polled = Arc::clone(&polled);
    let client_upgrade = async move {
        future_polled.store(true, Ordering::SeqCst);
        Err::<tokio::io::DuplexStream, std::io::Error>(std::io::Error::other(
            "unexpected client upgrade",
        ))
    };
    let mut response = http::Response::builder()
        .status(http::StatusCode::FORBIDDEN)
        .body(qpx_http::body::Body::empty())
        .expect("rejected response");

    spawn_upgrade_tunnel(
        &mut response,
        client_upgrade,
        "websocket test",
        Duration::from_secs(1),
        Duration::from_secs(1),
    );

    assert!(!polled.load(Ordering::SeqCst));
}
