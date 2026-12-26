use crate::response::{
    ResponseSendState, sanitize_interim_response_for_h3, sanitize_trailers_for_h3,
};

#[test]
fn sanitize_interim_and_trailers_strip_forbidden_fields() {
    let mut interim = http::Response::builder()
        .status(http::StatusCode::CONTINUE)
        .header(http::header::CONNECTION, "close")
        .header(http::header::TE, "trailers")
        .header(http::header::TRAILER, "x-end")
        .header(http::header::CONTENT_LENGTH, "0")
        .body(())
        .expect("interim");
    sanitize_interim_response_for_h3(&mut interim).expect("sanitize interim");
    assert!(!interim.headers().contains_key(http::header::CONNECTION));
    assert!(!interim.headers().contains_key(http::header::TE));
    assert!(!interim.headers().contains_key(http::header::TRAILER));
    assert!(!interim.headers().contains_key(http::header::CONTENT_LENGTH));

    let mut trailers = http::HeaderMap::new();
    trailers.insert(http::header::TE, "trailers".parse().unwrap());
    trailers.insert(http::header::TRANSFER_ENCODING, "chunked".parse().unwrap());
    trailers.insert(http::header::CONTENT_LENGTH, "0".parse().unwrap());
    trailers.insert(
        http::header::AUTHORIZATION,
        "Bearer secret".parse().unwrap(),
    );
    trailers.insert(http::header::CONTENT_TYPE, "text/plain".parse().unwrap());
    trailers.insert("proxy-authentication-info", "local".parse().unwrap());
    trailers.insert("x-safe-trailer", "ok".parse().unwrap());
    sanitize_trailers_for_h3(&mut trailers).expect("sanitize trailers");
    assert!(!trailers.contains_key("proxy-authentication-info"));
    assert!(!trailers.contains_key(http::header::TE));
    assert!(!trailers.contains_key(http::header::TRANSFER_ENCODING));
    assert!(!trailers.contains_key(http::header::CONTENT_LENGTH));
    assert!(!trailers.contains_key(http::header::AUTHORIZATION));
    assert!(!trailers.contains_key(http::header::CONTENT_TYPE));
    assert_eq!(
        trailers
            .get("x-safe-trailer")
            .and_then(|value| value.to_str().ok()),
        Some("ok")
    );
}

#[test]
fn sanitize_interim_rejects_final_status_in_interim_slot() {
    let mut interim = http::Response::builder()
        .status(http::StatusCode::OK)
        .body(())
        .expect("interim");
    let err = sanitize_interim_response_for_h3(&mut interim).expect_err("invalid interim");
    assert!(err.to_string().contains("informational"));
}

#[test]
fn sanitize_streaming_response_writes_one_canonical_content_length() {
    // RFC 9110 section 8.6: the value a sender writes is one decimal, so
    // a comma list of equal members leaves as one field whose value is
    // the resolved decimal.
    let mut response = http::Response::builder()
        .status(http::StatusCode::OK)
        .header(http::header::CONTENT_LENGTH, "42, 42")
        .body(())
        .expect("response");

    let mut state = ResponseSendState::AwaitingFinal(http::Method::GET);
    state.prepare_head(&mut response).unwrap();
    assert_eq!(
        state,
        ResponseSendState::Body {
            remaining: Some(42)
        }
    );
    assert_eq!(
        response
            .headers()
            .get_all(http::header::CONTENT_LENGTH)
            .iter()
            .count(),
        1
    );
    assert_eq!(
        response
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()),
        Some("42")
    );
}

#[test]
fn sanitize_streaming_response_preserves_valid_content_length() {
    let mut response = http::Response::builder()
        .status(http::StatusCode::OK)
        .header(http::header::CONTENT_LENGTH, "99")
        .header(http::header::TRAILER, "x-end")
        .header(http::header::TE, "trailers")
        .body(())
        .expect("response");

    let mut state = ResponseSendState::AwaitingFinal(http::Method::HEAD);
    state.prepare_head(&mut response).unwrap();
    assert_eq!(state, ResponseSendState::Complete);
    assert_eq!(
        response
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()),
        Some("99")
    );
    assert!(!response.headers().contains_key(http::header::TRAILER));
    assert!(!response.headers().contains_key(http::header::TE));
}

#[test]
fn connect_switches_to_tunnel_only_on_success() {
    for status in [200, 204, 205, 403] {
        let mut state = ResponseSendState::AwaitingFinal(http::Method::CONNECT);
        let mut interim = http::Response::builder().status(103).body(()).unwrap();
        state.prepare_head(&mut interim).unwrap();
        let mut response = http::Response::builder()
            .status(status)
            .header("content-length", "3")
            .body(())
            .unwrap();
        state.prepare_head(&mut response).unwrap();
        if status == 403 {
            assert_eq!(state, ResponseSendState::Body { remaining: Some(3) });
            assert_eq!(response.headers()["content-length"], "3");
        } else {
            assert_eq!(state, ResponseSendState::Tunnel);
            assert!(!response.headers().contains_key("content-length"));
        }
    }
}
