use super::super::MAX_HEADER_BYTES;
use super::*;

fn expect_parse_error<T>(result: anyhow::Result<T>, message: &str) -> anyhow::Error {
    match result {
        Ok(_) => panic!("{message}"),
        Err(error) => error,
    }
}

fn response_head_with_total_bytes(total_bytes: usize, extra_headers: usize) -> Vec<u8> {
    let mut prefix = b"HTTP/1.1 200 OK\r\n".to_vec();
    for index in 0..extra_headers {
        prefix.extend_from_slice(format!("X-Test-{index}: value\r\n").as_bytes());
    }
    prefix.extend_from_slice(b"X-Large: ");
    let suffix = b"\r\n\r\n";
    assert!(total_bytes >= prefix.len() + suffix.len());
    let mut response = Vec::with_capacity(total_bytes);
    response.extend_from_slice(&prefix);
    response.resize(total_bytes - suffix.len(), b'x');
    response.extend_from_slice(suffix);
    assert_eq!(response.len(), total_bytes);
    response
}

#[test]
fn finalized_raw_head_materializes_at_ingress_field_limit() {
    let mut raw = b"HTTP/1.1 204 No Content\r\nDate: Thu, 01 Jan 1970 00:00:00 GMT\r\n".to_vec();
    for index in 0..127 {
        raw.extend_from_slice(format!("X-Test-{index}: value\r\n").as_bytes());
    }
    raw.extend_from_slice(b"\r\n");

    let parsed = try_parse_raw_response_head(&raw, &Method::GET, MAX_HEADER_BYTES)
        .expect("parse")
        .expect("complete");
    let mut head = (*parsed.3.expect("raw head")).clone();
    head.finalize("qpx");

    let headers = head.materialized_headers().expect("materialized headers");
    assert_eq!(headers.len(), 130);
    assert!(headers.contains_key("x-test-126"));
    assert!(headers.contains_key("proxy-status"));
    assert!(headers.contains_key("via"));
}

#[test]
fn response_head_parser_promotes_storage_and_enforces_byte_limit() {
    let mut raw = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n".to_vec();
    for index in 0..40 {
        raw.extend_from_slice(format!("X-Test-{index}: value\r\n").as_bytes());
    }
    raw.extend_from_slice(b"\r\n");

    let parsed = try_parse_response_head(&raw, &Method::GET, MAX_HEADER_BYTES)
        .expect("parse")
        .expect("complete");
    assert_eq!(parsed.3.len(), 41);

    for extra_headers in [0, 40] {
        let exact = response_head_with_total_bytes(MAX_HEADER_BYTES, extra_headers);
        let parsed = try_parse_response_head(&exact, &Method::GET, MAX_HEADER_BYTES)
            .expect("parse exact response head")
            .expect("complete exact response head");
        assert_eq!(parsed.0, MAX_HEADER_BYTES);
        let parsed_raw = try_parse_raw_response_head(&exact, &Method::GET, MAX_HEADER_BYTES)
            .expect("parse exact raw response head")
            .expect("complete exact raw response head");
        assert_eq!(parsed_raw.0, MAX_HEADER_BYTES);

        let oversized = response_head_with_total_bytes(MAX_HEADER_BYTES + 1, extra_headers);
        for error in [
            expect_parse_error(
                try_parse_response_head(&oversized, &Method::GET, MAX_HEADER_BYTES),
                "parsed response byte limit",
            ),
            expect_parse_error(
                try_parse_raw_response_head(&oversized, &Method::GET, MAX_HEADER_BYTES),
                "raw response byte limit",
            ),
        ] {
            assert!(
                error
                    .to_string()
                    .contains("HTTP/1 header block exceeded configured limit"),
                "{error}"
            );
        }
    }

    let body = vec![b'b'; MAX_HEADER_BYTES + 1];
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
    let head_len = head.len();
    let mut head_and_body = head.as_bytes().to_vec();
    head_and_body.extend_from_slice(&body);
    let parsed = try_parse_response_head(&head_and_body, &Method::GET, head_len)
        .expect("parse head with read-ahead body")
        .expect("complete head with read-ahead body");
    assert_eq!(parsed.0, head_len);
    assert_eq!(&head_and_body[parsed.0..], body.as_slice());
    let parsed = try_parse_raw_response_head(&head_and_body, &Method::GET, head_len)
        .expect("parse raw head with read-ahead body")
        .expect("complete raw head with read-ahead body");
    assert_eq!(parsed.0, head_len);
    assert_eq!(&head_and_body[parsed.0..], body.as_slice());
}
