use super::*;
use http::header::{CONTENT_LENGTH, COOKIE};
use http::{HeaderValue, StatusCode, Version};

#[test]
fn h3_response_owner_preserves_converted_head() {
    for cookies in [vec![], vec![""], vec!["", "a=1", "", "b=2"]] {
        let mut decoded = http::Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .version(Version::HTTP_2)
            .body(())
            .unwrap();
        decoded.extensions_mut().insert(42_u32);
        let headers = decoded.headers_mut();
        headers.append("x-repeat", HeaderValue::from_static("first"));
        let mut opaque = HeaderValue::from_bytes(b"\x80\xff").unwrap();
        opaque.set_sensitive(true);
        headers.append("x-repeat", opaque);
        headers.append("set-cookie", HeaderValue::from_static("a=1"));
        headers.append("set-cookie", HeaderValue::from_static("b=2"));
        let mut expected = headers.clone();
        if !cookies.is_empty() {
            let mut joined = HeaderValue::from_bytes(cookies.join("; ").as_bytes()).unwrap();
            joined.set_sensitive(cookies.contains(&"b=2"));
            expected.insert(COOKIE, joined);
        }
        for cookie in cookies {
            let mut value = HeaderValue::from_static(cookie);
            value.set_sensitive(cookie == "b=2");
            headers.append(COOKIE, value);
        }
        headers.append(CONTENT_LENGTH, HeaderValue::from_static("005"));
        expected.append(CONTENT_LENGTH, HeaderValue::from_static("005"));

        let owner = own_h3_response_head(decoded).unwrap();
        assert_eq!(owner.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(owner.version(), Version::HTTP_3);
        assert_eq!(owner.headers().declared_content_length().unwrap(), Some(5));
        assert!(owner.extensions().is_empty());
        let actual = owner.into_http_for_library();
        let fields = |headers: &http::HeaderMap| {
            headers
                .iter()
                .map(|(name, value)| {
                    (
                        name.clone(),
                        value.as_bytes().to_vec(),
                        value.is_sensitive(),
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(fields(actual.headers()), fields(&expected));
    }
}

#[test]
fn h3_response_owner_rejects_out_of_range_status() {
    let decoded = http::Response::builder().status(600).body(()).unwrap();
    let error = own_h3_response_head(decoded).unwrap_err();
    assert_eq!(
        error.to_string(),
        "HTTP/3 response status is out of range: 600"
    );
}
