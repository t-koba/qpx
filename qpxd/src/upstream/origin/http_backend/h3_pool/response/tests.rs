use super::*;
use http::header::{CONTENT_LENGTH, COOKIE};
use http::{HeaderValue, Version};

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

        let (owner, declared) = own_h3_response_head(decoded, &Method::GET).unwrap();
        assert_eq!(owner.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(owner.version(), Version::HTTP_3);
        assert_eq!(declared, Some(5));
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
fn h3_response_owner_keeps_strict_content_length_and_no_body_rules() {
    for (method, status, no_body) in [
        (Method::GET, StatusCode::OK, false),
        (Method::HEAD, StatusCode::OK, true),
        (Method::GET, StatusCode::NO_CONTENT, true),
        (Method::GET, StatusCode::NOT_MODIFIED, true),
        (Method::GET, StatusCode::RESET_CONTENT, true),
        (Method::CONNECT, StatusCode::OK, true),
        (Method::CONNECT, StatusCode::RESET_CONTENT, true),
        (Method::CONNECT, StatusCode::BAD_GATEWAY, false),
    ] {
        for (values, expected) in [
            (vec![], Ok(None)),
            (vec!["0"], Ok(Some(0))),
            (vec!["005", "5"], Ok(Some(5))),
            (vec!["invalid"], Err(())),
            (vec!["4", "5"], Err(())),
        ] {
            let mut decoded = http::Response::builder().status(status).body(()).unwrap();
            for value in &values {
                decoded
                    .headers_mut()
                    .append(CONTENT_LENGTH, HeaderValue::from_static(value));
            }
            let result = own_h3_response_head(decoded, &method);
            let successful_connect = method == Method::CONNECT && status.is_success();
            let expected = if successful_connect {
                Ok(Some(0))
            } else if status == StatusCode::RESET_CONTENT
                && matches!(expected, Ok(Some(length)) if length > 0)
            {
                Err(())
            } else {
                expected
            };
            match expected {
                Ok(length) => {
                    let (owner, declared) = result.unwrap();
                    assert_eq!(declared, if no_body { Some(0) } else { length });
                    if status == StatusCode::RESET_CONTENT && !successful_connect {
                        let mut received = 0;
                        assert!(
                            record_h3_body_content_length(declared, &mut received, 1, "response",)
                                .is_err()
                        );
                    }
                    let exported = owner.into_http_for_library();
                    let actual: Vec<_> = exported
                        .headers()
                        .get_all(CONTENT_LENGTH)
                        .iter()
                        .map(|value| value.to_str().unwrap())
                        .collect();
                    assert_eq!(actual, values);
                }
                Err(()) => assert!(result.is_err(), "{method} {status}: {values:?}"),
            }
        }
    }
}

#[test]
fn h3_response_owner_rejects_out_of_range_status() {
    let decoded = http::Response::builder().status(600).body(()).unwrap();
    let error = own_h3_response_head(decoded, &Method::GET).unwrap_err();
    assert_eq!(
        error.to_string(),
        "HTTP/3 response status is out of range: 600"
    );
}
