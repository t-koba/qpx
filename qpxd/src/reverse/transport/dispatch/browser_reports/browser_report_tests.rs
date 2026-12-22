use super::*;
use hyper::Request;

fn collector() -> qpx_core::config::ReportingCollectorConfig {
    qpx_core::config::ReportingCollectorConfig {
        max_body_bytes: 1024,
        max_reports: 4,
        accept_legacy_csp_reports: false,
    }
}

#[test]
fn media_type_rejects_duplicate_and_non_ascii_fields() {
    let mut headers = Headers::new();
    let name = OrdinaryHeaderName::try_from(http::header::CONTENT_TYPE).unwrap();
    assert!(single_media_type(&headers).is_err());
    headers.append(
        name.clone(),
        http::HeaderValue::from_static("application/reports+json; charset=utf-8"),
    );
    assert_eq!(
        single_media_type(&headers).unwrap(),
        "application/reports+json"
    );
    headers.append(
        name.clone(),
        http::HeaderValue::from_static("application/reports+json"),
    );
    assert!(single_media_type(&headers).is_err());
    headers.remove(&name);
    headers.append(name, http::HeaderValue::from_bytes(&[0xff]).unwrap());
    assert!(single_media_type(&headers).is_err());
}

fn header<'a>(response: &'a OwnerResponse<Body>, name: &str) -> Option<&'a http::HeaderValue> {
    response
        .headers()
        .get(&OrdinaryHeaderName::try_from(name).unwrap())
}

#[tokio::test]
async fn collector_responses_preserve_status_body_headers_and_route_controls() {
    use crate::reverse::transport::ReverseTerminalResponse;
    use http::Method;

    let control = qpx_core::rules::CompiledHeaderControl::compile(
        &serde_yaml::from_str(
            r#"
response_set:
  cache-control: private
  x-report-route: configured
  connection: x-drop
  x-drop: removed-by-normalization
response_add:
  set-cookie: report=1
"#,
        )
        .unwrap(),
    )
    .unwrap();
    let oversized = " ".repeat(1025);
    // Cover every response-producing branch, including HEAD body suppression.
    for (method, media_type, encoded, payload, status, title, detail) in [
        (
            Method::GET,
            None,
            false,
            "",
            405,
            "Browser report method is not allowed",
            "Reporting endpoints accept POST requests only",
        ),
        (
            Method::HEAD,
            None,
            false,
            "",
            405,
            "Browser report method is not allowed",
            "Reporting endpoints accept POST requests only",
        ),
        (
            Method::POST,
            None,
            true,
            "",
            415,
            "Encoded browser report is not supported",
            "Content-Encoding is not accepted by the report collector",
        ),
        (
            Method::POST,
            None,
            false,
            "",
            400,
            "Invalid browser report Content-Type",
            "browser report Content-Type is missing",
        ),
        (
            Method::POST,
            Some("text/plain"),
            false,
            "",
            415,
            "Unsupported browser report media type",
            "Expected application/reports+json",
        ),
        (
            Method::POST,
            Some("application/csp-report"),
            false,
            "{}",
            415,
            "Unsupported browser report media type",
            "Expected application/reports+json",
        ),
        (
            Method::POST,
            Some("application/reports+json"),
            false,
            oversized.as_str(),
            413,
            "Browser report body is too large",
            "browser report body exceeds configured limit of 1024 bytes",
        ),
        (
            Method::POST,
            Some("application/reports+json"),
            false,
            "{",
            400,
            "Invalid browser report",
            "EOF while parsing an object at line 1 column 1",
        ),
        (
            Method::POST,
            Some("application/reports+json"),
            false,
            r#"[{"type":"csp-violation"}]"#,
            400,
            "Invalid browser report",
            "browser report url must be a string",
        ),
        (
            Method::POST,
            Some("Application/Reports+Json; charset=utf-8"),
            false,
            r#"[{"type":"csp-violation","url":"https://app.example/","body":{}}]"#,
            204,
            "",
            "",
        ),
    ] {
        for version in [http::Version::HTTP_11, http::Version::HTTP_2] {
            for controlled in [false, true] {
                let mut request = Request::builder()
                    .method(method.clone())
                    .uri("https://reports.example/.well-known/reports");
                if let Some(media_type) = media_type {
                    request = request.header(http::header::CONTENT_TYPE, media_type);
                }
                if encoded {
                    request = request.header(http::header::CONTENT_ENCODING, "gzip");
                }
                let response = collect_browser_reports(
                    OwnerRequest::from_http(request.body(Body::from(payload.to_owned())).unwrap()),
                    &collector(),
                    &method,
                    version,
                    "qpx",
                    controlled.then_some(&control),
                    &[],
                )
                .await
                .unwrap();
                // The ordinary reverse handoff must retain the owner, not export it.
                let response =
                    <OwnerResponse<Body> as ReverseTerminalResponse>::from_finalized_owner(
                        response,
                    );
                assert_eq!(response.status().as_u16(), status);
                assert_eq!(
                    header(&response, "cache-control").unwrap(),
                    if controlled { "private" } else { "no-store" }
                );
                assert_eq!(
                    header(&response, "x-report-route").map(|v| v.to_str().unwrap()),
                    controlled.then_some("configured")
                );
                assert_eq!(
                    header(&response, "set-cookie").map(|v| v.to_str().unwrap()),
                    controlled.then_some("report=1")
                );
                assert!(header(&response, "connection").is_none());
                assert!(header(&response, "x-drop").is_none());
                assert_eq!(
                    header(&response, "allow").map(|v| v.to_str().unwrap()),
                    (status == 405).then_some("POST")
                );
                assert_eq!(
                    header(&response, "content-type").map(|v| v.to_str().unwrap()),
                    (status != 204).then_some(qpx_http::problem::PROBLEM_JSON)
                );
                if status == 204 {
                    assert!(!response.headers().contains_content_length());
                }
                let bytes = qpx_http::body::to_bytes(response.into_head_and_body().1)
                    .await
                    .unwrap();
                if status == 204 || method == Method::HEAD {
                    assert!(bytes.is_empty());
                } else {
                    let expected = qpx_http::problem::ProblemDetails::new(
                        StatusCode::from_u16(status).unwrap(),
                        title,
                    )
                    .with_detail(detail)
                    .to_json()
                    .unwrap();
                    assert_eq!(bytes.as_ref(), expected.as_slice());
                }
            }
        }
    }
}

#[tokio::test]
async fn legacy_collector_response_survives_owner_and_raw_h1_handoffs() {
    use crate::reverse::transport::ReverseTerminalResponse;

    for method in [http::Method::POST, http::Method::GET] {
        for raw_h1 in [false, true] {
            let request = Request::builder()
                .method(method.clone())
                .header(http::header::CONTENT_TYPE, "application/csp-report")
                .body(Body::from(
                    r#"{"csp-report":{"document-uri":"https://app.example/"}}"#,
                ))
                .unwrap();
            let mut config = collector();
            config.accept_legacy_csp_reports = true;
            let mut response = collect_browser_reports(
                OwnerRequest::from_http(request),
                &config,
                &method,
                http::Version::HTTP_11,
                "qpx",
                None,
                &[],
            )
            .await
            .unwrap();
            // Pin the carrier's move semantics for metadata, exact bytes and duplicates.
            let marker = std::sync::Arc::new(42_u32);
            response.extensions_mut().insert(marker.clone());
            let name = OrdinaryHeaderName::try_from("x-exact").unwrap();
            let exact = http::HeaderValue::from_bytes(b" \x80\t").unwrap();
            response.headers_mut().append(name.clone(), exact.clone());
            response
                .headers_mut()
                .append(name.clone(), http::HeaderValue::from_static("second"));
            let response = if raw_h1 {
                let response =
                    <http::Response<Body> as ReverseTerminalResponse>::from_finalized_owner(
                        response,
                    );
                assert_eq!(
                    response
                        .headers()
                        .get_all("x-exact")
                        .iter()
                        .collect::<Vec<_>>(),
                    [&exact, &http::HeaderValue::from_static("second")]
                );
                // Test-only import so both existing carrier selections share assertions.
                OwnerResponse::from_http(response)
            } else {
                <OwnerResponse<Body> as ReverseTerminalResponse>::from_finalized_owner(response)
            };
            assert_eq!(
                response.status(),
                if method == http::Method::POST {
                    StatusCode::NO_CONTENT
                } else {
                    StatusCode::METHOD_NOT_ALLOWED
                }
            );
            assert_eq!(header(&response, "cache-control").unwrap(), "no-store");
            assert_eq!(
                response.headers().get_all(&name).collect::<Vec<_>>(),
                [&exact, &http::HeaderValue::from_static("second")]
            );
            assert!(std::sync::Arc::ptr_eq(
                response.extensions().get().unwrap(),
                &marker
            ));
            let bytes = qpx_http::body::to_bytes(response.into_head_and_body().1)
                .await
                .unwrap();
            if method == http::Method::POST {
                assert!(bytes.is_empty());
            } else {
                let expected = qpx_http::problem::ProblemDetails::new(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "Browser report method is not allowed",
                )
                .with_detail("Reporting endpoints accept POST requests only")
                .to_json()
                .unwrap();
                assert_eq!(bytes.as_ref(), expected.as_slice());
            }
        }
    }
}
