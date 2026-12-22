use super::*;

#[test]
fn bind_rebind_unbind_resolve_logical_aliases_without_symlinks() {
    let (_directory, service) = persistent_service();
    let context = WebDavRequestContext::default();
    for path in ["/links", "/targets"] {
        service
            .handle(
                http::Request::builder()
                    .method("MKCOL")
                    .uri(path)
                    .body(Vec::new())
                    .map(Request::from_http)
                    .unwrap(),
                &context,
            )
            .unwrap();
    }
    for (path, body) in [
        ("/targets/one", b"one".as_slice()),
        ("/targets/two", b"two".as_slice()),
    ] {
        service
            .handle(
                http::Request::builder()
                    .method("PUT")
                    .uri(path)
                    .body(body.to_vec())
                    .map(Request::from_http)
                    .unwrap(),
                &context,
            )
            .unwrap();
    }
    let bind_body = |root: &str, href: &str| {
        format!(
                "<D:{root} xmlns:D=\"DAV:\"><D:segment>current</D:segment><D:href>{href}</D:href></D:{root}>"
            )
            .into_bytes()
    };
    assert_eq!(
        service
            .handle(
                http::Request::builder()
                    .method("BIND")
                    .uri("/links")
                    .body(bind_body("bind", "/targets/one"))
                    .map(Request::from_http)
                    .unwrap(),
                &context,
            )
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        service
            .handle(
                http::Request::builder()
                    .method("GET")
                    .uri("/links/current")
                    .body(Vec::new())
                    .map(Request::from_http)
                    .unwrap(),
                &context,
            )
            .unwrap()
            .into_head_and_body()
            .1,
        b"one"
    );
    service
        .handle(
            http::Request::builder()
                .method("REBIND")
                .uri("/links")
                .body(bind_body("rebind", "/targets/two"))
                .map(Request::from_http)
                .unwrap(),
            &context,
        )
        .unwrap();
    assert_eq!(
        service
            .handle(
                http::Request::builder()
                    .method("GET")
                    .uri("/links/current")
                    .body(Vec::new())
                    .map(Request::from_http)
                    .unwrap(),
                &context,
            )
            .unwrap()
            .into_head_and_body()
            .1,
        b"two"
    );
    assert_eq!(
        service
            .handle(
                http::Request::builder()
                    .method("UNBIND")
                    .uri("/links")
                    .body(
                        br#"<D:unbind xmlns:D="DAV:"><D:segment>current</D:segment></D:unbind>"#
                            .to_vec()
                    )
                    .map(Request::from_http)
                    .unwrap(),
                &context,
            )
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    service
        .store
        .put_binding(
            &ResourceId::parse("/a").unwrap(),
            &ResourceId::parse("/b").unwrap(),
            false,
        )
        .unwrap();
    assert!(
        service
            .store
            .put_binding(
                &ResourceId::parse("/b").unwrap(),
                &ResourceId::parse("/a").unwrap(),
                false,
            )
            .is_err()
    );
}
