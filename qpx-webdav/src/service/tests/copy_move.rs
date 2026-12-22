use super::*;

#[test]
fn copy_honors_overwrite_parent_and_depth_preconditions() {
    let (_directory, service) = persistent_service();
    let context = WebDavRequestContext::default();
    for path in ["/source", "/destination"] {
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
    service
        .handle(
            http::Request::builder()
                .method("PUT")
                .uri("/source/child")
                .body(b"child".to_vec())
                .map(Request::from_http)
                .unwrap(),
            &context,
        )
        .unwrap();

    let conflict = service
        .handle(
            http::Request::builder()
                .method("COPY")
                .uri("/source")
                .header("destination", "/destination")
                .header("overwrite", "F")
                .body(Vec::new())
                .map(Request::from_http)
                .unwrap(),
            &context,
        )
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::PRECONDITION_FAILED);

    let missing_parent = service
        .handle(
            http::Request::builder()
                .method("COPY")
                .uri("/source")
                .header("destination", "/missing/copy")
                .body(Vec::new())
                .map(Request::from_http)
                .unwrap(),
            &context,
        )
        .unwrap();
    assert_eq!(missing_parent.status(), StatusCode::CONFLICT);

    let shallow = service
        .handle(
            http::Request::builder()
                .method("COPY")
                .uri("/source")
                .header("destination", "/shallow")
                .header("depth", "0")
                .body(Vec::new())
                .map(Request::from_http)
                .unwrap(),
            &context,
        )
        .unwrap();
    assert_eq!(shallow.status(), StatusCode::CREATED);
    assert!(
        service
            .store
            .metadata(&ResourceId::parse("/shallow/child").unwrap())
            .unwrap()
            .is_none()
    );
}

#[test]
fn copy_and_move_to_descendant_are_forbidden_and_preserve_source() {
    let (_directory, service) = persistent_service();
    let context = WebDavRequestContext::default();
    service
        .handle(
            http::Request::builder()
                .method("MKCOL")
                .uri("/source")
                .body(Vec::new())
                .map(Request::from_http)
                .unwrap(),
            &context,
        )
        .unwrap();
    service
        .handle(
            http::Request::builder()
                .method("MKCOL")
                .uri("/source/child")
                .body(Vec::new())
                .map(Request::from_http)
                .unwrap(),
            &context,
        )
        .unwrap();
    service
        .handle(
            http::Request::builder()
                .method("PUT")
                .uri("/source/file.txt")
                .body(b"payload".to_vec())
                .map(Request::from_http)
                .unwrap(),
            &context,
        )
        .unwrap();

    for (method, depth) in [("COPY", None), ("COPY", Some("0")), ("MOVE", None)] {
        let mut builder = http::Request::builder()
            .method(method)
            .uri("/source")
            .header("destination", "/source/child/copied");
        if let Some(depth) = depth {
            builder = builder.header("depth", depth);
        }
        let response = service
            .handle(
                builder.body(Vec::new()).map(Request::from_http).unwrap(),
                &context,
            )
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    let same_target = service
        .handle(
            http::Request::builder()
                .method("COPY")
                .uri("/source")
                .header("destination", "/source")
                .body(Vec::new())
                .map(Request::from_http)
                .unwrap(),
            &context,
        )
        .unwrap();
    assert_eq!(same_target.status(), StatusCode::FORBIDDEN);

    assert!(
        service
            .store
            .metadata(&ResourceId::parse("/source/child/copied").unwrap())
            .unwrap()
            .is_none()
    );
    assert!(
        service
            .store
            .metadata(&ResourceId::parse("/source").unwrap())
            .unwrap()
            .is_some()
    );
    assert_eq!(
        service
            .store
            .read(&ResourceId::parse("/source/file.txt").unwrap())
            .unwrap(),
        b"payload".as_slice()
    );
}

#[test]
fn copy_and_move_onto_ancestor_are_forbidden_and_preserve_data() {
    let (_directory, service) = persistent_service();
    let context = WebDavRequestContext::default();
    service
        .handle(
            http::Request::builder()
                .method("MKCOL")
                .uri("/a")
                .body(Vec::new())
                .map(Request::from_http)
                .unwrap(),
            &context,
        )
        .unwrap();
    service
        .handle(
            http::Request::builder()
                .method("MKCOL")
                .uri("/a/b")
                .body(Vec::new())
                .map(Request::from_http)
                .unwrap(),
            &context,
        )
        .unwrap();
    service
        .handle(
            http::Request::builder()
                .method("PUT")
                .uri("/a/b/payload.txt")
                .body(b"payload".to_vec())
                .map(Request::from_http)
                .unwrap(),
            &context,
        )
        .unwrap();

    for method in ["COPY", "MOVE"] {
        let response = service
            .handle(
                http::Request::builder()
                    .method(method)
                    .uri("/a/b")
                    .header("destination", "/a")
                    .header("overwrite", "T")
                    .body(Vec::new())
                    .map(Request::from_http)
                    .unwrap(),
                &context,
            )
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(
            service
                .store
                .metadata(&ResourceId::parse("/a").unwrap())
                .unwrap()
                .is_some()
        );
        assert!(
            service
                .store
                .metadata(&ResourceId::parse("/a/b").unwrap())
                .unwrap()
                .is_some()
        );
        assert_eq!(
            service
                .store
                .read(&ResourceId::parse("/a/b/payload.txt").unwrap())
                .unwrap(),
            b"payload".as_slice()
        );
    }
}
