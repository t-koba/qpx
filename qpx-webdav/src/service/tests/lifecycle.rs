use super::*;

#[test]
fn real_filesystem_and_redb_support_dav_lifecycle() {
    let (_directory, service) = persistent_service();
    let context = WebDavRequestContext::default();

    let mkcol = http::Request::builder()
        .method("MKCOL")
        .uri("/docs")
        .body(Vec::new())
        .map(Request::from_http)
        .unwrap();
    assert_eq!(service.handle(mkcol, &context).unwrap().status(), 201);

    let put = http::Request::builder()
        .method("PUT")
        .uri("/docs/report.txt")
        .body(b"report".to_vec())
        .map(Request::from_http)
        .unwrap();
    assert_eq!(service.handle(put, &context).unwrap().status(), 201);

    let file_backed_get = http::Request::builder()
        .method("GET")
        .uri("/docs/report.txt")
        .body(Vec::new())
        .map(Request::from_http)
        .unwrap();
    let file_backed_response = service
        .handle_bytes_for_resource_file_backed(
            file_backed_get,
            &context,
            ResourceId::parse("/docs/report.txt").unwrap(),
        )
        .unwrap();
    assert_eq!(file_backed_response.body(), &Bytes::from_static(b"report"));
    assert!(
        file_backed_response
            .extensions()
            .get::<crate::ResourceFileRegion>()
            .is_some()
    );

    let propfind = http::Request::builder()
        .method("PROPFIND")
        .uri("/docs")
        .header("depth", "1")
        .body(Vec::new())
        .map(Request::from_http)
        .unwrap();
    let response = service.handle(propfind, &context).unwrap();
    assert_eq!(response.status(), 207);
    let body = String::from_utf8(response.into_head_and_body().1).unwrap();
    assert!(body.contains("report.txt"));
    assert!(body.contains("current-user-principal"));
    assert!(body.contains("calendar-home-set"));

    let proppatch = http::Request::builder()
            .method("PROPPATCH")
            .uri("/docs/report.txt")
            .body(
                br#"<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:" xmlns:Q="urn:qpx:test"><D:set><D:prop><Q:classification>internal</Q:classification></D:prop></D:set></D:propertyupdate>"#.to_vec(),
            ).map(Request::from_http)
            .unwrap();
    assert_eq!(service.handle(proppatch, &context).unwrap().status(), 207);
    assert_eq!(
        service
            .store
            .properties(&ResourceId::parse("/docs/report.txt").unwrap())
            .unwrap()[0]
            .value_xml,
        "internal"
    );
}

#[test]
fn extended_mkcol_creates_collection_with_dead_properties() {
    let (_directory, service) = persistent_service();
    let request = http::Request::builder()
            .method("MKCOL")
            .uri("/calendar")
            .header(http::header::CONTENT_TYPE, "application/xml")
            .body(br#"<D:mkcol xmlns:D="DAV:" xmlns:X="urn:test"><D:set><D:prop><X:kind>calendar</X:kind></D:prop></D:set></D:mkcol>"#.to_vec()).map(Request::from_http)
            .unwrap();
    assert_eq!(
        service
            .handle(request, &WebDavRequestContext::default())
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        service
            .store
            .properties(&ResourceId::parse("/calendar").unwrap())
            .unwrap()[0]
            .value_xml,
        "calendar"
    );
}

#[test]
fn put_and_mkcol_require_an_existing_parent_collection() {
    let (_directory, service) = persistent_service();
    let context = WebDavRequestContext::default();

    for method in ["PUT", "MKCOL", "MKCALENDAR"] {
        let request = http::Request::builder()
            .method(method)
            .uri(format!("/missing/{method}"))
            .body(Vec::new())
            .map(Request::from_http)
            .unwrap();
        assert_eq!(
            service.handle(request, &context).unwrap().status(),
            StatusCode::CONFLICT
        );
    }
}

#[test]
fn collection_delete_removes_descendant_metadata() {
    let (_directory, service) = persistent_service();
    let context = WebDavRequestContext::default();
    let send = |method: &str, uri: &str, body: Vec<u8>| {
        service
            .handle(
                http::Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(body)
                    .map(Request::from_http)
                    .unwrap(),
                &context,
            )
            .unwrap()
            .status()
    };
    assert_eq!(send("MKCOL", "/c", Vec::new()), StatusCode::CREATED);
    assert_eq!(
        send("PUT", "/c/f.txt", b"data".to_vec()),
        StatusCode::CREATED
    );
    let lockinfo = br#"<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>"#.to_vec();
    assert_eq!(send("LOCK", "/c/f.txt", lockinfo), StatusCode::OK);
    assert_eq!(send("DELETE", "/c", Vec::new()), StatusCode::NO_CONTENT);
    assert_eq!(send("MKCOL", "/c", Vec::new()), StatusCode::CREATED);
    // The deleted child's lock must not block the recreated path.
    assert_eq!(
        send("PUT", "/c/f.txt", b"data".to_vec()),
        StatusCode::CREATED
    );
}

#[test]
fn collection_move_and_copy_keep_descendant_metadata() {
    let (_directory, service) = persistent_service();
    let context = WebDavRequestContext::default();
    let send = |method: &str, uri: &str, headers: &[(&str, &str)], body: Vec<u8>| {
        let mut request = http::Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        service
            .handle(
                request.body(body).map(Request::from_http).unwrap(),
                &context,
            )
            .unwrap()
            .status()
    };
    let content_type = |path: &str| {
        service
            .store
            .content_type(&ResourceId::parse(path).unwrap())
            .unwrap()
    };
    assert_eq!(send("MKCOL", "/a", &[], Vec::new()), StatusCode::CREATED);
    assert_eq!(
        send(
            "PUT",
            "/a/f.txt",
            &[("content-type", "text/calendar")],
            b"BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n".to_vec()
        ),
        StatusCode::CREATED
    );
    assert_eq!(
        send("MOVE", "/a", &[("destination", "/b")], Vec::new()),
        StatusCode::CREATED
    );
    assert_eq!(content_type("/b/f.txt").as_deref(), Some("text/calendar"));
    assert_eq!(content_type("/a/f.txt"), None);
    assert_eq!(
        send("COPY", "/b", &[("destination", "/c")], Vec::new()),
        StatusCode::CREATED
    );
    assert_eq!(content_type("/c/f.txt").as_deref(), Some("text/calendar"));
}

#[test]
fn collection_metadata_changes_follow_bindings() {
    let (_directory, service) = persistent_service();
    let context = WebDavRequestContext::default();
    let send = |method: &str, uri: &str, headers: &[(&str, &str)]| {
        let mut request = http::Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        service
            .handle(
                request.body(Vec::new()).map(Request::from_http).unwrap(),
                &context,
            )
            .unwrap()
            .status()
    };
    let alias = ResourceId::parse("/a/alias").unwrap();
    let target = ResourceId::parse("/target").unwrap();
    assert_eq!(send("MKCOL", "/a", &[]), StatusCode::CREATED);
    assert_eq!(send("MKCOL", "/target", &[]), StatusCode::CREATED);
    service.store.put_binding(&alias, &target, false).unwrap();
    assert_eq!(
        send("MOVE", "/a", &[("destination", "/b")]),
        StatusCode::CREATED
    );
    assert_eq!(service.store.resolve_binding(&alias).unwrap(), alias);
    let moved = ResourceId::parse("/b/alias").unwrap();
    assert_eq!(service.store.resolve_binding(&moved).unwrap(), target);
    assert_eq!(
        send("COPY", "/b", &[("destination", "/c")]),
        StatusCode::CREATED
    );
    let copied = ResourceId::parse("/c/alias").unwrap();
    assert_eq!(service.store.resolve_binding(&copied).unwrap(), target);
    assert_eq!(send("DELETE", "/c", &[]), StatusCode::NO_CONTENT);
    assert_eq!(service.store.resolve_binding(&copied).unwrap(), copied);
}

#[test]
fn collection_metadata_changes_respect_segment_boundaries() {
    let (_directory, service) = persistent_service();
    let context = WebDavRequestContext::default();
    let send = |method: &str, uri: &str, headers: &[(&str, &str)], body: Vec<u8>| {
        let mut request = http::Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        service
            .handle(
                request.body(body).map(Request::from_http).unwrap(),
                &context,
            )
            .unwrap()
            .status()
    };
    for collection in ["/a", "/ab"] {
        assert_eq!(
            send("MKCOL", collection, &[], Vec::new()),
            StatusCode::CREATED
        );
        assert_eq!(
            send(
                "PUT",
                &format!("{collection}/f.txt"),
                &[("content-type", "text/calendar")],
                b"BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n".to_vec()
            ),
            StatusCode::CREATED
        );
    }
    assert_eq!(
        send("DELETE", "/a", &[], Vec::new()),
        StatusCode::NO_CONTENT
    );
    // /ab is a sibling, not a descendant: its metadata survives /a's deletion.
    assert_eq!(
        service
            .store
            .content_type(&ResourceId::parse("/ab/f.txt").unwrap())
            .unwrap()
            .as_deref(),
        Some("text/calendar")
    );
}
