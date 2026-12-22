use super::*;

#[test]
fn propfind_missing_target_returns_not_found() {
    let (_directory, service) = persistent_service();
    let context = WebDavRequestContext::default();

    let request = http::Request::builder()
        .method("PROPFIND")
        .uri("/missing.txt")
        .header("depth", "0")
        .body(Vec::new())
        .map(Request::from_http)
        .unwrap();

    assert_eq!(service.handle(request, &context).unwrap().status(), 404);
}

#[test]
fn propfind_href_round_trips_to_get_for_literal_percent_sequence() {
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
        .uri("/docs/report%2520draft.txt")
        .body(b"draft".to_vec())
        .map(Request::from_http)
        .unwrap();
    assert_eq!(service.handle(put, &context).unwrap().status(), 201);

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
    assert!(
        body.contains("<D:href>/docs/report%2520draft.txt</D:href>"),
        "unexpected multistatus: {body}"
    );

    let get = http::Request::builder()
        .method("GET")
        .uri("/docs/report%2520draft.txt")
        .body(Vec::new())
        .map(Request::from_http)
        .unwrap();
    let response = service.handle(get, &context).unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.body(), &Bytes::from_static(b"draft"));
}

#[test]
fn propfind_href_round_trips_for_literal_uri_delimiters() {
    let (_directory, service) = persistent_service();
    let context = WebDavRequestContext::default();

    let mkcol = http::Request::builder()
        .method("MKCOL")
        .uri("/docs")
        .body(Vec::new())
        .map(Request::from_http)
        .unwrap();
    assert_eq!(service.handle(mkcol, &context).unwrap().status(), 201);
    // `?` is a reserved filename character on Windows, so that case is only
    // exercised where the filesystem permits it.
    let cases = [
        ("review#draft.txt", "hash", "review%23draft.txt"),
        #[cfg(not(windows))]
        ("question?draft.txt", "question", "question%3Fdraft.txt"),
    ];
    for (name, body, _) in cases {
        let resource = ResourceId::from_literal(&format!("/docs/{name}")).expect("literal name");
        assert!(service.store.put(&resource, body.as_bytes(), None).unwrap());
    }

    let propfind = http::Request::builder()
        .method("PROPFIND")
        .uri("/docs")
        .header("depth", "1")
        .body(Vec::new())
        .map(Request::from_http)
        .unwrap();
    let response = service.handle(propfind, &context).unwrap();
    let body = String::from_utf8(response.into_head_and_body().1).unwrap();
    for (_, _, expected_href) in cases {
        assert!(
            body.contains(&format!("<D:href>/docs/{expected_href}</D:href>")),
            "unexpected multistatus: {body}"
        );
    }

    for (_, body, expected_href) in cases {
        let href = format!("/docs/{expected_href}");
        let get = http::Request::builder()
            .method("GET")
            .uri(href.as_str())
            .body(Vec::new())
            .map(Request::from_http)
            .unwrap();
        let response = service.handle(get, &context).unwrap();
        assert_eq!(response.status(), 200, "GET {href}");
        assert_eq!(response.body(), &Bytes::from(body.to_string()));
    }
}

#[test]
fn owned_request_headers_preserve_first_value_and_xml_body_limit() {
    let (_directory, service) = persistent_service();
    let context = WebDavRequestContext::default();
    let request = |first: &str, second: &str, body: Vec<u8>| {
        Request::from_http(
            http::Request::builder()
                .method("PROPFIND")
                .uri("/")
                .header("depth", first)
                .header("depth", second)
                .body(body)
                .unwrap(),
        )
    };
    assert_eq!(
        service
            .handle(request("0", "invalid", Vec::new()), &context)
            .unwrap()
            .status(),
        StatusCode::MULTI_STATUS
    );
    assert!(
        service
            .handle(request("invalid", "0", Vec::new()), &context)
            .is_err()
    );
    assert_eq!(
        service
            .handle(request("0", "1", vec![b' '; 64 * 1024 + 1]), &context)
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert!(reject_unsafe_xml(&vec![b' '; 64 * 1024]).is_ok());
}

#[test]
fn preparsed_resource_preserves_mounted_origin_semantics() {
    let directory = tempdir().unwrap();
    let data = FileSystemDataStore::open(directory.path().join("data")).unwrap();
    let metadata = RedbMetadataStore::open(directory.path().join("metadata.redb")).unwrap();
    let store = PersistentWebDavStore::new(data, metadata);
    store
        .put(
            &ResourceId::parse("/report.txt").unwrap(),
            b"report",
            Some("text/plain"),
        )
        .unwrap();
    let service = WebDavService::new(Arc::new(store));
    let resource = service.resource_for_path("/report.txt").unwrap();
    let cached = service.resource_for_path("/report.txt").unwrap();
    assert!(resource.is_same_resource(&cached));

    let request = http::Request::builder()
        .method("GET")
        .uri("/dav/report.txt")
        .body(Vec::new())
        .map(Request::from_http)
        .unwrap();
    let response = service
        .handle_bytes_for_resource(request, &WebDavRequestContext::default(), resource)
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_head_and_body().1,
        Bytes::from_static(b"report")
    );
}

#[test]
fn property_update_rejects_entities_and_protected_live_properties() {
    assert!(
        parse_property_update(
            br#"<!DOCTYPE x [<!ENTITY e "x">]><D:propertyupdate xmlns:D="DAV:"/>"#
        )
        .is_err()
    );
    let patch = parse_property_update(
            br#"<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><D:getetag>x</D:getetag></D:prop></D:set></D:propertyupdate>"#,
        )
        .unwrap();
    assert!(patch.set.iter().any(is_protected_live_property));
}

#[test]
fn basicsearch_filters_by_dead_property_and_stays_within_scope() {
    let (_directory, service) = persistent_service();
    let context = WebDavRequestContext::default();
    for path in ["/docs", "/private"] {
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
    for path in [
        "/docs/report.txt",
        "/docs/public.txt",
        "/private/secret.txt",
    ] {
        service
            .handle(
                http::Request::builder()
                    .method("PUT")
                    .uri(path)
                    .body(b"content".to_vec())
                    .map(Request::from_http)
                    .unwrap(),
                &context,
            )
            .unwrap();
    }
    service
        .store
        .set_properties(
            &ResourceId::parse("/docs/report.txt").unwrap(),
            &[DeadProperty {
                namespace: "urn:test".to_owned(),
                name: "classification".to_owned(),
                value_xml: "internal".to_owned(),
            }],
        )
        .unwrap();
    let request = http::Request::builder()
            .method("SEARCH")
            .uri("/docs")
            .body(br#"<D:searchrequest xmlns:D="DAV:" xmlns:X="urn:test"><D:basicsearch><D:select><D:allprop/></D:select><D:from><D:scope><D:href>/docs</D:href><D:depth>infinity</D:depth></D:scope></D:from><D:where><D:eq><D:prop><X:classification/></D:prop><D:literal>internal</D:literal></D:eq></D:where></D:basicsearch></D:searchrequest>"#.to_vec()).map(Request::from_http)
            .unwrap();
    let response = service.handle(request, &context).unwrap();
    assert_eq!(response.status(), StatusCode::MULTI_STATUS);
    let body = String::from_utf8(response.into_head_and_body().1).unwrap();
    assert!(body.contains("/docs/report.txt"));
    assert!(!body.contains("/docs/public.txt"));
    assert!(!body.contains("/private/secret.txt"));
    assert!(
            parse_basic_search(
                br#"<D:searchrequest xmlns:D="DAV:"><D:basicsearch><D:from><D:scope><D:href>/docs</D:href></D:scope></D:from><D:where><D:like/></D:where></D:basicsearch></D:searchrequest>"#,
                32,
            )
            .is_err()
        );
}

#[test]
fn dav_propfind_and_search_do_not_disclose_unreadable_members() {
    let (_directory, service) = persistent_service();
    let anonymous = WebDavRequestContext::default();
    let bob = WebDavRequestContext {
        subject: Some("bob".to_owned()),
        ..Default::default()
    };
    let acl = |principal: &str| {
        format!(
                r#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>{principal}</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>"#
            )
            .into_bytes()
    };
    assert_eq!(
        service
            .handle(
                http::Request::builder()
                    .method("MKCOL")
                    .uri("/open")
                    .body(Vec::new())
                    .map(Request::from_http)
                    .unwrap(),
                &anonymous
            )
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    for name in ["list.txt", "secret.txt"] {
        assert_eq!(
            service
                .handle(
                    http::Request::builder()
                        .method("PUT")
                        .uri(format!("/open/{name}"))
                        .body(b"needle".to_vec())
                        .map(Request::from_http)
                        .unwrap(),
                    &anonymous
                )
                .unwrap()
                .status(),
            StatusCode::CREATED
        );
    }
    // bob may read the collection; the member's own ACL denies him.
    let alice = WebDavRequestContext {
        subject: Some("alice".to_owned()),
        ..Default::default()
    };
    let collection_acl = br#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>alice</D:href></D:principal><D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace><D:ace><D:principal><D:href>bob</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>"#.to_vec();
    let send = status_sender(&service);
    assert_eq!(
        send("ACL", "/open", collection_acl, &anonymous),
        StatusCode::OK
    );
    assert_eq!(
        send("ACL", "/open/secret.txt", acl("alice"), &alice),
        StatusCode::OK
    );
    // Depth:1 PROPFIND on the collection discloses only readable members.
    let propfind = service
        .handle(
            http::Request::builder()
                .method("PROPFIND")
                .uri("/open")
                .header("depth", "1")
                .body(Vec::new())
                .map(Request::from_http)
                .unwrap(),
            &bob,
        )
        .unwrap();
    assert_eq!(propfind.status(), StatusCode::MULTI_STATUS);
    let propfind_body = String::from_utf8_lossy(&propfind.into_head_and_body().1).into_owned();
    assert!(propfind_body.contains("list.txt"));
    assert!(!propfind_body.contains("secret.txt"));
    let search =
            br#"<D:searchrequest xmlns:D="DAV:"><D:basicsearch><D:from><D:scope><D:href>/open</D:href></D:scope></D:from><D:where><D:contains>needle</D:contains></D:where></D:basicsearch></D:searchrequest>"#;
    let response = service
        .handle(
            http::Request::builder()
                .method("SEARCH")
                .uri("/open")
                .body(search.to_vec())
                .map(Request::from_http)
                .unwrap(),
            &bob,
        )
        .unwrap();
    assert_eq!(response.status(), StatusCode::MULTI_STATUS);
    let body = String::from_utf8_lossy(&response.into_head_and_body().1).into_owned();
    assert!(body.contains("list.txt"));
    assert!(!body.contains("secret.txt"));
}
