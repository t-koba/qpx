use super::*;

#[test]
fn if_header_requires_exact_lock_token_and_accepts_matching_etag() {
    let (_directory, service) = persistent_service();
    let resource = ResourceId::parse("/locked").unwrap();
    service.store.put(&resource, b"data", None).unwrap();
    let lock = LockRecord {
        token: "opaquelocktoken:test".to_owned(),
        resource: resource.clone(),
        owner_xml: None,
        depth: LockDepth::Zero,
        scope: LockScope::Exclusive,
        expires_unix_seconds: u64::MAX,
    };
    service.store.put_lock(&lock).unwrap();
    let etag = service.store.metadata(&resource).unwrap().unwrap().etag;
    let locks = service.store.locks(&resource, true).unwrap();
    assert!(
        service
            .if_header_satisfied(
                &resource,
                &format!("(<opaquelocktoken:test> [{etag}]) (Not <DAV:no-lock>)"),
                &locks,
            )
            .unwrap()
    );
    assert!(!if_header_tokens("(<opaquelocktoken:testx>)").any(|token| token == lock.token));
}

#[test]
fn delta_v_version_control_checkout_checkin_and_update_restore_content() {
    let (_directory, service) = persistent_service();
    let context = WebDavRequestContext {
        subject: Some("alice".to_owned()),
        ..Default::default()
    };
    service
        .handle(
            http::Request::builder()
                .method("PUT")
                .uri("/versioned.txt")
                .body(b"version one".to_vec())
                .map(Request::from_http)
                .unwrap(),
            &context,
        )
        .unwrap();
    assert_eq!(
        service
            .handle(
                http::Request::builder()
                    .method("VERSION-CONTROL")
                    .uri("/versioned.txt")
                    .body(Vec::new())
                    .map(Request::from_http)
                    .unwrap(),
                &context,
            )
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let first = service
        .store
        .versions(&ResourceId::parse("/versioned.txt").unwrap())
        .unwrap()[0]
        .version_name
        .clone();
    service
        .handle(
            http::Request::builder()
                .method("CHECKOUT")
                .uri("/versioned.txt")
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
                .uri("/versioned.txt")
                .body(b"version two".to_vec())
                .map(Request::from_http)
                .unwrap(),
            &context,
        )
        .unwrap();
    assert_eq!(
        service
            .handle(
                http::Request::builder()
                    .method("CHECKIN")
                    .uri("/versioned.txt")
                    .body(Vec::new())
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
            .store
            .versions(&ResourceId::parse("/versioned.txt").unwrap())
            .unwrap()
            .len(),
        2
    );
    service
        .handle(
            http::Request::builder()
                .method("UPDATE")
                .uri("/versioned.txt")
                .header("version-name", first)
                .body(Vec::new())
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
                    .uri("/versioned.txt")
                    .body(Vec::new())
                    .map(Request::from_http)
                    .unwrap(),
                &context,
            )
            .unwrap()
            .into_head_and_body()
            .1,
        b"version one"
    );
}

#[test]
fn versioned_resource_writes_require_a_matching_checkout() {
    let (_directory, service) = persistent_service();
    let anonymous = WebDavRequestContext::default();
    let alice = subject_context("alice");
    let send = |method: &str, body: Vec<u8>, context: &WebDavRequestContext| {
        service
            .handle(
                http::Request::builder()
                    .method(method)
                    .uri("/versioned.txt")
                    .body(body)
                    .map(Request::from_http)
                    .unwrap(),
                context,
            )
            .unwrap()
            .status()
    };
    assert_eq!(
        send("PUT", b"version one".to_vec(), &anonymous),
        StatusCode::CREATED
    );
    assert_eq!(
        send("VERSION-CONTROL", Vec::new(), &anonymous),
        StatusCode::OK
    );
    // Versioned and not checked out: an anonymous writer has no checkout to
    // match, so it is refused exactly like a named principal.
    assert_eq!(
        send("PUT", b"version two".to_vec(), &anonymous),
        StatusCode::CONFLICT
    );
    assert_eq!(send("CHECKOUT", Vec::new(), &alice), StatusCode::OK);
    assert_eq!(
        send("PUT", b"version two".to_vec(), &alice),
        StatusCode::NO_CONTENT
    );
}
