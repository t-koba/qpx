use super::*;

#[test]
fn verified_acl_context_can_deny_before_store_access() {
    let directory = tempdir().unwrap();
    let data = FileSystemDataStore::open(directory.path().join("data")).unwrap();
    let metadata = RedbMetadataStore::open(directory.path().join("metadata.redb")).unwrap();
    let service = WebDavService::new(Arc::new(PersistentWebDavStore::new(data, metadata)))
        .with_authorizer(|context, _, _| {
            if context.entitlements.iter().any(|value| value == "dav:read") {
                AclDecision::Allow
            } else {
                AclDecision::Deny
            }
        });
    let request = http::Request::builder()
        .method("GET")
        .uri("/secret")
        .body(Vec::new())
        .map(Request::from_http)
        .unwrap();
    assert_eq!(
        service
            .handle(request, &WebDavRequestContext::default())
            .unwrap()
            .status(),
        403
    );
}

#[test]
fn dav_acl_on_collection_inherits_to_members() {
    let (_directory, service) = persistent_service();
    let anonymous = WebDavRequestContext::default();
    let alice = subject_context("alice");
    let bob = subject_context("bob");
    let send = |method: &str,
                uri: &str,
                headers: &[(&str, &str)],
                body: Vec<u8>,
                context: &WebDavRequestContext| {
        let mut request = http::Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        service
            .handle(request.body(body).map(Request::from_http).unwrap(), context)
            .unwrap()
            .status()
    };
    assert_eq!(
        send("MKCOL", "/docs", &[], Vec::new(), &anonymous),
        StatusCode::CREATED
    );
    assert_eq!(
        send(
            "PUT",
            "/docs/secret.txt",
            &[],
            b"secret".to_vec(),
            &anonymous
        ),
        StatusCode::CREATED
    );
    assert_eq!(
        send("PUT", "/outside.txt", &[], b"outside".to_vec(), &anonymous),
        StatusCode::CREATED
    );
    let collection_acl = br#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>alice</D:href></D:principal><D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace></D:acl>"#.to_vec();
    assert_eq!(
        send("ACL", "/docs", &[], collection_acl, &anonymous),
        StatusCode::OK
    );
    // Members inherit the collection policy: alice may read, bob may not.
    assert_eq!(
        send("GET", "/docs/secret.txt", &[], Vec::new(), &alice),
        StatusCode::OK
    );
    assert_eq!(
        send("GET", "/docs/secret.txt", &[], Vec::new(), &bob),
        StatusCode::FORBIDDEN
    );
    // Writes into the collection are gated too: creation, delete, and the
    // destination of a copy or move.
    assert_eq!(
        send("PUT", "/docs/new.txt", &[], b"new".to_vec(), &bob),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send("DELETE", "/docs/secret.txt", &[], Vec::new(), &bob),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            "COPY",
            "/outside.txt",
            &[("destination", "/docs/copied.txt")],
            Vec::new(),
            &bob
        ),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            "MOVE",
            "/outside.txt",
            &[("destination", "/docs/moved.txt")],
            Vec::new(),
            &bob
        ),
        StatusCode::FORBIDDEN
    );
    // A member's own policy replaces the nearest ancestor's.
    let member_acl = br#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>bob</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>"#.to_vec();
    assert_eq!(
        send("ACL", "/docs/secret.txt", &[], member_acl, &alice),
        StatusCode::OK
    );
    assert_eq!(
        send("GET", "/docs/secret.txt", &[], Vec::new(), &bob),
        StatusCode::OK
    );
    assert_eq!(
        send("GET", "/docs/secret.txt", &[], Vec::new(), &alice),
        StatusCode::FORBIDDEN
    );
}

#[test]
fn dav_acl_policy_is_not_writable_as_a_dead_property() {
    let (_directory, service) = persistent_service();
    let anonymous = WebDavRequestContext::default();
    let alice = subject_context("alice");
    let bob = subject_context("bob");
    let send = status_sender(&service);
    assert_eq!(
        send("MKCOL", "/c", Vec::new(), &anonymous),
        StatusCode::CREATED
    );
    let collection_acl = br#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>alice</D:href></D:principal><D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace><D:ace><D:principal><D:href>bob</D:href></D:principal><D:grant><D:privilege><D:write/></D:privilege></D:grant></D:ace></D:acl>"#.to_vec();
    assert_eq!(
        send("ACL", "/c", collection_acl, &anonymous),
        StatusCode::OK
    );
    assert_eq!(
        send("PUT", "/c/member.txt", b"member".to_vec(), &alice),
        StatusCode::CREATED
    );
    // bob has Write on the collection but not WriteAcl: neither a property
    // update nor an extended collection creation may set the policy.
    let escalation = br#"<D:propertyupdate xmlns:D="DAV:" xmlns:Q="urn:qpx:webdav:internal"><D:set><D:prop><Q:acl-policy-v1>{"entries":[{"principal":{"href":"bob"},"grant":true,"privileges":["all"]}]}</Q:acl-policy-v1></D:prop></D:set></D:propertyupdate>"#.to_vec();
    assert_eq!(
        send("PROPPATCH", "/c", escalation, &bob),
        StatusCode::FORBIDDEN
    );
    let mkcol = br#"<D:mkcol xmlns:D="DAV:" xmlns:Q="urn:qpx:webdav:internal"><D:set><D:prop><Q:acl-policy-v1>{"entries":[]}</Q:acl-policy-v1></D:prop></D:set></D:mkcol>"#.to_vec();
    let mkcol_status = service
        .handle(
            http::Request::builder()
                .method("MKCOL")
                .uri("/c/sub")
                .header("content-type", "application/xml")
                .body(mkcol)
                .map(Request::from_http)
                .unwrap(),
            &bob,
        )
        .unwrap()
        .status();
    assert_eq!(mkcol_status, StatusCode::FORBIDDEN);
    // The enforced policy is unchanged.
    assert_eq!(
        send("GET", "/c/member.txt", Vec::new(), &bob),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send("GET", "/c/member.txt", Vec::new(), &alice),
        StatusCode::OK
    );
}

#[test]
fn dav_copy_carries_acl_only_with_write_acl_at_destination() {
    let (_directory, service) = persistent_service();
    let anonymous = WebDavRequestContext::default();
    let alice = subject_context("alice");
    let bob = subject_context("bob");
    let send = status_sender(&service);
    let copy = destination_sender(&service, "COPY", None);
    assert_eq!(
        send("MKCOL", "/vault", Vec::new(), &anonymous),
        StatusCode::CREATED
    );
    let vault_acl = br#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>alice</D:href></D:principal><D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace><D:ace><D:principal><D:href>bob</D:href></D:principal><D:grant><D:privilege><D:write/></D:privilege></D:grant></D:ace></D:acl>"#.to_vec();
    assert_eq!(send("ACL", "/vault", vault_acl, &anonymous), StatusCode::OK);
    for name in ["plain.txt", "secret.txt"] {
        assert_eq!(
            send("PUT", &format!("/{name}"), b"content".to_vec(), &anonymous),
            StatusCode::CREATED
        );
    }
    let secret_acl = br#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>alice</D:href></D:principal><D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace><D:ace><D:principal><D:href>bob</D:href></D:principal><D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace></D:acl>"#.to_vec();
    assert_eq!(
        send("ACL", "/secret.txt", secret_acl, &anonymous),
        StatusCode::OK
    );
    // A resource without ACL metadata copies for a Write principal.
    assert_eq!(
        copy("/plain.txt", "/vault/plain-copy.txt", &bob),
        StatusCode::CREATED
    );
    // Carrying the source ACL would need WriteAcl at the destination.
    assert_eq!(
        copy("/secret.txt", "/vault/secret-copy.txt", &bob),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send("GET", "/vault/secret-copy.txt", Vec::new(), &alice),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        copy("/secret.txt", "/vault/secret-copy.txt", &alice),
        StatusCode::CREATED
    );
}

#[test]
fn dav_move_preserves_destination_acl_with_write_only() {
    let directory = tempdir().unwrap();
    let metadata_path = directory.path().join("metadata.redb");
    let destination = ResourceId::parse("/destination.txt").unwrap();
    let empty_destination = ResourceId::parse("/empty-destination.txt").unwrap();
    let acl_properties = |properties: Vec<DeadProperty>| {
        properties
            .into_iter()
            .filter(|property| is_acl_property(&property.namespace, &property.name))
            .map(|property| (property.namespace, property.name, property.value_xml))
            .collect::<Vec<_>>()
    };
    let (before, after, empty_after) = {
        let data = FileSystemDataStore::open(directory.path().join("data")).unwrap();
        let metadata = RedbMetadataStore::open(&metadata_path).unwrap();
        let service = WebDavService::new(Arc::new(PersistentWebDavStore::new(data, metadata)));
        let anonymous = WebDavRequestContext::default();
        let alice = WebDavRequestContext {
            subject: Some("alice".to_owned()),
            ..Default::default()
        };
        let bob = WebDavRequestContext {
            subject: Some("bob".to_owned()),
            ..Default::default()
        };
        let send = status_sender(&service);
        let move_to = destination_sender(&service, "MOVE", None);
        assert_eq!(
            send("PUT", "/source.txt", b"source".to_vec(), &anonymous),
            StatusCode::CREATED
        );
        assert_eq!(
            send(
                "PUT",
                "/destination.txt",
                b"destination".to_vec(),
                &anonymous
            ),
            StatusCode::CREATED
        );
        let destination_acl = br#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>alice</D:href></D:principal><D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace><D:ace><D:principal><D:href>bob</D:href></D:principal><D:grant><D:privilege><D:write/></D:privilege></D:grant></D:ace></D:acl>"#.to_vec();
        assert_eq!(
            send("ACL", "/destination.txt", destination_acl, &alice),
            StatusCode::OK
        );
        let marker = br#"<D:propertyupdate xmlns:D="DAV:" xmlns:T="urn:test"><D:set><D:prop><T:marker>source</T:marker></D:prop></D:set></D:propertyupdate>"#.to_vec();
        assert_eq!(
            send("PROPPATCH", "/source.txt", marker, &anonymous),
            StatusCode::MULTI_STATUS
        );
        let before = acl_properties(service.store.properties(&destination).unwrap());
        assert_eq!(before.len(), 2);
        // bob has Write at the destination but not WriteAcl: the move may
        // neither replace nor remove the destination's ACL metadata.
        assert_eq!(
            move_to("/source.txt", "/destination.txt", &bob),
            StatusCode::NO_CONTENT
        );
        let after = service.store.properties(&destination).unwrap();
        assert!(
            after
                .iter()
                .any(|property| property.namespace == "urn:test" && property.name == "marker")
        );
        // A move of a property-less source onto a property-less
        // destination removes the destination row instead of leaving redb
        // and the snapshot disagreeing.
        assert_eq!(
            send("PUT", "/empty-source.txt", b"source".to_vec(), &anonymous),
            StatusCode::CREATED
        );
        assert_eq!(
            send(
                "PUT",
                "/empty-destination.txt",
                b"destination".to_vec(),
                &anonymous
            ),
            StatusCode::CREATED
        );
        let stale = br#"<D:propertyupdate xmlns:D="DAV:" xmlns:T="urn:test"><D:set><D:prop><T:stale>destination</T:stale></D:prop></D:set></D:propertyupdate>"#.to_vec();
        assert_eq!(
            send("PROPPATCH", "/empty-destination.txt", stale, &anonymous),
            StatusCode::MULTI_STATUS
        );
        assert_eq!(
            service.store.properties(&empty_destination).unwrap().len(),
            1
        );
        assert_eq!(
            move_to("/empty-source.txt", "/empty-destination.txt", &bob),
            StatusCode::NO_CONTENT
        );
        let empty_after = service.store.properties(&empty_destination).unwrap();
        (before, after, empty_after)
    };
    assert_eq!(acl_properties(after), before);
    assert!(empty_after.is_empty());
    // Restart consistency: redb holds the same property lists the
    // in-memory snapshot served before the restart.
    let reopened = RedbMetadataStore::open(&metadata_path).unwrap();
    assert_eq!(
        acl_properties(reopened.properties(&destination).unwrap()),
        before
    );
    assert!(reopened.properties(&empty_destination).unwrap().is_empty());
}

#[test]
fn dav_copy_depth_zero_collection_preserves_destination_acl_with_write_only() {
    let directory = tempdir().unwrap();
    let metadata_path = directory.path().join("metadata.redb");
    let destination = ResourceId::parse("/destination").unwrap();
    let transplant = ResourceId::parse("/transplant").unwrap();
    let source_acl_resource = ResourceId::parse("/source-acl").unwrap();
    let acl_properties = |properties: Vec<DeadProperty>| {
        properties
            .into_iter()
            .filter(|property| is_acl_property(&property.namespace, &property.name))
            .map(|property| (property.namespace, property.name, property.value_xml))
            .collect::<Vec<_>>()
    };
    let (destination_before, destination_after, transplant_before, transplant_after, source_acl) = {
        let data = FileSystemDataStore::open(directory.path().join("data")).unwrap();
        let metadata = RedbMetadataStore::open(&metadata_path).unwrap();
        let service = WebDavService::new(Arc::new(PersistentWebDavStore::new(data, metadata)));
        let anonymous = WebDavRequestContext::default();
        let alice = WebDavRequestContext {
            subject: Some("alice".to_owned()),
            ..Default::default()
        };
        let bob = WebDavRequestContext {
            subject: Some("bob".to_owned()),
            ..Default::default()
        };
        let send = status_sender(&service);
        let copy_depth_zero = destination_sender(&service, "COPY", Some("0"));
        for collection in ["/destination", "/transplant", "/source"] {
            assert_eq!(
                send("MKCOL", collection, Vec::new(), &anonymous),
                StatusCode::CREATED
            );
        }
        let destination_acl = br#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>alice</D:href></D:principal><D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace><D:ace><D:principal><D:href>bob</D:href></D:principal><D:grant><D:privilege><D:write/></D:privilege></D:grant></D:ace></D:acl>"#.to_vec();
        for collection in ["/destination", "/transplant"] {
            assert_eq!(
                send("ACL", collection, destination_acl.clone(), &anonymous),
                StatusCode::OK
            );
        }
        let destination_before = acl_properties(service.store.properties(&destination).unwrap());
        let transplant_before = acl_properties(service.store.properties(&transplant).unwrap());
        assert_eq!(destination_before.len(), 2);
        assert_eq!(transplant_before.len(), 2);
        // bob has Write at the destination but not WriteAcl: a depth-0
        // overwrite may not remove the destination's ACL metadata.
        assert_eq!(
            copy_depth_zero("/source", "/destination", &bob),
            StatusCode::NO_CONTENT
        );
        let destination_after = acl_properties(service.store.properties(&destination).unwrap());
        assert_eq!(
            send("MKCOL", "/source-acl", Vec::new(), &anonymous),
            StatusCode::CREATED
        );
        let source_acl_body = br#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>alice</D:href></D:principal><D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace><D:ace><D:principal><D:href>bob</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>"#.to_vec();
        assert_eq!(
            send("ACL", "/source-acl", source_acl_body, &anonymous),
            StatusCode::OK
        );
        let source_acl = acl_properties(service.store.properties(&source_acl_resource).unwrap());
        // A source that carries its own ACL is transplanted when the
        // principal holds WriteAcl at the destination.
        assert_eq!(
            copy_depth_zero("/source-acl", "/transplant", &alice),
            StatusCode::NO_CONTENT
        );
        let transplant_after = acl_properties(service.store.properties(&transplant).unwrap());
        (
            destination_before,
            destination_after,
            transplant_before,
            transplant_after,
            source_acl,
        )
    };
    assert_eq!(destination_after, destination_before);
    assert_eq!(transplant_after, source_acl);
    assert_ne!(transplant_after, transplant_before);
    // Restart consistency: redb holds the same ACL metadata served before.
    let reopened = RedbMetadataStore::open(&metadata_path).unwrap();
    assert_eq!(
        acl_properties(reopened.properties(&destination).unwrap()),
        destination_before
    );
    assert_eq!(
        acl_properties(reopened.properties(&transplant).unwrap()),
        source_acl
    );
}

#[test]
fn dav_version_restore_keeps_acl_metadata() {
    let (_directory, service) = persistent_service();
    let anonymous = WebDavRequestContext::default();
    let alice = subject_context("alice");
    let bob = subject_context("bob");
    let send = status_sender(&service);
    let policy = |bob_privilege: &str| {
        format!(
                r#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>alice</D:href></D:principal><D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace><D:ace><D:principal><D:href>bob</D:href></D:principal><D:grant><D:privilege><D:{bob_privilege}/></D:privilege></D:grant></D:ace></D:acl>"#
            )
            .into_bytes()
    };
    assert_eq!(
        send("PUT", "/doc.txt", b"v1".to_vec(), &anonymous),
        StatusCode::CREATED
    );
    assert_eq!(
        send("ACL", "/doc.txt", policy("all"), &anonymous),
        StatusCode::OK
    );
    assert_eq!(
        send("VERSION-CONTROL", "/doc.txt", Vec::new(), &bob),
        StatusCode::OK
    );
    assert_eq!(
        send("CHECKOUT", "/doc.txt", Vec::new(), &bob),
        StatusCode::OK
    );
    assert_eq!(
        send("CHECKIN", "/doc.txt", Vec::new(), &bob),
        StatusCode::CREATED
    );
    let resource = service.resource_for_path("/doc.txt").unwrap();
    let version = service.store.versions(&resource).unwrap()[0]
        .version_name
        .clone();
    assert_eq!(
        send("CHECKOUT", "/doc.txt", Vec::new(), &alice),
        StatusCode::OK
    );
    assert_eq!(
        send("ACL", "/doc.txt", policy("write"), &alice),
        StatusCode::OK
    );
    let acl_properties = || {
        service
            .store
            .properties(&resource)
            .unwrap()
            .into_iter()
            .filter(|property| is_acl_property(&property.namespace, &property.name))
            .map(|property| (property.namespace, property.name, property.value_xml))
            .collect::<Vec<_>>()
    };
    let before = acl_properties();
    // A version captured with a broader ACL must not restore it: ACL
    // metadata is written only by the ACL method.
    let update = service
        .handle(
            http::Request::builder()
                .method("UPDATE")
                .uri("/doc.txt")
                .header("version-name", &version)
                .body(Vec::new())
                .map(Request::from_http)
                .unwrap(),
            &bob,
        )
        .unwrap();
    assert_eq!(update.status(), StatusCode::OK);
    assert_eq!(acl_properties(), before);
}

#[test]
fn dav_acl_uses_verified_identity_and_deny_precedence() {
    let (_directory, service) = persistent_service();
    service
        .handle(
            http::Request::builder()
                .method("PUT")
                .uri("/report.txt")
                .body(b"report".to_vec())
                .map(Request::from_http)
                .unwrap(),
            &WebDavRequestContext::default(),
        )
        .unwrap();
    let acl = http::Request::builder()
            .method("ACL")
            .uri("/report.txt")
            .body(br#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>alice</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace><D:ace><D:principal><D:all/></D:principal><D:deny><D:privilege><D:write/></D:privilege></D:deny></D:ace></D:acl>"#.to_vec()).map(Request::from_http)
            .unwrap();
    assert_eq!(
        service
            .handle(acl, &WebDavRequestContext::default())
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let alice = subject_context("alice");
    let bob = subject_context("bob");
    assert_eq!(
        service
            .handle(
                http::Request::builder()
                    .method("GET")
                    .uri("/report.txt")
                    .body(Vec::new())
                    .map(Request::from_http)
                    .unwrap(),
                &alice,
            )
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        service
            .handle(
                http::Request::builder()
                    .method("GET")
                    .uri("/report.txt")
                    .body(Vec::new())
                    .map(Request::from_http)
                    .unwrap(),
                &bob,
            )
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        service
            .handle(
                http::Request::builder()
                    .method("PUT")
                    .uri("/report.txt")
                    .body(b"changed".to_vec())
                    .map(Request::from_http)
                    .unwrap(),
                &alice,
            )
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
}
