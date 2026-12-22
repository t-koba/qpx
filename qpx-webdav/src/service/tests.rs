//! WebDAV service behaviour tests.

use super::locking::if_header_tokens;
use super::parse::parse_basic_search;
use super::properties::{is_protected_live_property, parse_property_update};
use super::*;
use crate::{
    FileSystemDataStore, PersistentWebDavStore, RedbMetadataStore, WebDavDataStore,
    WebDavMetadataStore,
};
use tempfile::tempdir;

fn status_sender(
    service: &TestService,
) -> impl Fn(&str, &str, Vec<u8>, &WebDavRequestContext) -> StatusCode + '_ {
    move |method, uri, body, context| {
        service
            .handle(
                http::Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(body)
                    .map(Request::from_http)
                    .unwrap(),
                context,
            )
            .unwrap()
            .status()
    }
}

fn destination_sender<'a>(
    service: &'a TestService,
    method: &'static str,
    depth: Option<&'static str>,
) -> impl Fn(&str, &str, &WebDavRequestContext) -> StatusCode + 'a {
    move |source, destination, context| {
        let mut request = http::Request::builder()
            .method(method)
            .uri(source)
            .header("destination", destination);
        if let Some(depth) = depth {
            request = request.header("depth", depth);
        }
        service
            .handle(
                request.body(Vec::new()).map(Request::from_http).unwrap(),
                context,
            )
            .unwrap()
            .status()
    }
}

fn subject_context(subject: &str) -> WebDavRequestContext {
    WebDavRequestContext {
        subject: Some(subject.to_owned()),
        ..Default::default()
    }
}

type TestService = WebDavService<PersistentWebDavStore<FileSystemDataStore, RedbMetadataStore>>;

fn persistent_service() -> (tempfile::TempDir, TestService) {
    let directory = tempdir().unwrap();
    let data = FileSystemDataStore::open(directory.path().join("data")).unwrap();
    let metadata = RedbMetadataStore::open(directory.path().join("metadata.redb")).unwrap();
    (
        directory,
        WebDavService::new(Arc::new(PersistentWebDavStore::new(data, metadata))),
    )
}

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
fn caldav_validates_objects_and_answers_query_and_free_busy_reports() {
    let (_directory, service) = persistent_service();
    let context = WebDavRequestContext::default();
    let calendar = http::Request::builder()
        .method("MKCALENDAR")
        .uri("/events")
        .body(Vec::new())
        .map(Request::from_http)
        .unwrap();
    assert_eq!(
        service.handle(calendar, &context).unwrap().status(),
        StatusCode::CREATED
    );
    let invalid = http::Request::builder()
        .method("PUT")
        .uri("/events/wrong.ics")
        .header(http::header::CONTENT_TYPE, "application/octet-stream")
        .body(b"invalid".to_vec())
        .map(Request::from_http)
        .unwrap();
    assert_eq!(
        service.handle(invalid, &context).unwrap().status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    let event = b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260711T010000Z\r\nDTEND:20260711T020000Z\r\nCATEGORIES:Hands,Feet\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let put = http::Request::builder()
        .method("PUT")
        .uri("/events/meeting.ics")
        .header(http::header::CONTENT_TYPE, "text/calendar; charset=utf-8")
        .body(event.to_vec())
        .map(Request::from_http)
        .unwrap();
    assert_eq!(
        service.handle(put, &context).unwrap().status(),
        StatusCode::CREATED
    );
    let query = http::Request::builder()
            .method("REPORT")
            .uri("/events")
            .body(br#"<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:time-range start="20260711T000000Z" end="20260712T000000Z"/><C:prop-filter name="CATEGORIES"><C:text-match collation="i;octet">hands</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"#.to_vec()).map(Request::from_http)
            .unwrap();
    let response = service.handle(query, &context).unwrap();
    assert_eq!(response.status(), StatusCode::MULTI_STATUS);
    let query_body = String::from_utf8(response.into_head_and_body().1).unwrap();
    assert!(query_body.contains("meeting.ics"), "{query_body}");
    assert!(query_body.contains("C:calendar-data"), "{query_body}");
    assert!(query_body.contains("BEGIN:VCALENDAR"), "{query_body}");
    let free_busy = http::Request::builder()
            .method("REPORT")
            .uri("/events")
            .body(br#"<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:time-range start="20260711T000000Z" end="20260712T000000Z"/></C:free-busy-query>"#.to_vec()).map(Request::from_http)
            .unwrap();
    let response = service.handle(free_busy, &context).unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = String::from_utf8(response.into_head_and_body().1).unwrap();
    assert!(body.contains("FREEBUSY:20260711T010000Z/20260711T020000Z"));
}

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

#[test]
fn caldav_reports_do_not_disclose_unreadable_members() {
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
    };
    assert_eq!(
        send("MKCALENDAR", "/events", &[], Vec::new(), &anonymous).status(),
        StatusCode::CREATED
    );
    let event = b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260711T010000Z\r\nDTEND:20260711T020000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    assert_eq!(
        send(
            "PUT",
            "/events/meeting.ics",
            &[("content-type", "text/calendar; charset=utf-8")],
            event.to_vec(),
            &anonymous
        )
        .status(),
        StatusCode::CREATED
    );
    let acl = br#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>alice</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>"#.to_vec();
    assert_eq!(
        send("ACL", "/events/meeting.ics", &[], acl, &anonymous).status(),
        StatusCode::OK
    );
    assert_eq!(
        send("GET", "/events/meeting.ics", &[], Vec::new(), &bob).status(),
        StatusCode::FORBIDDEN
    );
    let query = br#"<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:time-range start="20260711T000000Z" end="20260712T000000Z"/></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"#.to_vec();
    let free_busy = br#"<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:time-range start="20260711T000000Z" end="20260712T000000Z"/></C:free-busy-query>"#.to_vec();
    let response = send("REPORT", "/events", &[], query.clone(), &bob);
    assert_eq!(response.status(), StatusCode::MULTI_STATUS);
    let body = String::from_utf8(response.into_head_and_body().1).unwrap();
    assert!(!body.contains("meeting.ics"), "{body}");
    assert!(!body.contains("BEGIN:VCALENDAR"), "{body}");
    let response = send("REPORT", "/events", &[], free_busy.clone(), &bob);
    assert_eq!(response.status(), StatusCode::OK);
    let body = String::from_utf8(response.into_head_and_body().1).unwrap();
    assert!(!body.contains("FREEBUSY:2026"), "{body}");
    // A member the requester may read is still listed.
    let response = send("REPORT", "/events", &[], query, &alice);
    let body = String::from_utf8(response.into_head_and_body().1).unwrap();
    assert!(body.contains("meeting.ics"), "{body}");
    let response = send("REPORT", "/events", &[], free_busy, &alice);
    let body = String::from_utf8(response.into_head_and_body().1).unwrap();
    assert!(
        body.contains("FREEBUSY:20260711T010000Z/20260711T020000Z"),
        "{body}"
    );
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
