use super::*;

#[tokio::test]
async fn cdn_cache_control_targeting_controls_storage_and_lookup() {
    for (target_cdn, cache_control, cdn, hit) in [
        (false, "max-age=60", "no-store, no-cache", true),
        (true, "max-age=60", "no-store, no-cache", false),
        (true, "no-store, max-age=0", "max-age=60", true),
    ] {
        let request = make_get_request("/cdn-policy");
        let key = CacheRequestKey::for_lookup(&request, "http")
            .unwrap()
            .unwrap();
        let policy = CachePolicyConfig {
            target_cdn_cache_control: target_cdn,
            ..policy()
        };
        let backends = backend_map();
        let mut response = make_response(StatusCode::OK, cache_control, "body");
        response
            .headers_mut()
            .insert(CDN_POLICY_HEADER, cdn.parse().unwrap());
        let forwarded = store_and_drain(
            &request,
            &key,
            &policy,
            response,
            CacheStoreTiming {
                response_delay_secs: 0,
                body_read_timeout: Duration::from_secs(1),
                request_collapse_guard: None,
            },
            &backends,
        )
        .await
        .unwrap();
        assert_eq!(forwarded.headers()[CDN_POLICY_HEADER], cdn);

        let registry = test_revalidations();
        let outcome = lookup(&request, &key, &policy, &backends, &registry)
            .await
            .unwrap();
        if hit {
            let LookupOutcome::Hit(response) = outcome else {
                panic!("expected hit with CDN targeting {target_cdn}: {outcome:?}");
            };
            assert_eq!(
                response.headers().get(&ord(CDN_POLICY_HEADER)).unwrap(),
                cdn
            );
        } else {
            assert!(matches!(outcome, LookupOutcome::Miss), "{outcome:?}");
        }
        if target_cdn && hit {
            // Even if a configured name points at the other policy's exact
            // namespace, its stored freshness must not be used by this cache.
            let generic = CachePolicyConfig {
                target_cdn_cache_control: false,
                namespace: Some(cache_namespace(&policy, "default")),
                ..policy
            };
            assert!(matches!(
                lookup(&request, &key, &generic, &backends, &registry)
                    .await
                    .unwrap(),
                LookupOutcome::Miss
            ));
        }
    }
}

#[tokio::test]
async fn cdn_cache_control_targeting_is_retained_during_304_revalidation() {
    for target_cdn in [false, true] {
        let request = make_get_request("/cdn-revalidation");
        let key = CacheRequestKey::for_lookup(&request, "http")
            .unwrap()
            .unwrap();
        let policy = CachePolicyConfig {
            target_cdn_cache_control: target_cdn,
            ..policy()
        };
        let backends = backend_map();
        let mut response = make_response(StatusCode::OK, "max-age=0", "body");
        response
            .headers_mut()
            .insert(ETAG, "\"v1\"".parse().unwrap());
        response
            .headers_mut()
            .insert(CDN_POLICY_HEADER, "no-cache, max-age=60".parse().unwrap());
        store_and_drain(
            &request,
            &key,
            &policy,
            response,
            CacheStoreTiming {
                response_delay_secs: 0,
                body_read_timeout: Duration::from_secs(1),
                request_collapse_guard: None,
            },
            &backends,
        )
        .await
        .unwrap();

        // HEAD revalidates the cached GET without asynchronous body delivery.
        let head = OwnerRequest::from_http(
            http::Request::builder()
                .method(Method::HEAD)
                .uri("http://example.com/cdn-revalidation")
                .header(HOST, "example.com")
                .body(())
                .unwrap(),
        );
        let head_key = CacheRequestKey::for_lookup(&head, "http").unwrap().unwrap();
        let registry = test_revalidations();
        let outcome = lookup(&head, &head_key, &policy, &backends, &registry)
            .await
            .unwrap();
        let LookupOutcome::Revalidate(state) = outcome else {
            panic!("expected revalidation with CDN targeting {target_cdn}: {outcome:?}");
        };

        let mut not_modified = Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(http::header::ETAG, "\"v1\"")
            .header(CACHE_CONTROL, "max-age=60")
            .header(CDN_POLICY_HEADER, "no-store")
            .body(Body::empty())
            .unwrap();
        let opaque = http::HeaderValue::from_bytes(b"\xff").unwrap();
        if !target_cdn {
            not_modified
                .headers_mut()
                .append(CDN_POLICY_HEADER, opaque.clone());
        }
        let refreshed = revalidate_not_modified(
            &head,
            &policy,
            qpx_core::http_message::Response::from_http(not_modified),
            state,
            0,
            &backends,
        )
        .await
        .unwrap();
        assert_eq!(
            refreshed.headers().get(&ord(CDN_POLICY_HEADER)).unwrap(),
            "no-store"
        );
        let after = lookup(&request, &key, &policy, &backends, &registry)
            .await
            .unwrap();
        if target_cdn {
            assert!(matches!(after, LookupOutcome::Miss), "{after:?}");
        } else {
            let LookupOutcome::Hit(response) = after else {
                panic!("expected refreshed generic hit: {after:?}");
            };
            assert!(
                response
                    .headers()
                    .get_all(&ord(CDN_POLICY_HEADER))
                    .eq([&http::HeaderValue::from_static("no-store"), &opaque,])
            );
        }
    }
}
