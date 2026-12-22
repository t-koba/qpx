use super::*;
use hyper::Request;

fn request(method: Method, incremental: Option<&str>, body: Body) -> OwnerRequest<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri("http://example.com/search");
    if let Some(value) = incremental {
        builder = builder.header("incremental", value);
    }
    OwnerRequest::from_http(builder.body(body).unwrap())
}

#[tokio::test]
async fn incremental_true_query_refuses_before_reading_body() {
    // An unread channel body with a live sender would time out if any
    // whole-body buffering were attempted.
    let (_sender, body) = Body::channel();
    let result = prepare_query_aware_cache_key_pair(
        request(Method::QUERY, Some("?1"), body),
        Some(&crate::test_util::cache_test_policy()),
        "http",
        1024,
        Duration::from_millis(20),
    )
    .await;
    assert!(matches!(
        result,
        Err(QueryCacheKeyPrepareError::IncrementalRefused)
    ));
}

#[tokio::test]
async fn incremental_true_query_allows_an_already_ended_body() {
    let (req, lookup, target) = prepare_query_aware_cache_key_pair(
        request(Method::QUERY, Some("?1"), Body::empty()),
        Some(&crate::test_util::cache_test_policy()),
        "http",
        1024,
        Duration::from_millis(20),
    )
    .await
    .expect("an ended body requires no incremental buffering");
    let lookup_digest = lookup.expect("lookup key").content_digest;
    assert_eq!(lookup_digest, target.expect("target key").content_digest);
    assert!(
        lookup_digest
            .expect("empty-query digest")
            .starts_with("sha-256:")
    );
    let (_, mut body) = req.into_head_and_body();
    assert!(body.data().await.is_none());
}

#[tokio::test]
async fn other_incremental_values_and_absence_keep_query_buffering() {
    for value in [
        None,
        Some("?0"),
        Some("not-boolean"),
        Some("1"),
        Some("?1, ?0"),
    ] {
        let (req, lookup, target) = prepare_query_aware_cache_key_pair(
            request(Method::QUERY, value, Body::from("select 1")),
            Some(&crate::test_util::cache_test_policy()),
            "http",
            1024,
            Duration::from_millis(20),
        )
        .await
        .expect("query body must still be buffered");
        let digest = lookup.expect("lookup key").content_digest;
        assert_eq!(digest, target.expect("target key").content_digest);
        assert!(digest.expect("digest").starts_with("sha-256:"));
        let (_, mut body) = req.into_head_and_body();
        let mut replayed = Vec::new();
        while let Some(chunk) = body.data().await {
            replayed.extend_from_slice(&chunk.expect("body chunk"));
        }
        assert_eq!(replayed, b"select 1");
    }
}

#[tokio::test]
async fn incremental_true_is_ignored_off_the_query_cache_buffering_path() {
    let (_sender, body) = Body::channel();
    let (_, lookup, target) = prepare_query_aware_cache_key_pair(
        request(Method::GET, Some("?1"), body),
        Some(&crate::test_util::cache_test_policy()),
        "http",
        1024,
        Duration::from_millis(20),
    )
    .await
    .expect("non-QUERY must not be refused");
    assert!(lookup.expect("lookup key").content_digest.is_none());
    assert!(target.expect("target key").content_digest.is_none());

    let (_sender, body) = Body::channel();
    let (_, lookup, target) = prepare_query_aware_cache_key_pair(
        request(Method::QUERY, Some("?1"), body),
        None,
        "http",
        1024,
        Duration::from_millis(20),
    )
    .await
    .expect("cache-disabled route must not be refused");
    assert!(lookup.is_none() && target.is_none());
}
