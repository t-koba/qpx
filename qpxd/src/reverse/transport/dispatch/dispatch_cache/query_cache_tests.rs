use super::*;
use crate::http::dispatch::cache::buffer_query_for_cache_key;
use http::header::{CONTENT_LOCATION, CONTENT_TYPE};
use hyper::Request;
use qpx_core::http_message::Request as OwnerRequest;

async fn digest(content_type: &str, body: &'static str) -> String {
    digest_with_location(content_type, body, None).await
}

async fn digest_with_location(
    content_type: &str,
    body: &'static str,
    content_location: Option<&str>,
) -> String {
    let mut builder = Request::builder()
        .method(Method::QUERY)
        .uri("https://example.com/search")
        .header(CONTENT_TYPE, content_type);
    if let Some(content_location) = content_location {
        builder = builder.header(CONTENT_LOCATION, content_location);
    }
    let request = OwnerRequest::from_http(builder.body(Body::from(body)).unwrap());
    buffer_query_for_cache_key(request, 1024, std::time::Duration::from_secs(1))
        .await
        .unwrap()
        .1
}

#[test]
fn reverse_incremental_refusal_is_not_implemented_with_proxy_status_error() {
    let audit = DispatchAuditContext::new(
        None,
        crate::http::dispatch::ProxyKind::Reverse,
        None,
        "127.0.0.1:0".parse().unwrap(),
        Method::QUERY,
        None,
        Default::default(),
    );
    let outcome =
        incremental_refused_outcome(&Method::QUERY, http::Version::HTTP_11, "edge.test", &audit)
            .expect("refusal response");
    let ReverseCacheOutcome::Response(response) = outcome else {
        panic!("incremental refusal must produce a response, not continue");
    };
    assert_eq!(response.status(), http::StatusCode::NOT_IMPLEMENTED);
    let name = qpx_core::http_message::OrdinaryHeaderName::try_from("proxy-status")
        .expect("ordinary field name");
    let value =
        qpx_core::http_message::OrdinaryHeaderMut::ordinary_values(response.headers(), &name)
            .next()
            .expect("proxy-status field");
    assert_eq!(
        value.to_str().expect("field text"),
        "edge.test;error=incremental_refused"
    );
}

#[tokio::test]
async fn query_cache_key_buffering_preserves_trailers() {
    // A QUERY body carrying trailers (e.g. Content-Digest as a trailer)
    // must reach upstream intact after cache-key buffering.
    let mut trailer_map = http::HeaderMap::new();
    trailer_map.insert(
        "content-digest",
        "sha-512=:probe:".parse().expect("trailer value"),
    );
    let request = OwnerRequest::from_http(
        Request::builder()
            .method(Method::QUERY)
            .uri("https://example.com/search")
            .header(CONTENT_TYPE, "application/sql")
            .header("trailer", "content-digest")
            .body(Body::replay(
                bytes::Bytes::from_static(b"select 1"),
                Some(trailer_map),
            ))
            .unwrap(),
    );
    let (replayed, _) =
        buffer_query_for_cache_key(request, 1024, std::time::Duration::from_secs(1))
            .await
            .unwrap();
    let (_, mut replayed) = replayed.into_head_and_body();
    let mut content = Vec::new();
    while let Some(chunk) = replayed.data().await {
        content.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(content, b"select 1");
    let trailers = replayed.trailers().await.unwrap().expect("trailers");
    assert_eq!(
        trailers
            .get("content-digest")
            .expect("content-digest trailer"),
        "sha-512=:probe:"
    );
}

#[tokio::test]
async fn query_cache_key_buffering_applies_body_read_timeout() {
    // A stalled QUERY body must fail closed on the selected read timeout
    // instead of waiting for the ingress-layer bound.
    let (_sender, body) = Body::channel();
    let request = OwnerRequest::from_http(
        Request::builder()
            .method(Method::QUERY)
            .uri("https://example.com/search")
            .header(CONTENT_TYPE, "application/sql")
            .body(body)
            .unwrap(),
    );
    let err = buffer_query_for_cache_key(request, 1024, std::time::Duration::from_millis(50))
        .await
        .expect_err("stalled body must time out");
    assert!(
        err.to_string().contains("timed out"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn query_cache_digest_includes_content_and_representation_metadata() {
    let first = digest("application/sql", "select 1").await;
    assert_ne!(first, digest("application/sql", "select 2").await);
    assert_ne!(first, digest("text/plain", "select 1").await);
    assert_eq!(first, digest("application/sql", "select 1").await);
}

#[tokio::test]
async fn query_cache_digest_includes_content_location() {
    let first = digest_with_location("application/sql", "select 1", Some("/queries/a")).await;
    let other_location =
        digest_with_location("application/sql", "select 1", Some("/queries/b")).await;
    let same_location =
        digest_with_location("application/sql", "select 1", Some("/queries/a")).await;
    let absent_location = digest("application/sql", "select 1").await;
    assert_ne!(first, other_location);
    assert_eq!(first, same_location);
    assert_ne!(first, absent_location);
}
