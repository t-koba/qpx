use super::*;
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, TRANSFER_ENCODING};

#[tokio::test]
async fn reverse_request_template_times_out_idle_body() {
    let (_sender, body) = Body::channel();
    let req = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::POST)
            .uri("http://example.test/upload")
            .body(body)
            .expect("request"),
    );

    let err = match ReverseRequestTemplate::from_request(req, 1024, Duration::from_millis(10)).await
    {
        Ok(_) => panic!("idle body must time out"),
        Err(err) => err,
    };

    assert!(err.to_string().contains("timed out"));
}

#[tokio::test]
async fn bodyless_template_replays_without_a_recorder_task() {
    let req = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::GET)
            .uri("http://example.test/resource")
            .header("x-test", "value")
            .body(Body::empty())
            .expect("request"),
    );

    let replay = ReverseRequestTemplate::without_body(&req)
        .build()
        .expect("replay request");

    assert_eq!(replay.method(), http::Method::GET);
    assert_eq!(replay.uri(), "http://example.test/resource");
    assert_eq!(
        replay
            .headers()
            .get(&OrdinaryHeaderName::try_from("x-test").unwrap())
            .unwrap()
            .to_str()
            .unwrap(),
        "value"
    );
    assert!(replay.into_head_and_body().1.data().await.is_none());
}

#[test]
fn pre_header_retry_allows_small_declared_body_within_threshold() {
    let req = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::PUT)
            .uri("http://example.test/upload")
            .header(CONTENT_LENGTH, "16")
            .body(Body::from("0123456789abcdef"))
            .expect("request"),
    );
    assert!(request_is_retryable(&req, &http::Method::PUT, 16));
    assert!(!request_is_retryable(&req, &http::Method::PUT, 15));
}

#[test]
fn a_comma_list_of_equal_members_declares_one_length() {
    let req = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::PUT)
            .uri("http://example.test/upload")
            .header(CONTENT_LENGTH, "16, 16")
            .body(Body::from("0123456789abcdef"))
            .expect("request"),
    );
    assert!(request_is_retryable(&req, &http::Method::PUT, 16));
    assert!(!request_is_retryable(&req, &http::Method::PUT, 15));
}

#[test]
fn a_signed_length_is_not_a_declared_length() {
    let req = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::PUT)
            .uri("http://example.test/upload")
            .header(CONTENT_LENGTH, "+16")
            .body(Body::from("0123456789abcdef"))
            .expect("request"),
    );
    assert!(!request_is_retryable(&req, &http::Method::PUT, 16));
    assert!(request_may_have_body(&req));
}

#[test]
fn a_chunked_request_is_not_retried() {
    let req = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::PUT)
            .uri("http://example.test/upload")
            .header(TRANSFER_ENCODING, "chunked")
            .body(Body::from("0123456789abcdef"))
            .expect("request"),
    );
    assert!(!request_is_retryable(&req, &http::Method::PUT, 16));
    assert!(request_may_have_body(&req));
}

#[test]
fn a_live_body_is_retried_within_the_threshold() {
    let (_sender, body) = Body::channel();
    let req = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::PUT)
            .uri("http://example.test/upload")
            .header(CONTENT_LENGTH, "16")
            .body(body)
            .expect("request"),
    );
    assert!(request_is_retryable(&req, &http::Method::PUT, 16));
    assert!(!request_is_retryable(&req, &http::Method::PUT, 15));
}

#[test]
fn a_list_of_zero_members_declares_no_body() {
    let req = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::GET)
            .uri("http://example.test/resource")
            .header(CONTENT_LENGTH, "0, 0")
            .body(Body::empty())
            .expect("request"),
    );
    assert!(!request_may_have_body(&req));
}

#[test]
fn an_unframed_live_body_is_not_treated_as_bodyless() {
    let (_sender, body) = Body::channel();
    let req = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::GET)
            .uri("http://example.test/resource")
            .body(body)
            .expect("request"),
    );

    assert!(request_may_have_body(&req));
}

#[tokio::test]
#[cfg(unix)]
async fn reverse_request_template_spools_large_body_outside_memory() {
    let payload = vec![b'x'; RETRY_TEMPLATE_MEMORY_BYTES + 1];
    let mut trailers = http::HeaderMap::new();
    trailers.insert(
        "x-test-trailer",
        http::HeaderValue::from_static("preserved"),
    );
    let req = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::PUT)
            .uri("http://example.test/upload")
            .header(CONTENT_LENGTH, payload.len().to_string())
            .body(Body::replay(Bytes::from(payload.clone()), Some(trailers)))
            .expect("request"),
    );

    let template = ReverseRequestTemplate::from_request(req, payload.len(), Duration::from_secs(1))
        .await
        .expect("template");
    let path = match &template.body {
        ReverseRequestTemplateBody::File { file, .. } => file.guard.path().to_path_buf(),
        ReverseRequestTemplateBody::Memory { .. } => panic!("large template should spool"),
    };
    assert!(path.exists());

    for _ in 0..2 {
        let mut body = template.build().expect("build").into_head_and_body().1;
        let mut replayed = BytesMut::new();
        while let Some(chunk) = body.data().await {
            replayed.extend_from_slice(&chunk.expect("read body chunk"));
        }
        assert_eq!(replayed.as_ref(), payload.as_slice());
        assert_eq!(
            body.trailers()
                .await
                .expect("read trailers")
                .expect("request trailers")
                .get("x-test-trailer"),
            Some(&http::HeaderValue::from_static("preserved"))
        );
    }

    drop(template);
    assert!(!path.exists());
}

/// A detached replay reader must keep the spool guard alive even when the
/// last template reference is released before the reader is first polled.
#[tokio::test(flavor = "current_thread")]
#[cfg(unix)]
async fn file_backed_replay_survives_template_drop_before_reader_runs() {
    let payload = vec![b'y'; RETRY_TEMPLATE_MEMORY_BYTES + 1];
    let req = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::PUT)
            .uri("http://example.test/upload")
            .header(CONTENT_LENGTH, payload.len().to_string())
            .body(Body::from(payload.clone()))
            .expect("request"),
    );
    let template = ReverseRequestTemplate::from_request(req, payload.len(), Duration::from_secs(1))
        .await
        .expect("template");
    let path = match &template.body {
        ReverseRequestTemplateBody::File { file, .. } => file.guard.path().to_path_buf(),
        ReverseRequestTemplateBody::Memory { .. } => panic!("large template should spool"),
    };

    // build() spawns the reader; on a current-thread runtime it has not
    // been polled yet, so releasing the template here removes the only
    // guard keeping the spool file alive on the buggy implementation.
    let replay = template.build().expect("build");
    drop(template);
    tokio::task::yield_now().await;

    let body = qpx_http::body::to_bytes(replay.into_head_and_body().1)
        .await
        .expect("replay body after template drop");
    assert_eq!(body.as_ref(), payload.as_slice());
    assert!(
        !path.exists(),
        "spool file should be unlinked after the reader finishes"
    );
}

/// Dropping the replay receiver must let the detached reader exit and
/// release its guard, so the spool file is not leaked.
#[tokio::test(flavor = "current_thread")]
#[cfg(unix)]
async fn dropped_replay_receiver_releases_spool_guard() {
    let payload = vec![b'z'; RETRY_TEMPLATE_MEMORY_BYTES + 1];
    let req = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::PUT)
            .uri("http://example.test/upload")
            .header(CONTENT_LENGTH, payload.len().to_string())
            .body(Body::from(payload.clone()))
            .expect("request"),
    );
    let template = ReverseRequestTemplate::from_request(req, payload.len(), Duration::from_secs(1))
        .await
        .expect("template");
    let path = match &template.body {
        ReverseRequestTemplateBody::File { file, .. } => file.guard.path().to_path_buf(),
        ReverseRequestTemplateBody::Memory { .. } => panic!("large template should spool"),
    };

    let replay = template.build().expect("build");
    drop(template);
    drop(replay);
    // tokio::fs open/read run on the blocking pool, so a few yields are
    // not enough time for the reader to observe the closed receiver.
    for _ in 0..50 {
        if !path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !path.exists(),
        "spool file leaked after dropping the replay receiver"
    );
}

#[tokio::test]
async fn reverse_replay_recorder_survives_dropped_first_attempt() {
    let (mut source, body) = Body::channel();
    let (first_req, recorder) = ReverseReplayRecorder::wrap_first_request(
        OwnerRequest::new(body),
        1024,
        Duration::from_secs(1),
        1,
    );
    drop(first_req);
    let payload = Bytes::from_static(b"mirror-body");
    source.send_data(payload.clone()).await.unwrap();
    let mut trailers = http::HeaderMap::new();
    trailers.insert(
        "x-test-trailer",
        http::HeaderValue::from_static("preserved"),
    );
    source.send_trailers(trailers).await.unwrap();

    let template = timeout(Duration::from_secs(1), recorder.template())
        .await
        .expect("recorder stalled")
        .expect("recorded template");
    let (_, mut replay) = template.build().unwrap().into_head_and_body();
    assert_eq!(replay.data().await.unwrap().unwrap(), payload);
    assert!(replay.data().await.is_none());
    assert_eq!(
        replay
            .trailers()
            .await
            .unwrap()
            .unwrap()
            .get("x-test-trailer"),
        Some(&http::HeaderValue::from_static("preserved"))
    );
}

#[tokio::test]
async fn reverse_replay_recorder_streams_first_attempt_before_eof() {
    let (mut source_sender, source_body) = Body::channel_with_capacity(1);
    let req = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::PUT)
            .uri("http://example.test/upload")
            .body(source_body)
            .expect("request"),
    );
    let (mut first_req, recorder) = ReverseReplayRecorder::wrap_first_request(
        req,
        RETRY_TEMPLATE_MEMORY_BYTES,
        Duration::from_secs(1),
        1,
    );
    source_sender
        .send_data(Bytes::from_static(b"first"))
        .await
        .expect("send first chunk");
    let first_chunk = first_req
        .body_mut()
        .data()
        .await
        .expect("first attempt should stream before eof")
        .expect("first chunk");
    assert_eq!(first_chunk, Bytes::from_static(b"first"));
    source_sender
        .send_data(Bytes::from_static(b"second"))
        .await
        .expect("send second chunk");
    drop(source_sender);
    let second_chunk = first_req
        .body_mut()
        .data()
        .await
        .expect("second chunk")
        .expect("second chunk");
    assert_eq!(second_chunk, Bytes::from_static(b"second"));
    assert!(first_req.body_mut().data().await.is_none());

    let template = recorder.template().await.expect("recorded template");
    let (_, mut replay) = template.build().expect("replay").into_head_and_body();
    let replay_first = replay
        .data()
        .await
        .expect("replay first")
        .expect("replay first");
    let replay_second = replay
        .data()
        .await
        .expect("replay second")
        .expect("replay second");
    assert_eq!(replay_first, Bytes::from_static(b"first"));
    assert_eq!(replay_second, Bytes::from_static(b"second"));
    assert!(replay.data().await.is_none());
}
