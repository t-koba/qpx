use crate::body::*;
use std::io::Write;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::time::{Duration, timeout};

struct DropMarker(Arc<AtomicUsize>);

impl Drop for DropMarker {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn retained_resource_lives_until_streaming_body_is_dropped() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let (_sender, mut body) = Body::channel_with_capacity(1);
    body.retain_resource(DropMarker(dropped.clone()));

    assert_eq!(dropped.load(Ordering::Relaxed), 0);
    drop(body);
    assert_eq!(dropped.load(Ordering::Relaxed), 1);
}

#[test]
fn read_timeout_enforcement_marker_is_explicit() {
    let body = Body::from("body");
    assert!(!body.read_timeout_is_enforced());
    assert!(body.mark_read_timeout_enforced().read_timeout_is_enforced());
}

#[test]
fn byte_limit_preserves_trailer_sanitization_guarantee() {
    let body = Body::from("body").mark_trailers_sanitized().limit_bytes(16);
    assert!(body.trailers_are_sanitized());
}

#[test]
fn single_frame_fast_path_only_takes_exact_trailerless_replay() {
    let mut body = Body::from(Bytes::from_static(b"body"));
    assert_eq!(
        body.take_single_frame_without_trailers(),
        Some(Bytes::from_static(b"body"))
    );
    assert!(http_body::Body::is_end_stream(&body));
    assert!(body.take_single_frame_without_trailers().is_none());

    let mut trailers = HeaderMap::new();
    trailers.insert("x-checksum", http::HeaderValue::from_static("valid"));
    let mut with_trailers = Body::replay(Bytes::from_static(b"body"), Some(trailers));
    assert!(with_trailers.take_single_frame_without_trailers().is_none());

    let (_sender, mut streamed) = Body::channel();
    assert!(streamed.take_single_frame_without_trailers().is_none());
}

#[tokio::test]
async fn file_region_is_exact_and_portable_body_consumption_disables_it() {
    let path = std::env::temp_dir().join(format!(
        "qpx-body-region-{}-{}.body",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time")
            .as_nanos()
    ));
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)
        .expect("create file");
    file.write_all(b"prefixpayload").expect("write file");
    file.flush().expect("flush file");
    let file = Arc::new(file);

    let mut direct = Body::from(Bytes::from_static(b"payload"))
        .with_file_region(file.clone(), 6, 7)
        .limit_bytes(7);
    let region = direct
        .take_file_region_without_trailers()
        .expect("file region");
    assert_eq!(region.offset(), 6);
    assert_eq!(region.len(), 7);
    assert!(region.has_portable_fallback());
    assert!(http_body::Body::is_end_stream(&direct));

    let mut portable = Body::from(Bytes::from_static(b"payload")).with_file_region(file, 6, 7);
    assert_eq!(
        portable.data().await.expect("data").expect("payload"),
        Bytes::from_static(b"payload")
    );
    assert!(portable.take_file_region_without_trailers().is_none());
    let _ = std::fs::remove_file(path);
}

#[test]
fn zero_copy_only_file_region_can_replace_an_empty_fallback() {
    let file = Arc::new(
        std::fs::File::open(std::env::current_exe().expect("current executable"))
            .expect("open executable"),
    );
    let mut body = Body::empty().with_file_region_for_zero_copy(file, 0, 1);
    let region = body
        .take_file_region_without_trailers()
        .expect("zero-copy file region");
    assert_eq!(region.len(), 1);
    assert!(!region.has_portable_fallback());
    assert!(http_body::Body::is_end_stream(&body));
}

#[tokio::test]
async fn trailers_after_channel_body_end_returns_none_without_panicking() {
    let (mut sender, mut body) = Body::channel();
    sender
        .send_data(Bytes::from_static(b"ok"))
        .await
        .expect("send data");
    drop(sender);

    assert_eq!(
        body.data().await.expect("chunk").expect("chunk bytes"),
        Bytes::from_static(b"ok")
    );
    assert!(body.data().await.is_none());
    assert!(body.trailers().await.expect("trailers").is_none());
    assert!(body.trailers().await.expect("trailers again").is_none());
}

#[tokio::test]
async fn limit_bytes_allows_body_at_limit() {
    let mut body = Body::from(Bytes::from_static(b"abcd")).limit_bytes(4);

    assert_eq!(
        body.data().await.expect("chunk").expect("chunk bytes"),
        Bytes::from_static(b"abcd")
    );
    assert!(body.data().await.is_none());
}

#[tokio::test]
async fn limit_bytes_errors_when_body_exceeds_limit() {
    let mut body = Body::from(Bytes::from_static(b"abcde")).limit_bytes(4);

    let err = body
        .data()
        .await
        .expect("limit error")
        .expect_err("body should exceed limit");
    assert!(err.to_string().contains("response body limit exceeded"));
    assert!(body.data().await.is_none());
}

#[tokio::test]
async fn sender_closed_uses_drop_notification_without_polling_delay() {
    let (sender, body) = Body::channel_with_capacity(4);
    let started = std::time::Instant::now();
    drop(body);

    tokio::time::timeout(std::time::Duration::from_millis(20), sender.closed())
        .await
        .expect("closed notification");
    assert!(started.elapsed() < std::time::Duration::from_millis(50));
}

#[tokio::test]
async fn sender_closed_after_body_already_dropped() {
    let (sender, body) = Body::channel_with_capacity(4);
    drop(body);

    timeout(Duration::from_millis(50), sender.closed())
        .await
        .expect("closed notification after drop");
    assert!(sender.is_closed());
}

#[tokio::test]
async fn sender_closed_while_waiting() {
    let (sender, body) = Body::channel_with_capacity(4);
    let waiter = tokio::spawn(async move {
        timeout(Duration::from_millis(100), sender.closed())
            .await
            .expect("closed waiter woke");
    });

    tokio::task::yield_now().await;
    drop(body);
    waiter.await.expect("waiter task");
}

#[tokio::test]
async fn sender_closed_no_missed_notification_under_concurrency() {
    for _ in 0..256 {
        let (sender, body) = Body::channel_with_capacity(1);
        let waiter = tokio::spawn(async move {
            timeout(Duration::from_millis(100), sender.closed())
                .await
                .expect("closed notification was not missed");
        });
        tokio::spawn(async move {
            tokio::task::yield_now().await;
            drop(body);
        });
        waiter.await.expect("waiter task");
    }
}

#[tokio::test]
async fn sender_closed_during_concurrent_send() {
    let (mut sender, body) = Body::channel_with_capacity(1);
    sender
        .send_data(Bytes::from_static(b"first"))
        .await
        .expect("first chunk");

    let send_task =
        tokio::spawn(async move { sender.send_data(Bytes::from_static(b"second")).await });
    tokio::task::yield_now().await;
    drop(body);

    timeout(Duration::from_millis(100), send_task)
        .await
        .expect("send task woke")
        .expect("send task")
        .expect_err("send should fail after receiver drop");
}

#[tokio::test]
async fn client_cancel_stops_body_relay() {
    let (sender, body) = Body::channel_with_capacity(1);
    let relayed = Arc::new(AtomicUsize::new(0));
    let relayed_for_task = relayed.clone();

    let relay = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = sender.closed() => break,
                _ = tokio::time::sleep(Duration::from_millis(5)) => {
                    relayed_for_task.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });

    drop(body);
    timeout(Duration::from_millis(100), relay)
        .await
        .expect("relay stopped")
        .expect("relay task");
    assert_eq!(relayed.load(Ordering::Relaxed), 0);
}
