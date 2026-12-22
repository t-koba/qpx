#[cfg(unix)]
use crate::exporter::ExporterSink;
use crate::http::capture::stream::*;
#[cfg(unix)]
use qpx_core::config::{CaptureRedactionConfig, ExporterConfig};
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::time::Duration;

#[tokio::test]
#[cfg(unix)]
async fn capture_stream_sample_preserves_body_and_emits_prefix() {
    let shm_path = unique_test_shm_path();
    let config = ExporterConfig {
        enabled: true,
        shm_path: shm_path.to_string_lossy().into_owned(),
        shm_size_mb: 1,
        lossy: true,
        max_queue_events: 8,
        capture: qpx_core::config::ExporterCaptureConfig {
            plaintext: true,
            encrypted: false,
            max_chunk_bytes: 1024,
            redact: CaptureRedactionConfig::default(),
        },
    };
    let sink = ExporterSink::from_config(&config).expect("sink");
    let session = sink.session("client", "server");
    let req = OwnerRequest::from_http(
        http::Request::builder()
            .uri("http://example.test/upload")
            .body(Body::from("abcdef"))
            .expect("request"),
    );

    let mut req = sample_request_body_for_export(req, 3, 1, Duration::from_secs(1), session, true);

    let body = qpx_http::body::to_bytes(req.body_mut())
        .await
        .expect("body");
    assert_eq!(body.as_ref(), b"abcdef");
    let _ = std::fs::remove_file(shm_path);
}

#[tokio::test]
#[cfg(unix)]
async fn capture_stream_sample_preserves_response_body() {
    let shm_path = unique_test_shm_path();
    let config = ExporterConfig {
        enabled: true,
        shm_path: shm_path.to_string_lossy().into_owned(),
        shm_size_mb: 1,
        lossy: true,
        max_queue_events: 8,
        capture: qpx_core::config::ExporterCaptureConfig {
            plaintext: true,
            encrypted: false,
            max_chunk_bytes: 1024,
            redact: CaptureRedactionConfig::default(),
        },
    };
    let sink = ExporterSink::from_config(&config).expect("sink");
    let session = sink.session("client", "server");
    let response = Response::builder()
        .status(200)
        .body(Body::from("response-body"))
        .expect("response");

    let mut response =
        sample_response_body_for_export(response, 4, 1, Duration::from_secs(1), session);

    let body = qpx_http::body::to_bytes(response.body_mut())
        .await
        .expect("body");
    assert_eq!(body.as_ref(), b"response-body");
    let _ = std::fs::remove_file(shm_path);
}

#[tokio::test]
#[cfg(unix)]
async fn full_capture_preserves_request_body() {
    let shm_path = unique_test_shm_path();
    let config = ExporterConfig {
        enabled: true,
        shm_path: shm_path.to_string_lossy().into_owned(),
        shm_size_mb: 1,
        lossy: true,
        max_queue_events: 8,
        capture: qpx_core::config::ExporterCaptureConfig {
            plaintext: true,
            encrypted: false,
            max_chunk_bytes: 1024,
            redact: CaptureRedactionConfig::default(),
        },
    };
    let sink = ExporterSink::from_config(&config).expect("sink");
    let session = sink.session("client", "server");
    let req = OwnerRequest::from_http(
        http::Request::builder()
            .uri("http://example.test/upload")
            .body(Body::from("abcdef"))
            .expect("request"),
    );

    let mut req = capture_request_body_for_export(req, 4, 1, Duration::from_secs(1), session, true);

    let body = qpx_http::body::to_bytes(req.body_mut())
        .await
        .expect("body");
    assert_eq!(body.as_ref(), b"abcdef");
    let _ = std::fs::remove_file(shm_path);
}

#[tokio::test]
#[cfg(unix)]
async fn full_capture_preserves_response_body() {
    let shm_path = unique_test_shm_path();
    let config = ExporterConfig {
        enabled: true,
        shm_path: shm_path.to_string_lossy().into_owned(),
        shm_size_mb: 1,
        lossy: true,
        max_queue_events: 8,
        capture: qpx_core::config::ExporterCaptureConfig {
            plaintext: true,
            encrypted: false,
            max_chunk_bytes: 1024,
            redact: CaptureRedactionConfig::default(),
        },
    };
    let sink = ExporterSink::from_config(&config).expect("sink");
    let session = sink.session("client", "server");
    let response = Response::builder()
        .status(200)
        .body(Body::from("response-body"))
        .expect("response");

    let mut response =
        capture_response_body_for_export(response, 8, 1, Duration::from_secs(1), session);

    let body = qpx_http::body::to_bytes(response.body_mut())
        .await
        .expect("body");
    assert_eq!(body.as_ref(), b"response-body");
    let _ = std::fs::remove_file(shm_path);
}

#[test]
fn sample_append_caps_at_limit() {
    let mut sample = Vec::new();
    append_sample(&mut sample, 4, &Bytes::from_static(b"ab"));
    append_sample(&mut sample, 4, &Bytes::from_static(b"cdef"));
    assert_eq!(sample.as_slice(), b"abcd");
}

#[test]
fn exact_response_body_within_limit_needs_no_runtime_wrapper() {
    let body = Body::from(Bytes::from_static(b"abcd"));
    assert!(response_body_fits_limit(&body, 4));
    assert!(!response_body_fits_limit(&body, 3));
}

#[test]
fn the_truncated_response_reads_its_declared_length_through_the_owner() {
    // A comma list of equal members is one length, so a response that
    // declares a length over the limit loses the declaration: the body
    // is cut to the limit and the header no longer describes it.
    let mut response = Response::builder()
        .header(http::header::CONTENT_LENGTH, "10, 10")
        .body(Body::from("0123456789"))
        .expect("response");
    limit_response_body_to_max_bytes(&mut response, 4);
    assert!(
        response
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .is_none()
    );

    // A declaration the owner refuses names no length, so the header
    // stays, as it did when the plain integer parse could not read the
    // value.
    let mut response = Response::builder()
        .header(http::header::CONTENT_LENGTH, "+10")
        .body(Body::from("0123456789"))
        .expect("response");
    limit_response_body_to_max_bytes(&mut response, 4);
    assert_eq!(
        response.headers().get(http::header::CONTENT_LENGTH),
        Some(&http::HeaderValue::from_static("+10"))
    );

    // A declared length within the limit still describes the body that
    // is sent.
    let mut response = Response::builder()
        .header(http::header::CONTENT_LENGTH, "4")
        .body(Body::from("0123456789"))
        .expect("response");
    limit_response_body_to_max_bytes(&mut response, 4);
    assert_eq!(
        response.headers().get(http::header::CONTENT_LENGTH),
        Some(&http::HeaderValue::from_static("4"))
    );
}

#[test]
fn streaming_response_body_always_keeps_runtime_limit() {
    let (_sender, body) = Body::channel();
    assert!(!response_body_fits_limit(&body, usize::MAX));
}

#[cfg(unix)]
fn unique_test_shm_path() -> PathBuf {
    std::env::temp_dir().join(format!(
        "qpx-capture-stream-{}-{}.shm",
        std::process::id(),
        qpx_core::exporter::unix_timestamp_nanos()
    ))
}
