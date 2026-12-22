use super::*;
use http::HeaderValue;
use qpx_http::digest_fields::{CONTENT_DIGEST, REPR_DIGEST};

#[test]
fn full_result_queue_does_not_block_worker_or_retain_session() {
    let (result_tx, result_rx) = compression_result_channel();
    for _ in 0..COMPRESSION_PIPELINE_DEPTH {
        assert!(
            result_tx
                .try_send(CompressionJobResult::Chunks(Vec::new()))
                .is_ok()
        );
    }
    assert!(
        result_tx
            .try_send(CompressionJobResult::Chunks(Vec::new()))
            .is_err()
    );

    let session_id = 1;
    let mut sessions = HashMap::new();
    sessions.insert(
        session_id,
        CompressionWorkerSession {
            encoder: StreamingCompressionEncoder::Gzip {
                encoder: GzEncoder::new(CompressionSink::default(), Compression::new(1)),
                low_latency_flush: false,
            },
        },
    );
    let (finished_tx, finished_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        process_compression_job(
            &mut sessions,
            CompressionJob {
                session_id,
                input: CompressionJobInput::Data {
                    input: CompressionInput::Chunks(Vec::new()),
                    result_tx,
                },
                _permit: None,
            },
        );
        finished_tx
            .send(sessions.is_empty())
            .expect("test is listening");
    });

    let session_removed = match finished_rx.recv_timeout(std::time::Duration::from_secs(1)) {
        Ok(session_removed) => session_removed,
        Err(_) => {
            drop(result_rx);
            worker
                .join()
                .expect("worker exits when result receiver closes");
            panic!("compression worker blocked on a full result queue");
        }
    };
    worker.join().expect("worker completes result processing");
    assert!(
        session_removed,
        "unsent result releases its compression session"
    );
}

#[tokio::test]
async fn forwarded_compression_trailers_drop_both_digest_fields() {
    let mut trailers = HeaderMap::new();
    trailers.insert(
        CONTENT_DIGEST.clone(),
        HeaderValue::from_static("sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:"),
    );
    trailers.insert(
        REPR_DIGEST.clone(),
        HeaderValue::from_static("sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:"),
    );
    trailers.insert("x-trace", HeaderValue::from_static("kept"));
    let (mut sender, mut body) = Body::channel_with_capacity(1);

    send_compression_result(
        &mut sender,
        CompressionJobResult::Finish {
            chunk: None,
            trailers: Some(trailers),
        },
    )
    .await
    .expect("forward trailers");

    let forwarded = body
        .trailers()
        .await
        .expect("read trailers")
        .expect("trailers");
    assert!(!forwarded.contains_key(CONTENT_DIGEST.clone()));
    assert!(!forwarded.contains_key(REPR_DIGEST.clone()));
    assert_eq!(
        forwarded.get("x-trace"),
        Some(&HeaderValue::from_static("kept"))
    );
}
