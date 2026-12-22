use super::*;
use qpx_core::config::RpcLocalResponseConfig;
use std::collections::HashMap;
use std::time::Duration;

#[cfg(test)]
mod connect_envelope;

#[cfg(test)]
mod deadline;

#[cfg(test)]
mod grpc_envelope;

#[cfg(test)]
mod local_response;

#[cfg(test)]
mod protocol;

#[cfg(test)]
mod rpc_summary;

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
mod connect_inspection_tests {
    use super::*;
    use crate::http::body::size::{
        buffer_request_body_with_reason, buffer_response_body, buffer_response_body_with_reason,
    };

    fn frame_connect_payload(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(0x00);
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn frame_connect_end_stream(envelope: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + envelope.len());
        out.push(0x02);
        out.extend_from_slice(&(envelope.len() as u32).to_be_bytes());
        out.extend_from_slice(envelope.as_bytes());
        out
    }

    async fn connect_request_ctx() -> RpcMatchContext {
        let req = qpx_core::http_message::Request::from_http(
            Request::builder()
                .method("POST")
                .uri("/demo.Echo/Say")
                .header(http::header::CONTENT_TYPE, "application/connect+json")
                .body(Body::empty())
                .expect("request"),
        );
        inspect_request(&req).await
    }

    fn framed_error_body() -> Vec<u8> {
        let mut body = frame_connect_payload(b"hi");
        body.extend_from_slice(&frame_connect_payload(b"bye"));
        body.extend_from_slice(&frame_connect_end_stream(
            r#"{"error":{"code":"unavailable","message":"busy"},"metadata":{}}"#,
        ));
        body
    }

    async fn check_framed_error_inspection(response: qpx_core::http_message::Response<Body>) {
        let ctx = connect_request_ctx().await;
        let inspected = inspect_response(&ctx, &response).await;
        assert_eq!(inspected.protocol.as_deref(), Some("connect"));
        assert_eq!(inspected.status.as_deref(), Some("unavailable"));
        assert_eq!(inspected.message.as_deref(), Some("busy"));
        assert_eq!(inspected.response_message_count, Some(2));
        assert_eq!(inspected.response_message_bytes, Some(5));
    }

    #[tokio::test]
    async fn precomputed_connect_error_reports_status_and_message_counts() {
        let response = http::Response::builder()
            .header(http::header::CONTENT_TYPE, "application/connect+json")
            .body(Body::from(framed_error_body()))
            .expect("response");

        let response = buffer_response_body_with_reason(
            qpx_core::http_message::Response::from_http(response),
            1024,
            Duration::from_secs(1),
            "rpc.body",
        )
        .await
        .expect("buffered");
        let precomputed = response
            .extensions()
            .get::<PrecomputedRpcBodySummary>()
            .expect("precomputed connect summary");
        let (count, bytes, trailers) = precomputed.clone().0.into_parts();
        assert_eq!(count, 2);
        assert_eq!(bytes, 5);
        assert!(trailers.is_some());

        check_framed_error_inspection(response).await;
    }

    #[tokio::test]
    async fn buffered_connect_error_reports_status_and_message_counts() {
        let response = http::Response::builder()
            .header(http::header::CONTENT_TYPE, "application/connect+json")
            .body(Body::from(framed_error_body()))
            .expect("response");

        let response = buffer_response_body(
            qpx_core::http_message::Response::from_http(response),
            1024,
            Duration::from_secs(1),
        )
        .await
        .expect("buffered");
        assert!(
            response
                .extensions()
                .get::<PrecomputedRpcBodySummary>()
                .is_none()
        );

        check_framed_error_inspection(response).await;
    }

    #[tokio::test]
    async fn unary_connect_error_keeps_body_status() {
        let response = http::Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header("connect-protocol-version", "1")
            .body(Body::from(r#"{"code":"unavailable","message":"busy"}"#))
            .expect("response");

        let response = buffer_response_body(
            qpx_core::http_message::Response::from_http(response),
            1024,
            Duration::from_secs(1),
        )
        .await
        .expect("buffered");
        let ctx = connect_request_ctx().await;
        let inspected = inspect_response(&ctx, &response).await;
        assert_eq!(inspected.protocol.as_deref(), Some("connect"));
        assert_eq!(inspected.status.as_deref(), Some("unavailable"));
        assert_eq!(inspected.message.as_deref(), Some("busy"));
    }

    #[tokio::test]
    async fn unary_connect_success_ignores_body_code_and_message() {
        let response = http::Response::builder()
            .header(http::header::CONTENT_TYPE, "application/json")
            .header("connect-protocol-version", "1")
            .body(Body::from(
                r#"{"code":"unavailable","message":"inventory state"}"#,
            ))
            .expect("response");

        let response = buffer_response_body(
            qpx_core::http_message::Response::from_http(response),
            1024,
            Duration::from_secs(1),
        )
        .await
        .expect("buffered");
        let ctx = connect_request_ctx().await;
        let inspected = inspect_response(&ctx, &response).await;
        assert_eq!(inspected.protocol.as_deref(), Some("connect"));
        assert_eq!(inspected.status, None);
        assert_eq!(inspected.message, None);
    }

    async fn inspect_buffered_connect_request(
        body: Vec<u8>,
        content_type: &'static str,
        reason: &'static str,
    ) -> RpcMatchContext {
        let req = qpx_core::http_message::Request::from_http(
            Request::builder()
                .method("POST")
                .uri("/demo.Echo/Say")
                .header(http::header::CONTENT_TYPE, content_type)
                .body(Body::from(body))
                .expect("request"),
        );
        let req = buffer_request_body_with_reason(req, 1024, Duration::from_secs(1), reason)
            .await
            .expect("buffered");
        inspect_request(&req).await
    }

    async fn inspect_buffered_unary_connect_request(
        body: Vec<u8>,
        reason: &'static str,
    ) -> RpcMatchContext {
        let req = qpx_core::http_message::Request::from_http(
            Request::builder()
                .method("POST")
                .uri("/demo.Echo/Say")
                .header(http::header::CONTENT_TYPE, "application/json")
                .header("connect-protocol-version", "1")
                .body(Body::from(body))
                .expect("request"),
        );
        let req = buffer_request_body_with_reason(req, 1024, Duration::from_secs(1), reason)
            .await
            .expect("buffered");
        inspect_request(&req).await
    }

    fn assert_connect_post_summary(inspected: &RpcMatchContext, count: usize, bytes: u64) {
        assert_eq!(inspected.protocol.as_deref(), Some("connect"));
        assert_eq!(inspected.request_message_count, Some(count));
        assert_eq!(inspected.request_message_bytes, Some(bytes));
        assert_eq!(inspected.message_size, Some(bytes));
        // Connect POST currently infers no streaming label.
        assert_eq!(inspected.streaming, None);
        assert_eq!(
            infer_request_streaming(Some("connect"), "POST", inspected.request_message_count),
            None
        );
    }

    #[tokio::test]
    async fn buffered_connect_request_envelopes_match_across_buffer_reasons() {
        let mut body = frame_connect_payload(b"a");
        body.extend_from_slice(&frame_connect_payload(b"b"));
        for content_type in ["application/connect+proto", "application/connect+json"] {
            let rpc =
                inspect_buffered_connect_request(body.clone(), content_type, "rpc.body").await;
            let guarded =
                inspect_buffered_connect_request(body.clone(), content_type, "http_guard.body")
                    .await;
            assert_connect_post_summary(&rpc, 2, 2);
            assert_connect_post_summary(&guarded, 2, 2);
        }
    }

    #[tokio::test]
    async fn buffered_connect_request_empty_envelope_matches_across_buffer_reasons() {
        let body = frame_connect_payload(b"");
        assert_eq!(body.len(), 5);
        for content_type in ["application/connect+proto", "application/connect+json"] {
            let rpc =
                inspect_buffered_connect_request(body.clone(), content_type, "rpc.body").await;
            let guarded =
                inspect_buffered_connect_request(body.clone(), content_type, "http_guard.body")
                    .await;
            assert_connect_post_summary(&rpc, 1, 0);
            assert_connect_post_summary(&guarded, 1, 0);
        }
    }

    #[tokio::test]
    async fn unary_connect_request_keeps_whole_body_across_buffer_reasons() {
        let body = br#"{"message":"hi"}"#.to_vec();
        let expected = body.len() as u64;
        for reason in ["rpc.body", "http_guard.body"] {
            let inspected = inspect_buffered_unary_connect_request(body.clone(), reason).await;
            assert_eq!(inspected.protocol.as_deref(), Some("connect"));
            assert_eq!(inspected.request_message_count, Some(1));
            assert_eq!(inspected.request_message_bytes, Some(expected));
            assert_eq!(inspected.message_size, Some(expected));
            assert_eq!(inspected.streaming, None);
            assert_eq!(
                infer_request_streaming(Some("connect"), "POST", inspected.request_message_count),
                None
            );
        }
    }

    #[test]
    fn connect_trailers_win_over_unary_body() {
        let trailers = parse_connect_end_stream_metadata(
            br#"{"error":{"code":"unavailable","message":"busy"}}"#,
        )
        .expect("envelope");
        let body = Bytes::from_static(br#"{"code":"ok","message":"nope"}"#);
        let headers = HeaderMap::new();
        assert_eq!(
            extract_rpc_status_and_message(Some("connect"), &headers, Some(&trailers), Some(&body)),
            (Some("unavailable".to_string()), Some("busy".to_string()))
        );

        let body = Bytes::from_static(br#"{"code":"unavailable","message":"busy"}"#);
        assert_eq!(
            extract_rpc_status_and_message(Some("connect"), &headers, None, Some(&body)),
            (Some("unavailable".to_string()), Some("busy".to_string()))
        );
    }
}

/// Policy-inspected RPC metrics must be visible under the documented
/// `qpx_rpc_*` names as well as the legacy `qpx_grpc_*` names.
mod inspected_metrics {
    use crate::http::rpc::frame::FramedBodySummary;
    use crate::http::rpc::metrics::{emit_inspected_status, emit_rpc_body_metrics};
    use metrics::{
        Counter, CounterFn, Gauge, Histogram, Key, KeyName, Metadata, Recorder, SharedString, Unit,
    };
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    /// A counter's identity: its name and its sorted labels.
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct CounterKey {
        name: String,
        labels: Vec<(String, String)>,
    }

    /// A recorder that keeps every counter it is handed, so a test can see
    /// exactly which metric names and labels were emitted.
    #[derive(Clone, Default)]
    struct RecordingRecorder {
        counters: Arc<Mutex<BTreeMap<CounterKey, u64>>>,
    }

    impl RecordingRecorder {
        fn counters_named(&self, name: &str) -> Vec<(CounterKey, u64)> {
            let counters = self
                .counters
                .lock()
                .expect("the recorder lock is not poisoned");
            counters
                .iter()
                .filter(|(key, _)| key.name == name)
                .map(|(key, value)| (key.clone(), *value))
                .collect()
        }
    }

    struct RecordingCounter {
        key: CounterKey,
        counters: Arc<Mutex<BTreeMap<CounterKey, u64>>>,
    }

    impl CounterFn for RecordingCounter {
        fn increment(&self, value: u64) {
            let mut counters = self
                .counters
                .lock()
                .expect("the recorder lock is not poisoned");
            *counters.entry(self.key.clone()).or_insert(0) += value;
        }

        fn absolute(&self, value: u64) {
            let mut counters = self
                .counters
                .lock()
                .expect("the recorder lock is not poisoned");
            counters.insert(self.key.clone(), value);
        }
    }

    impl Recorder for RecordingRecorder {
        fn describe_counter(&self, _key: KeyName, _unit: Option<Unit>, _description: SharedString) {
        }

        fn describe_gauge(&self, _key: KeyName, _unit: Option<Unit>, _description: SharedString) {}

        fn describe_histogram(
            &self,
            _key: KeyName,
            _unit: Option<Unit>,
            _description: SharedString,
        ) {
        }

        fn register_counter(&self, key: &Key, _metadata: &Metadata<'_>) -> Counter {
            let mut labels: Vec<_> = key
                .labels()
                .map(|label| (label.key().to_owned(), label.value().to_owned()))
                .collect();
            labels.sort();
            Counter::from_arc(Arc::new(RecordingCounter {
                key: CounterKey {
                    name: key.name().to_owned(),
                    labels,
                },
                counters: Arc::clone(&self.counters),
            }))
        }

        fn register_gauge(&self, _key: &Key, _metadata: &Metadata<'_>) -> Gauge {
            Gauge::noop()
        }

        fn register_histogram(&self, _key: &Key, _metadata: &Metadata<'_>) -> Histogram {
            Histogram::noop()
        }
    }

    fn expected(name: &str, labels: &[(&str, &str)], value: u64) -> Vec<(CounterKey, u64)> {
        let mut sorted: Vec<_> = labels
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        sorted.sort();
        vec![(
            CounterKey {
                name: name.to_owned(),
                labels: sorted,
            },
            value,
        )]
    }

    #[test]
    fn inspected_body_metrics_emit_both_message_counter_names() {
        let recorder = RecordingRecorder::default();
        let summary = FramedBodySummary {
            message_count: 3,
            message_bytes: 42,
            trailers: None,
        };
        metrics::with_local_recorder(&recorder, || {
            emit_rpc_body_metrics("response", "inspection-listener", "grpc_web", &summary);
        });

        let labels = [
            ("direction", "response"),
            ("listener", "inspection-listener"),
            ("protocol", "grpc_web"),
        ];
        let mismatches: Vec<_> = [
            ("qpx_grpc_messages_total", 3),
            ("qpx_rpc_messages_total", 3),
            ("qpx_grpc_message_bytes_total", 42),
            ("qpx_rpc_message_bytes_total", 42),
        ]
        .into_iter()
        .filter_map(|(name, value)| {
            let got = recorder.counters_named(name);
            let wanted = expected(name, &labels, value);
            (got != wanted).then(|| format!("{name}: got {got:?}, wanted {wanted:?}"))
        })
        .collect();
        assert!(
            mismatches.is_empty(),
            "inspected bodies must emit every legacy and documented counter: {mismatches:?}"
        );
    }

    #[test]
    fn inspected_status_emits_both_status_counter_names() {
        let recorder = RecordingRecorder::default();
        metrics::with_local_recorder(&recorder, || {
            emit_inspected_status("inspection-listener", "connect", "deadline_exceeded");
        });

        let labels = [
            ("listener", "inspection-listener"),
            ("protocol", "connect"),
            ("status", "deadline_exceeded"),
        ];
        let mismatches: Vec<_> = ["qpx_grpc_status_total", "qpx_rpc_status_total"]
            .into_iter()
            .filter_map(|name| {
                let got = recorder.counters_named(name);
                let wanted = expected(name, &labels, 1);
                (got != wanted).then(|| format!("{name}: got {got:?}, wanted {wanted:?}"))
            })
            .collect();
        assert!(
            mismatches.is_empty(),
            "inspected status must emit every legacy and documented counter: {mismatches:?}"
        );
    }
}
