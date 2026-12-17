use crate::http::codec::h2::*;
use http_body::Body as _;
use hyper::StatusCode;
use qpx_http::body::to_bytes;
use qpx_observability::RequestHandler;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::{TcpListener, TcpStream};

#[test]
fn http_uri_to_http1_uri_preserves_absolute_request_target() {
    let uri = "https://example.test/path?q=1"
        .parse::<::http::Uri>()
        .expect("valid URI");
    let converted =
        http_uri_to_http1_uri(&uri, "test URI").expect("valid HTTP/2 URI converts to HTTP/1 URI");
    assert_eq!(converted, uri);
}

#[test]
fn send_slice_cap_fair_shares_connection_window_and_preserves_single_stream_throughput() {
    // Fair-share slice cap, not a queue-ahead allowance: each stream reserves
    // at most this much window-backed capacity per slice.
    assert_eq!(h2_send_pipeline_budget(0), 1024 * 1024);
    assert_eq!(h2_send_pipeline_budget(1), 1024 * 1024);
    assert_eq!(h2_send_pipeline_budget(2), 1024 * 1024);
    assert_eq!(h2_send_pipeline_budget(16), 1024 * 1024);
    assert_eq!(h2_send_pipeline_budget(100), 16 * 1024 * 1024 / 100);
    assert_eq!(h2_send_pipeline_budget(256), 64 * 1024);
    assert_eq!(h2_send_pipeline_budget(1000), 64 * 1024);
}

#[test]
fn upstream_read_ahead_is_bounded_to_one_transport_frame() {
    assert_eq!(
        h2_upstream_response_frame_size(),
        H2_MAX_FRAME_SIZE as usize
    );
}

#[derive(Clone)]
struct StaticInterimService;

impl RequestHandler<Request<Body>> for StaticInterimService {
    type Response = Response<Body>;
    type Error = std::convert::Infallible;

    async fn call(&self, _req: Request<Body>) -> Result<Response<Body>, std::convert::Infallible> {
        let hints = InterimResponseHead::new(StatusCode::from_u16(103).expect("103"), {
            let mut headers = http::HeaderMap::new();
            headers.insert(
                http::header::LINK,
                http::HeaderValue::from_static("</app.css>; rel=preload; as=style"),
            );
            headers.insert(http::header::CONTENT_LENGTH, "99".parse().unwrap());
            headers.insert(http::header::TRAILER, "x-trailer".parse().unwrap());
            headers.insert(http::header::TRANSFER_ENCODING, "chunked".parse().unwrap());
            headers.append("link", "</second>; rel=preload".parse().unwrap());
            for value in ["a=1", "b=2"] {
                let mut value = http::HeaderValue::from_static(value);
                value.set_sensitive(true);
                headers.append("set-cookie", value);
            }
            headers.insert(
                "x-opaque",
                http::HeaderValue::from_bytes(b"opaque-\xff").unwrap(),
            );
            headers.insert("connection", "x-private".parse().unwrap());
            headers.insert("x-private", "remove-me".parse().unwrap());
            headers
        });
        let interim = vec![
            InterimResponseHead::new(StatusCode::CONTINUE, http::HeaderMap::new()),
            hints.clone(),
            hints,
        ];
        let mut response = Response::builder()
            .status(StatusCode::OK)
            .body(Body::from("OK"))
            .expect("response");
        response.extensions_mut().insert(interim);
        Ok(response)
    }
}

async fn serve_one_h2(socket: TcpStream) -> Result<()> {
    let mut conn = h2::server::handshake(socket).await?;
    while let Some(result) = conn.accept().await {
        let (request, respond) = result?;
        tokio::spawn(async move {
            let service = StaticInterimService;
            let request = h2_request_to_hyper(request, H2_BODY_IDLE_TIMEOUT).expect("request");
            let request_method = request.method().clone();
            let mut response = service.call(request).await.expect("response");
            let interim = response
                .extensions_mut()
                .remove::<Vec<InterimResponseHead>>()
                .unwrap_or_default();
            send_h2_response_with_interim(
                respond,
                OwnerResponse::from_http(response),
                &interim,
                &request_method,
                false,
                H2_BODY_IDLE_TIMEOUT,
                1,
            )
            .await
            .expect("send response");
        });
    }
    poll_fn(|cx| conn.poll_closed(cx)).await?;
    Ok(())
}

#[tokio::test]
async fn send_h2_response_with_interim_emits_early_hints() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        serve_one_h2(socket).await.expect("serve");
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let (client, connection) = h2::client::handshake(socket).await.expect("handshake");
    tokio::spawn(async move {
        connection.await.expect("client connection");
    });

    let mut client = client.ready().await.expect("ready");
    let request = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/asset")
        .body(())
        .expect("request");
    let (mut response_future, _) = client.send_request(request, true).expect("send");

    let first = poll_fn(|cx| response_future.poll_informational(cx))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.status(), ::http::StatusCode::CONTINUE);
    for _ in 0..2 {
        let interim = poll_fn(|cx| response_future.poll_informational(cx)).await;
        let interim = interim
            .expect("informational state")
            .expect("informational ok");
        assert_eq!(interim.status(), ::http::StatusCode::EARLY_HINTS);
        assert_eq!(
            interim
                .headers()
                .get(::http::header::LINK)
                .and_then(|value: &::http::HeaderValue| value.to_str().ok()),
            Some("</app.css>; rel=preload; as=style")
        );
        assert!(
            !interim
                .headers()
                .contains_key(::http::header::CONTENT_LENGTH)
        );
        assert!(!interim.headers().contains_key(::http::header::TRAILER));
        assert!(
            !interim
                .headers()
                .contains_key(::http::header::TRANSFER_ENCODING)
        );

        assert_eq!(
            interim
                .headers()
                .get_all("link")
                .iter()
                .map(|v| v.as_bytes())
                .collect::<Vec<_>>(),
            [
                b"</app.css>; rel=preload; as=style".as_slice(),
                b"</second>; rel=preload"
            ]
        );
        assert_eq!(
            interim
                .headers()
                .get_all("set-cookie")
                .iter()
                .map(|v| v.as_bytes())
                .collect::<Vec<_>>(),
            [b"a=1".as_slice(), b"b=2"]
        );
        assert_eq!(interim.headers()["x-opaque"].as_bytes(), b"opaque-\xff");
        assert!(!interim.headers().contains_key("connection"));
        assert!(!interim.headers().contains_key("x-private"));
    }
    let response = response_future.await.expect("final response");
    assert_eq!(response.status(), ::http::StatusCode::OK);
}

#[tokio::test]
async fn send_h2_response_waits_for_peer_flow_control_capacity() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    let (completed_tx, mut completed_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut conn = h2::server::handshake(socket).await.expect("handshake");
        let (request, respond) = conn
            .accept()
            .await
            .expect("request")
            .expect("valid request");
        assert!(request.body().is_end_stream());
        tokio::spawn(async move {
            let response = Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_LENGTH, 256 * 1024)
                .body(Body::from(Bytes::from(vec![b'x'; 256 * 1024])))
                .expect("response");
            send_h2_response_with_interim(
                respond,
                OwnerResponse::from_http(response),
                &[],
                &hyper::Method::GET,
                false,
                H2_BODY_IDLE_TIMEOUT,
                1,
            )
            .await
            .expect("send response");
            completed_tx.send(()).expect("completion receiver");
        });
        poll_fn(|cx| conn.poll_closed(cx))
            .await
            .expect("server connection");
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let mut builder = h2::client::Builder::new();
    builder.initial_window_size(1024);
    builder.initial_connection_window_size(1024);
    let (client, connection) = builder
        .handshake::<_, Bytes>(socket)
        .await
        .expect("handshake");
    tokio::spawn(async move {
        connection.await.expect("client connection");
    });

    let mut client = client.ready().await.expect("ready");
    let request = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/flow-controlled")
        .body(())
        .expect("request");
    let (response_future, _) = client.send_request(request, true).expect("send");
    let response = response_future.await.expect("response");
    // Window-backed hand-off never queues beyond the peer window: the sender
    // must stay parked until the small-window peer consumes and releases
    // capacity.
    assert!(
        timeout(Duration::from_millis(50), &mut completed_rx)
            .await
            .is_err(),
        "response sender completed before the peer released capacity"
    );

    let response = h2_response_to_hyper(response).expect("convert response");
    let body = to_bytes(response.into_body()).await.expect("response body");
    assert_eq!(body.len(), 256 * 1024);
    timeout(Duration::from_secs(1), completed_rx)
        .await
        .expect("response sender completion timeout")
        .expect("response sender completion");
}

#[tokio::test]
async fn send_h2_response_sends_large_body_against_small_window_peer() {
    // Regression for the tiny-slice park loop: a 1 MiB single-stream response
    // must arrive intact against a 1 KiB window peer. Slices are window-backed
    // so the sender progresses as the peer releases capacity.
    let body_len = 1024 * 1024;
    let expected = Bytes::from(vec![b'y'; body_len]);
    let expected_clone = expected.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut conn = h2::server::handshake(socket).await.expect("handshake");
        let (request, respond) = conn
            .accept()
            .await
            .expect("request")
            .expect("valid request");
        assert!(request.body().is_end_stream());
        tokio::spawn(async move {
            let response = Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_LENGTH, body_len)
                .body(Body::from(expected_clone))
                .expect("response");
            send_h2_response_with_interim(
                respond,
                OwnerResponse::from_http(response),
                &[],
                &hyper::Method::GET,
                false,
                H2_BODY_IDLE_TIMEOUT,
                1,
            )
            .await
            .expect("send response");
        });
        poll_fn(|cx| conn.poll_closed(cx))
            .await
            .expect("server connection");
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let mut builder = h2::client::Builder::new();
    builder.initial_window_size(1024);
    builder.initial_connection_window_size(1024);
    let (client, connection) = builder
        .handshake::<_, Bytes>(socket)
        .await
        .expect("handshake");
    tokio::spawn(async move {
        connection.await.expect("client connection");
    });

    let mut client = client.ready().await.expect("ready");
    let request = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/large-body")
        .body(())
        .expect("request");
    let (response_future, _) = client.send_request(request, true).expect("send");
    let response = response_future.await.expect("response");
    let response = h2_response_to_hyper(response).expect("convert response");
    let body = to_bytes(response.into_body()).await.expect("response body");
    assert_eq!(body.len(), body_len);
    assert_eq!(body.as_ref(), expected.as_ref());
}

#[tokio::test]
async fn send_h2_response_strips_body_framing_for_no_body_status() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut conn = h2::server::handshake(socket).await.expect("handshake");
        while let Some(result) = conn.accept().await {
            let (_request, respond) = result.expect("request");
            tokio::spawn(async move {
                let response = Response::builder()
                    .status(StatusCode::RESET_CONTENT)
                    .header(http::header::CONTENT_LENGTH, "7")
                    .header(http::header::TRANSFER_ENCODING, "chunked")
                    .header(http::header::TRAILER, "x-trailer")
                    .body(Body::from("payload"))
                    .expect("response");
                send_h2_response_with_interim(
                    respond,
                    OwnerResponse::from_http(response),
                    &[],
                    &hyper::Method::GET,
                    false,
                    H2_BODY_IDLE_TIMEOUT,
                    1,
                )
                .await
                .expect("send response");
            });
        }
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let (client, connection) = h2::client::handshake(socket).await.expect("handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let mut client = client.ready().await.expect("ready");
    let request = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/reset")
        .body(())
        .expect("request");
    let (response_future, _) = client.send_request(request, true).expect("send");
    let response = response_future.await.expect("response");
    assert_eq!(response.status(), ::http::StatusCode::RESET_CONTENT);
    assert!(
        !response
            .headers()
            .contains_key(::http::header::CONTENT_LENGTH)
    );
    assert!(
        !response
            .headers()
            .contains_key(::http::header::TRANSFER_ENCODING)
    );
    assert!(!response.headers().contains_key(::http::header::TRAILER));
    let owner = h2_response_to_owner(H2_BODY_IDLE_TIMEOUT, response).expect("convert");
    assert_eq!(owner.status(), StatusCode::RESET_CONTENT);
    assert_eq!(owner.version(), http::Version::HTTP_2);
    assert!(
        to_bytes(owner.into_http_for_library().into_body())
            .await
            .expect("body")
            .is_empty()
    );
}

/// Serves one HTTP/2 response with the given headers and returns the
/// content-length fields the client received.
///
/// The HTTP/2 writer sends a header list rather than field lines, so the
/// fixture reads the fields of the head the client received.
async fn received_h2_content_length_fields(headers: http::HeaderMap) -> Vec<String> {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut conn = h2::server::handshake(socket).await.expect("handshake");
        while let Some(result) = conn.accept().await {
            let (_request, respond) = result.expect("request");
            let headers = headers.clone();
            tokio::spawn(async move {
                let mut response = Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::from("x".repeat(42)))
                    .expect("response");
                *response.headers_mut() = headers;
                send_h2_response_with_interim(
                    respond,
                    OwnerResponse::from_http(response),
                    &[],
                    &hyper::Method::GET,
                    false,
                    H2_BODY_IDLE_TIMEOUT,
                    1,
                )
                .await
                .expect("send response");
            });
        }
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let (client, connection) = h2::client::handshake(socket).await.expect("handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let mut client = client.ready().await.expect("ready");
    let request = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/asset")
        .body(())
        .expect("request");
    let (response_future, _) = client.send_request(request, true).expect("send");
    let response = response_future.await.expect("response");
    response
        .headers()
        .get_all(http::header::CONTENT_LENGTH)
        .iter()
        .map(|value| value.to_str().expect("text value").to_string())
        .collect()
}

#[tokio::test]
async fn h2_response_writes_one_canonical_content_length_field_for_a_comma_list() {
    // RFC 9110 section 8.6: the value a sender writes is one decimal, so
    // a comma list of equal members leaves as one field whose value is
    // the resolved decimal.
    let mut headers = http::HeaderMap::new();
    headers.append(
        http::header::CONTENT_LENGTH,
        http::HeaderValue::from_static("42, 42"),
    );

    let fields = received_h2_content_length_fields(headers).await;

    assert_eq!(fields, vec!["42"]);
}

#[tokio::test]
async fn h2_response_writes_one_canonical_content_length_field_for_two_values() {
    // RFC 9110 section 8.6: the field is one field, so two values that
    // carried it leave as one field whose value is the resolved decimal.
    let mut headers = http::HeaderMap::new();
    headers.append(
        http::header::CONTENT_LENGTH,
        http::HeaderValue::from_static("42"),
    );
    headers.append(
        http::header::CONTENT_LENGTH,
        http::HeaderValue::from_static("42"),
    );

    let fields = received_h2_content_length_fields(headers).await;

    assert_eq!(fields, vec!["42"]);
}

#[tokio::test]
async fn h2_response_keeps_a_single_content_length_value() {
    // A value that already is the canonical one reaches the wire as it
    // was received.
    let mut headers = http::HeaderMap::new();
    headers.append(
        http::header::CONTENT_LENGTH,
        http::HeaderValue::from_static("42"),
    );

    let fields = received_h2_content_length_fields(headers).await;

    assert_eq!(fields, vec!["42"]);
}

#[tokio::test]
async fn h2_response_does_not_invent_a_content_length() {
    // A response that carried no field carries none on the wire.
    let fields = received_h2_content_length_fields(http::HeaderMap::new()).await;

    assert!(fields.is_empty());
}

#[test]
fn inflight_counter_guard_releases_on_drop_and_transfers_once() {
    let counter = Arc::new(AtomicUsize::new(0));
    let reservation = InflightCounterGuard::reserve(Some(counter.clone()));
    assert_eq!(counter.load(Ordering::Relaxed), 1);

    let transferred = reservation;
    assert_eq!(counter.load(Ordering::Relaxed), 1);
    drop(transferred);
    assert_eq!(counter.load(Ordering::Relaxed), 0);

    {
        let _reservation = InflightCounterGuard::reserve(Some(counter.clone()));
        assert_eq!(counter.load(Ordering::Relaxed), 1);
    }
    assert_eq!(counter.load(Ordering::Relaxed), 0);
}

async fn receive_h2_test_response(
    status: u16,
    data: Option<Bytes>,
) -> ::http::Response<RecvStream> {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut connection = h2::server::handshake(socket).await.expect("handshake");
        let (request, mut respond) = connection
            .accept()
            .await
            .expect("request state")
            .expect("request");
        drop(request);
        let response = ::http::Response::builder()
            .status(status)
            .body(())
            .expect("response");
        let mut stream = respond
            .send_response(response, data.is_none())
            .expect("send response");
        if let Some(data) = data {
            stream.send_data(data, true).expect("send data");
        }
        poll_fn(|cx| connection.poll_closed(cx))
            .await
            .expect("connection close");
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let (mut client, connection) = h2::client::handshake(socket).await.expect("handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client = client.ready().await.expect("ready");
    let request = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/inflight")
        .body(())
        .expect("request");
    let (response, _) = client.send_request(request, true).expect("send request");
    response.await.expect("response")
}

#[tokio::test]
async fn invalid_h2_response_releases_inflight_on_conversion_error() {
    // h2 accepts this final status on the wire, but qpx rejects its status class.
    let response = receive_h2_test_response(600, Some(Bytes::from_static(b"body"))).await;
    assert_eq!(response.status().as_u16(), 600);
    let inflight = Arc::new(AtomicUsize::new(3));
    let reservation = InflightCounterGuard::reserve(Some(inflight.clone()));
    assert_eq!(inflight.load(Ordering::Relaxed), 4);

    let result =
        h2_response_to_owner_with_inflight_and_timeout(response, reservation, H2_BODY_IDLE_TIMEOUT);

    assert!(result.is_err(), "invalid final status must be rejected");
    assert_eq!(inflight.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn empty_h2_response_releases_inflight_immediately() {
    let response = receive_h2_test_response(204, None).await;
    let inflight = Arc::new(AtomicUsize::new(0));
    let reservation = InflightCounterGuard::reserve(Some(inflight.clone()));

    let converted =
        h2_response_to_owner_with_inflight_and_timeout(response, reservation, H2_BODY_IDLE_TIMEOUT)
            .expect("convert response");

    assert!(converted.body().is_end_stream());
    assert_eq!(inflight.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn nonempty_h2_response_retains_inflight_until_body_drop() {
    let response = receive_h2_test_response(200, Some(Bytes::from_static(b"body"))).await;
    let inflight = Arc::new(AtomicUsize::new(0));
    let reservation = InflightCounterGuard::reserve(Some(inflight.clone()));

    let converted =
        h2_response_to_owner_with_inflight_and_timeout(response, reservation, H2_BODY_IDLE_TIMEOUT)
            .expect("convert response");

    assert!(!converted.body().is_end_stream());
    assert_eq!(inflight.load(Ordering::Relaxed), 1);
    drop(converted);
    assert_eq!(inflight.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn nonempty_h2_response_releases_inflight_after_body_consumption() {
    let response = receive_h2_test_response(200, Some(Bytes::from_static(b"body"))).await;
    let inflight = Arc::new(AtomicUsize::new(0));
    let reservation = InflightCounterGuard::reserve(Some(inflight.clone()));

    let converted =
        h2_response_to_owner_with_inflight_and_timeout(response, reservation, H2_BODY_IDLE_TIMEOUT)
            .expect("convert response");

    assert_eq!(inflight.load(Ordering::Relaxed), 1);
    let bytes = to_bytes(converted.into_head_and_body().1)
        .await
        .expect("read body");
    assert_eq!(bytes.as_ref(), b"body");
    assert_eq!(inflight.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn send_h2_response_sanitizes_response_trailers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut conn = h2::server::handshake(socket).await.expect("handshake");
        while let Some(result) = conn.accept().await {
            let (_request, respond) = result.expect("request");
            tokio::spawn(async move {
                let mut trailers = http::HeaderMap::new();
                trailers.insert(http::header::CONTENT_LENGTH, "2".parse().unwrap());
                trailers.insert(
                    http::header::AUTHORIZATION,
                    "Bearer secret".parse().unwrap(),
                );
                trailers.insert("x-allowed-trailer", "ok".parse().unwrap());
                let response = Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::replay(Bytes::from_static(b"OK"), Some(trailers)))
                    .expect("response");
                send_h2_response_with_interim(
                    respond,
                    OwnerResponse::from_http(response),
                    &[],
                    &hyper::Method::GET,
                    false,
                    H2_BODY_IDLE_TIMEOUT,
                    1,
                )
                .await
                .expect("send response");
            });
        }
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let (client, connection) = h2::client::handshake(socket).await.expect("handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let mut client = client.ready().await.expect("ready");
    let request = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/trailers")
        .body(())
        .expect("request");
    let (response_future, _) = client.send_request(request, true).expect("send");
    let response = response_future.await.expect("response");
    let mut body = h2_response_to_hyper(response).expect("convert").into_body();
    assert_eq!(
        body.data().await.expect("data").expect("chunk"),
        Bytes::from_static(b"OK")
    );
    let trailers = body.trailers().await.expect("trailers").expect("present");
    assert!(!trailers.contains_key(http::header::CONTENT_LENGTH));
    assert!(!trailers.contains_key(http::header::AUTHORIZATION));
    assert_eq!(
        trailers
            .get("x-allowed-trailer")
            .and_then(|value| value.to_str().ok()),
        Some("ok")
    );
}

#[tokio::test]
async fn early_h2_response_drains_abandoned_request_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut conn = h2::server::handshake(socket).await.expect("handshake");
        while let Some(result) = conn.accept().await {
            let (request, respond) = result.expect("request");
            tokio::spawn(async move {
                let mut request =
                    h2_request_to_hyper(request, H2_BODY_IDLE_TIMEOUT).expect("convert request");
                assert_eq!(
                    request
                        .body_mut()
                        .data()
                        .await
                        .expect("request data")
                        .expect("first chunk"),
                    Bytes::from_static(b"first")
                );
                drop(request);

                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", "0".parse().expect("grpc status"));
                let response = Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::replay(
                        Bytes::from_static(b"response"),
                        Some(trailers),
                    ))
                    .expect("response");
                send_h2_response_with_interim(
                    respond,
                    OwnerResponse::from_http(response),
                    &[],
                    &hyper::Method::POST,
                    false,
                    H2_BODY_IDLE_TIMEOUT,
                    1,
                )
                .await
                .expect("send response");
            });
        }
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let (client, connection) = h2::client::handshake(socket).await.expect("handshake");
    tokio::spawn(async move {
        connection.await.expect("client connection");
    });

    let mut client = client.ready().await.expect("ready");
    let request = ::http::Request::builder()
        .method("POST")
        .uri("https://reverse_edges.test/grpc")
        .body(())
        .expect("request");
    let (response_future, mut send_stream) = client.send_request(request, false).expect("send");
    send_stream
        .send_data(Bytes::from_static(b"first"), false)
        .expect("first chunk");
    send_stream
        .send_data(Bytes::from_static(b"second"), true)
        .expect("second chunk");

    let response = response_future.await.expect("response");
    let mut body = h2_response_to_hyper(response)
        .expect("convert response")
        .into_body();
    assert_eq!(
        body.data().await.expect("response data").expect("chunk"),
        Bytes::from_static(b"response")
    );
    let trailers = body.trailers().await.expect("trailers").expect("present");
    assert_eq!(
        trailers
            .get("grpc-status")
            .and_then(|value| value.to_str().ok()),
        Some("0")
    );
}

#[tokio::test]
async fn send_h2_response_with_interim_rejects_content_length_mismatch() {
    for (declared_length, response_body, expected_error) in [
        ("4", "OK", "ended before declared content-length"),
        ("1", "OK", "exceeded declared content-length"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr: SocketAddr = listener.local_addr().expect("addr");
        let (error_tx, error_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            let mut conn = h2::server::handshake(socket).await.expect("handshake");
            let mut error_tx = Some(error_tx);
            while let Some(result) = conn.accept().await {
                let (_request, respond) = result.expect("request");
                let Some(error_tx) = error_tx.take() else {
                    continue;
                };
                tokio::spawn(async move {
                    let response = Response::builder()
                        .status(StatusCode::OK)
                        .header(http::header::CONTENT_LENGTH, declared_length)
                        .body(Body::from(response_body))
                        .expect("response");
                    let err = send_h2_response_with_interim(
                        respond,
                        OwnerResponse::from_http(response),
                        &[],
                        &hyper::Method::GET,
                        false,
                        H2_BODY_IDLE_TIMEOUT,
                        1,
                    )
                    .await
                    .expect_err("mismatch should fail");
                    let _ = error_tx.send(err.to_string());
                });
            }
        });

        let socket = TcpStream::connect(addr).await.expect("connect");
        let (client, connection) = h2::client::handshake(socket).await.expect("handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });

        let mut client = client.ready().await.expect("ready");
        let request = ::http::Request::builder()
            .method("GET")
            .uri("https://reverse_edges.test/mismatch")
            .body(())
            .expect("request");
        let (response_future, _) = client.send_request(request, true).expect("send");
        let err = response_future.await.expect_err("response should reset");
        assert!(err.is_reset());
        assert_eq!(err.reason(), Some(Reason::PROTOCOL_ERROR));
        let writer_error = error_rx.await.expect("writer result");
        assert!(writer_error.contains(expected_error), "{writer_error}");
    }
}

#[tokio::test]
async fn send_h2_response_with_interim_rejects_streamed_content_length_mismatches() {
    let first_chunk = Bytes::from(vec![b'a'; 8 * 1024]);
    let second_chunk = Bytes::from(vec![b'b'; 8 * 1024]);
    for (declared_length, chunks, expected_body, expected_error) in [
        (
            "16385",
            vec![first_chunk.clone(), second_chunk.clone()],
            [first_chunk.as_ref(), second_chunk.as_ref()].concat(),
            "HTTP/2 response body ended before declared content-length was satisfied",
        ),
        (
            "16385",
            vec![
                first_chunk.clone(),
                second_chunk.clone(),
                Bytes::from_static(b"x"),
                Bytes::from_static(b"y"),
            ],
            [first_chunk.as_ref(), second_chunk.as_ref()].concat(),
            "HTTP/2 response body exceeded declared content-length",
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr: SocketAddr = listener.local_addr().expect("addr");
        let (error_tx, error_rx) = tokio::sync::oneshot::channel();
        let (start_tx, start_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            let mut conn = h2::server::handshake(socket).await.expect("handshake");
            let mut error_tx = Some(error_tx);
            let mut start_rx = Some(start_rx);
            let mut chunks = Some(chunks);
            while let Some(result) = conn.accept().await {
                let (_request, respond) = result.expect("request");
                let Some(error_tx) = error_tx.take() else {
                    continue;
                };
                let Some(start_rx) = start_rx.take() else {
                    continue;
                };
                let Some(chunks) = chunks.take() else {
                    continue;
                };
                tokio::spawn(async move {
                    start_rx.await.expect("client response reader is ready");
                    let response = Response::builder()
                        .status(StatusCode::OK)
                        .header(http::header::CONTENT_LENGTH, declared_length)
                        .body(Body::replay_chunks(chunks, None))
                        .expect("response");
                    let err = send_h2_response_with_interim(
                        respond,
                        OwnerResponse::from_http(response),
                        &[],
                        &hyper::Method::GET,
                        false,
                        H2_BODY_IDLE_TIMEOUT,
                        2,
                    )
                    .await
                    .expect_err("streamed mismatch should fail");
                    let _ = error_tx.send(err.to_string());
                });
            }
        });

        let socket = TcpStream::connect(addr).await.expect("connect");
        let (client, connection) = h2::client::handshake(socket).await.expect("handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });

        let mut client = client.ready().await.expect("ready");
        let request = ::http::Request::builder()
            .method("GET")
            .uri("https://reverse_edges.test/streamed-mismatch")
            .body(())
            .expect("request");
        let (response_future, _) = client.send_request(request, true).expect("send");
        let client_task = tokio::spawn(async move {
            let response = response_future
                .await
                .expect("response headers precede streamed body mismatch");
            assert_eq!(response.status(), ::http::StatusCode::OK);
            let mut body = response.into_body();
            let mut observed_body = Vec::new();
            let reset = loop {
                match body.data().await {
                    Some(Ok(chunk)) => {
                        observed_body.extend_from_slice(&chunk);
                        body.flow_control()
                            .release_capacity(chunk.len())
                            .expect("release response flow-control capacity");
                    }
                    Some(Err(error)) => break error,
                    None => panic!("mismatched response body ended without a stream reset"),
                }
            };
            assert!(reset.is_reset());
            assert_eq!(reset.reason(), Some(Reason::PROTOCOL_ERROR));
            observed_body
        });
        start_tx
            .send(())
            .expect("start response after client is polling");
        let observed_body = client_task.await.expect("client response task");
        let writer_error = error_rx.await.expect("writer result");
        assert_eq!(writer_error, expected_error);
        assert_eq!(
            observed_body.len(),
            expected_body.len(),
            "observed body length for Content-Length {declared_length}"
        );
        assert!(
            observed_body == expected_body,
            "observed body bytes for Content-Length {declared_length}"
        );
    }
}

#[tokio::test]
async fn send_h2_response_resets_when_response_body_limit_is_exceeded() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    let (result_tx, result_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut conn = h2::server::handshake(socket).await.expect("handshake");
        if let Some(result) = conn.accept().await {
            let (_request, respond) = result.expect("request");
            let response = Response::builder()
                .status(StatusCode::OK)
                .body(Body::from("abcde").limit_bytes(4))
                .expect("response");
            let err = send_h2_response_with_interim(
                respond,
                OwnerResponse::from_http(response),
                &[],
                &hyper::Method::GET,
                false,
                H2_BODY_IDLE_TIMEOUT,
                1,
            )
            .await
            .expect_err("response body cap should fail the send");
            let _ = result_tx.send(err.to_string());
        }
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let (client, connection) = h2::client::handshake(socket).await.expect("handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let mut client = client.ready().await.expect("ready");
    let request = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/limited")
        .body(())
        .expect("request");
    let (response_future, _) = client.send_request(request, true).expect("send");
    match response_future.await {
        Ok(response) => {
            let mut body = response.into_body();
            let body_err = body
                .data()
                .await
                .expect("body result")
                .expect_err("body should reset");
            assert!(body_err.is_reset());
            assert_eq!(body_err.reason(), Some(Reason::CANCEL));
        }
        Err(err) => {
            assert!(
                err.is_reset() || err.is_io(),
                "unexpected H2 response error after body cap: {err}"
            );
        }
    }

    let server_err = result_rx.await.expect("server result");
    assert!(server_err.contains("response body limit exceeded"));
}

#[tokio::test]
async fn send_h2_response_with_interim_preserves_successful_extended_connect_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut builder = h2::server::Builder::new();
        builder.enable_connect_protocol();
        let mut conn = builder.handshake(socket).await.expect("handshake");
        while let Some(result) = conn.accept().await {
            let (_request, respond) = result.expect("request");
            tokio::spawn(async move {
                let response = Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::from("tunnel-bytes"))
                    .expect("response");
                send_h2_response_with_interim(
                    respond,
                    OwnerResponse::from_http(response),
                    &[],
                    &hyper::Method::CONNECT,
                    true,
                    H2_BODY_IDLE_TIMEOUT,
                    1,
                )
                .await
                .expect("send response");
            });
        }
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let (client, connection) = h2::client::handshake(socket).await.expect("handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let mut client = client.ready().await.expect("ready");
    let mut request = ::http::Request::builder()
        .method("CONNECT")
        .uri("https://reverse_edges.test/chat")
        .body(())
        .expect("request");
    request
        .extensions_mut()
        .insert(h2::ext::Protocol::from("websocket"));
    let (response_future, _) = client.send_request(request, true).expect("send");
    let response = response_future.await.expect("response");
    let body = h2_response_to_hyper(response).expect("convert");
    assert_eq!(
        to_bytes(body.into_body()).await.expect("body"),
        "tunnel-bytes"
    );
}

#[tokio::test]
async fn h2_request_to_hyper_rejects_content_length_mismatch() {
    for (case, tail) in [
        ("underflow", b"".as_slice()),
        ("overflow", b"BAD".as_slice()),
    ] {
        timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let (request_tx, request_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.expect("accept");
                let mut conn = h2::server::handshake(socket).await.expect("handshake");
                let request = conn.accept().await.expect("request").expect("request");
                request_tx.send(request).expect("deliver request");
                // Keep driving DATA and RST_STREAM while the test reads the body.
                let _ = conn.accept().await;
            });

            let socket = TcpStream::connect(addr).await.expect("connect");
            let (client, connection) = h2::client::handshake(socket).await.expect("handshake");
            let client_driver = tokio::spawn(async move {
                let _ = connection.await;
            });
            let mut client = client.ready().await.expect("ready");
            let request = ::http::Request::builder()
                .method("POST")
                .uri("https://reverse_edges.test/upload")
                .header(::http::header::CONTENT_LENGTH, "4")
                .body(())
                .expect("request");
            let (response_future, mut send_stream) =
                client.send_request(request, false).expect("send");
            send_stream
                .send_data(Bytes::from_static(b"OK"), false)
                .expect("prefix");

            // Consume a valid prefix before ending the stream, so both cases exercise
            // the converted streaming body rather than rejection at header import.
            let (request, _respond) = request_rx.await.expect("receive request");
            let mut body = h2_request_to_hyper(request, H2_BODY_IDLE_TIMEOUT)
                .expect("convert")
                .into_body();
            assert_eq!(
                body.data().await.expect("prefix").expect("prefix data"),
                "OK"
            );
            send_stream
                .send_data(Bytes::from_static(tail), true)
                .expect("mismatched END_STREAM");
            body.data()
                .await
                .expect("body error, not clean EOF")
                .expect_err("mismatched DATA must not be delivered");

            // BodyError erases the typed transport error. Assert its protocol cause
            // at the peer instead of depending on h2's internal Display wording.
            let err = response_future.await.expect_err("stream must reset");
            assert!(err.is_reset(), "{case}: {err}");
            assert_eq!(err.reason(), Some(Reason::PROTOCOL_ERROR), "{case}: {err}");
            server.abort();
            client_driver.abort();
            let _ = server.await;
            let _ = client_driver.await;
        })
        .await
        .unwrap_or_else(|_| panic!("{case} timed out"));
    }
}

#[tokio::test]
async fn h2_request_body_uses_configured_idle_timeout() {
    timeout(Duration::from_secs(2), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (request_tx, request_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            let mut conn = h2::server::handshake(socket).await.expect("handshake");
            let request = conn.accept().await.expect("request").expect("request");
            request_tx.send(request).expect("deliver request");
            // Keep driving DATA and reset state while the test waits for the body timeout.
            let _ = conn.accept().await;
        });

        let socket = TcpStream::connect(addr).await.expect("connect");
        let (client, connection) = h2::client::handshake(socket).await.expect("handshake");
        let client_driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut client = client.ready().await.expect("ready");
        let request = ::http::Request::builder()
            .method("POST")
            .uri("https://reverse_edges.test/idle-body")
            .body(())
            .expect("request");
        let (_response, _send_stream) = client.send_request(request, false).expect("send");

        let (request, _respond) = request_rx.await.expect("receive request");
        let mut body = h2_request_to_hyper(request, Duration::from_millis(25))
            .expect("convert request")
            .into_body();
        let body_result = body.data().await.expect("body timeout must not be EOF");
        assert!(body_result.is_err(), "idle request body must time out");

        server.abort();
        client_driver.abort();
        let _ = server.await;
        let _ = client_driver.await;
    })
    .await
    .expect("configured HTTP/2 request-body idle timeout must fire");
}

#[tokio::test]
async fn h2_extended_connect_body_uses_tunnel_idle_policy() {
    let (client_io, server_io) = tokio::io::duplex(4096);
    let (request_tx, request_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut builder = h2::server::Builder::new();
        builder.enable_connect_protocol();
        let mut conn = builder.handshake(server_io).await.expect("handshake");
        let request = conn.accept().await.expect("request").expect("request");
        request_tx.send(request).expect("deliver request");
        let _ = conn.accept().await;
    });

    let (mut client, connection) = h2::client::handshake(client_io).await.expect("handshake");
    let client_driver = tokio::spawn(connection);
    client = client.ready().await.expect("client ready");
    for _ in 0..20 {
        if client.is_extended_connect_protocol_enabled() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(client.is_extended_connect_protocol_enabled());

    let mut request = ::http::Request::builder()
        .method("CONNECT")
        .uri("https://example.test/chat")
        .body(())
        .expect("extended CONNECT request");
    request
        .extensions_mut()
        .insert(h2::ext::Protocol::from("websocket"));
    let (response, mut send_stream) = client
        .send_request(request, false)
        .expect("send extended CONNECT");
    let (request, mut respond) = request_rx.await.expect("receive request");
    assert!(
        request.extensions().get::<h2::ext::Protocol>().is_some(),
        "the server must decode the extended CONNECT protocol"
    );
    let mut body = h2_request_to_hyper(request, Duration::from_millis(25))
        .expect("convert request")
        .into_body();
    let mut response_stream = respond
        .send_response(
            ::http::Response::builder()
                .status(StatusCode::OK)
                .body(())
                .expect("tunnel response"),
            false,
        )
        .expect("accept extended CONNECT");
    assert_eq!(
        response.await.expect("extended response").status(),
        StatusCode::OK
    );

    let idle_read = tokio::time::timeout(Duration::from_millis(60), body.data()).await;
    assert!(
        idle_read.is_err(),
        "an established tunnel must not inherit the HTTP request-body timeout"
    );
    send_stream
        .send_data(Bytes::from_static(b"ws-frame"), true)
        .expect("send tunnel data after idle gap");
    assert_eq!(
        body.data()
            .await
            .expect("tunnel data")
            .expect("tunnel body stays open"),
        "ws-frame"
    );
    response_stream
        .send_data(Bytes::new(), true)
        .expect("finish tunnel response");

    server.abort();
    client_driver.abort();
}

#[test]
fn h2_response_owner_import_preserves_other_headers_and_message_metadata() {
    use http::header::{CONTENT_LENGTH, COOKIE, SET_COOKIE};
    use http::{HeaderValue, Response, StatusCode, Version};

    let mut response = Response::builder()
        .status(StatusCode::NON_AUTHORITATIVE_INFORMATION)
        .version(Version::HTTP_11)
        .body("body")
        .expect("response");
    response.extensions_mut().insert(42u32);
    response
        .headers_mut()
        .append(CONTENT_LENGTH, HeaderValue::from_static("0"));
    response
        .headers_mut()
        .append(CONTENT_LENGTH, HeaderValue::from_static("invalid"));
    response
        .headers_mut()
        .append(COOKIE, HeaderValue::from_static("a=1"));
    let mut second_cookie = HeaderValue::from_static("b=2");
    second_cookie.set_sensitive(true);
    response.headers_mut().append(COOKIE, second_cookie);
    response
        .headers_mut()
        .append(SET_COOKIE, HeaderValue::from_static("first=1"));
    response
        .headers_mut()
        .append(SET_COOKIE, HeaderValue::from_static("second=2"));
    let expected_headers = h1_headers_to_http(response.headers()).expect("expected headers");

    let owner = own_h2_response(response, "HTTP/2 response").expect("own response");
    assert_eq!(owner.status(), StatusCode::NON_AUTHORITATIVE_INFORMATION);
    assert_eq!(owner.version(), Version::HTTP_2);
    assert_eq!(owner.extensions().get::<u32>(), Some(&42));
    assert_eq!(owner.body(), &"body");
    let exported = owner.into_http_for_library();
    assert_eq!(exported.headers(), &expected_headers);
    let content_lengths = exported
        .headers()
        .get_all(CONTENT_LENGTH)
        .iter()
        .map(|value| value.as_bytes())
        .collect::<Vec<_>>();
    assert_eq!(content_lengths, [b"0".as_slice(), b"invalid".as_slice()]);
    let cookies = exported
        .headers()
        .get_all(COOKIE)
        .iter()
        .collect::<Vec<_>>();
    assert_eq!(cookies.len(), 1);
    assert_eq!(cookies[0].as_bytes(), b"a=1; b=2");
    assert!(cookies[0].is_sensitive());
    assert_eq!(
        exported
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .map(|value| value.as_bytes())
            .collect::<Vec<_>>(),
        [b"first=1".as_slice(), b"second=2".as_slice()]
    );
}

#[test]
fn h2_cookie_fields_are_merged_for_generic_context() {
    let mut headers = ::http::HeaderMap::new();
    headers.append(
        ::http::header::COOKIE,
        ::http::HeaderValue::from_static("a=1"),
    );
    let mut second_cookie = ::http::HeaderValue::from_static("b=2");
    second_cookie.set_sensitive(true);
    headers.append(::http::header::COOKIE, second_cookie);

    let converted = h1_headers_to_http(&headers).expect("convert headers");
    let cookie = converted
        .get(http::header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .expect("cookie header");
    assert_eq!(cookie, "a=1; b=2");
    assert!(
        converted
            .get(http::header::COOKIE)
            .expect("cookie header")
            .is_sensitive()
    );
    assert_eq!(converted.get_all(http::header::COOKIE).iter().count(), 1);
}

#[test]
fn h2_header_list_cap_matches_h1_edge_cap() {
    assert_eq!(
        H2_MAX_HEADER_LIST_SIZE as usize,
        crate::http::codec::h1_common::MAX_HEADER_BYTES,
        "H2 pre-decode cap must stay aligned with the H1 edge cap",
    );
}

#[tokio::test]
async fn h2_server_refuses_header_list_over_transport_cap() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut builder = h2::server::Builder::new();
        tune_h2_server_builder_with(&mut builder, H2ServerTuning::default());
        let mut conn = builder
            .handshake::<_, bytes::Bytes>(socket)
            .await
            .expect("handshake");
        // An oversized header block must not surface as a servable request:
        // the transport records Oversize and refuses the stream.
        match conn.accept().await {
            None => "closed".to_string(),
            Some(Ok((_request, _respond))) => "accepted".to_string(),
            Some(Err(err)) => format!("accept-err: {err}"),
        }
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let (mut client, connection) = h2::client::handshake(socket).await.expect("handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client = client.ready().await.expect("ready");
    // 200 KiB single header: over the 128 KiB transport cap, well under the
    // 16 MiB h2-crate default, so acceptance would prove the cap is unset.
    let big = "a".repeat(200 * 1024);
    let request = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/oversize")
        .header("x-big", big)
        .body(())
        .expect("request");
    let (response_future, _) = client.send_request(request, true).expect("send");
    let client_outcome = match response_future.await {
        Ok(_) => "accepted".to_string(),
        Err(err) => format!("client-err: {err}"),
    };
    let server_outcome = server.await.expect("server");
    assert_ne!(
        server_outcome.as_str(),
        "accepted",
        "oversized H2 header list must be refused at the transport, got server={server_outcome} client={client_outcome}",
    );
}

#[test]
fn h2_reset_flood_caps_pin_counts_and_record_reset_duration() {
    // Count ceilings are qpx policy; the 5s reset-stream retention is a
    // deliberate adoption of h2 0.4.21's fix for spurious connection resets
    // after ordinary client cancellation (h2#1010). If either drifts, this
    // test forces a deliberate review. Tuning itself is exercised by the
    // tuned-builder handshake tests below.
    assert_eq!(H2_MAX_PENDING_ACCEPT_RESET_STREAMS, 20);
    assert_eq!(H2_MAX_LOCAL_ERROR_RESET_STREAMS, 1024);
    assert_eq!(H2_MAX_CONCURRENT_RESET_STREAMS, 50);
    let mut builder = h2::server::Builder::new();
    tune_h2_server_builder_with(&mut builder, H2ServerTuning::default());
    assert!(
        format!("{builder:?}").contains("reset_stream_duration: 5s"),
        "h2 0.4.21 reset-stream retention must stay a deliberate documented default"
    );
}

#[test]
fn h2_header_count_cap_matches_h1_edge_cap() {
    assert_eq!(
        H2_MAX_HEADER_COUNT, 128,
        "H2 decoded-field cap must stay aligned with the H1 edge cap",
    );
}

#[tokio::test]
async fn h2_server_refuses_header_count_over_edge_cap() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut builder = h2::server::Builder::new();
        tune_h2_server_builder_with(&mut builder, H2ServerTuning::default());
        let mut conn = builder
            .handshake::<_, bytes::Bytes>(socket)
            .await
            .expect("handshake");
        // Many tiny fields fit well within the 128 KiB byte cap but must not
        // surface as a servable request: the semantic boundary refuses them.
        match conn.accept().await {
            None => "closed".to_string(),
            Some(Ok((request, _respond))) => {
                match h2_request_to_hyper(request, H2_BODY_IDLE_TIMEOUT) {
                    Ok(_) => "accepted".to_string(),
                    Err(err) => format!("convert-err: {err}"),
                }
            }
            Some(Err(err)) => format!("accept-err: {err}"),
        }
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let (mut client, connection) = h2::client::handshake(socket).await.expect("handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client = client.ready().await.expect("ready");
    // 200 distinct tiny headers total ~2 KiB: far under the byte cap, over the
    // 128-field edge cap, so acceptance would prove the count gap is open.
    let mut builder = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/many-tiny");
    for i in 0..200 {
        builder = builder.header(format!("x-tiny-{i:04}"), "b");
    }
    let request = builder.body(()).expect("request");
    let (response_future, _) = client.send_request(request, true).expect("send");
    let client_outcome = match response_future.await {
        Ok(_) => "accepted".to_string(),
        Err(err) => format!("client-err: {err}"),
    };
    let server_outcome = server.await.expect("server");
    assert_ne!(
        server_outcome.as_str(),
        "accepted",
        "many-tiny-header H2 request must be refused at the count ceiling, got server={server_outcome} client={client_outcome}",
    );
}

#[tokio::test]
async fn h2_request_preserves_cookie_occurrences_for_policy() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut conn = h2::server::handshake(socket).await.unwrap();
        let (request, _respond) = conn.accept().await.unwrap().unwrap();
        let request = h2_request_to_hyper(request, H2_BODY_IDLE_TIMEOUT).unwrap();
        assert_eq!(
            request
                .headers()
                .get_all(http::header::COOKIE)
                .iter()
                .map(|v| v.as_bytes())
                .collect::<Vec<_>>(),
            [b"a=1".as_slice(), b"b=2".as_slice()]
        );
    });
    let socket = TcpStream::connect(addr).await.unwrap();
    let (client, connection) = h2::client::handshake(socket).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut client = client.ready().await.unwrap();
    let request = http::Request::builder()
        .uri("https://example.com/")
        .header("cookie", "a=1")
        .header("cookie", "b=2")
        .body(())
        .unwrap();
    let _ = client.send_request(request, true).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn h2_server_refuses_cookie_split_over_edge_cap() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut builder = h2::server::Builder::new();
        tune_h2_server_builder_with(&mut builder, H2ServerTuning::default());
        let mut conn = builder
            .handshake::<_, bytes::Bytes>(socket)
            .await
            .expect("handshake");
        // Count all 200 Cookie fields at the transport ceiling (H1 parity).
        match conn.accept().await {
            None => "closed".to_string(),
            Some(Ok((request, _respond))) => {
                match h2_request_to_hyper(request, H2_BODY_IDLE_TIMEOUT) {
                    Ok(_) => "accepted".to_string(),
                    Err(err) => format!("convert-err: {err}"),
                }
            }
            Some(Err(err)) => format!("accept-err: {err}"),
        }
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let (mut client, connection) = h2::client::handshake(socket).await.expect("handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client = client.ready().await.expect("ready");
    // 200 tiny `cookie` fields total ~800B: far under the byte cap, over the
    // 128-field edge cap.
    let mut builder = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/many-cookie");
    for i in 0..200 {
        builder = builder.header("cookie", format!("a{i:04}=b"));
    }
    let request = builder.body(()).expect("request");
    let (response_future, _) = client.send_request(request, true).expect("send");
    let client_outcome = match response_future.await {
        Ok(_) => "accepted".to_string(),
        Err(err) => format!("client-err: {err}"),
    };
    let server_outcome = server.await.expect("server");
    assert_ne!(
        server_outcome.as_str(),
        "accepted",
        "cookie-split H2 request must be refused at the count ceiling, got server={server_outcome} client={client_outcome}",
    );
}

#[test]
fn invalid_content_length_diagnostic_does_not_echo_userinfo() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::CONTENT_LENGTH,
        http::HeaderValue::from_static("http://synthetic-user:synthetic-pass@host/"),
    );
    let error = parse_declared_content_length(&headers).unwrap_err();
    assert_eq!(error.to_string(), "invalid content-length value");
    assert!(!format!("{error:?}").contains("synthetic-"));
}

#[test]
fn h2_owned_framing_matches_http1_no_body_rules() {
    for (method, status) in [
        (&hyper::Method::HEAD, StatusCode::OK),
        (&hyper::Method::GET, StatusCode::NO_CONTENT),
        (&hyper::Method::HEAD, StatusCode::NO_CONTENT),
        (&hyper::Method::GET, StatusCode::RESET_CONTENT),
        (&hyper::Method::GET, StatusCode::NOT_MODIFIED),
        (&hyper::Method::HEAD, StatusCode::NOT_MODIFIED),
        (&hyper::Method::GET, StatusCode::OK),
        (&hyper::Method::CONNECT, StatusCode::OK),
    ] {
        let no_body = method == hyper::Method::HEAD
            || response_status_has_no_body(status, false)
            || (method == hyper::Method::CONNECT && status.is_success());
        for values in [
            vec![],
            vec!["0"],
            vec!["007", "7"],
            vec!["bad"],
            vec!["1", "2"],
        ] {
            let mut original = http::HeaderMap::new();
            for value in values {
                original.append(http::header::CONTENT_LENGTH, value.parse().unwrap());
            }
            original.insert(http::header::TRANSFER_ENCODING, "chunked".parse().unwrap());
            original.insert(http::header::TRAILER, "x-end".parse().unwrap());
            original.append("x-test", "one".parse().unwrap());
            original.append("x-test", "two".parse().unwrap());
            let mut expected = original.clone();
            let expected_length = if no_body {
                expected.remove(http::header::TRANSFER_ENCODING);
                expected.remove(http::header::TRAILER);
                if response_status_forbids_content_length(status)
                    || (method != hyper::Method::HEAD && status != StatusCode::NOT_MODIFIED)
                {
                    expected.remove(http::header::CONTENT_LENGTH);
                } else {
                    match parse_declared_content_length(&expected) {
                        Ok(Some(length)) => {
                            expected.insert(
                                http::header::CONTENT_LENGTH,
                                qpx_core::http_content_length::canonical_content_length_value(
                                    length,
                                ),
                            );
                        }
                        Ok(None) => {}
                        Err(_) => {
                            expected.remove(http::header::CONTENT_LENGTH);
                        }
                    }
                }
                Ok(None)
            } else {
                parse_declared_content_length(&expected).inspect(|&length| {
                    if let Some(length) = length {
                        expected.insert(
                            http::header::CONTENT_LENGTH,
                            qpx_core::http_content_length::canonical_content_length_value(length),
                        );
                    }
                })
            };
            let mut standard = Response::new(());
            *standard.headers_mut() = original;
            *standard.status_mut() = status;
            let mut owned = OwnerResponse::from_http(standard);
            let actual_length =
                prepare_h2_response_content_length(owned.headers_mut(), no_body, method, status);
            assert_eq!(actual_length.as_ref().ok(), expected_length.as_ref().ok());
            if let (Err(actual), Err(expected)) = (&actual_length, &expected_length) {
                assert_eq!(actual.to_string(), expected.to_string());
            } else {
                assert!(actual_length.is_ok() && expected_length.is_ok());
                assert_eq!(owned.into_http_for_codec().unwrap().headers(), &expected);
            }
        }
    }
}

#[tokio::test]
async fn h2_no_body_content_length_and_raw_placeholder_keep_interim_order() {
    for (raw_head, is_head, status, initial_length, expected_length) in [
        (false, true, StatusCode::OK, "invalid", None),
        (true, true, StatusCode::OK, "invalid", Some("7")),
        (true, false, StatusCode::OK, "invalid", Some("0")),
        (false, false, StatusCode::NOT_MODIFIED, "007", Some("7")),
        (false, true, StatusCode::NO_CONTENT, "7", None),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut conn = h2::server::handshake(socket).await.unwrap();
            if let Some(result) = conn.accept().await {
                let (_, respond) = result.unwrap();
                tokio::spawn(async move {
                    let mut response = Response::new(Body::empty());
                    response.headers_mut().insert(
                        http::header::CONTENT_LENGTH,
                        initial_length.parse().unwrap(),
                    );
                    *response.status_mut() = status;
                    if raw_head {
                        let fields = [
                            httparse::Header {
                                name: "content-length",
                                value: if is_head { b"7" } else { b"0" },
                            },
                            httparse::Header {
                                name: "x-raw",
                                value: b"present",
                            },
                        ];
                        let mut raw = RawHttp1ResponseHead::from_parsed(
                            &fields,
                            if is_head {
                                &hyper::Method::HEAD
                            } else {
                                &hyper::Method::GET
                            },
                            status,
                            http::Version::HTTP_11,
                        )
                        .unwrap();
                        raw.finalize("test");
                        response.extensions_mut().insert(Arc::new(raw));
                    }
                    let interim = [InterimResponseHead::new(
                        StatusCode::EARLY_HINTS,
                        http::HeaderMap::new(),
                    )];
                    let result = send_h2_response_with_interim(
                        respond,
                        OwnerResponse::from_http(response),
                        &interim,
                        if is_head {
                            &hyper::Method::HEAD
                        } else {
                            &hyper::Method::GET
                        },
                        false,
                        H2_BODY_IDLE_TIMEOUT,
                        1,
                    )
                    .await;
                    let _ = result_tx.send(result);
                });
            }
            let _ = poll_fn(|cx| conn.poll_closed(cx)).await;
        });
        let socket = TcpStream::connect(addr).await.unwrap();
        let (client, connection) = h2::client::handshake(socket).await.unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut client = client.ready().await.unwrap();
        let request = http::Request::builder()
            .method(if is_head { "HEAD" } else { "GET" })
            .uri("https://example.test/")
            .body(())
            .unwrap();
        let (mut future, _) = client.send_request(request, true).unwrap();
        assert_eq!(
            poll_fn(|cx| future.poll_informational(cx))
                .await
                .unwrap()
                .unwrap()
                .status(),
            StatusCode::EARLY_HINTS
        );
        let response = future.await.unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(
            response
                .headers()
                .get(http::header::CONTENT_LENGTH)
                .map(http::HeaderValue::as_bytes),
            expected_length.map(str::as_bytes)
        );
        if raw_head {
            assert_eq!(response.headers().get("x-raw").unwrap(), "present");
        }
        result_rx.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn classic_connect_marker_bypasses_only_established_tunnel_framing() {
    for (marked, status, length, expected) in [
        (true, StatusCode::OK, "0", "wire"),
        (true, StatusCode::NO_CONTENT, "invalid", "wire"),
        (false, StatusCode::OK, "invalid", ""),
        (false, StatusCode::NO_CONTENT, "invalid", ""),
        (false, StatusCode::FORBIDDEN, "4", "wire"),
        (true, StatusCode::FORBIDDEN, "4", "wire"),
    ] {
        tokio::time::timeout(Duration::from_secs(5), async {
            let service = qpx_observability::handler_fn(move |_: http::Request<Body>| async move {
                let mut response = Response::builder()
                    .status(status)
                    .header("content-length", length)
                    .header("trailer", "x-test")
                    .body(Body::from("wire"))
                    .map(OwnerResponse::from_http)
                    .unwrap();
                if marked {
                    response.extensions_mut().insert(ClassicConnectTunnel);
                }
                Ok::<_, std::convert::Infallible>(response)
            });
            let (client_io, server_io) = tokio::io::duplex(1024);
            let server = tokio::spawn(crate::http::codec::interim::serve_h2_with_interim(
                server_io,
                service,
                false,
                Duration::from_secs(5),
            ));
            let (mut client, connection) = h2::client::handshake(client_io).await.unwrap();
            let driver = tokio::spawn(connection);
            let request = http::Request::builder()
                .method("CONNECT")
                .uri("example.test:443")
                .body(())
                .unwrap();
            let (response, _) = client.send_request(request, true).unwrap();
            let response = response.await.unwrap();
            assert_eq!(response.status(), status);
            if status.is_success() {
                assert!(!response.headers().contains_key("content-length"));
                assert!(!response.headers().contains_key("trailer"));
            }
            assert_eq!(
                to_bytes(h2_response_to_hyper(response).unwrap().into_body())
                    .await
                    .unwrap(),
                expected
            );
            server.abort();
            driver.abort();
        })
        .await
        .expect("CONNECT framing must complete");
    }
}

#[tokio::test]
async fn h2_connect_content_length_rejection_preserves_extended_tunnel_data() {
    let (client_io, server_io) = tokio::io::duplex(4096);
    let service_calls = Arc::new(AtomicUsize::new(0));
    let (body_tx, mut body_rx) = tokio::sync::mpsc::unbounded_channel();
    let service = qpx_observability::handler_fn({
        let service_calls = Arc::clone(&service_calls);
        move |request: http::Request<Body>| {
            let body_tx = body_tx.clone();
            service_calls.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let result = to_bytes(request.into_body())
                    .await
                    .map(|bytes| bytes.to_vec())
                    .map_err(|err| err.to_string());
                let _ = body_tx.send(result);
            });
            async move {
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Body::empty())
                        .map(OwnerResponse::from_http)
                        .expect("response"),
                )
            }
        }
    });
    let server = tokio::spawn(crate::http::codec::interim::serve_h2_with_interim(
        server_io,
        service,
        true,
        tokio::time::Duration::from_secs(5),
    ));
    let (mut client, connection) = h2::client::handshake(client_io).await.expect("handshake");
    let driver = tokio::spawn(connection);
    client = client.ready().await.expect("client ready");
    for _ in 0..20 {
        if client.is_extended_connect_protocol_enabled() {
            break;
        }
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
    }
    assert!(client.is_extended_connect_protocol_enabled());

    let classic = http::Request::builder()
        .method("CONNECT")
        .uri("example.test:443")
        .header(http::header::CONTENT_LENGTH, "0")
        .body(())
        .expect("classic CONNECT request");
    let (response, _) = client
        .send_request(classic, true)
        .expect("send classic CONNECT");
    let err = response
        .await
        .expect_err("Content-Length on classic CONNECT must be rejected before handoff");
    assert!(err.is_reset());
    assert_eq!(err.reason(), Some(h2::Reason::PROTOCOL_ERROR));
    assert_eq!(service_calls.load(Ordering::Relaxed), 0);

    client = client
        .ready()
        .await
        .expect("client ready after classic stream reset");
    let mut extended_with_length = http::Request::builder()
        .method("CONNECT")
        .uri("https://example.test/chat")
        .header(http::header::CONTENT_LENGTH, "0")
        .body(())
        .expect("extended CONNECT request");
    extended_with_length
        .extensions_mut()
        .insert(h2::ext::Protocol::from("websocket"));
    let (response, _) = client
        .send_request(extended_with_length, true)
        .expect("send extended CONNECT with Content-Length");
    let err = response
        .await
        .expect_err("Content-Length on extended CONNECT must be rejected before handoff");
    assert!(err.is_reset());
    assert_eq!(err.reason(), Some(h2::Reason::PROTOCOL_ERROR));
    assert_eq!(service_calls.load(Ordering::Relaxed), 0);

    client = client
        .ready()
        .await
        .expect("client ready after extended stream reset");
    let mut extended = http::Request::builder()
        .method("CONNECT")
        .uri("https://example.test/chat")
        .body(())
        .expect("extended CONNECT request without Content-Length");
    extended
        .extensions_mut()
        .insert(h2::ext::Protocol::from("websocket"));
    let (response, mut send_stream) = client
        .send_request(extended, false)
        .expect("send extended CONNECT");
    assert_eq!(
        response.await.expect("extended response").status(),
        StatusCode::OK
    );
    send_stream
        .send_data(bytes::Bytes::from_static(b"ws-frame"), true)
        .expect("queue tunnel data");
    let body_result = tokio::time::timeout(tokio::time::Duration::from_secs(2), body_rx.recv())
        .await
        .expect("body reader should finish")
        .expect("body reader result");
    assert_eq!(
        body_result.expect("tunnel body must not be reset"),
        b"ws-frame".to_vec()
    );
    assert_eq!(service_calls.load(Ordering::Relaxed), 1);

    server.abort();
    driver.abort();
}

#[tokio::test]
async fn classic_connect_without_content_length_accepts_tunnel_data_beyond_one_window() {
    const CHUNK_SIZE: usize = 16 * 1024;
    const CHUNK_COUNT: usize = 16;
    const EXPECTED_BYTES: usize = CHUNK_SIZE * CHUNK_COUNT;

    let (client_io, server_io) = tokio::io::duplex(4096);
    let (received_tx, mut received_rx) =
        tokio::sync::mpsc::unbounded_channel::<std::result::Result<usize, String>>();
    let service = qpx_observability::handler_fn(move |request: http::Request<Body>| {
        let received_tx = received_tx.clone();
        async move {
            tokio::spawn(async move {
                let result = to_bytes(request.into_body())
                    .await
                    .map(|bytes| bytes.len())
                    .map_err(|err| err.to_string());
                let _ = received_tx.send(result);
            });

            let mut response = Response::builder()
                .status(StatusCode::OK)
                .body(Body::empty())
                .map(OwnerResponse::from_http)
                .expect("response");
            response.extensions_mut().insert(ClassicConnectTunnel);
            Ok::<_, std::convert::Infallible>(response)
        }
    });
    let server = tokio::spawn(crate::http::codec::interim::serve_h2_with_interim(
        server_io,
        service,
        false,
        tokio::time::Duration::from_secs(5),
    ));
    let (mut client, connection) = h2::client::handshake(client_io).await.expect("handshake");
    let driver = tokio::spawn(connection);
    client = client.ready().await.expect("client ready");

    let request = http::Request::builder()
        .method("CONNECT")
        .uri("example.test:443")
        .body(())
        .expect("classic CONNECT request");
    let (response, mut send_stream) = client.send_request(request, false).expect("send CONNECT");
    let response = tokio::time::timeout(tokio::time::Duration::from_secs(5), response)
        .await
        .expect("CONNECT response timeout")
        .expect("CONNECT response");
    assert_eq!(response.status(), StatusCode::OK);

    for index in 0..CHUNK_COUNT {
        let data = Bytes::from(vec![0x5a; CHUNK_SIZE]);
        send_stream.reserve_capacity(data.len());
        let capacity = tokio::time::timeout(
            tokio::time::Duration::from_secs(5),
            poll_fn(|cx| send_stream.poll_capacity(cx)),
        )
        .await
        .expect("tunnel send-capacity timeout")
        .expect("tunnel stream closed")
        .expect("tunnel send capacity");
        assert!(capacity >= data.len(), "capacity {capacity} is too small");
        send_stream
            .send_data(data, index + 1 == CHUNK_COUNT)
            .expect("send tunnel DATA");
    }

    let received = tokio::time::timeout(tokio::time::Duration::from_secs(5), received_rx.recv())
        .await
        .expect("tunnel receive timeout")
        .expect("tunnel receiver closed")
        .expect("tunnel body");
    assert_eq!(received, EXPECTED_BYTES);

    server.abort();
    driver.abort();
}

#[tokio::test]
async fn send_h2_responses_stay_window_backed_across_concurrent_streams() {
    // Regression for the queue-ahead send path: with many concurrent large
    // bodies and a constrained peer, `send_data` must never be handed bytes
    // beyond the peer window. Pre-fix each stream queued up to its
    // fair-share allowance (plus a stale capacity snapshot) into h2
    // `pending_send` without awaiting window updates, so all senders
    // completed before the peer consumed anything and total queued-ahead
    // memory grew with stream count. Window-backed sends stay parked until
    // the peer consumes and then progress at window-release rate.
    let streams: usize = 32;
    let body_len: usize = 256 * 1024;
    let completed = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    tokio::spawn({
        let completed = Arc::clone(&completed);
        async move {
            let (socket, _) = listener.accept().await.expect("accept");
            let mut conn = h2::server::handshake(socket).await.expect("handshake");
            while let Some(result) = conn.accept().await {
                let (request, respond) = result.expect("valid request");
                assert!(request.body().is_end_stream());
                let completed = Arc::clone(&completed);
                tokio::spawn(async move {
                    let response = Response::builder()
                        .status(StatusCode::OK)
                        .header(http::header::CONTENT_LENGTH, body_len)
                        .body(Body::from(Bytes::from(vec![b'x'; body_len])))
                        .expect("response");
                    send_h2_response_with_interim(
                        respond,
                        OwnerResponse::from_http(response),
                        &[],
                        &hyper::Method::GET,
                        false,
                        H2_BODY_IDLE_TIMEOUT,
                        streams,
                    )
                    .await
                    .expect("send response");
                    completed.fetch_add(1, Ordering::SeqCst);
                });
            }
            poll_fn(|cx| conn.poll_closed(cx))
                .await
                .expect("server connection");
        }
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let mut builder = h2::client::Builder::new();
    builder.initial_window_size(16 * 1024);
    builder.initial_connection_window_size(64 * 1024);
    let (client, connection) = builder
        .handshake::<_, Bytes>(socket)
        .await
        .expect("handshake");
    tokio::spawn(async move {
        connection.await.expect("client connection");
    });

    // Open all streams and wait for response headers, but do not consume
    // bodies yet so the peer releases no flow-control window.
    let mut bodies = Vec::new();
    for i in 0..streams {
        let mut ready = client.clone().ready().await.expect("ready");
        let request = ::http::Request::builder()
            .method("GET")
            .uri(format!("https://reverse_edges.test/concurrent-{i}"))
            .body(())
            .expect("request");
        let (response_future, _) = ready.send_request(request, true).expect("send");
        let response = response_future.await.expect("response headers");
        bodies.push(h2_response_to_hyper(response).expect("convert").into_body());
    }
    // No body bytes consumed: window-backed senders must all still be parked.
    // Queue-ahead senders complete here without any WINDOW_UPDATE.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        completed.load(Ordering::SeqCst),
        0,
        "concurrent senders queued bodies beyond the peer window"
    );

    // Now consume at window-release rate: everything must finish intact.
    let mut handles = Vec::new();
    for body in bodies {
        handles.push(tokio::spawn(async move {
            let bytes = to_bytes(body).await.expect("response body");
            assert_eq!(bytes.len(), body_len);
        }));
    }
    timeout(Duration::from_secs(20), async {
        for handle in handles {
            handle.await.expect("body task");
        }
    })
    .await
    .expect("concurrent bodies completion timeout");
    assert_eq!(completed.load(Ordering::SeqCst), streams);
}

#[tokio::test]
async fn upstream_h2_response_body_idle_timeout_uses_configured_timeout() {
    // The reverse origin converts the upstream H2 response with the route's
    // streaming timeout; an idle body must fail fast instead of stalling on
    // the 30-second default.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut connection = h2::server::handshake(socket).await.expect("handshake");
        let (request, mut respond) = connection
            .accept()
            .await
            .expect("request state")
            .expect("request");
        drop(request);
        let response = ::http::Response::builder()
            .status(200)
            .body(())
            .expect("response");
        // Headers only: keep the stream open without DATA so the body idles.
        let _stream = respond
            .send_response(response, false)
            .expect("send response");
        poll_fn(|cx| connection.poll_closed(cx))
            .await
            .expect("connection close");
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let (mut client, connection) = h2::client::handshake(socket).await.expect("handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client = client.ready().await.expect("ready");
    let request = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/idle-body")
        .body(())
        .expect("request");
    let (response, _) = client.send_request(request, true).expect("send request");
    let response = response.await.expect("response headers");
    assert!(
        !response.body().is_end_stream(),
        "test response body must stay open"
    );
    let converted = h2_response_to_owner_with_inflight_and_timeout(
        response,
        InflightCounterGuard::reserve(None),
        Duration::from_millis(50),
    )
    .expect("convert response");
    let err = tokio::time::timeout(
        Duration::from_secs(2),
        to_bytes(converted.into_head_and_body().1),
    )
    .await
    .expect("body read must finish")
    .expect_err("idle upstream body must time out");
    assert!(
        err.to_string().contains("timed out"),
        "unexpected body error: {err}"
    );
}
