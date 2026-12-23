use super::super::h1_common::MAX_HEADER_BYTES;
use super::*;
use crate::upstream::raw_http1::RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT;
use bytes::Bytes;
use http::Response;
use http_body::Frame;
use hyper::header::{CONNECTION, CONTENT_LENGTH, HeaderValue, TRAILER, TRANSFER_ENCODING};
use qpx_core::http_message::Response as OwnerResponse;
use qpx_observability::RequestHandler;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone)]
struct CountingService {
    calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl CountingService {
    fn new() -> (Self, Arc<std::sync::atomic::AtomicUsize>) {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        (
            Self {
                calls: Arc::clone(&calls),
            },
            calls,
        )
    }
}

impl RequestHandler<Request<Body>> for CountingService {
    type Response = OwnerResponse<Body>;
    type Error = Infallible;

    async fn call(&self, _req: Request<Body>) -> Result<OwnerResponse<Body>, Infallible> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(OwnerResponse::from_http(
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_LENGTH, "2")
                .body(Body::from("OK"))
                .expect("response"),
        ))
    }
}

#[cfg(test)]
mod egress;

#[cfg(test)]
mod interim;

#[cfg(test)]
mod raw_relay;

#[cfg(test)]
mod request_head;

#[cfg(test)]
mod request_rejection;

#[cfg(test)]
mod static_response;

#[cfg(test)]
mod tcp_and_limits;

struct StalledContinueWriter {
    stall_write: bool,
}

impl tokio::io::AsyncWrite for StalledContinueWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.stall_write {
            Poll::Pending
        } else {
            Poll::Ready(Ok(buf.len()))
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn finalized_response(method: &Method, status: StatusCode) -> OwnerResponse<Body> {
    let response = Response::builder()
        .status(status)
        .header(CONTENT_LENGTH, "7")
        .header(TRAILER, "x-end")
        .body(Body::from("payload"))
        .expect("response");
    crate::http::protocol::l7::finalize_response_for_request(
        method,
        Version::HTTP_11,
        "qpx",
        OwnerResponse::from_http(response),
        false,
    )
}

async fn bind_loopback() -> (TcpListener, std::net::SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    (listener, addr)
}

/// The common egress shape: a GET response with no interim heads, keep-alive,
/// and the default read/write timeouts.
async fn send_get_response(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    response: Response<Body>,
    head_buf: &mut BytesMut,
) -> bool {
    send_http1_response_with_interim(
        writer,
        Version::HTTP_11,
        &Method::GET,
        OwnerResponse::from_http(response),
        &[],
        true,
        Duration::from_secs(30),
        Duration::from_secs(30),
        head_buf,
    )
    .await
    .expect("send response")
}

struct PendingThenDataBody {
    state: u8,
}

impl http_body::Body for PendingThenDataBody {
    type Data = Bytes;
    type Error = qpx_http::body::BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.state {
            0 => {
                self.state = 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            1 => {
                self.state = 2;
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"delayed")))))
            }
            _ => Poll::Ready(None),
        }
    }
}

struct CompleteAfterDataBody {
    emitted: bool,
}

impl http_body::Body for CompleteAfterDataBody {
    type Data = Bytes;
    type Error = qpx_http::body::BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        assert!(!self.emitted, "completed body must not be polled again");
        self.emitted = true;
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"complete")))))
    }

    fn is_end_stream(&self) -> bool {
        self.emitted
    }

    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(if self.emitted { 0 } else { 8 })
    }
}

struct OneFrameThenEofBody {
    emitted: bool,
}

impl http_body::Body for OneFrameThenEofBody {
    type Data = Bytes;
    type Error = qpx_http::body::BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.emitted {
            Poll::Ready(None)
        } else {
            self.emitted = true;
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"complete")))))
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(if self.emitted { 0 } else { 8 })
    }
}

#[derive(Clone)]
struct StaticInterimService;

impl RequestHandler<Request<Body>> for StaticInterimService {
    type Response = OwnerResponse<Body>;
    type Error = Infallible;

    async fn call(&self, _req: Request<Body>) -> Result<OwnerResponse<Body>, Infallible> {
        let interim = vec![InterimResponseHead::new(
            StatusCode::from_u16(103).expect("103"),
            {
                let mut headers = HeaderMap::new();
                headers.insert(
                    hyper::header::LINK,
                    HeaderValue::from_static("</app.css>; rel=preload; as=style"),
                );
                headers.insert(CONTENT_LENGTH, HeaderValue::from_static("99"));
                headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
                headers.insert(
                    hyper::header::TRAILER,
                    HeaderValue::from_static("x-trailer"),
                );
                headers
            },
        )];
        let mut response = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_LENGTH, "2")
            .body(Body::from("OK"))
            .expect("response");
        response.extensions_mut().insert(interim);
        Ok(OwnerResponse::from_http(response))
    }
}

/// Wrap the legacy head/body arguments in the owner the static writer takes.
fn owned_static_response(
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
) -> OwnerResponse<Bytes> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    OwnerResponse::from_http(response)
}

async fn send_static_response_wire(
    method: &Method,
    response: OwnerResponse<Bytes>,
) -> (Vec<u8>, bool) {
    let (listener, address) = bind_loopback().await;
    let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
    let mut client = client.expect("connect");
    let (mut server, _) = accepted.expect("accept");
    let keep_alive = send_static_http1_response(
        &mut server,
        method,
        response,
        true,
        Duration::from_secs(30),
        &mut BytesMut::new(),
    )
    .await
    .expect("send static response");
    drop(server);
    let mut wire = Vec::new();
    client.read_to_end(&mut wire).await.expect("read response");
    (wire, keep_alive)
}

/// The content-length field lines of a response head.
fn content_length_lines(head: &[u8]) -> Vec<String> {
    std::str::from_utf8(head)
        .expect("ASCII head")
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .filter(|line| line.to_ascii_lowercase().starts_with("content-length:"))
        .map(str::to_string)
        .collect()
}

async fn check_raw_relay_with_interim(with_interim: bool) {
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream address");
    let upstream_server = tokio::spawn(async move {
        let (mut stream, _) = upstream_listener.accept().await.expect("accept upstream");
        stream.write_all(b"BODYNEXT").await.expect("write upstream");
    });
    let upstream = TcpStream::connect(upstream_addr)
        .await
        .expect("connect upstream");

    let parsed = [
        httparse::Header {
            name: "Content-Length",
            value: b"4",
        },
        httparse::Header {
            name: "x-Mixed",
            value: b"kept-\xff",
        },
        httparse::Header {
            name: "Set-Cookie",
            value: b"raw=1",
        },
        httparse::Header {
            name: "Set-Cookie",
            value: b"raw=2",
        },
    ];
    let mut raw_head = crate::upstream::raw_http1::RawHttp1ResponseHead::from_parsed(
        &parsed,
        &Method::GET,
        StatusCode::OK,
        Version::HTTP_11,
    )
    .expect("raw response head");
    raw_head.finalize("qpx");
    let mut expected_final = raw_head.serialized_http11_head().to_vec();
    expected_final.extend_from_slice(b"BODY");

    let (recycled_tx, mut recycled_rx) = tokio::sync::mpsc::unbounded_channel();
    let relay = crate::upstream::raw_http1::RawHttp1ResponseRelay {
        interim: if with_interim {
            ordered_interim_heads()
        } else {
            Vec::new()
        },
        raw: Arc::new(raw_head),
        max_header_bytes: MAX_HEADER_BYTES,
        response_body_read_timeout: RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
        stream: Some(upstream),
        read_buf: BytesMut::new(),
        write_buf: BytesMut::new(),
        recycler: Some(crate::upstream::raw_http1::Http1ConnectionRecycler::new(
            move |stream, read_buf, _write_buf| {
                recycled_tx
                    .send((stream, read_buf))
                    .expect("send recycled connection");
            },
        )),
        active_permit: None,
    };

    let downstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind downstream");
    let downstream_addr = downstream_listener
        .local_addr()
        .expect("downstream address");
    let downstream_server = tokio::spawn(async move {
        let (mut stream, _) = downstream_listener
            .accept()
            .await
            .expect("accept downstream");
        let mut head_buf = BytesMut::new();
        let (keep_alive, reusable) = send_raw_http1_response_relay_with_interim(
            &mut stream,
            Version::HTTP_11,
            &Method::GET,
            relay,
            true,
            Duration::from_secs(30),
            &mut head_buf,
        )
        .await
        .expect("relay response");
        assert!(keep_alive);
        assert!(reusable.is_none());
    });

    let mut downstream = TcpStream::connect(downstream_addr)
        .await
        .expect("connect downstream");
    let mut encoded = Vec::new();
    downstream
        .read_to_end(&mut encoded)
        .await
        .expect("read downstream");
    downstream_server.await.expect("downstream task");
    upstream_server.await.expect("upstream task");
    if with_interim {
        assert_ordered_interim_wire(&encoded);
    }
    let final_offset = encoded
        .windows(b"HTTP/1.1 200 OK".len())
        .position(|w| w == b"HTTP/1.1 200 OK")
        .unwrap();
    assert_eq!(&encoded[final_offset..], expected_final);
    assert!(encoded.ends_with(b"\r\n\r\nBODY"));

    let (mut recycled, read_buf) = tokio::time::timeout(Duration::from_secs(1), recycled_rx.recv())
        .await
        .expect("recycle timeout")
        .expect("recycled connection");
    assert!(read_buf.is_empty());
    let mut next = [0_u8; 4];
    recycled
        .read_exact(&mut next)
        .await
        .expect("read pipelined bytes");
    assert_eq!(&next, b"NEXT");
}

fn ordered_interim_heads() -> Vec<InterimResponseHead> {
    let mut headers = HeaderMap::new();
    for value in ["</one>; rel=preload", "</two>; rel=preload"] {
        headers.append("link", HeaderValue::from_static(value));
    }
    for value in ["a=1", "b=2"] {
        headers.append("set-cookie", HeaderValue::from_static(value));
    }
    headers.insert("x-opaque", HeaderValue::from_bytes(b"opaque-\xff").unwrap());
    headers.insert(CONNECTION, HeaderValue::from_static("x-private"));
    headers.insert("x-private", HeaderValue::from_static("remove-me"));
    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("invalid"));
    headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    headers.insert("trailer", HeaderValue::from_static("x-trailer"));
    vec![
        InterimResponseHead::new(StatusCode::CONTINUE, HeaderMap::new()),
        InterimResponseHead::new(StatusCode::EARLY_HINTS, headers.clone()),
        InterimResponseHead::new(StatusCode::EARLY_HINTS, headers),
    ]
}

fn assert_ordered_interim_wire(raw: &[u8]) {
    let expected = b"HTTP/1.1 100 Continue\r\n\r\n";
    assert!(raw.starts_with(expected));
    let mut remaining = &raw[expected.len()..];
    for _ in 0..2 {
        assert!(remaining.starts_with(b"HTTP/1.1 103 Early Hints\r\n"));
        let end = remaining.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let head = &remaining[..end];
        for field in [
            b"link: </one>; rel=preload\r\nlink: </two>; rel=preload\r\n".as_slice(),
            b"set-cookie: a=1\r\nset-cookie: b=2\r\n",
            b"x-opaque: opaque-\xff\r\n",
        ] {
            assert!(
                head.windows(field.len()).any(|w| w == field),
                "missing {field:?} in {head:?}"
            );
        }
        for removed in [
            "Connection:",
            "X-Private:",
            "Content-Length:",
            "Transfer-Encoding:",
            "Trailer:",
        ] {
            assert!(
                !head
                    .windows(removed.len())
                    .any(|w| w.eq_ignore_ascii_case(removed.as_bytes()))
            );
        }
        remaining = &remaining[end..];
    }
    assert!(remaining.starts_with(b"HTTP/1.1 200 OK\r\n"));
}

/// (WSAECONNABORTED surfaces as ConnectionAborted instead of a clean EOF).
async fn read_to_close(stream: &mut TcpStream) -> Vec<u8> {
    let mut raw = Vec::new();
    match stream.read_to_end(&mut raw).await {
        Ok(_) => {}
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ) => {}
        Err(err) => panic!("read close: {err}"),
    }
    raw
}

fn request_head_with_total_bytes(total_bytes: usize) -> Vec<u8> {
    let prefix = b"GET / HTTP/1.1\r\nHost: example.test\r\nX-Large: ";
    let suffix = b"\r\n\r\n";
    assert!(total_bytes >= prefix.len() + suffix.len());
    let mut request = Vec::with_capacity(total_bytes);
    request.extend_from_slice(prefix);
    request.resize(total_bytes - suffix.len(), b'x');
    request.extend_from_slice(suffix);
    assert_eq!(request.len(), total_bytes);
    request
}
