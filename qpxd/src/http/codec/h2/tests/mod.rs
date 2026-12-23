use crate::http::codec::h2::*;
use crate::upstream::raw_http1::{InterimResponseHead, RawHttp1ResponseHead};
use bytes::Bytes;
use h2::Reason;
use http_body::Body as _;
use hyper::StatusCode;
use qpx_http::body::to_bytes;
use qpx_http::protocol::semantics::{
    response_status_forbids_content_length, response_status_has_no_body,
};
use qpx_observability::RequestHandler;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

#[cfg(test)]
mod connect;

#[cfg(test)]
mod flow_control;

#[cfg(test)]
mod inflight;

#[cfg(test)]
mod limits;

#[cfg(test)]
mod owner;

#[cfg(test)]
mod request_body;

#[cfg(test)]
mod response_wire;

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
