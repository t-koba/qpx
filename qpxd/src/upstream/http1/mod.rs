use crate::http::protocol::common::request_with_shared_client;
use crate::http::protocol::header_control::set_proxy_authorization_header;
use crate::http::protocol::websocket::spawn_upgrade_tunnel;
use crate::upstream::origin::OriginEndpoint;
use crate::upstream::pool::send_via_upstream_proxy;
use crate::upstream::raw_http1::Http1ResponseWithInterim;
use anyhow::{Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use hyper::Uri;
use hyper::header::{HOST, HeaderValue};
use qpx_core::http_message::{
    OrdinaryHeaderName, Request as OwnerRequest, Response as OwnerResponse,
};
use qpx_core::tls::CompiledUpstreamTlsTrust;
use qpx_http::body::Body;
use qpx_http::tls::builder::connect_client_http1;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::warn;
use url::Url;

pub struct WebsocketProxyConfig<'a> {
    pub upstream_proxy: Option<&'a crate::upstream::pool::ResolvedUpstreamProxy>,
    pub direct_connect_authority: &'a str,
    pub direct_host_header: &'a str,
    pub timeout_dur: Duration,
    pub upgrade_wait_timeout: Duration,
    pub tunnel_idle_timeout: Duration,
    pub tunnel_label: &'static str,
    pub upstream_context: &'a str,
    pub direct_context: &'a str,
    pub max_header_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UpstreamProxyScheme {
    Http,
    Https,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UpstreamProxyEndpoint {
    pub scheme: UpstreamProxyScheme,
    pub authority: String,
    pub host: String,
    pub proxy_authorization: Option<HeaderValue>,
    pub logical_authority: Option<String>,
}

impl UpstreamProxyEndpoint {
    pub fn cache_key(&self) -> String {
        format!("{}://{}", self.scheme.as_str(), self.authority)
    }

    pub fn from_origin(origin: &OriginEndpoint) -> Result<Self> {
        let parsed = parse_upstream_proxy_endpoint(origin.upstream.as_str())?;
        let default_port = match parsed.scheme {
            UpstreamProxyScheme::Http => 80,
            UpstreamProxyScheme::Https => 443,
        };
        let authority = origin.connect_authority(default_port)?;
        let logical_authority = origin
            .host_header_authority(default_port)
            .ok()
            .filter(|logical| logical != &authority);
        let host = origin
            .tls_server_name()
            .unwrap_or_else(|_| parsed.host.clone());
        Ok(Self {
            scheme: parsed.scheme,
            authority,
            host,
            proxy_authorization: parsed.proxy_authorization,
            logical_authority,
        })
    }
}

impl UpstreamProxyScheme {
    fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

// Called only after the upstream transport is known to be HTTP/1.
pub(crate) fn into_http1_for_codec<B>(mut req: OwnerRequest<B>) -> Result<http::Request<B>> {
    let cookie = OrdinaryHeaderName::try_from(http::header::COOKIE)?;
    let values: Vec<_> = req.headers().get_all(&cookie).cloned().collect();
    if values.len() > 1 {
        let mut merged = Vec::new();
        for (index, value) in values.iter().enumerate() {
            if index != 0 {
                merged.extend_from_slice(b"; ");
            }
            merged.extend_from_slice(value.as_bytes());
        }
        let mut value = HeaderValue::from_bytes(&merged)?;
        value.set_sensitive(values.iter().any(HeaderValue::is_sensitive));
        req.headers_mut().insert(cookie, value);
    }
    req.into_http_for_codec().map_err(|err| anyhow!("{err}"))
}

pub(crate) fn ensure_absolute_uri(
    req: &mut OwnerRequest<Body>,
    scheme: &str,
    authority: &str,
) -> Result<()> {
    let asterisk_options_target = req.method() == http::Method::OPTIONS
        && req
            .uri()
            .path_and_query()
            .is_some_and(|value| value.as_str() == "*");
    if asterisk_options_target {
        // RFC 9112 §§3.2.4 and 3.3: reconstruct the server-wide OPTIONS target
        // from its authority and empty path so the final proxy can forward "*".
        let scheme = req.uri().scheme_str().unwrap_or(scheme);
        let authority = req
            .uri()
            .authority()
            .map(|value| value.as_str())
            .unwrap_or(authority);
        let absolute = Uri::builder()
            .scheme(scheme)
            .authority(authority)
            .path_and_query("/")
            .build()?;
        req.extensions_mut()
            .insert(crate::http::protocol::EmptyPathAbsoluteOptions);
        *req.uri_mut() = absolute;
        return Ok(());
    }
    if req.uri().scheme().is_none() || req.uri().authority().is_none() {
        set_absolute_uri(req, scheme, authority)?;
    }
    Ok(())
}

pub(crate) fn set_absolute_uri(
    req: &mut OwnerRequest<Body>,
    scheme: &str,
    authority: &str,
) -> Result<()> {
    let absolute = Uri::builder()
        .scheme(scheme)
        .authority(authority)
        .path_and_query(
            req.uri()
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("/"),
        )
        .build()?;
    *req.uri_mut() = absolute;
    Ok(())
}

pub(crate) fn ensure_origin_form_uri(req: &mut OwnerRequest<Body>) -> Result<()> {
    if req.uri().scheme().is_none() && req.uri().authority().is_none() {
        return Ok(());
    }
    let raw_empty_path_options_target = req
        .extensions_mut()
        .remove::<crate::http::protocol::EmptyPathAbsoluteOptions>()
        .is_some();
    let absolute_form = req.uri().scheme().is_some() && req.uri().authority().is_some();
    let absolute_path_is_empty = req
        .uri()
        .path_and_query()
        .is_none_or(|value| value.as_str().starts_with('?'));
    // RFC 9112 Sections 3.2.1 and 3.2.4: an empty absolute-URI path becomes
    // "/" in origin-form, except empty-path, no-query OPTIONS, which becomes "*".
    let origin_form = if raw_empty_path_options_target
        && req.method() == http::Method::OPTIONS
        && absolute_form
        && req.uri().query().is_none()
    {
        http::uri::PathAndQuery::from_static("*")
    } else if absolute_form && absolute_path_is_empty {
        match req.uri().query() {
            Some(query) => format!("/?{query}").parse()?,
            None => http::uri::PathAndQuery::from_static("/"),
        }
    } else {
        req.uri()
            .path_and_query()
            .cloned()
            .unwrap_or_else(|| http::uri::PathAndQuery::from_static("/"))
    };
    *req.uri_mut() = Uri::builder().path_and_query(origin_form).build()?;
    Ok(())
}

pub(crate) fn ensure_host_header(req: &mut OwnerRequest<Body>, authority: &str) -> Result<()> {
    let host = OrdinaryHeaderName::try_from(HOST).expect("host is an ordinary field");
    if !req.headers().contains_key(&host) {
        req.headers_mut()
            .insert(host, HeaderValue::from_str(authority)?);
    }
    Ok(())
}

pub(crate) fn parse_upstream_proxy_endpoint(upstream: &str) -> Result<UpstreamProxyEndpoint> {
    let (scheme, authority, host, proxy_authorization) = if upstream.contains("://") {
        let url = Url::parse(upstream)?;
        let scheme = match url.scheme() {
            "http" => UpstreamProxyScheme::Http,
            "https" => UpstreamProxyScheme::Https,
            other => {
                return Err(anyhow!(
                    "unsupported upstream proxy scheme: {} (expected http/https)",
                    other
                ));
            }
        };
        let host = url
            .host_str()
            .ok_or_else(|| anyhow!("upstream proxy missing host"))?
            .to_string();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| anyhow!("upstream proxy missing port"))?;
        let authority =
            qpx_http::protocol::address::format_authority_host_port(host.as_str(), port);
        let proxy_authorization = if !url.username().is_empty() || url.password().is_some() {
            let creds = format!("{}:{}", url.username(), url.password().unwrap_or(""));
            let encoded = BASE64.encode(creds);
            let value = HeaderValue::from_str(format!("Basic {}", encoded).as_str())
                .map_err(|_| anyhow!("invalid upstream proxy credentials"))?;
            Some(value)
        } else {
            None
        };
        (scheme, authority, host, proxy_authorization)
    } else {
        let (host, port) =
            qpx_http::protocol::address::parse_authority_host_port(upstream.trim(), 80)
                .ok_or_else(|| anyhow!("invalid upstream proxy authority: {}", upstream))?;
        let authority =
            qpx_http::protocol::address::format_authority_host_port(host.as_str(), port);
        (
            UpstreamProxyScheme::Http,
            authority,
            host,
            None::<HeaderValue>,
        )
    };
    Ok(UpstreamProxyEndpoint {
        scheme,
        authority,
        host,
        proxy_authorization,
        logical_authority: None,
    })
}

pub(crate) async fn open_upstream_proxy_sender(
    endpoint: &UpstreamProxyEndpoint,
    timeout_dur: Option<Duration>,
    context: &str,
    trust: Option<&CompiledUpstreamTlsTrust>,
    max_header_bytes: usize,
) -> Result<qpx_http::protocol::common::Http1SendRequest> {
    let tcp = match timeout_dur {
        Some(dur) => timeout(dur, TcpStream::connect(endpoint.authority.as_str())).await??,
        None => TcpStream::connect(endpoint.authority.as_str()).await?,
    };
    match endpoint.scheme {
        UpstreamProxyScheme::Http => {
            let (sender, conn) = match timeout_dur {
                Some(dur) => {
                    timeout(
                        dur,
                        qpx_http::protocol::common::handshake_http1(tcp, max_header_bytes),
                    )
                    .await??
                }
                None => qpx_http::protocol::common::handshake_http1(tcp, max_header_bytes).await?,
            };
            let authority = endpoint.authority.clone();
            let context = context.to_string();
            tokio::spawn(async move {
                if let Err(err) = conn.with_upgrades().await {
                    warn!(
                        error = ?err,
                        upstream = %authority,
                        context = %context,
                        "http/1.1 upstream proxy connection closed"
                    );
                }
            });
            Ok(sender)
        }
        UpstreamProxyScheme::Https => {
            let tls = match timeout_dur {
                Some(dur) => {
                    timeout(
                        dur,
                        connect_client_http1(endpoint.host.as_str(), tcp, true, trust),
                    )
                    .await??
                    .0
                }
                None => {
                    connect_client_http1(endpoint.host.as_str(), tcp, true, trust)
                        .await?
                        .0
                }
            };
            let (sender, conn) = match timeout_dur {
                Some(dur) => {
                    timeout(
                        dur,
                        qpx_http::protocol::common::handshake_http1(tls, max_header_bytes),
                    )
                    .await??
                }
                None => qpx_http::protocol::common::handshake_http1(tls, max_header_bytes).await?,
            };
            let authority = endpoint.authority.clone();
            let context = context.to_string();
            tokio::spawn(async move {
                if let Err(err) = conn.with_upgrades().await {
                    warn!(
                        error = ?err,
                        upstream = %authority,
                        context = %context,
                        "https upstream proxy connection closed"
                    );
                }
            });
            Ok(sender)
        }
    }
}

pub(crate) async fn open_http1_sender(
    authority: &str,
    timeout_dur: Option<Duration>,
    context: &str,
    max_header_bytes: usize,
) -> Result<qpx_http::protocol::common::Http1SendRequest> {
    let stream = match timeout_dur {
        Some(dur) => timeout(dur, TcpStream::connect(authority)).await??,
        None => TcpStream::connect(authority).await?,
    };
    let (sender, conn) = match timeout_dur {
        Some(dur) => {
            timeout(
                dur,
                qpx_http::protocol::common::handshake_http1(stream, max_header_bytes),
            )
            .await??
        }
        None => qpx_http::protocol::common::handshake_http1(stream, max_header_bytes).await?,
    };
    let authority = authority.to_string();
    let context = context.to_string();
    tokio::spawn(async move {
        if let Err(err) = conn.with_upgrades().await {
            warn!(
                error = ?err,
                upstream = %authority,
                context = %context,
                "http/1.1 upstream connection closed"
            );
        }
    });
    Ok(sender)
}

pub(crate) async fn proxy_websocket_http1_owned(
    mut req: OwnerRequest<Body>,
    cfg: WebsocketProxyConfig<'_>,
) -> Result<OwnerResponse<Body>> {
    let WebsocketProxyConfig {
        upstream_proxy,
        direct_connect_authority,
        direct_host_header,
        timeout_dur,
        upgrade_wait_timeout,
        tunnel_idle_timeout,
        tunnel_label,
        upstream_context,
        direct_context,
        max_header_bytes,
    } = cfg;
    let (expected_accept, offered_protocols) =
        crate::http::protocol::websocket::websocket_response_expectation(req.headers())?;
    let client_upgrade = crate::http::protocol::upgrade::on(req.extensions_mut());

    let mut sender = if let Some(upstream_proxy) = upstream_proxy {
        let endpoint = upstream_proxy.endpoint();
        set_proxy_authorization_header(req.headers_mut(), endpoint.proxy_authorization.as_ref());
        let sender = open_upstream_proxy_sender(
            endpoint,
            Some(timeout_dur),
            upstream_context,
            upstream_proxy.trust(),
            max_header_bytes,
        )
        .await?;
        if req.uri().scheme().is_none() || req.uri().authority().is_none() {
            set_absolute_uri(&mut req, "http", direct_connect_authority)?;
        }
        sender
    } else {
        let sender = open_http1_sender(
            direct_connect_authority,
            Some(timeout_dur),
            direct_context,
            max_header_bytes,
        )
        .await?;
        ensure_origin_form_uri(&mut req)?;
        ensure_host_header(&mut req, direct_host_header)?;
        sender
    };

    let hyper_req = into_http1_for_codec(req)?;
    let response = timeout(timeout_dur, sender.send_request(hyper_req))
        .await??
        .map(Body::from);
    let mut response = OwnerResponse::from_http(response);
    crate::http::protocol::websocket::validate_owned_websocket_switching_response(
        &response,
        &expected_accept,
        &offered_protocols,
    )?;
    crate::http::protocol::websocket::normalize_owned_websocket_switching_response(&mut response)?;
    spawn_upgrade_tunnel(
        &mut response,
        client_upgrade,
        tunnel_label,
        upgrade_wait_timeout,
        tunnel_idle_timeout,
    );
    Ok(response)
}

pub(crate) async fn proxy_http1_request(
    mut req: OwnerRequest<Body>,
    upstream_proxy: Option<&crate::upstream::pool::ResolvedUpstreamProxy>,
    direct_authority: &str,
    timeout_dur: Duration,
    proxy_pool: &crate::upstream::pool::UpstreamProxyPool,
    max_header_bytes: usize,
) -> Result<OwnerResponse<Body>> {
    ensure_absolute_uri(&mut req, "http", direct_authority)?;
    *req.version_mut() = http::Version::HTTP_11;
    let response = if let Some(upstream) = upstream_proxy {
        send_via_upstream_proxy(req, upstream, timeout_dur, proxy_pool, max_header_bytes).await?
    } else {
        let hyper_req = into_http1_for_codec(req)?;
        timeout(
            timeout_dur,
            request_with_shared_client(hyper_req, max_header_bytes),
        )
        .await??
    };
    Ok(OwnerResponse::from_http(response))
}

pub(crate) async fn proxy_http1_request_with_interim(
    mut req: OwnerRequest<Body>,
    upstream_proxy: Option<&crate::upstream::pool::ResolvedUpstreamProxy>,
    direct_authority: &str,
    timeout_dur: Duration,
    head_idle_timeout: tokio::time::Duration,
    response_body_read_timeout: tokio::time::Duration,
    pools: &crate::pool::PoolRegistry,
) -> Result<Http1ResponseWithInterim> {
    *req.version_mut() = http::Version::HTTP_11;
    if let Some(upstream) = upstream_proxy {
        ensure_absolute_uri(&mut req, "http", direct_authority)?;
        return crate::upstream::pool::send_via_upstream_proxy_with_interim(
            req,
            upstream,
            timeout_dur,
            head_idle_timeout,
            response_body_read_timeout,
            pools.direct_origin.http1_max_header_bytes(),
        )
        .await;
    }

    timeout(
        timeout_dur,
        crate::upstream::origin::proxy_direct_plain_http1_with_interim(
            pools,
            req,
            direct_authority,
            direct_authority,
            response_body_read_timeout,
            head_idle_timeout,
        ),
    )
    .await?
}

#[cfg(test)]
mod tests {
    use crate::upstream::http1::*;
    use qpx_http::body::to_bytes;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn h3_cookies_join_only_at_http1_upstream_boundary() {
        use tokio::io::AsyncWriteExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = Vec::new();
            loop {
                let mut buf = [0; 1024];
                let n = stream.read(&mut buf).await.unwrap();
                assert_ne!(n, 0);
                data.extend_from_slice(&buf[..n]);
                if data.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
                assert!(data.len() < 8192);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            data
        });
        let mut second = HeaderValue::from_bytes(b"b=\x80").unwrap();
        second.set_sensitive(true);
        let mut raw = http::Request::builder()
            .version(http::Version::HTTP_3)
            .uri(format!("http://{addr}/"))
            .header("cookie", "a=1")
            .body(Body::empty())
            .unwrap();
        raw.headers_mut().append(http::header::COOKIE, second);
        let req = OwnerRequest::from_http(raw);
        let cookie = OrdinaryHeaderName::try_from(http::header::COOKIE).unwrap();
        assert_eq!(req.headers().get_all(&cookie).count(), 2);
        let cloned = req.headers().clone();
        let check = OwnerRequest::from_http(http::Request::builder().body(()).unwrap());
        let mut check = check;
        *check.headers_mut() = cloned;
        let exported = into_http1_for_codec(check).unwrap();
        let value = exported.headers().get(http::header::COOKIE).unwrap();
        assert_eq!(value.as_bytes(), b"a=1; b=\x80");
        assert!(value.is_sensitive());
        assert_eq!(
            exported
                .headers()
                .get_all(http::header::COOKIE)
                .iter()
                .count(),
            1
        );
        let pool = crate::upstream::pool::UpstreamProxyPool::default();
        let response = proxy_http1_request(
            req,
            None,
            &addr.to_string(),
            Duration::from_secs(3),
            &pool,
            qpx_core::config::DEFAULT_HTTP1_MAX_HEADER_BYTES,
        )
        .await
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(
            response.headers().declared_content_length().unwrap(),
            Some(0)
        );
        let wire = tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
        assert!(
            wire.windows(b"cookie: a=1; b=\x80\r\n".len())
                .any(|w| w == b"cookie: a=1; b=\x80\r\n")
        );
        assert_eq!(
            wire.windows(b"cookie:".len())
                .filter(|w| *w == b"cookie:")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn configured_http1_header_limit_bounds_upstream_response_head() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = Vec::new();
            let mut buf = [0; 1024];
            while !data.windows(4).any(|window| window == b"\r\n\r\n") {
                let n = stream.read(&mut buf).await.unwrap();
                assert_ne!(n, 0);
                data.extend_from_slice(&buf[..n]);
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nx-filler: ").await;
            let _ = stream.write_all(&vec![b'a'; 16 * 1024]).await;
            let _ = stream.write_all(b"\r\ncontent-length: 0\r\n\r\n").await;
        });
        let limit = 1024;
        let mut sender = open_http1_sender(
            &addr.to_string(),
            Some(Duration::from_secs(3)),
            "test",
            limit,
        )
        .await
        .unwrap();
        let req = http::Request::builder()
            .uri("/")
            .body(Body::empty())
            .unwrap();
        let err = sender.send_request(req).await.unwrap_err();
        assert!(err.is_parse_too_large(), "{err}");
        server.abort();
    }

    #[test]
    fn ensure_absolute_uri_reconstructs_server_wide_options_target() {
        let hyper_req = http::Request::builder()
            .method(http::Method::OPTIONS)
            .uri("*")
            .body(Body::empty())
            .expect("request");
        let mut req = OwnerRequest::from_http(hyper_req);
        ensure_absolute_uri(&mut req, "http", "example.test").expect("absolute URI");
        assert_eq!(req.uri().scheme_str(), Some("http"));
        assert_eq!(
            req.uri().authority().map(|value| value.as_str()),
            Some("example.test")
        );
        assert_eq!(
            req.uri().path_and_query().map(|value| value.as_str()),
            Some("/")
        );
        assert!(
            req.extensions()
                .get::<crate::http::protocol::EmptyPathAbsoluteOptions>()
                .is_some()
        );

        let absolute_asterisk = Uri::builder()
            .scheme("http")
            .authority("example.test")
            .path_and_query("*")
            .build()
            .expect("absolute asterisk target");
        let hyper_req = http::Request::builder()
            .method(http::Method::OPTIONS)
            .uri(absolute_asterisk)
            .body(Body::empty())
            .expect("request");
        let mut req = OwnerRequest::from_http(hyper_req);
        ensure_absolute_uri(&mut req, "https", "ignored.example").expect("normalize absolute URI");
        assert_eq!(req.uri().scheme_str(), Some("http"));
        assert_eq!(
            req.uri().authority().map(|value| value.as_str()),
            Some("example.test")
        );
        assert_eq!(
            req.uri().path_and_query().map(|value| value.as_str()),
            Some("/")
        );
        assert!(
            req.extensions()
                .get::<crate::http::protocol::EmptyPathAbsoluteOptions>()
                .is_some()
        );
    }

    #[test]
    fn ensure_origin_form_uri_normalizes_empty_absolute_path() {
        for (method, uri, expected, raw_empty_path_options_target) in [
            ("GET", "http://example.test", "/", false),
            ("GET", "http://example.test?view=all", "/?view=all", false),
            ("OPTIONS", "http://example.test", "*", true),
            (
                "OPTIONS",
                "http://example.test?view=all",
                "/?view=all",
                false,
            ),
            ("OPTIONS", "http://example.test/", "/", false),
            ("OPTIONS", "*", "*", false),
        ] {
            let hyper_req = http::Request::builder()
                .method(method)
                .uri(uri)
                .body(Body::empty())
                .expect("request");
            let mut req = OwnerRequest::from_http(hyper_req);
            if raw_empty_path_options_target {
                req.extensions_mut()
                    .insert(crate::http::protocol::EmptyPathAbsoluteOptions);
            }
            ensure_origin_form_uri(&mut req).expect("valid origin-form target");
            assert_eq!(
                req.uri().path_and_query().map(|value| value.as_str()),
                Some(expected),
                "method={method} uri={uri}"
            );
        }
    }

    #[tokio::test]
    async fn direct_interim_exchange_times_out_after_connect() {
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => listener,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(err) => panic!("bind: {err}"),
        };
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = [0_u8; 256];
            let _ = stream.read(&mut buf).await;
            std::future::pending::<()>().await;
        });

        let hyper_req = http::Request::builder()
            .method(http::Method::GET)
            .uri("/")
            .body(Body::empty())
            .expect("request");
        let req = OwnerRequest::from_http(hyper_req);
        let authority = addr.to_string();
        let result = proxy_http1_request_with_interim(
            req,
            None,
            authority.as_str(),
            Duration::from_millis(20),
            Duration::from_secs(30),
            Duration::from_secs(30),
            &crate::pool::PoolRegistry::new(),
        )
        .await;
        let Err(err) = result else {
            panic!("stalled upstream response head must time out");
        };
        assert!(err.to_string().contains("deadline has elapsed"), "{err}");
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn forward_interim_exchange_uses_configured_response_body_timeout() {
        for via_proxy in [false, true] {
            let listener = match TcpListener::bind("127.0.0.1:0").await {
                Ok(listener) => listener,
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return,
                Err(err) => panic!("bind: {err}"),
            };
            let addr = listener.local_addr().expect("local addr");
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut buf = [0_u8; 256];
                let _ = stream.read(&mut buf).await;
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")
                    .await
                    .expect("write response head");
                std::future::pending::<()>().await;
            });
            let proxy = via_proxy.then(|| {
                crate::upstream::pool::ResolvedUpstreamProxy::direct(&format!("http://{addr}"))
                    .expect("upstream proxy")
            });
            let direct_authority = if via_proxy {
                "origin.example.test".to_owned()
            } else {
                addr.to_string()
            };

            let hyper_req = http::Request::builder()
                .method(http::Method::GET)
                .uri("/")
                .body(Body::empty())
                .expect("request");
            let req = OwnerRequest::from_http(hyper_req);
            let response = proxy_http1_request_with_interim(
                req,
                proxy.as_ref(),
                direct_authority.as_str(),
                Duration::from_secs(2),
                Duration::from_secs(2),
                Duration::from_millis(50),
                &crate::pool::PoolRegistry::new(),
            )
            .await
            .expect("response head");
            let body = response.response.into_head_and_body().1;
            let err = tokio::time::timeout(Duration::from_secs(2), to_bytes(body))
                .await
                .expect("body read must finish")
                .expect_err("idle response body must time out");
            assert!(
                err.to_string().contains("timed out"),
                "via_proxy={via_proxy}: unexpected body error: {err}"
            );
            server.abort();
            let _ = server.await;
        }
    }
}
