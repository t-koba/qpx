mod pool;

pub(crate) use self::pool::QpxH3UpstreamSessionPool;
use self::pool::{QpxH3UpstreamSessionKey, open_pooled_qpx_h3_extended_connect_stream};
use super::super::connect::parse::{
    H3ConnectProtocol, parse_extended_connect_upstream, validate_h3_connect_pseudo_headers,
};
use crate::forward::request::ExtendedProxy;
use crate::http::protocol::l7::prepare_request_with_headers_in_place;
use anyhow::{Result, anyhow};
use qpx_http::body::Body;
use qpx_http::protocol::semantics::capsule_protocol_enabled;
use tokio::time::Duration;

pub(super) struct ConnectUpstream<'a> {
    pub(super) state: &'a crate::runtime::RuntimeState,
    pub(super) listener_name: &'a str,
    pub(super) timeout: Duration,
}

pub(super) fn validate_qpx_connect_head(
    req_head: &qpx_core::http_message::Request<()>,
    headers: &qpx_core::http_message::Headers,
    authority_host: &str,
    authority_port: u16,
    protocol: Option<&qpx_h3::Protocol>,
) -> Result<()> {
    qpx_http::protocol::semantics::validate_h2_h3_request_headers(http::Version::HTTP_3, headers)
        .map_err(|err| anyhow!("invalid CONNECT request headers: {}", err))?;
    qpx_http::protocol::semantics::validate_expect_header(headers)
        .map_err(|err| anyhow!("invalid CONNECT request headers: {}", err))?;
    headers
        .declared_content_length()
        .map_err(|err| anyhow!("invalid CONNECT request headers: {}", err))?;
    let protocol = match protocol {
        Some(qpx_h3::Protocol::ConnectUdp) => H3ConnectProtocol::ConnectUdp,
        Some(qpx_h3::Protocol::Other(name))
            if super::super::connect::tcp::is_connect_tcp_protocol_token(name) =>
        {
            H3ConnectProtocol::ConnectTcp
        }
        Some(_) => H3ConnectProtocol::Extended,
        None => H3ConnectProtocol::Plain,
    };
    validate_h3_connect_pseudo_headers(req_head, headers, authority_host, authority_port, protocol)
}

impl ConnectUpstream<'_> {
    async fn open(
        &self,
        upstream: Option<&ExtendedProxy>,
        (connect_host, connect_port): (String, u16),
        request: qpx_core::http_message::Request<()>,
        protocol: qpx_h3::Protocol,
        enable_datagram: bool,
    ) -> Result<qpx_h3::ExtendedConnectStream> {
        let listener = self
            .state
            .ingress_edge_settings(self.listener_name)
            .ok_or_else(|| anyhow!("listener not found"))?;
        let listener_trust = listener.upstream_tls_trust();
        let trust = upstream
            .and_then(ExtendedProxy::trust)
            .or(listener_trust.as_deref());
        // Match exceptions against the TLS peer, never the target carried inside a tunnel.
        let verify_upstream =
            self.state
                .tls_verify_upstream(Some(listener), self.listener_name, &connect_host);
        let key = QpxH3UpstreamSessionKey {
            address: upstream.and_then(|p| p.address),
            connect_host,
            connect_port,
            verify_upstream,
            trust_key: trust.map(qpx_core::tls::CompiledUpstreamTlsTrust::pool_key),
            enable_datagram,
        };
        let started = std::time::Instant::now();
        let stream = open_pooled_qpx_h3_extended_connect_stream(
            &self.state.pools.qpx_h3,
            key,
            trust,
            request,
            Some(protocol),
            self.timeout,
        )
        .await;
        if let Some(selected) = upstream.and_then(|p| p.selected.as_ref()) {
            match &stream {
                Ok(stream) => {
                    selected.mark_http_response(stream.response.status(), started.elapsed())
                }
                Err(_) => selected.mark_connect_error(),
            }
        }
        stream
    }

    pub(super) async fn open_extended(
        &self,
        upstream: Option<&ExtendedProxy>,
        uri: &http::Uri,
        headers: &qpx_core::http_message::Headers,
        protocol: qpx_h3::Protocol,
        enable_datagram: bool,
    ) -> Result<qpx_h3::ExtendedConnectStream> {
        let peer = parse_extended_connect_upstream(uri, upstream.map(|p| p.url.as_str()))?;
        let request = normalized_qpx_upstream_connect_request(
            uri,
            headers,
            &self.state.plan.identity.proxy_name,
        );
        self.open(upstream, peer, request, protocol, enable_datagram)
            .await
    }

    pub(super) async fn open_udp(
        &self,
        upstream: &ExtendedProxy,
        target_host: &str,
        target_port: u16,
    ) -> Result<qpx_h3::ExtendedConnectStream> {
        let (host, port, uri) =
            crate::forward::connect::udp_upstream::build_upstream_connect_udp_uri(
                &upstream.url,
                target_host,
                target_port,
            )?;
        let mut headers = qpx_core::http_message::Headers::new();
        headers.insert(
            qpx_core::http_message::OrdinaryHeaderName::try_from("capsule-protocol")?,
            http::HeaderValue::from_static("?1"),
        );
        let request = normalized_qpx_upstream_connect_request(
            &uri,
            &headers,
            &self.state.plan.identity.proxy_name,
        );
        let stream = self
            .open(
                Some(upstream),
                (host, port),
                request,
                qpx_h3::Protocol::ConnectUdp,
                true,
            )
            .await?;
        if !stream.response.status().is_success() {
            return Err(anyhow!(
                "upstream CONNECT-UDP failed with status {}",
                stream.response.status()
            ));
        }
        if !capsule_protocol_enabled(stream.response.headers()) {
            return Err(anyhow!(
                "upstream CONNECT-UDP missing required response header: Capsule-Protocol: ?1"
            ));
        }
        Ok(stream)
    }
}

fn normalized_qpx_upstream_connect_request(
    uri: &http::Uri,
    headers: &qpx_core::http_message::Headers,
    proxy_name: &str,
) -> qpx_core::http_message::Request<()> {
    let mut request = qpx_core::http_message::Request::new(Body::empty());
    *request.method_mut() = http::Method::CONNECT;
    *request.uri_mut() = uri.clone();
    *request.version_mut() = http::Version::HTTP_3;
    *request.headers_mut() = headers.clone();
    prepare_request_with_headers_in_place(&mut request, proxy_name, None, false);
    request.map_body(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use qpx_core::http_message::{Headers, OrdinaryHeaderName};

    #[test]
    fn normalized_qpx_upstream_connect_request_strips_proxy_auth_and_adds_via() {
        let uri: http::Uri = "https://example.com:443/chat".parse().expect("uri");
        let mut headers = Headers::new();
        headers.insert(
            OrdinaryHeaderName::try_from(http::header::PROXY_AUTHORIZATION).expect("ordinary"),
            http::HeaderValue::from_static("Basic abc"),
        );
        headers.insert(
            OrdinaryHeaderName::try_from(http::header::CONNECTION).expect("ordinary"),
            http::HeaderValue::from_static("keep-alive"),
        );

        let normalized = normalized_qpx_upstream_connect_request(&uri, &headers, "qpx");
        assert_eq!(normalized.method(), http::Method::CONNECT);
        assert_eq!(normalized.version(), http::Version::HTTP_3);
        let headers = normalized.headers();
        assert!(
            headers
                .get(
                    &OrdinaryHeaderName::try_from(http::header::PROXY_AUTHORIZATION)
                        .expect("ordinary")
                )
                .is_none()
        );
        assert!(
            headers
                .get(&OrdinaryHeaderName::try_from(http::header::CONNECTION).expect("ordinary"))
                .is_none()
        );
        assert_eq!(
            headers
                .get(&OrdinaryHeaderName::try_from(http::header::VIA).expect("ordinary"))
                .and_then(|value| value.to_str().ok()),
            Some("3 qpx")
        );
        assert_eq!(
            headers
                .get(&OrdinaryHeaderName::try_from(http::header::HOST).expect("ordinary"))
                .and_then(|value| value.to_str().ok()),
            Some("example.com:443")
        );
    }
}
