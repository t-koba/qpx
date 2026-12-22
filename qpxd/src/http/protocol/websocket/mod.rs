use crate::http::protocol::common::trim_http_ows;
use hyper_util::rt::TokioIo;
use qpx_core::http_message::{Headers, OrdinaryHeaderName};
use qpx_core::http_token::{is_http_token, value_members};
use qpx_http::body::Body;
use std::collections::HashSet;
use std::future::Future;
use std::time::Duration;
use tokio::time::timeout;

fn request_has_token(headers: &Headers, name: &str, token: &str) -> bool {
    let name = OrdinaryHeaderName::try_from(name).expect("ordinary field");
    value_members(headers.get_all(&name)).any(|member| member.eq_ignore_ascii_case(token))
}

pub(crate) fn is_websocket_upgrade(
    method: &http::Method,
    headers: &Headers,
) -> anyhow::Result<bool> {
    let websocket = request_has_token(headers, "upgrade", "websocket");
    let connection_upgrade = request_has_token(headers, "connection", "upgrade");
    if !websocket && !connection_upgrade {
        return Ok(false);
    }
    if !websocket || !connection_upgrade {
        return Err(anyhow::anyhow!("incomplete WebSocket upgrade handshake"));
    }
    if method != http::Method::GET {
        return Err(anyhow::anyhow!("WebSocket upgrade requires GET"));
    }
    let mut versions = headers
        .get_all(&OrdinaryHeaderName::try_from("sec-websocket-version").expect("ordinary field"));
    let version = versions
        .next()
        .ok_or_else(|| anyhow::anyhow!("WebSocket version must occur exactly once"))?;
    if versions.next().is_some() {
        return Err(anyhow::anyhow!("WebSocket version must occur exactly once"));
    }
    let version = version
        .to_str()
        .map_err(|_| anyhow::anyhow!("WebSocket version is not ASCII"))?;
    if trim_http_ows(version) != "13" {
        return Err(anyhow::anyhow!("WebSocket version must be exactly 13"));
    }
    let mut keys = headers
        .get_all(&OrdinaryHeaderName::try_from("sec-websocket-key").expect("ordinary field"));
    let key = keys
        .next()
        .ok_or_else(|| anyhow::anyhow!("WebSocket key is missing"))?;
    if keys.next().is_some() {
        return Err(anyhow::anyhow!("WebSocket key must occur exactly once"));
    }
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(key.as_bytes())
        .map_err(|_| anyhow::anyhow!("WebSocket key is not valid base64"))?;
    if decoded.len() != 16 {
        return Err(anyhow::anyhow!("WebSocket key must decode to 16 bytes"));
    }
    let _ = parse_websocket_subprotocol_offers(headers)?;
    Ok(true)
}

/// Validate the combined, case-sensitive list of client subprotocol offers.
fn parse_websocket_subprotocol_offers(headers: &Headers) -> anyhow::Result<Vec<String>> {
    let mut seen = HashSet::new();
    let mut protocols = Vec::new();
    let mut saw_field = false;
    for value in headers
        .get_all(&OrdinaryHeaderName::try_from("sec-websocket-protocol").expect("ordinary field"))
    {
        saw_field = true;
        let value = value
            .to_str()
            .map_err(|_| anyhow::anyhow!("WebSocket subprotocol is not ASCII"))?;
        for token in value.split(',').map(trim_http_ows) {
            if token.is_empty() {
                continue;
            }
            if !is_http_token(token) {
                return Err(anyhow::anyhow!("WebSocket subprotocol token is invalid"));
            }
            if !seen.insert(token) {
                return Err(anyhow::anyhow!(
                    "WebSocket subprotocol offers must be unique"
                ));
            }
            protocols.push(token.to_owned());
        }
    }
    if saw_field && protocols.is_empty() {
        return Err(anyhow::anyhow!("WebSocket subprotocol list has no tokens"));
    }
    Ok(protocols)
}

pub(crate) fn websocket_response_expectation(
    headers: &Headers,
) -> anyhow::Result<(String, Vec<String>)> {
    let key = headers
        .get(&OrdinaryHeaderName::try_from("sec-websocket-key").expect("ordinary field"))
        .ok_or_else(|| anyhow::anyhow!("WebSocket key is missing"))?;
    let mut material = Vec::with_capacity(key.as_bytes().len() + 36);
    material.extend_from_slice(key.as_bytes());
    material.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &material);
    use base64::Engine as _;
    let accept = base64::engine::general_purpose::STANDARD.encode(digest.as_ref());
    let protocol_header =
        OrdinaryHeaderName::try_from("sec-websocket-protocol").expect("ordinary field");
    let protocols = headers
        .get_all(&protocol_header)
        .filter_map(|value| value.to_str().ok())
        .flat_map(|raw| raw.split(','))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect();
    Ok((accept, protocols))
}

pub(crate) fn validate_extended_connect_websocket_request(
    protocol: &str,
    headers: &Headers,
) -> anyhow::Result<Option<Vec<String>>> {
    if !protocol.eq_ignore_ascii_case("websocket") {
        return Ok(None);
    }
    if headers.contains_key(
        &OrdinaryHeaderName::try_from(http::header::CONNECTION).expect("ordinary field"),
    ) || headers
        .contains_key(&OrdinaryHeaderName::try_from(http::header::UPGRADE).expect("ordinary field"))
        || headers.contains_key(
            &OrdinaryHeaderName::try_from("sec-websocket-key").expect("ordinary field"),
        )
    {
        return Err(anyhow::anyhow!(
            "extended CONNECT WebSocket request contains HTTP/1.1 handshake fields"
        ));
    }
    let versions = headers
        .get_all(&OrdinaryHeaderName::try_from("sec-websocket-version").expect("ordinary field"))
        .map(|value| value.to_str().map(trim_http_ows))
        .collect::<Result<Vec<_>, _>>()?;
    if versions.as_slice() != ["13"] {
        return Err(anyhow::anyhow!("WebSocket version must be exactly 13"));
    }
    let protocols = parse_websocket_subprotocol_offers(headers)?;
    Ok(Some(protocols))
}

pub(crate) fn validate_extended_connect_websocket_response(
    status: http::StatusCode,
    headers: &http::HeaderMap,
    offered_protocols: &[String],
) -> anyhow::Result<()> {
    if !status.is_success() {
        return Ok(());
    }
    if headers.contains_key(http::header::CONNECTION)
        || headers.contains_key(http::header::UPGRADE)
        || headers.contains_key("sec-websocket-accept")
    {
        return Err(anyhow::anyhow!(
            "extended CONNECT WebSocket response contains HTTP/1.1 handshake fields"
        ));
    }
    let mut selected = headers.get_all("sec-websocket-protocol").iter();
    if let Some(protocol) = selected.next() {
        let protocol = protocol
            .to_str()
            .map_err(|_| anyhow::anyhow!("WebSocket selected subprotocol is not ASCII"))?;
        if selected.next().is_some()
            || !is_http_token(protocol)
            || !offered_protocols.iter().any(|offered| offered == protocol)
        {
            return Err(anyhow::anyhow!(
                "WebSocket selected subprotocol was not offered"
            ));
        }
    }
    Ok(())
}

pub(crate) fn normalize_owned_websocket_switching_response(
    response: &mut qpx_core::http_message::Response<Body>,
) -> anyhow::Result<()> {
    if response.status() != http::StatusCode::SWITCHING_PROTOCOLS {
        return Ok(());
    }
    let connection = websocket_response_header_name(http::header::CONNECTION)?;
    let upgrade = websocket_response_header_name(http::header::UPGRADE)?;
    response
        .headers_mut()
        .insert(connection, http::HeaderValue::from_static("upgrade"));
    if !response.headers().contains_key(&upgrade) {
        response
            .headers_mut()
            .insert(upgrade, http::HeaderValue::from_static("websocket"));
    }
    Ok(())
}

pub(crate) fn validate_owned_websocket_switching_response(
    response: &qpx_core::http_message::Response<Body>,
    expected_accept: &str,
    offered_protocols: &[String],
) -> anyhow::Result<()> {
    let upgrade = websocket_response_header_name(http::header::UPGRADE)?;
    let connection = websocket_response_header_name(http::header::CONNECTION)?;
    let accept =
        websocket_response_header_name(http::HeaderName::from_static("sec-websocket-accept"))?;
    let protocol =
        websocket_response_header_name(http::HeaderName::from_static("sec-websocket-protocol"))?;
    validate_websocket_switching_response_fields(
        response.status(),
        response.headers().get_all(&upgrade),
        response.headers().get_all(&connection),
        response.headers().get_all(&accept),
        response.headers().get_all(&protocol),
        expected_accept,
        offered_protocols,
    )
}

fn websocket_response_header_name(name: http::HeaderName) -> anyhow::Result<OrdinaryHeaderName> {
    OrdinaryHeaderName::try_from(name)
        .map_err(|_| anyhow::anyhow!("WebSocket response field name is not ordinary"))
}

fn validate_websocket_switching_response_fields<'a>(
    status: http::StatusCode,
    upgrade_values: impl Iterator<Item = &'a http::HeaderValue>,
    connection_values: impl Iterator<Item = &'a http::HeaderValue>,
    accept_values: impl Iterator<Item = &'a http::HeaderValue>,
    protocol_values: impl Iterator<Item = &'a http::HeaderValue>,
    expected_accept: &str,
    offered_protocols: &[String],
) -> anyhow::Result<()> {
    if status != http::StatusCode::SWITCHING_PROTOCOLS {
        return Ok(());
    }
    if !value_members(upgrade_values).any(|member| member.eq_ignore_ascii_case("websocket"))
        || !value_members(connection_values).any(|member| member.eq_ignore_ascii_case("upgrade"))
    {
        return Err(anyhow::anyhow!(
            "WebSocket switching response is missing Upgrade fields"
        ));
    }
    let mut accepts = accept_values;
    let accept = accepts
        .next()
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| anyhow::anyhow!("WebSocket accept is missing"))?;
    if accepts.next().is_some() || accept != expected_accept {
        return Err(anyhow::anyhow!(
            "WebSocket accept does not match request key"
        ));
    }
    let mut selected = protocol_values;
    if let Some(protocol) = selected.next() {
        let protocol = protocol
            .to_str()
            .map_err(|_| anyhow::anyhow!("WebSocket selected subprotocol is not ASCII"))?;
        if selected.next().is_some()
            || !is_http_token(protocol)
            || !offered_protocols.iter().any(|offered| offered == protocol)
        {
            return Err(anyhow::anyhow!(
                "WebSocket selected subprotocol was not offered"
            ));
        }
    }
    Ok(())
}

pub(crate) fn spawn_upgrade_tunnel<F, I, E>(
    response: &mut impl crate::http::response_carrier::ResponseCarrier,
    client_upgrade: F,
    context: &'static str,
    upgrade_wait_timeout: Duration,
    idle_timeout: Duration,
) where
    F: Future<Output = Result<I, E>> + Send + 'static,
    E: Into<anyhow::Error> + Send + 'static,
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    if response.status() != hyper::StatusCode::SWITCHING_PROTOCOLS {
        return;
    }
    let server_upgrade = response
        .extensions_mut()
        .remove::<hyper::upgrade::OnUpgrade>()
        .unwrap_or_else(|| hyper::upgrade::on(hyper::Response::new(())));
    tokio::spawn(async move {
        let client = timeout(upgrade_wait_timeout, client_upgrade).await;
        let server = timeout(upgrade_wait_timeout, server_upgrade).await;
        match (client, server) {
            (Ok(Ok(client)), Ok(Ok(server))) => {
                let mut client = client;
                let mut server = TokioIo::new(server);
                if let Err(err) = crate::tunnel::relay_tcp_tunnel(
                    &mut client,
                    &mut server,
                    crate::tunnel::TunnelPolicy::tcp(Some(idle_timeout), None, None),
                )
                .await
                {
                    tracing::warn!(error = ?err, %context, "websocket tunnel timed out");
                }
            }
            (Ok(Err(err)), _) => {
                let err: anyhow::Error = err.into();
                tracing::warn!(error = ?err, %context, "websocket upgrade failed");
            }
            (_, Ok(Err(err))) => {
                tracing::warn!(error = ?err, %context, "websocket upgrade failed");
            }
            (Err(_), _) | (_, Err(_)) => {
                tracing::warn!(%context, "websocket upgrade timed out");
            }
        }
    });
}

#[cfg(test)]
mod tests;
