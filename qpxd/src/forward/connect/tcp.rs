//! CONNECT-TCP (draft-ietf-httpbis-connect-tcp-18) shared ingress logic.
//!
//! Transport-independent: used by HTTP/2 extended CONNECT (`:protocol=connect-tcp`)
//! and HTTP/3 extended CONNECT alike. The stream carries DATA (0x08) and
//! FINAL_DATA (0x09) capsules; FINAL_DATA maps to TCP FIN. H1 Upgrade is out
//! of scope.

use anyhow::{Result, anyhow};
use bytes::{Bytes, BytesMut};
use percent_encoding::percent_decode_str;
use qpx_core::http_message::Headers;
use qpx_core::uri_template::UriTemplate;

/// Draft version this implementation tracks. No claim of RFC/final-standard status.
#[allow(dead_code)]
pub(crate) const CONNECT_TCP_DRAFT: &str = "draft-ietf-httpbis-connect-tcp-18";
/// `:protocol` token for TCP proxying.
pub(crate) const CONNECT_TCP_PROTOCOL_TOKEN: &str = "connect-tcp";
/// DATA capsule type (draft-18 section 4).
pub(crate) const CONNECT_TCP_DATA_CAPSULE: u64 = 0x08;
/// FINAL_DATA capsule type (draft-18 section 4). Carries final bytes + TCP FIN.
pub(crate) const CONNECT_TCP_FINAL_DATA_CAPSULE: u64 = 0x09;

pub(crate) fn is_connect_tcp_protocol_token(value: &str) -> bool {
    value.eq_ignore_ascii_case(CONNECT_TCP_PROTOCOL_TOKEN)
}

/// Parse a CONNECT-TCP target from the request URI.
///
/// Without a `uri_template`, accept the draft default path template and qpx's
/// existing `target_host`/`target_port` or `h`/`p` query form. Custom targets
/// use the configured RFC 6570 `uri_template` (`target_host`+`target_port`).
pub fn parse_connect_tcp_target(
    uri: &::http::Uri,
    uri_template: Option<&str>,
) -> Result<(String, u16)> {
    if let Some(template) = uri_template {
        return parse_connect_tcp_target_from_template(uri, template);
    }
    let path_and_query = uri
        .path_and_query()
        .ok_or_else(|| anyhow!("CONNECT-TCP requires :path"))?;
    let path = path_and_query.path();
    let segments = path.split('/').collect::<Vec<_>>();
    if segments.len() == 7
        && segments[0].is_empty()
        && segments[1] == ".well-known"
        && segments[2] == "masque"
        && segments[3] == "tcp"
        && segments[6].is_empty()
    {
        if path_and_query.query().is_some() {
            return Err(anyhow!(
                "CONNECT-TCP default URI template does not accept a query component"
            ));
        }
        let host = percent_decode_str(segments[4])
            .decode_utf8()
            .map_err(|_| anyhow!("invalid CONNECT-TCP target_host encoding"))?;
        let host = validate_connect_tcp_host(host.as_ref())?;
        let port: u16 = segments[5]
            .parse()
            .map_err(|_| anyhow!("invalid CONNECT-TCP target_port"))?;
        if port == 0 {
            return Err(anyhow!(
                "CONNECT-TCP target_port must be in range 1..=65535"
            ));
        }
        return Ok((host, port));
    }
    if let Some(query) = path_and_query.query() {
        let host = select_connect_tcp_query_alias(query, "target_host", "h")?
            .ok_or_else(|| anyhow!("CONNECT-TCP requires target_host"))?;
        let port = select_connect_tcp_query_alias(query, "target_port", "p")?
            .ok_or_else(|| anyhow!("CONNECT-TCP requires target_port"))?;
        return Ok((
            validate_connect_tcp_host(&host)?,
            parse_connect_tcp_port(&port)?,
        ));
    }
    Err(anyhow!("unsupported CONNECT-TCP request target"))
}

fn select_connect_tcp_query_alias(query: &str, long: &str, short: &str) -> Result<Option<String>> {
    let long_value = connect_tcp_query_value(query, long)?;
    let short_value = connect_tcp_query_value(query, short)?;
    match (long_value, short_value) {
        (Some(_), Some(_)) => Err(anyhow!("ambiguous CONNECT-TCP query target")),
        (Some(value), None) | (None, Some(value)) => Ok(Some(value)),
        (None, None) => Ok(None),
    }
}

fn connect_tcp_query_value(query: &str, key: &str) -> Result<Option<String>> {
    let mut found = None;
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = percent_decode_str(name)
            .decode_utf8()
            .map_err(|_| anyhow!("invalid CONNECT-TCP query parameter name"))?;
        if name != key {
            continue;
        }
        if found.is_some() {
            return Err(anyhow!("duplicate CONNECT-TCP query parameter"));
        }
        let value = percent_decode_str(value)
            .decode_utf8()
            .map_err(|_| anyhow!("invalid CONNECT-TCP query parameter value"))?;
        found = Some(value.into_owned());
    }
    Ok(found)
}

pub fn validate_connect_tcp_scheme<'a>(
    uri: &'a ::http::Uri,
    uri_template: Option<&str>,
) -> Result<&'a str> {
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| anyhow!("CONNECT-TCP requires :scheme"))?;
    if let Some(template) = uri_template {
        let template = split_connect_tcp_uri_template(template)?;
        if let Some((template_scheme, _)) = template.absolute {
            if scheme.eq_ignore_ascii_case(template_scheme) {
                return Ok(scheme);
            }
            return Err(anyhow!("CONNECT-TCP uri_template scheme mismatch"));
        }
    }
    if scheme.eq_ignore_ascii_case("https") {
        return Ok(scheme);
    }
    Err(anyhow!("CONNECT-TCP :scheme must be https"))
}

fn parse_connect_tcp_target_from_template(
    uri: &::http::Uri,
    template: &str,
) -> Result<(String, u16)> {
    let template = split_connect_tcp_uri_template(template)?;
    if let Some((template_scheme, template_authority)) = template.absolute {
        let req_scheme = uri
            .scheme_str()
            .ok_or_else(|| anyhow!("CONNECT-TCP requires :scheme"))?;
        if !req_scheme.eq_ignore_ascii_case(template_scheme) {
            return Err(anyhow!("CONNECT-TCP uri_template scheme mismatch"));
        }
        let req_authority = uri
            .authority()
            .ok_or_else(|| anyhow!("CONNECT-TCP requires :authority"))?;
        let default_port =
            crate::http::protocol::default_port_for_http_upstream_scheme(template_scheme);
        let (template_host, template_port) =
            qpx_http::protocol::address::parse_authority_host_port(
                template_authority,
                default_port,
            )
            .ok_or_else(|| anyhow!("invalid CONNECT-TCP uri_template authority"))?;
        let (req_host, req_port) = qpx_http::protocol::address::parse_authority_host_port(
            req_authority.as_str(),
            default_port,
        )
        .ok_or_else(|| anyhow!("invalid CONNECT-TCP :authority"))?;
        if template_port != req_port || !template_host.eq_ignore_ascii_case(req_host.as_str()) {
            return Err(anyhow!("CONNECT-TCP uri_template authority mismatch"));
        }
    }
    let path_and_query = uri
        .path_and_query()
        .ok_or_else(|| anyhow!("CONNECT-TCP requires :path"))?;
    let parser = UriTemplate::parse(template.path_query)?;
    let matched = parser.match_scalars(path_and_query.as_str())?;
    let host = matched
        .get("target_host")
        .ok_or_else(|| anyhow!("unsupported CONNECT-TCP request target"))?;
    let port = matched
        .get("target_port")
        .ok_or_else(|| anyhow!("unsupported CONNECT-TCP request target"))?;
    Ok((
        validate_connect_tcp_host(host.as_str())?,
        parse_connect_tcp_port(port.as_str())?,
    ))
}

#[derive(Clone, Copy)]
struct ConnectTcpUriTemplateParts<'a> {
    absolute: Option<(&'a str, &'a str)>,
    path_query: &'a str,
}

fn split_connect_tcp_uri_template(template: &str) -> Result<ConnectTcpUriTemplateParts<'_>> {
    let (absolute, path_query) = if template.starts_with('/') {
        (None, template)
    } else {
        let scheme_end = template
            .find("://")
            .ok_or_else(|| anyhow!("invalid CONNECT-TCP uri_template"))?;
        let scheme = &template[..scheme_end];
        let rest = &template[scheme_end + 3..];
        let slash = rest
            .find('/')
            .ok_or_else(|| anyhow!("CONNECT-TCP uri_template must include a path"))?;
        let authority = &rest[..slash];
        if authority.is_empty() {
            return Err(anyhow!("CONNECT-TCP uri_template authority is empty"));
        }
        (Some((scheme, authority)), &rest[slash..])
    };
    Ok(ConnectTcpUriTemplateParts {
        absolute,
        path_query,
    })
}

fn validate_connect_tcp_host(raw: &str) -> Result<String> {
    let host = raw.trim();
    if host.is_empty() {
        return Err(anyhow!("CONNECT-TCP target_host must not be empty"));
    }
    if host.contains('@') {
        return Err(anyhow!("CONNECT-TCP target_host must not contain userinfo"));
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(host.to_string());
    }
    let uri: ::http::Uri = format!("http://{host}/")
        .parse()
        .map_err(|_| anyhow!("invalid CONNECT-TCP target_host"))?;
    let authority = uri
        .authority()
        .ok_or_else(|| anyhow!("invalid CONNECT-TCP target_host"))?;
    if authority.port().is_some() {
        return Err(anyhow!("CONNECT-TCP target_host must not include a port"));
    }
    let normalized = normalize_connect_tcp_authority_host(authority.host())?;
    if normalized.is_empty() {
        return Err(anyhow!("CONNECT-TCP target_host must not be empty"));
    }
    Ok(normalized)
}

fn normalize_connect_tcp_authority_host(host: &str) -> Result<String> {
    if let Some(inner) = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
    {
        if inner.parse::<std::net::IpAddr>().is_ok() {
            return Ok(inner.to_string());
        }
        return Err(anyhow!("invalid CONNECT-TCP target_host"));
    }
    Ok(host.to_string())
}

fn parse_connect_tcp_port(raw: &str) -> Result<u16> {
    let port: u16 = raw
        .parse()
        .map_err(|_| anyhow!("invalid CONNECT-TCP target_port"))?;
    if port == 0 {
        return Err(anyhow!(
            "CONNECT-TCP target_port must be in range 1..=65535"
        ));
    }
    Ok(port)
}

/// Encode a DATA capsule payload for transmission on the CONNECT-TCP stream.
pub(crate) fn encode_connect_tcp_data(payload: &[u8]) -> Result<Bytes> {
    let header = encode_capsule_header(CONNECT_TCP_DATA_CAPSULE, payload.len())?;
    let mut out = BytesMut::with_capacity(header.len() + payload.len());
    out.extend_from_slice(header.as_ref());
    out.extend_from_slice(payload);
    Ok(out.freeze())
}

/// Encode a FINAL_DATA capsule payload (final bytes + FIN signal).
pub(crate) fn encode_connect_tcp_final_data(payload: &[u8]) -> Result<Bytes> {
    let header = encode_capsule_header(CONNECT_TCP_FINAL_DATA_CAPSULE, payload.len())?;
    let mut out = BytesMut::with_capacity(header.len() + payload.len());
    out.extend_from_slice(header.as_ref());
    out.extend_from_slice(payload);
    Ok(out.freeze())
}

/// Encode a QUIC variable-length integer (RFC 9000 §16) for capsule headers.
fn encode_quic_varint(value: u64, out: &mut Vec<u8>) -> Result<()> {
    if value <= 63 {
        out.push(value as u8);
    } else if value <= 16383 {
        out.push(0x40 | ((value >> 8) as u8));
        out.push((value & 0xff) as u8);
    } else if value <= 1_073_741_823 {
        out.push(0x80 | ((value >> 24) as u8));
        out.push(((value >> 16) & 0xff) as u8);
        out.push(((value >> 8) & 0xff) as u8);
        out.push((value & 0xff) as u8);
    } else if value <= 4_611_686_018_427_387_903 {
        out.push(0xc0 | ((value >> 56) as u8));
        for shift in [48, 40, 32, 24, 16, 8, 0] {
            out.push(((value >> shift) & 0xff) as u8);
        }
    } else {
        return Err(anyhow!("capsule header value too large"));
    }
    Ok(())
}

fn encode_capsule_header(capsule_type: u64, value_len: usize) -> Result<Bytes> {
    let mut capsule = Vec::with_capacity(9);
    encode_quic_varint(capsule_type, &mut capsule)?;
    encode_quic_varint(value_len as u64, &mut capsule)?;
    Ok(Bytes::from(capsule))
}

/// Validate the optional `Capsule-Protocol` header for CONNECT-TCP.
///
/// Draft-18 §3 recommends `Capsule-Protocol: ?1` but does not require it. If
/// supplied, it must be a single valid true item; anything else is a protocol
/// error. Shared by the HTTP/2 and HTTP/3 ingress paths.
pub(crate) fn validate_connect_tcp_capsule_protocol(headers: &Headers) -> Result<()> {
    let name = qpx_core::http_message::OrdinaryHeaderName::try_from("capsule-protocol")?;
    if headers.contains_key(&name)
        && !qpx_http::protocol::semantics::request_capsule_protocol_enabled(headers)
    {
        return Err(anyhow!("invalid Capsule-Protocol for CONNECT-TCP"));
    }
    Ok(())
}

/// Map CONNECT-TCP request auth to the ordinary `Authorization` semantics.
///
/// CONNECT-TCP authenticates with `Authorization` (401/`WWW-Authenticate`),
/// never `Proxy-Authorization` (407). Policy evaluation receives headers with
/// `Proxy-Authorization` removed and, when exactly one `Authorization` value is
/// present, copied to `Proxy-Authorization` so existing `local` auth rules
/// match. Shared by the HTTP/2 and HTTP/3 ingress paths.
#[cfg(feature = "auth-basic")]
pub(crate) fn connect_tcp_auth_headers(request_headers: &Headers) -> Result<Headers> {
    let authorization =
        qpx_core::http_message::OrdinaryHeaderName::try_from(http::header::AUTHORIZATION)
            .map_err(|_| anyhow!("CONNECT-TCP Authorization header name is not ordinary"))?;
    let proxy_authorization =
        qpx_core::http_message::OrdinaryHeaderName::try_from(http::header::PROXY_AUTHORIZATION)
            .map_err(|_| anyhow!("CONNECT-TCP Proxy-Authorization header name is not ordinary"))?;
    let mut auth_headers = request_headers.clone();
    auth_headers.remove(&proxy_authorization);
    if request_headers.get_all(&authorization).count() == 1
        && let Some(value) = request_headers.get(&authorization)
    {
        auth_headers.insert(proxy_authorization, value.clone());
    }
    Ok(auth_headers)
}

/// Bounded streaming decoder for the CONNECT-TCP receive path.
///
/// Draft-18 §3.1 explicitly allows very large DATA/FINAL_DATA capsules and
/// asks recipients to forward payload without waiting for the full capsule.
/// This decoder therefore never buffers a full capsule payload:
///
/// * QUIC varint capsule type/length are parsed across arbitrary DATA chunk
///   boundaries with at most 16 buffered header bytes;
/// * DATA/FINAL_DATA payload bytes are yielded incrementally as zero-copy
///   `Bytes` slices in input order for ordered TCP writes;
/// * unknown capsule payloads are discarded incrementally;
/// * duplicate FINAL_DATA or DATA after FINAL_DATA is a protocol error;
/// * arbitrarily large capsule lengths are supported (`u64` remaining counter).
#[derive(Debug, Default)]
pub(crate) struct ConnectTcpReceiveDecoder {
    header: [u8; 16],
    header_len: usize,
    active_type: Option<u64>,
    active_remaining: u64,
    client_fin: bool,
}

/// Incremental output of one [`ConnectTcpReceiveDecoder::feed`] call.
///
/// `writes` holds ordered TCP payload bytes from this chunk (zero-copy slices
/// of the input). `fin_completed` is true when a FINAL_DATA capsule completed
/// in this chunk; the caller must shut down the TCP write half after flushing
/// `writes`.
#[derive(Debug, Default)]
pub(crate) struct ConnectTcpReceiveFeed {
    pub(crate) writes: Vec<Bytes>,
    pub(crate) fin_completed: bool,
}

impl ConnectTcpReceiveDecoder {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub(crate) fn is_client_finished(&self) -> bool {
        self.client_fin
    }

    /// Feeds one DATA chunk (raw capsule bytes) through the decoder.
    ///
    /// Returns ordered payload slices to write to TCP and whether a FINAL_DATA
    /// capsule completed. On protocol error (`Err`) the stream must be reset
    /// with `H3_CONNECT_ERROR` (HTTP/3) or `CONNECT_ERROR` (HTTP/2); decoder
    /// state is then unusable.
    pub(crate) fn feed(&mut self, chunk: Bytes) -> Result<ConnectTcpReceiveFeed> {
        let mut out = ConnectTcpReceiveFeed::default();
        if chunk.is_empty() {
            return Ok(out);
        }
        let mut offset = 0usize;
        let chunk_len = chunk.len();
        while offset < chunk_len {
            if let Some(active) = self.active_type {
                let avail = (chunk_len - offset) as u64;
                let take = self.active_remaining.min(avail) as usize;
                if take > 0
                    && (active == CONNECT_TCP_DATA_CAPSULE
                        || active == CONNECT_TCP_FINAL_DATA_CAPSULE)
                {
                    out.writes.push(chunk.slice(offset..offset + take));
                }
                // Unknown capsule types are discarded incrementally: no output,
                // no buffering.
                offset += take;
                self.active_remaining -= take as u64;
                if self.active_remaining == 0 {
                    if active == CONNECT_TCP_FINAL_DATA_CAPSULE {
                        out.fin_completed = true;
                    }
                    self.active_type = None;
                } else {
                    break;
                }
                continue;
            }
            // Header phase: try to parse type/length from buffered header plus
            // the remainder of this chunk without copying payload.
            let copy_len = (16usize - self.header_len).min(chunk_len - offset);
            // Build a contiguous view of at most 16 bytes for varint parsing.
            // Only header bytes are copied; payload stays zero-copy.
            let mut window = [0u8; 16];
            window[..self.header_len].copy_from_slice(&self.header[..self.header_len]);
            window[self.header_len..self.header_len + copy_len]
                .copy_from_slice(&chunk[offset..offset + copy_len]);
            let window_len = self.header_len + copy_len;
            let parsed = decode_capsule_header_at(&window[..window_len]);
            let Some((capsule_type, type_len, capsule_len, len_len)) = parsed else {
                // Incomplete header. Buffer all remaining chunk bytes (bounded:
                // at most 16 total) and wait for more.
                if window_len >= 16 {
                    return Err(anyhow!("CONNECT-TCP capsule header exceeds 16 bytes"));
                }
                self.header[..window_len].copy_from_slice(&window[..window_len]);
                self.header_len = window_len;
                // All remaining chunk bytes were header bytes; wait for more.
                break;
            };
            let header_total = type_len + len_len;
            debug_assert!(header_total <= window_len);
            // Bytes of this header already buffered vs. taken from this chunk.
            let from_chunk = header_total.saturating_sub(self.header_len);
            offset += from_chunk;
            self.header_len = 0;
            // Draft-18 §4: duplicate FINAL_DATA or DATA after FINAL_DATA is
            // invalid and must reset with H3_CONNECT_ERROR (HTTP/3) or
            // CONNECT_ERROR (HTTP/2).
            if capsule_type == CONNECT_TCP_DATA_CAPSULE
                || capsule_type == CONNECT_TCP_FINAL_DATA_CAPSULE
            {
                if self.client_fin {
                    if capsule_type == CONNECT_TCP_FINAL_DATA_CAPSULE {
                        return Err(anyhow!("CONNECT-TCP duplicate FINAL_DATA"));
                    }
                    return Err(anyhow!("CONNECT-TCP DATA after FINAL_DATA"));
                }
                if capsule_type == CONNECT_TCP_FINAL_DATA_CAPSULE {
                    self.client_fin = true;
                }
            }
            if capsule_len == 0 {
                if capsule_type == CONNECT_TCP_FINAL_DATA_CAPSULE {
                    out.fin_completed = true;
                }
                // Zero-length DATA/unknown capsules complete immediately.
                continue;
            }
            self.active_type = Some(capsule_type);
            self.active_remaining = capsule_len;
            // Loop around to consume payload bytes from the same chunk.
        }
        Ok(out)
    }

    /// Validates clean stream FIN: truncated header/payload or absence of
    /// FINAL_DATA is abrupt closure and must reset with `H3_CONNECT_ERROR`
    /// (HTTP/3) or `CONNECT_ERROR` (HTTP/2).
    pub(crate) fn check_eof(&self) -> Result<()> {
        if self.header_len != 0 {
            return Err(anyhow!(
                "CONNECT-TCP stream ended with truncated capsule header ({} buffered bytes)",
                self.header_len
            ));
        }
        if self.active_type.is_some() || self.active_remaining != 0 {
            return Err(anyhow!(
                "CONNECT-TCP stream ended with truncated capsule payload ({} bytes remaining)",
                self.active_remaining
            ));
        }
        if !self.client_fin {
            return Err(anyhow!("CONNECT-TCP stream ended without FINAL_DATA"));
        }
        Ok(())
    }
}

fn decode_varint_at(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = match first >> 6 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    if buf.len() < len {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &buf[1..len] {
        value = (value << 8) | u64::from(*byte);
    }
    Some((value, len))
}

fn decode_capsule_header_at(buf: &[u8]) -> Option<(u64, usize, u64, usize)> {
    let (capsule_type, type_len) = decode_varint_at(buf)?;
    let (capsule_len, len_len) = decode_varint_at(&buf[type_len..])?;
    Some((capsule_type, type_len, capsule_len, len_len))
}

/// Open a direct TCP connection to the CONNECT-TCP target.
///
/// Returns `Ok(None)` when destination policy denies every resolved address
/// (fail-closed allowlist); the caller maps that to a policy refusal without
/// sending 2xx.
pub(crate) async fn open_direct_connect_tcp_stream(
    host: &str,
    port: u16,
    upstream_timeout: std::time::Duration,
    allowed_destination_cidrs: &[String],
) -> Result<Option<tokio::net::TcpStream>> {
    use anyhow::Context;
    use tokio::net::lookup_host;
    use tokio::time::timeout;
    let allowed: Vec<cidr::IpCidr> = allowed_destination_cidrs
        .iter()
        .map(|cidr| cidr.parse())
        .collect::<std::result::Result<Vec<cidr::IpCidr>, _>>()
        .context("invalid CONNECT-TCP destination CIDR")?;
    let addresses = timeout(upstream_timeout, lookup_host((host, port)))
        .await
        .context("CONNECT-TCP target resolution timed out")?
        .context("CONNECT-TCP target resolution failed")?;
    let Some(target) = addresses
        .into_iter()
        .find(|addr| allowed.is_empty() || allowed.iter().any(|cidr| cidr.contains(&addr.ip())))
    else {
        return if allowed.is_empty() {
            Err(anyhow!(
                "CONNECT-TCP target resolution returned no addresses"
            ))
        } else {
            Ok(None)
        };
    };
    let stream = timeout(upstream_timeout, tokio::net::TcpStream::connect(target))
        .await
        .context("CONNECT-TCP connect timed out")?
        .context("CONNECT-TCP connect failed")?;
    let _ = stream.set_nodelay(true);
    Ok(Some(stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_template_parses_tcp_target() {
        let uri: ::http::Uri = "https://proxy.example/.well-known/masque/tcp/example.com/443/"
            .parse()
            .unwrap();
        assert_eq!(
            parse_connect_tcp_target(&uri, None).unwrap(),
            ("example.com".to_string(), 443)
        );
        validate_connect_tcp_scheme(&uri, None).unwrap();
    }

    #[test]
    fn default_template_rejects_query_and_wrong_scheme() {
        let uri: ::http::Uri = "https://proxy.example/.well-known/masque/tcp/example.com/443/?x=1"
            .parse()
            .unwrap();
        assert!(parse_connect_tcp_target(&uri, None).is_err());
        let uri: ::http::Uri = "http://proxy.example/.well-known/masque/tcp/example.com/443/"
            .parse()
            .unwrap();
        assert!(validate_connect_tcp_scheme(&uri, None).is_err());
    }

    #[test]
    fn query_target_aliases_remain_supported_without_a_template() {
        for uri in [
            "https://proxy.example/tcp?target_host=192.0.2.1&target_port=80",
            "https://proxy.example/tcp?h=192.0.2.1&p=80",
        ] {
            let uri: ::http::Uri = uri.parse().unwrap();
            assert_eq!(
                parse_connect_tcp_target(&uri, None).unwrap(),
                ("192.0.2.1".to_string(), 80)
            );
        }
        let uri: ::http::Uri = "https://proxy.example/tcp?target_host=example.com&target_port=8443"
            .parse()
            .unwrap();
        assert_eq!(
            parse_connect_tcp_target(&uri, None).unwrap(),
            ("example.com".to_string(), 8443)
        );
    }

    #[test]
    fn query_target_aliases_reject_ambiguity_and_duplicates() {
        for uri in [
            "https://proxy.example/tcp?h=one.example&target_host=two.example&p=80&target_port=80",
            "https://proxy.example/tcp?h=one.example&h=two.example&p=80",
        ] {
            let uri: ::http::Uri = uri.parse().unwrap();
            assert!(parse_connect_tcp_target(&uri, None).is_err());
        }
    }

    #[test]
    fn custom_template_is_strict() {
        let template = "https://proxy.example/tcp/{target_host}/{target_port}";
        let uri: ::http::Uri = "https://proxy.example/tcp/example.com/443".parse().unwrap();
        assert_eq!(
            parse_connect_tcp_target(&uri, Some(template)).unwrap(),
            ("example.com".to_string(), 443)
        );
        let bad: ::http::Uri = "https://proxy.example/other/example.com/443"
            .parse()
            .unwrap();
        assert!(parse_connect_tcp_target(&bad, Some(template)).is_err());
        let wrong_scheme: ::http::Uri = "http://proxy.example/tcp/example.com/443".parse().unwrap();
        assert!(validate_connect_tcp_scheme(&wrong_scheme, Some(template)).is_err());
    }

    #[test]
    fn host_validation_rejects_userinfo_and_port() {
        assert!(validate_connect_tcp_host("user@example.com").is_err());
        assert!(validate_connect_tcp_host("example.com:443").is_err());
        assert!(validate_connect_tcp_host("").is_err());
        assert!(validate_connect_tcp_host("2001:db8::1").is_ok());
        assert_eq!(
            validate_connect_tcp_host("[2001:db8::1]").unwrap(),
            "2001:db8::1"
        );
    }

    #[test]
    fn port_zero_is_rejected() {
        assert!(parse_connect_tcp_port("0").is_err());
        assert_eq!(parse_connect_tcp_port("443").unwrap(), 443);
    }

    #[test]
    fn encoded_capsules_are_accepted_by_the_live_decoder() {
        let mut decoder = ConnectTcpReceiveDecoder::new();
        let data = encode_connect_tcp_data(b"hello").unwrap();
        let feed = decoder.feed(data).unwrap();
        assert_eq!(feed.writes.len(), 1);
        assert_eq!(&feed.writes[0][..], b"hello");
        assert!(!feed.fin_completed);

        let final_data = encode_connect_tcp_final_data(b"bye").unwrap();
        let feed = decoder.feed(final_data).unwrap();
        assert_eq!(feed.writes.len(), 1);
        assert_eq!(&feed.writes[0][..], b"bye");
        assert!(feed.fin_completed);
        decoder.check_eof().unwrap();
    }

    #[test]
    fn protocol_token_matches_case_insensitively() {
        assert!(is_connect_tcp_protocol_token("connect-tcp"));
        assert!(is_connect_tcp_protocol_token("CONNECT-TCP"));
        assert!(!is_connect_tcp_protocol_token("connect-udp"));
    }

    fn connect_tcp_header_for(capsule_type: u64, len: u64) -> Bytes {
        let mut out = Vec::new();
        encode_quic_varint(capsule_type, &mut out).unwrap();
        encode_quic_varint(len, &mut out).unwrap();
        Bytes::from(out)
    }

    #[test]
    fn streaming_decoder_header_split_boundaries() {
        // Header varints split at every byte boundary, including multi-byte
        // lengths (2-byte and 4-byte QUIC varints).
        for len in [0u64, 10, 64, 1000, 16_384] {
            let header = connect_tcp_header_for(CONNECT_TCP_DATA_CAPSULE, len);
            // Feed header one byte at a time: no output until header complete.
            let mut decoder = ConnectTcpReceiveDecoder::new();
            for (idx, byte) in header.iter().enumerate() {
                let feed = decoder
                    .feed(Bytes::copy_from_slice(std::slice::from_ref(byte)))
                    .unwrap();
                assert!(feed.writes.is_empty(), "len={len} split at {idx}");
                assert!(!feed.fin_completed);
            }
            // Header complete; payload still pending.
            assert!(decoder.check_eof().is_err());
            // Feed payload in two chunks and verify streaming.
            let payload = vec![0xABu8; len as usize];
            let mid = payload.len() / 2;
            let first = decoder
                .feed(Bytes::copy_from_slice(&payload[..mid]))
                .unwrap();
            assert_eq!(first.writes.iter().map(|b| b.len()).sum::<usize>(), mid);
            let second = decoder
                .feed(Bytes::copy_from_slice(&payload[mid..]))
                .unwrap();
            assert_eq!(
                second.writes.iter().map(|b| b.len()).sum::<usize>(),
                payload.len() - mid
            );
            assert!(!second.fin_completed);
        }
        // Unknown capsule type with 2-byte varint split across chunks.
        let mut decoder = ConnectTcpReceiveDecoder::new();
        let mut header = Vec::new();
        encode_quic_varint(0x4000, &mut header).unwrap();
        encode_quic_varint(3, &mut header).unwrap();
        for byte in header {
            let feed = decoder.feed(Bytes::copy_from_slice(&[byte])).unwrap();
            assert!(feed.writes.is_empty());
        }
        let feed = decoder.feed(Bytes::from_static(b"xyz")).unwrap();
        assert!(feed.writes.is_empty());
        assert!(!feed.fin_completed);
    }

    #[test]
    fn streaming_decoder_large_capsule_streams_without_max() {
        // Draft-18 §3.1: very large DATA capsules are valid and must be
        // forwarded without waiting for the full capsule. A capsule far larger
        // than any configured max (here 1024) streams incrementally.
        const CONFIGURED_MAX: usize = 1024;
        let len = CONFIGURED_MAX * 8;
        let header = connect_tcp_header_for(CONNECT_TCP_DATA_CAPSULE, len as u64);
        let mut decoder = ConnectTcpReceiveDecoder::new();
        let feed = decoder.feed(header).unwrap();
        assert!(feed.writes.is_empty());
        let payload = vec![0x5Au8; len];
        let mut total = 0usize;
        for chunk in payload.chunks(211) {
            let feed = decoder.feed(Bytes::copy_from_slice(chunk)).unwrap();
            let n: usize = feed.writes.iter().map(|b| b.len()).sum();
            assert_eq!(n, chunk.len());
            // Each feed yields promptly without waiting for the full capsule.
            total += n;
        }
        assert_eq!(total, len);
        // DATA alone is not EOF: FINAL_DATA still required.
        assert!(decoder.check_eof().is_err());
        // Complete with empty FINAL_DATA split across H3 chunks.
        let fin_header = connect_tcp_header_for(CONNECT_TCP_FINAL_DATA_CAPSULE, 0);
        assert_eq!(fin_header.len(), 2);
        let feed = decoder.feed(fin_header.slice(..1)).unwrap();
        assert!(!feed.fin_completed);
        let feed = decoder.feed(fin_header.slice(1..)).unwrap();
        assert!(feed.fin_completed);
        assert!(decoder.is_client_finished());
        decoder.check_eof().unwrap();
    }

    #[test]
    fn streaming_decoder_skips_unknown_incrementally() {
        let mut decoder = ConnectTcpReceiveDecoder::new();
        // Unknown capsule (0x9999) with 5-byte payload split across chunks.
        let header = connect_tcp_header_for(0x9999, 5);
        let feed = decoder.feed(header).unwrap();
        assert!(feed.writes.is_empty());
        let feed = decoder.feed(Bytes::from_static(b"he")).unwrap();
        assert!(feed.writes.is_empty());
        assert!(!feed.fin_completed);
        let feed = decoder.feed(Bytes::from_static(b"llo")).unwrap();
        assert!(feed.writes.is_empty());
        // Followed by valid DATA in the same chunk as unknown tail is handled
        // incrementally; here feed DATA separately.
        let data_header = connect_tcp_header_for(CONNECT_TCP_DATA_CAPSULE, 2);
        let mut combined = Vec::new();
        combined.extend_from_slice(&data_header);
        combined.extend_from_slice(b"ok");
        let feed = decoder.feed(Bytes::from(combined)).unwrap();
        assert_eq!(feed.writes.len(), 1);
        assert_eq!(&feed.writes[0][..], b"ok");
    }

    #[test]
    fn streaming_decoder_final_data_payload_and_fin() {
        let mut decoder = ConnectTcpReceiveDecoder::new();
        let header = connect_tcp_header_for(CONNECT_TCP_FINAL_DATA_CAPSULE, 4);
        // Split header and payload across chunks.
        let feed = decoder.feed(header.slice(..1)).unwrap();
        assert!(!feed.fin_completed);
        let feed = decoder.feed(header.slice(1..)).unwrap();
        assert!(!feed.fin_completed);
        assert!(decoder.is_client_finished());
        let feed = decoder.feed(Bytes::from_static(b"ab")).unwrap();
        assert_eq!(feed.writes.len(), 1);
        assert_eq!(&feed.writes[0][..], b"ab");
        assert!(!feed.fin_completed);
        let feed = decoder.feed(Bytes::from_static(b"cd")).unwrap();
        assert_eq!(&feed.writes[0][..], b"cd");
        assert!(feed.fin_completed);
        decoder.check_eof().unwrap();
        // Empty FINAL_DATA completes immediately.
        let mut empty = ConnectTcpReceiveDecoder::new();
        let header = connect_tcp_header_for(CONNECT_TCP_FINAL_DATA_CAPSULE, 0);
        let feed = empty.feed(header).unwrap();
        assert!(feed.writes.is_empty());
        assert!(feed.fin_completed);
        empty.check_eof().unwrap();
    }

    #[test]
    fn streaming_decoder_rejects_duplicate_and_follow_on() {
        // Duplicate FINAL_DATA.
        let mut decoder = ConnectTcpReceiveDecoder::new();
        let fin = connect_tcp_header_for(CONNECT_TCP_FINAL_DATA_CAPSULE, 0);
        assert!(decoder.feed(fin.clone()).unwrap().fin_completed);
        assert!(decoder.feed(fin).is_err());
        // DATA after FINAL_DATA (header split still errors).
        let mut decoder = ConnectTcpReceiveDecoder::new();
        let fin = connect_tcp_header_for(CONNECT_TCP_FINAL_DATA_CAPSULE, 0);
        decoder.feed(fin).unwrap();
        let data = connect_tcp_header_for(CONNECT_TCP_DATA_CAPSULE, 1);
        assert!(decoder.feed(data.slice(..1)).unwrap().writes.is_empty());
        // Second byte completes the invalid header.
        assert!(decoder.feed(data.slice(1..)).is_err());
        // DATA after FINAL_DATA with payload in same chunk also errors.
        let mut decoder = ConnectTcpReceiveDecoder::new();
        decoder
            .feed(connect_tcp_header_for(CONNECT_TCP_FINAL_DATA_CAPSULE, 0))
            .unwrap();
        let mut bad = Vec::new();
        bad.extend_from_slice(&connect_tcp_header_for(CONNECT_TCP_DATA_CAPSULE, 3));
        bad.extend_from_slice(b"abc");
        assert!(decoder.feed(Bytes::from(bad)).is_err());
    }

    #[test]
    fn streaming_decoder_truncation_is_abrupt() {
        // Truncated header at EOF.
        let mut decoder = ConnectTcpReceiveDecoder::new();
        let header = connect_tcp_header_for(CONNECT_TCP_DATA_CAPSULE, 10);
        decoder.feed(header.slice(..1)).unwrap();
        assert!(decoder.check_eof().is_err());
        // Truncated payload at EOF.
        let mut decoder = ConnectTcpReceiveDecoder::new();
        let header = connect_tcp_header_for(CONNECT_TCP_DATA_CAPSULE, 10);
        decoder.feed(header).unwrap();
        decoder.feed(Bytes::from_static(b"12345")).unwrap();
        assert!(decoder.check_eof().is_err());
        // Missing FINAL_DATA (only DATA, stream FIN) is abrupt.
        let mut decoder = ConnectTcpReceiveDecoder::new();
        let header = connect_tcp_header_for(CONNECT_TCP_DATA_CAPSULE, 2);
        let mut full = Vec::new();
        full.extend_from_slice(&header);
        full.extend_from_slice(b"hi");
        decoder.feed(Bytes::from(full)).unwrap();
        assert!(decoder.check_eof().is_err());
        // Truncated FINAL_DATA payload.
        let mut decoder = ConnectTcpReceiveDecoder::new();
        let header = connect_tcp_header_for(CONNECT_TCP_FINAL_DATA_CAPSULE, 4);
        decoder.feed(header).unwrap();
        decoder.feed(Bytes::from_static(b"ab")).unwrap();
        assert!(decoder.check_eof().is_err());
    }

    #[cfg(feature = "auth-basic")]
    #[test]
    fn connect_tcp_auth_uses_authorization_and_ignores_proxy_authorization() {
        use http::HeaderValue;
        use qpx_core::http_message::{Headers, OrdinaryHeaderName};

        let authorization = OrdinaryHeaderName::try_from(http::header::AUTHORIZATION).unwrap();
        let proxy_authorization =
            OrdinaryHeaderName::try_from(http::header::PROXY_AUTHORIZATION).unwrap();
        let mut headers = Headers::new();
        headers.insert(
            authorization.clone(),
            HeaderValue::from_static("Basic dXNlcjpwYXNz"),
        );
        headers.insert(
            proxy_authorization.clone(),
            HeaderValue::from_static("Basic ignored"),
        );

        let mapped = connect_tcp_auth_headers(&headers).unwrap();
        assert_eq!(
            mapped.get(&proxy_authorization),
            Some(&HeaderValue::from_static("Basic dXNlcjpwYXNz"))
        );
        assert_eq!(
            headers.get(&authorization),
            Some(&HeaderValue::from_static("Basic dXNlcjpwYXNz"))
        );
    }

    #[cfg(feature = "auth-basic")]
    #[test]
    fn connect_tcp_auth_does_not_select_ambiguous_authorization_fields() {
        use http::HeaderValue;
        use qpx_core::http_message::{Headers, OrdinaryHeaderName};

        let authorization = OrdinaryHeaderName::try_from(http::header::AUTHORIZATION).unwrap();
        let proxy_authorization =
            OrdinaryHeaderName::try_from(http::header::PROXY_AUTHORIZATION).unwrap();
        let mut headers = Headers::new();
        headers.append(authorization.clone(), HeaderValue::from_static("Basic one"));
        headers.append(authorization, HeaderValue::from_static("Basic two"));
        headers.insert(
            proxy_authorization.clone(),
            HeaderValue::from_static("Basic ignored"),
        );

        let mapped = connect_tcp_auth_headers(&headers).unwrap();
        assert!(mapped.get(&proxy_authorization).is_none());
    }

    #[test]
    fn capsule_protocol_must_be_true_when_present() {
        use qpx_core::http_message::OrdinaryHeaderName;

        let name = OrdinaryHeaderName::try_from("capsule-protocol").unwrap();
        let mut headers = Headers::new();
        // Absent is valid (recommended, not required).
        validate_connect_tcp_capsule_protocol(&headers).unwrap();
        headers.insert(name.clone(), http::HeaderValue::from_static("?1"));
        validate_connect_tcp_capsule_protocol(&headers).unwrap();
        headers.insert(name.clone(), http::HeaderValue::from_static("?0"));
        assert!(validate_connect_tcp_capsule_protocol(&headers).is_err());
    }

    #[test]
    fn streaming_decoder_no_whole_capsule_buffering() {
        // Payload is yielded before the capsule completes: after feeding half
        // of a large DATA capsule, writes are already available and internal
        // state holds only counters, not payload.
        let mut decoder = ConnectTcpReceiveDecoder::new();
        let len = 4096u64;
        decoder
            .feed(connect_tcp_header_for(CONNECT_TCP_DATA_CAPSULE, len))
            .unwrap();
        let first = vec![0x11u8; 2048];
        let feed = decoder.feed(Bytes::from(first)).unwrap();
        assert_eq!(feed.writes.iter().map(|b| b.len()).sum::<usize>(), 2048);
        // Bounded state: header fully consumed, only remaining counter held.
        assert_eq!(decoder.header_len, 0);
        assert_eq!(decoder.active_remaining, 2048);
        assert!(decoder.active_type.is_some());
        let second = vec![0x22u8; 2048];
        let feed = decoder.feed(Bytes::from(second)).unwrap();
        assert_eq!(feed.writes.iter().map(|b| b.len()).sum::<usize>(), 2048);
        assert_eq!(decoder.active_remaining, 0);
        assert!(decoder.active_type.is_none());
    }
}
