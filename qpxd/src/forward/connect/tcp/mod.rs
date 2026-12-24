//! CONNECT-TCP (draft-ietf-httpbis-connect-tcp-18) shared ingress logic.
//!
//! Transport-independent: used by HTTP/2 extended CONNECT (`:protocol=connect-tcp`)
//! and HTTP/3 extended CONNECT alike. The stream carries DATA (0x08) and
//! FINAL_DATA (0x09) capsules; FINAL_DATA maps to TCP FIN. H1 Upgrade is out
//! of scope.

use crate::forward::connect::target::{
    ConnectTargetKind, parse_connect_port, split_connect_uri_template, validate_connect_host,
};
use anyhow::{Result, anyhow};
use bytes::{Bytes, BytesMut};
use percent_encoding::percent_decode_str;
use qpx_core::http_message::Headers;
use qpx_core::uri_template::UriTemplate;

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
/// Without a `uri_template`, accept only the draft default path template.
/// Custom targets use the configured RFC 6570 `uri_template`
/// (`target_host`+`target_port`).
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
        let host = validate_connect_host(host.as_ref(), ConnectTargetKind::Tcp)?;
        let port = parse_connect_port(segments[5], ConnectTargetKind::Tcp)?;
        return Ok((host, port));
    }
    Err(anyhow!("unsupported CONNECT-TCP request target"))
}

pub fn validate_connect_tcp_scheme<'a>(
    uri: &'a ::http::Uri,
    uri_template: Option<&str>,
) -> Result<&'a str> {
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| anyhow!("CONNECT-TCP requires :scheme"))?;
    if let Some(template) = uri_template {
        let template = split_connect_uri_template(template, ConnectTargetKind::Tcp)?;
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
    let template = split_connect_uri_template(template, ConnectTargetKind::Tcp)?;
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
        validate_connect_host(host.as_str(), ConnectTargetKind::Tcp)?,
        parse_connect_port(port.as_str(), ConnectTargetKind::Tcp)?,
    ))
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
    let targets: Vec<_> = addresses
        .into_iter()
        .filter(|addr| allowed.is_empty() || allowed.iter().any(|cidr| cidr.contains(&addr.ip())))
        .collect();
    if targets.is_empty() {
        return if allowed.is_empty() {
            Err(anyhow!(
                "CONNECT-TCP target resolution returned no addresses"
            ))
        } else {
            Ok(None)
        };
    }
    let stream = crate::upstream::dial::connect_tcp_staggered(
        targets,
        Some(tokio::time::Instant::now() + upstream_timeout),
    )
    .await
    .context("CONNECT-TCP connect failed")?;
    let _ = stream.set_nodelay(true);
    Ok(Some(stream))
}

#[cfg(test)]
mod tests;
