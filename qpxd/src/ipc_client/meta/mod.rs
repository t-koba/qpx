use super::ClientConnInfo;
use anyhow::Result;
use qpx_core::http_message::Request as OwnerRequest;
use qpx_core::ipc::meta::{IpcRequestHeaders, IpcRequestMeta};
use qpx_http::body::Body;
use qpx_http::protocol::semantics::connection_nominated_header_names;
use std::collections::{HashMap, HashSet};

fn is_hop_by_hop_header(name: &str) -> bool {
    qpx_http::protocol::semantics::is_hop_by_hop_header_name(name)
        || matches!(name, "proxy" | "trailers")
}

pub(super) fn build_ipc_meta(
    req: &OwnerRequest<Body>,
    conn: ClientConnInfo,
    verified_identity: Option<qpx_core::ipc::meta::VerifiedIdentityContext>,
    authorization_decision: Option<qpx_core::ipc::meta::AuthorizationDecisionContext>,
) -> Result<IpcRequestMeta> {
    // The owner validates and canonicalizes the declaration exactly as codec
    // export does. This runs before the caller checks out an IPC connection.
    let fields = req.headers().canonical_fields_for_serialization()?;
    let connection_tokens: HashSet<String> = connection_nominated_header_names(req.headers())
        .map(|name| name.as_str().to_owned())
        .collect();
    let mut headers = IpcRequestHeaders::default();
    let mut has_host = false;
    for (name, value) in fields {
        if is_hop_by_hop_header(&name) || connection_tokens.contains(&name) {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        headers.push((name, value));
    }
    // HTTP/2 and HTTP/3 requests carry the authority in the URI/metadata rather than a Host
    // header. CGI expects HTTP_HOST, so synthesize it when missing.
    if !has_host && let Some(authority) = req.uri().authority() {
        headers.push(("host".to_string(), authority.as_str().to_string()));
    }

    let mut params = HashMap::new();
    if let Some(remote) = conn.remote_addr {
        params.insert("REMOTE_ADDR".to_string(), remote.ip().to_string());
        params.insert("REMOTE_PORT".to_string(), remote.port().to_string());
    }

    Ok(IpcRequestMeta {
        method: req.method().as_str().to_string(),
        uri: req.uri().to_string(),
        server_protocol: crate::http::protocol::common::http_version_label(req.version())
            .to_string(),
        headers,
        params,
        verified_identity,
        authorization_decision,
        req_body_shm_path: None,
        req_body_shm_size_bytes: None,
        res_body_shm_path: None,
        res_body_shm_size_bytes: None,
        shm_reusable: false,
    })
}

#[cfg(test)]
mod tests;
