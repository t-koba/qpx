use crate::runtime::{CompiledForwardedHop, CompiledForwardedHopCache, CompiledForwardedPolicy};
use anyhow::{Result, anyhow};
use http::{HeaderValue, header::HeaderName};
use qpx_core::config::UntrustedForwardedChainPolicy;
use qpx_core::http_message::{Headers, OrdinaryHeaderName};
use qpx_http::forwarded::{FORWARDED, ForwardedElement, parse_forwarded, serialize_forwarded};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Arc;

static FORWARDED_CHAIN_HEADERS: [HeaderName; 5] = [
    HeaderName::from_static("forwarded"),
    HeaderName::from_static("x-forwarded-for"),
    HeaderName::from_static("x-forwarded-host"),
    HeaderName::from_static("x-forwarded-proto"),
    HeaderName::from_static("x-forwarded-port"),
];

/// `client_ip` is the effective peer (PROXY metadata source when trusted) and
/// is recorded in generated hops. `trust_ip` is the immediate TCP peer and is
/// the only address allowed to confer trust on inbound chain headers.
pub(crate) fn apply_forwarded_policy(
    headers: &mut Headers,
    policy: Option<&CompiledForwardedPolicy>,
    client_ip: IpAddr,
    trust_ip: IpAddr,
    scheme: &str,
    host: Option<&str>,
) -> Result<()> {
    let Some(policy) = policy else {
        return Ok(());
    };
    let trusted = policy
        .trusted_peers
        .iter()
        .any(|network| network.contains(&trust_ip));
    let mut present_headers = 0_u8;
    for (name, _) in headers.iter() {
        present_headers |= match name.as_str() {
            "forwarded" => 1 << 0,
            "x-forwarded-for" => 1 << 1,
            "x-forwarded-host" => 1 << 2,
            "x-forwarded-proto" => 1 << 3,
            "x-forwarded-port" => 1 << 4,
            _ => 0,
        };
    }
    let has_forwarded_chain = present_headers & 1 != 0;
    let mut chain = if trusted && has_forwarded_chain {
        parse_forwarded(
            headers
                .get_all(&OrdinaryHeaderName::try_from(FORWARDED.clone()).expect("ordinary field")),
        )
        .map_err(|error| anyhow!("invalid trusted Forwarded chain: {error}"))?
    } else {
        if has_forwarded_chain && policy.untrusted_chain == UntrustedForwardedChainPolicy::Reject {
            return Err(anyhow!("untrusted peer supplied a Forwarded chain"));
        }
        Vec::new()
    };
    for (index, name) in FORWARDED_CHAIN_HEADERS.iter().enumerate() {
        if present_headers & (1 << index) != 0 {
            headers.remove(&OrdinaryHeaderName::try_from(name.clone()).expect("ordinary field"));
        }
    }

    if chain.is_empty() {
        headers.insert(
            OrdinaryHeaderName::try_from(FORWARDED.clone()).expect("ordinary field"),
            cached_current_hop(policy, client_ip, scheme, host)?,
        );
        return Ok(());
    }

    let mut parameters = vec![
        ("for".to_string(), format_forwarded_node(client_ip)),
        ("by".to_string(), policy.by.to_string()),
        ("proto".to_string(), scheme.to_ascii_lowercase()),
    ];
    if let Some(host) = host.filter(|host| !host.is_empty()) {
        parameters.push(("host".to_string(), host.to_string()));
    }
    chain.push(
        ForwardedElement::new(parameters)
            .map_err(|error| anyhow!("cannot construct Forwarded element: {error}"))?,
    );
    let value = serialize_forwarded(&chain)
        .map_err(|error| anyhow!("cannot serialize Forwarded chain: {error}"))?;
    headers.insert(
        OrdinaryHeaderName::try_from(FORWARDED.clone()).expect("ordinary field"),
        value,
    );
    Ok(())
}

fn cached_current_hop(
    policy: &CompiledForwardedPolicy,
    peer_ip: IpAddr,
    scheme: &str,
    host: Option<&str>,
) -> Result<HeaderValue> {
    let host = host.filter(|value| !value.is_empty());
    let current = policy.current_hops.load();
    if let Some(entry) = current.entries.iter().find(|entry| {
        entry.peer_ip == peer_ip && entry.scheme.as_ref() == scheme && entry.host.as_deref() == host
    }) {
        return Ok(entry.value.clone());
    }
    drop(current);
    let value = serialize_current_hop(peer_ip, policy.by.as_ref(), scheme, host)?;
    let entry = CompiledForwardedHop {
        peer_ip,
        scheme: Arc::from(scheme),
        host: host.map(Arc::from),
        value: value.clone(),
    };
    policy.current_hops.rcu(|current| {
        let mut entries = Vec::with_capacity(32);
        entries.push(entry.clone());
        entries.extend(
            current
                .entries
                .iter()
                .filter(|candidate| {
                    candidate.peer_ip != entry.peer_ip
                        || candidate.scheme != entry.scheme
                        || candidate.host != entry.host
                })
                .take(31)
                .cloned(),
        );
        CompiledForwardedHopCache { entries }
    });
    Ok(value)
}

fn serialize_current_hop(
    peer_ip: IpAddr,
    by: &str,
    scheme: &str,
    host: Option<&str>,
) -> Result<HeaderValue> {
    let mut output =
        String::with_capacity(72 + by.len() + scheme.len() + host.map(str::len).unwrap_or(0));
    output.push_str("for=");
    push_forwarded_node(&mut output, peer_ip);
    output.push_str(";by=");
    push_forwarded_value(&mut output, by);
    output.push_str(";proto=");
    push_forwarded_value(&mut output, scheme);
    if let Some(host) = host.filter(|host| !host.is_empty()) {
        output.push_str(";host=");
        push_forwarded_value(&mut output, host);
    }
    HeaderValue::from_str(&output)
        .map_err(|error| anyhow!("cannot serialize Forwarded hop: {error}"))
}

fn push_forwarded_node(output: &mut String, ip: IpAddr) {
    match ip {
        IpAddr::V4(ip) => {
            let _ = write!(output, "{ip}");
        }
        IpAddr::V6(ip) => {
            output.push_str("\"[");
            let _ = write!(output, "{ip}");
            output.push_str("]\"");
        }
    }
}

fn push_forwarded_value(output: &mut String, value: &str) {
    if qpx_core::http_token::is_http_token(value) {
        output.push_str(value);
        return;
    }
    output.push('"');
    for character in value.chars() {
        if character == '"' || character == '\\' {
            output.push('\\');
        }
        output.push(character);
    }
    output.push('"');
}

fn format_forwarded_node(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    }
}

#[cfg(test)]
mod tests;
