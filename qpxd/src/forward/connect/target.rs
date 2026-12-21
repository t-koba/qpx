//! Target parsing shared by the CONNECT-TCP and CONNECT-UDP tunnels.

use anyhow::{Result, anyhow};

/// The tunnel protocol whose `target_host`/`target_port` is parsed; it owns
/// the label used in rejection messages.
#[derive(Clone, Copy)]
pub(crate) enum ConnectTargetKind {
    Tcp,
    /// CONNECT-UDP is part of the HTTP/3 CONNECT support.
    #[cfg(feature = "http3")]
    Udp,
}

impl ConnectTargetKind {
    fn label(self) -> &'static str {
        match self {
            Self::Tcp => "CONNECT-TCP",
            #[cfg(feature = "http3")]
            Self::Udp => "CONNECT-UDP",
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ConnectUriTemplateParts<'a> {
    pub(crate) absolute: Option<(&'a str, &'a str)>,
    pub(crate) path_query: &'a str,
}

pub(crate) fn split_connect_uri_template(
    template: &str,
    kind: ConnectTargetKind,
) -> Result<ConnectUriTemplateParts<'_>> {
    let label = kind.label();
    let (absolute, path_query) = if template.starts_with('/') {
        (None, template)
    } else {
        let scheme_end = template
            .find("://")
            .ok_or_else(|| anyhow!("invalid {label} uri_template"))?;
        let scheme = &template[..scheme_end];
        let rest = &template[scheme_end + 3..];
        let slash = rest
            .find('/')
            .ok_or_else(|| anyhow!("{label} uri_template must include a path"))?;
        let authority = &rest[..slash];
        if authority.is_empty() {
            return Err(anyhow!("{label} uri_template authority is empty"));
        }
        (Some((scheme, authority)), &rest[slash..])
    };
    Ok(ConnectUriTemplateParts {
        absolute,
        path_query,
    })
}

pub(crate) fn validate_connect_host(raw: &str, kind: ConnectTargetKind) -> Result<String> {
    let label = kind.label();
    let host = raw.trim();
    if host.is_empty() {
        return Err(anyhow!("{label} target_host must not be empty"));
    }
    if host.contains('@') {
        return Err(anyhow!("{label} target_host must not contain userinfo"));
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(host.to_string());
    }
    let uri: ::http::Uri = format!("http://{host}/")
        .parse()
        .map_err(|_| anyhow!("invalid {label} target_host"))?;
    let authority = uri
        .authority()
        .ok_or_else(|| anyhow!("invalid {label} target_host"))?;
    if authority.port().is_some() {
        return Err(anyhow!("{label} target_host must not include a port"));
    }
    let normalized = normalize_connect_authority_host(authority.host(), kind)?;
    if normalized.is_empty() {
        return Err(anyhow!("{label} target_host must not be empty"));
    }
    Ok(normalized)
}

fn normalize_connect_authority_host(host: &str, kind: ConnectTargetKind) -> Result<String> {
    if let Some(inner) = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
    {
        if inner.parse::<std::net::IpAddr>().is_ok() {
            return Ok(inner.to_string());
        }
        return Err(anyhow!("invalid {} target_host", kind.label()));
    }
    Ok(host.to_string())
}

pub(crate) fn parse_connect_port(raw: &str, kind: ConnectTargetKind) -> Result<u16> {
    let label = kind.label();
    let port: u16 = raw
        .parse()
        .map_err(|_| anyhow!("invalid {label} target_port"))?;
    if port == 0 {
        return Err(anyhow!("{label} target_port must be in range 1..=65535"));
    }
    Ok(port)
}
