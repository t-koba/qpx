//! Target parsing and direct address selection shared by the CONNECT-TCP and CONNECT-UDP tunnels.

use anyhow::{Context, Result, anyhow};
use cidr::IpCidr;
use std::net::SocketAddr;
use std::time::Duration;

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
    /// Resolve once. An empty filtered iterator means policy denied the target.
    pub(in crate::forward) async fn direct_addresses(
        self,
        host: &str,
        port: u16,
        timeout: Duration,
        cidrs: &[String],
    ) -> Result<impl Iterator<Item = SocketAddr>> {
        let label = self.label();
        let allowed = cidrs
            .iter()
            .map(|s| s.parse())
            .collect::<Result<Vec<IpCidr>, _>>()
            .with_context(|| format!("invalid {label} destination CIDR"))?;
        let mut addresses = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
            .await
            .with_context(|| format!("{label} target resolution timed out"))?
            .with_context(|| format!("{label} target resolution failed"))?
            .peekable();
        if addresses.peek().is_none() {
            return Err(anyhow!("{label} target resolution returned no addresses"));
        }
        Ok(permitted_addresses(addresses, allowed))
    }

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

fn permitted_addresses(
    addresses: impl IntoIterator<Item = SocketAddr>,
    allowed_cidrs: Vec<IpCidr>,
) -> impl Iterator<Item = SocketAddr> {
    // Check and dial the same address family used on the wire.
    addresses
        .into_iter()
        .map(|addr| match addr {
            SocketAddr::V6(v6) => v6
                .ip()
                .to_ipv4_mapped()
                .map_or(addr, |ip| SocketAddr::new(ip.into(), v6.port())),
            v4 => v4,
        })
        .filter(move |addr| {
            allowed_cidrs.is_empty() || allowed_cidrs.iter().any(|cidr| cidr.contains(&addr.ip()))
        })
}

#[test]
fn direct_targets_filter_by_wire_family_in_resolver_order() {
    let [v4, mapped, v6, denied] = [
        "192.0.2.42:443",
        "[::ffff:192.0.2.42]:443",
        "[2001:db8:1::1]:53",
        "[2001:db8:2::1]:53",
    ]
    .map(|addr| addr.parse::<SocketAddr>().unwrap());
    let allowed = vec![
        "192.0.2.0/24".parse().unwrap(),
        "2001:db8:1::/48".parse().unwrap(),
    ];
    let answers = [denied, mapped, v6];
    assert!(permitted_addresses(answers, allowed).eq([v4, v6]));
    assert!(permitted_addresses(answers, vec![]).eq([denied, v4, v6]));
    assert!(
        permitted_addresses([mapped, v4], vec!["::/0".parse().unwrap()])
            .next()
            .is_none()
    );
}
