use anyhow::{Result, anyhow};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use qpx_core::uri_template::UriTemplate;
use url::Url;

const TARGET_HOST_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b':')
    .add(b'%')
    .add(b'/')
    .add(b'?')
    .add(b'#')
    .add(b'[')
    .add(b']');

pub(in crate::forward) fn build_upstream_connect_udp_uri(
    upstream: &str,
    target_host: &str,
    target_port: u16,
) -> Result<(String, u16, http::Uri)> {
    if upstream.contains('{') || upstream.contains('}') {
        let (scheme, authority, path_query_tmpl) = split_uri_template(upstream)?;
        match scheme {
            "https" | "h3" => {}
            _ => {
                return Err(anyhow!(
                    "CONNECT-UDP upstream URI template requires https/h3 scheme"
                ));
            }
        }
        let (connect_host, connect_port) =
            qpx_http::protocol::address::parse_authority_host_port(authority, 443)
                .ok_or_else(|| anyhow!("invalid CONNECT-UDP upstream authority"))?;
        let request_scheme = if scheme == "h3" { "https" } else { scheme };
        let path_and_query = UriTemplate::parse(path_query_tmpl)?.expand(|name| match name {
            "target_host" => Some(target_host.to_string()),
            "target_port" => Some(target_port.to_string()),
            _ => None,
        })?;
        let uri = http::Uri::builder()
            .scheme(request_scheme)
            .authority(authority)
            .path_and_query(path_and_query.as_str())
            .build()?;
        return Ok((connect_host, connect_port, uri));
    }

    let (host, port) = if upstream.contains("://") {
        let parsed = Url::parse(upstream)?;
        if !matches!(parsed.scheme(), "https" | "h3") {
            return Err(anyhow!(
                "CONNECT-UDP upstream chain requires https/h3 proxy URL"
            ));
        }
        if !matches!(parsed.path(), "" | "/") || parsed.query().is_some() {
            return Err(anyhow!(
                "CONNECT-UDP upstream URL must be a URI template when it includes path/query"
            ));
        }
        (
            crate::upstream::url_peer_host(&parsed)?,
            parsed.port().unwrap_or(443),
        )
    } else {
        qpx_http::protocol::address::parse_authority_host_port(upstream, 443)
            .ok_or_else(|| anyhow!("invalid CONNECT-UDP upstream authority"))?
    };
    let authority = if port == 443 && !host.contains(':') {
        host.clone()
    } else {
        qpx_http::protocol::address::format_authority_host_port(&host, port)
    };
    let encoded_host = utf8_percent_encode(target_host, TARGET_HOST_ENCODE_SET);
    let uri = http::Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(format!(
            "/.well-known/masque/udp/{encoded_host}/{target_port}/"
        ))
        .build()?;
    Ok((host, port, uri))
}

fn split_uri_template(template: &str) -> Result<(&str, &str, &str)> {
    let scheme_end = template
        .find("://")
        .ok_or_else(|| anyhow!("CONNECT-UDP upstream URI template must be absolute"))?;
    let scheme = &template[..scheme_end];
    let rest = &template[scheme_end + 3..];
    let slash = rest
        .find('/')
        .ok_or_else(|| anyhow!("CONNECT-UDP upstream URI template must include a path"))?;
    let authority = &rest[..slash];
    if authority.is_empty() {
        return Err(anyhow!(
            "CONNECT-UDP upstream URI template authority is empty"
        ));
    }
    if authority.contains('{') || authority.contains('}') {
        return Err(anyhow!(
            "CONNECT-UDP upstream URI template must not contain variables in authority"
        ));
    }
    Ok((scheme, authority, &rest[slash..]))
}

#[cfg(test)]
mod tests {
    use crate::forward::connect::udp_upstream::*;

    #[test]
    fn connect_udp_proxy_dial_host_and_request_authority() {
        for (proxy, host, port, authority) in [
            (
                "https://[2001:db8::1]:7443",
                "2001:db8::1",
                7443,
                "[2001:db8::1]:7443",
            ),
            ("h3://proxy.example", "proxy.example", 443, "proxy.example"),
            (
                "proxy.example:9443",
                "proxy.example",
                9443,
                "proxy.example:9443",
            ),
        ] {
            let (peer, peer_port, uri) = build_upstream_connect_udp_uri(proxy, "::1", 53).unwrap();
            assert_eq!((peer.as_str(), peer_port), (host, port));
            assert_eq!(
                uri.to_string(),
                format!("https://{authority}/.well-known/masque/udp/%3A%3A1/53/")
            );
        }
        assert!(
            build_upstream_connect_udp_uri("http://proxy.example:8080", "example.com", 53).is_err()
        );
    }

    #[test]
    fn build_upstream_connect_udp_uri_supports_rfc6570_operators() {
        let (host, port, uri) = build_upstream_connect_udp_uri(
            "https://proxy.example/masque{/target_host}{;target_port}{?target_host,target_port}",
            "2001:db8::42",
            8443,
        )
        .expect("uri");
        assert_eq!(host, "proxy.example");
        assert_eq!(port, 443);
        assert_eq!(
            uri.to_string(),
            "https://proxy.example/masque/2001%3Adb8%3A%3A42;target_port=8443?target_host=2001%3Adb8%3A%3A42&target_port=8443"
        );
    }
}
