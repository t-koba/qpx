//! Hop-by-hop header handling, `Via` and `Connection` semantics.

use super::*;

/// Iterate valid header names nominated by all parseable `Connection` field values.
pub fn connection_nominated_header_names(
    headers: &impl OrdinaryHeaderMut,
) -> impl Iterator<Item = HeaderName> + '_ {
    static NAME: std::sync::LazyLock<OrdinaryHeaderName> =
        std::sync::LazyLock::new(|| OrdinaryHeaderName::try_from(CONNECTION).expect("ordinary"));
    qpx_core::http_token::value_members(headers.ordinary_values(&NAME))
        .filter(|token| !token.is_empty())
        .filter_map(|token| HeaderName::from_bytes(token.as_bytes()).ok())
}

/// Removes hop-by-hop fields and fields nominated by `Connection` from `headers`.
///
/// When `preserve_upgrade` is true and `Connection` nominates `upgrade`, the
/// `Upgrade` field is retained alongside `Connection: upgrade`; otherwise both
/// are removed. A `Content-Length` nominated by `Connection` is removed through
/// `FinalizationHeaders::remove_content_length`.
pub fn sanitize_hop_by_hop_headers(headers: &mut impl FinalizationHeaders, preserve_upgrade: bool) {
    let connection = OrdinaryHeaderName::try_from(CONNECTION).expect("ordinary");
    let upgrade = OrdinaryHeaderName::try_from("upgrade").expect("ordinary");
    let connection_present = headers.ordinary_values(&connection).next().is_some();
    let upgrade_present = headers.ordinary_values(&upgrade).next().is_some();
    let mut well_known_present = 0_u8;
    for (index, name) in WELL_KNOWN_HOP_HEADERS.iter().enumerate() {
        let name = OrdinaryHeaderName::try_from(name.clone()).expect("ordinary");
        if headers.ordinary_values(&name).next().is_some() {
            well_known_present |= 1 << index;
        }
    }
    if !connection_present && !upgrade_present && well_known_present == 0 {
        return;
    }
    let mut keep_upgrade = false;
    let mut extension_headers = Vec::new();

    if connection_present {
        for name in connection_nominated_header_names(headers) {
            let token = name.as_str();
            if token.eq_ignore_ascii_case("upgrade") {
                keep_upgrade |= preserve_upgrade;
            } else if !is_well_known_hop_token(token) {
                extension_headers.push(name);
            }
        }
    }

    for name in extension_headers {
        if name == CONTENT_LENGTH {
            headers.remove_content_length();
        } else {
            headers.ordinary_remove(&OrdinaryHeaderName::try_from(name).expect("ordinary"));
        }
    }

    for (index, header) in WELL_KNOWN_HOP_HEADERS.iter().enumerate() {
        if well_known_present & (1 << index) != 0 {
            headers
                .ordinary_remove(&OrdinaryHeaderName::try_from(header.clone()).expect("ordinary"));
        }
    }

    if preserve_upgrade && keep_upgrade {
        headers.ordinary_insert(connection.clone(), HeaderValue::from_static("upgrade"));
    } else {
        if connection_present {
            headers.ordinary_remove(&connection);
        }
        if upgrade_present {
            headers.ordinary_remove(&upgrade);
        }
    }
}

/// Consume request hop fields without projecting its encapsulated map.
pub fn sanitize_request_hop_by_hop_headers(headers: &mut Headers, preserve_upgrade: bool) {
    let connection = OrdinaryHeaderName::try_from(CONNECTION).expect("ordinary field");
    let mut keep_upgrade = false;
    let names: Vec<_> = headers
        .get_all(&connection)
        .filter_map(|value| value.to_str().ok())
        .flat_map(|raw| raw.split(','))
        .map(str::trim)
        .filter_map(|token| HeaderName::from_bytes(token.as_bytes()).ok())
        .filter(|name| {
            if name == "upgrade" {
                keep_upgrade |= preserve_upgrade;
                false
            } else {
                !is_well_known_hop_token(name.as_str())
            }
        })
        .collect();
    for name in names {
        if name == CONTENT_LENGTH {
            headers.remove_content_length();
        } else if let Ok(name) = OrdinaryHeaderName::try_from(name) {
            headers.remove(&name);
        }
    }
    for name in &WELL_KNOWN_HOP_HEADERS {
        headers.remove(&OrdinaryHeaderName::try_from(name.clone()).expect("ordinary field"));
    }
    if preserve_upgrade && keep_upgrade {
        headers.insert(connection, HeaderValue::from_static("upgrade"));
    } else {
        headers.remove(&connection);
        headers.remove(&OrdinaryHeaderName::try_from("upgrade").expect("ordinary field"));
    }
}

fn is_well_known_hop_token(token: &str) -> bool {
    token.eq_ignore_ascii_case("connection")
        || token.eq_ignore_ascii_case("keep-alive")
        || token.eq_ignore_ascii_case("proxy-authenticate")
        || token.eq_ignore_ascii_case("proxy-authentication-info")
        || token.eq_ignore_ascii_case("proxy-authorization")
        || token.eq_ignore_ascii_case("proxy-connection")
        || token.eq_ignore_ascii_case("te")
        || token.eq_ignore_ascii_case("trailer")
        || token.eq_ignore_ascii_case("transfer-encoding")
}

/// Appends a `Via` field entry (`<version> <proxy_name>`) for `version` when the
/// value can be represented as an HTTP field value.
pub fn append_via_for_version(
    headers: &mut impl OrdinaryHeaderMut,
    version: Version,
    proxy_name: &str,
) {
    if let Some(value) = via_header_value(version, proxy_name) {
        headers.ordinary_append(OrdinaryHeaderName::try_from(VIA).expect("ordinary"), value);
    }
}

/// Returns the cached `Via` field value for `version` and `proxy_name`, or
/// `None` when it is not a valid field value.
pub fn via_header_value(version: Version, proxy_name: &str) -> Option<HeaderValue> {
    CACHED_VIA_VALUES.with_borrow_mut(|cached| {
        if let Some(index) = cached
            .iter()
            .position(|entry| entry.version == version && entry.proxy_name == proxy_name)
        {
            let value = cached[index].value.clone();
            let last = cached.len() - 1;
            if index != last {
                cached.swap(index, last);
            }
            return Some(value);
        }
        let value =
            HeaderValue::from_str(&format!("{} {}", via_version_token(version), proxy_name))
                .ok()?;
        if cached.len() == MAX_CACHED_VIA_VALUES {
            cached.remove(0);
        }
        cached.push(CachedViaValue {
            version,
            proxy_name: proxy_name.to_string(),
            value: value.clone(),
        });
        Some(value)
    })
}

const MAX_CACHED_VIA_VALUES: usize = 16;

struct CachedViaValue {
    version: Version,
    proxy_name: String,
    value: HeaderValue,
}

thread_local! {
    static CACHED_VIA_VALUES: RefCell<Vec<CachedViaValue>> = const {
        RefCell::new(Vec::new())
    };
}
