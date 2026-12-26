use super::OriginEndpoint;
use anyhow::Result;
use qpx_core::http_message::{OrdinaryHeaderMut, OrdinaryHeaderName, Request as OwnerRequest};
use qpx_core::http_token::is_http_token;
use qpx_http::body::Body;
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::SystemTime;
use tokio::time::{Duration, Instant};

const H3_ALT_SVC_CACHE_SHARDS: usize = 64;
const MAX_H3_ALT_SVC_CACHE_KEYS: usize = 1024;
pub(super) const MAX_H3_ALT_SVC_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);

static H3_ALT_SVC_CACHE: LazyLock<ShardedAltSvcCache> = LazyLock::new(ShardedAltSvcCache::new);

struct ShardedAltSvcCache {
    shards: qpx_http::sharding::AsyncShardMap<String, AltSvcH3Endpoint>,
}

impl ShardedAltSvcCache {
    fn new() -> Self {
        Self {
            shards: qpx_http::sharding::AsyncShardMap::new(H3_ALT_SVC_CACHE_SHARDS),
        }
    }

    async fn get(&self, key: &str) -> Option<AltSvcH3Endpoint> {
        let mut cache = self.shards.lock(key).await;
        let entry = cache.get(key)?;
        if entry.expires_at <= Instant::now() {
            cache.remove(key);
            return None;
        }
        Some(entry.clone())
    }

    async fn insert(&self, key: String, endpoint: AltSvcH3Endpoint) {
        let mut cache = self.shards.lock(&key).await;
        prune_alt_svc_cache(&mut cache);
        evict_alt_svc_cache_if_full(&mut cache, key.as_str(), self.max_keys_per_shard());
        cache.insert(key, endpoint);
    }

    async fn remove(&self, key: &str) {
        self.shards.lock(key).await.remove(key);
    }

    fn max_keys_per_shard(&self) -> usize {
        MAX_H3_ALT_SVC_CACHE_KEYS
            .div_ceil(H3_ALT_SVC_CACHE_SHARDS)
            .max(1)
    }
}

#[derive(Debug, Clone)]
struct AltSvcH3Endpoint {
    connect_host: Option<String>,
    connect_port: u16,
    expires_at: Instant,
}

pub(in crate::upstream::origin::http_backend) async fn cached_alt_svc_h3_endpoint(
    origin: &OriginEndpoint,
) -> Result<Option<OriginEndpoint>> {
    let Some(key) = alt_svc_cache_key(origin)? else {
        return Ok(None);
    };
    let Some(entry) = H3_ALT_SVC_CACHE.get(&key).await else {
        return Ok(None);
    };
    let default_port = origin.default_port_hint();
    let (logical_host, logical_port) = origin.logical_parts(default_port)?;
    let tls_name = origin.tls_server_name()?;
    Ok(Some(OriginEndpoint::discovered(
        origin.upstream.as_str(),
        entry.connect_host.unwrap_or_else(|| logical_host.clone()),
        entry.connect_port,
        logical_host,
        logical_port,
        tls_name,
    )))
}

pub(in crate::upstream::origin::http_backend) async fn record_h3_alt_svc(
    origin: &OriginEndpoint,
    headers: &impl OrdinaryHeaderMut,
) {
    let Ok(alt_svc) = OrdinaryHeaderName::try_from("alt-svc") else {
        return;
    };
    let Ok(Some(key)) = alt_svc_cache_key(origin) else {
        return;
    };
    // ma counts from response generation (RFC7838 section 3.1), not receipt.
    // The Alt-Svc layer sees only the network response, so response delay and
    // resident time are treated as zero and current age is max(Age, apparent
    // age from Date), consistent with RFC9111 age semantics.
    let response_age = alt_svc_response_age(headers);
    let mut advertised = false;
    let mut selected = None;
    for value in headers
        .ordinary_values(&alt_svc)
        .filter_map(|v| v.to_str().ok())
    {
        for member in split_unquoted(value, ',') {
            // RFC 7838 §3: clear overrides alternatives even in other fields.
            if member == "clear" {
                H3_ALT_SVC_CACHE.remove(&key).await;
                return;
            }
            if selected.is_some() {
                continue;
            }
            let Some((protocol, host, port, age)) = parse_alternative(member) else {
                continue;
            };
            advertised = true;
            // The canonical protocol-id for our TLS ALPN is exactly h3.
            if protocol == "h3"
                && let Some(remaining) = alt_svc_effective_remaining(age, response_age)
            {
                selected = Some(AltSvcH3Endpoint {
                    connect_host: host,
                    connect_port: port,
                    expires_at: Instant::now() + remaining,
                });
            }
        }
    }
    if let Some(endpoint) = selected {
        H3_ALT_SVC_CACHE.insert(key, endpoint).await;
    } else if advertised {
        // Valid but expired or unsupported advertisements replace old routes.
        H3_ALT_SVC_CACHE.remove(&key).await;
    }
}

pub(in crate::upstream::origin::http_backend) async fn forget_alt_svc_h3_endpoint(
    selected: &OriginEndpoint,
) {
    let (Ok(Some(key)), Ok((host, port)), Ok((logical, _))) = (
        alt_svc_cache_key(selected),
        selected.connect_parts(443),
        selected.logical_parts(443),
    ) else {
        return;
    };
    // Another response may already have advertised a different alternative.
    let mut cache = H3_ALT_SVC_CACHE.shards.lock(&key).await;
    if cache.get(&key).is_some_and(|entry| {
        entry.connect_port == port
            && entry
                .connect_host
                .as_deref()
                .unwrap_or(&logical)
                .eq_ignore_ascii_case(&host)
    }) {
        cache.remove(&key);
    }
}

pub(in crate::upstream::origin::http_backend) fn request_can_use_alt_svc_h3(
    req: &OwnerRequest<Body>,
) -> bool {
    qpx_http::protocol::method::method_semantics(req.method()).safe
        && OrdinaryHeaderName::try_from(http::header::TRANSFER_ENCODING)
            .ok()
            .is_some_and(|te| req.headers().get(&te).is_none())
        && http_body::Body::is_end_stream(req.body())
        && { matches!(req.headers().declared_content_length(), Ok(None | Some(0))) }
}

fn alt_svc_cache_key(origin: &OriginEndpoint) -> Result<Option<String>> {
    // Even a hostless alternative would re-resolve the logical name instead
    // of dialing only the validated socket addresses. Keep pins out of the
    // shared discovery cache in both directions.
    if origin.connect_addrs().is_some() {
        return Ok(None);
    }
    let authority = origin.host_header_authority(origin.default_port_hint())?;
    Ok(Some(authority.to_ascii_lowercase()))
}

fn split_unquoted(value: &str, delimiter: char) -> impl Iterator<Item = &str> {
    let (mut quoted, mut escaped) = (false, false);
    value
        .split(move |c| {
            if escaped {
                escaped = false;
            } else if quoted && c == '\\' {
                escaped = true;
            } else if c == '"' {
                quoted = !quoted;
            } else if !quoted && c == delimiter {
                return true;
            }
            false
        })
        .map(str::trim)
}

fn unquote(value: &str) -> Option<Cow<'_, str>> {
    let inner = value.strip_prefix('"')?.strip_suffix('"')?;
    if !inner.contains(['\\', '"']) {
        return Some(Cow::Borrowed(inner));
    }
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return None,
            '\\' => out.push(chars.next()?),
            _ => out.push(c),
        }
    }
    Some(Cow::Owned(out))
}

fn delta_seconds(value: &str) -> Option<Duration> {
    // RFC 9111 §1.2.2: an overflowing delta-seconds saturates.
    (!value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
        .then(|| Duration::from_secs(value.parse().unwrap_or(u64::MAX)))
}

fn parse_alternative(member: &str) -> Option<(&str, Option<String>, u16, Duration)> {
    let mut parts = split_unquoted(member, ';');
    let (protocol, raw) = parts.next()?.split_once('=')?;
    if !is_http_token(protocol) {
        return None;
    }
    let authority = unquote(raw)?;
    let (host, port) = if let Some(port) = authority.strip_prefix(':') {
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        (None, port.parse().ok()?)
    } else {
        if authority.trim() != authority {
            return None;
        }
        let (host, port) =
            qpx_http::protocol::address::parse_authority_host_port_with_default(&authority, None)?;
        (Some(host), port)
    };
    if port == 0 {
        return None;
    }
    let mut age = MAX_H3_ALT_SVC_MAX_AGE;
    for param in parts {
        let (name, value) = param.split_once('=')?;
        if !is_http_token(name) {
            return None;
        }
        let value = if is_http_token(value) {
            Cow::Borrowed(value)
        } else {
            unquote(value)?
        };
        if name.eq_ignore_ascii_case("ma") {
            age = delta_seconds(&value)?.min(MAX_H3_ALT_SVC_MAX_AGE);
        }
    }
    Some((protocol, host, port, age))
}

pub(super) fn alt_svc_response_age(headers: &impl OrdinaryHeaderMut) -> Duration {
    let (Ok(age), Ok(date)) = (
        OrdinaryHeaderName::try_from(http::header::AGE),
        OrdinaryHeaderName::try_from(http::header::DATE),
    ) else {
        return Duration::ZERO;
    };
    let age_value = headers
        .ordinary_values(&age)
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| delta_seconds(value.trim()))
        .max()
        .unwrap_or(Duration::ZERO);
    let apparent_age = headers
        .ordinary_values(&date)
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| httpdate::parse_http_date(value).ok())
        .filter_map(|date| SystemTime::now().duration_since(date).ok())
        .max()
        .unwrap_or(Duration::ZERO);
    age_value.max(apparent_age)
}

pub(super) fn alt_svc_effective_remaining(
    advertised: Duration,
    response_age: Duration,
) -> Option<Duration> {
    let remaining = advertised.checked_sub(response_age)?;
    if remaining.is_zero() {
        None
    } else {
        Some(remaining)
    }
}

fn prune_alt_svc_cache(cache: &mut HashMap<String, AltSvcH3Endpoint>) {
    let now = Instant::now();
    cache.retain(|_, endpoint| endpoint.expires_at > now);
}

fn evict_alt_svc_cache_if_full(
    cache: &mut HashMap<String, AltSvcH3Endpoint>,
    inserting_key: &str,
    max_keys: usize,
) {
    if cache.contains_key(inserting_key) || cache.len() < max_keys {
        return;
    }
    let Some(oldest_key) = cache
        .iter()
        .min_by_key(|(_, endpoint)| endpoint.expires_at)
        .map(|(key, _)| key.clone())
    else {
        return;
    };
    cache.remove(&oldest_key);
}
