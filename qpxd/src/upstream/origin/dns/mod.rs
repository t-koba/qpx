use anyhow::{Result, anyhow};
use qpx_core::config::{UpstreamDiscoveryConfig, UpstreamDiscoveryKind};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::HashSet;
use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
#[cfg(feature = "http3")]
use tokio::net::lookup_host;
use tokio::sync::watch;
use tokio::time::{Duration, Instant, timeout};

use super::{OriginEndpoint, dispatch::default_port_for_scheme, parse_origin_target};

pub(super) const DNS_TYPE_A: u16 = 1;
pub(super) const DNS_TYPE_AAAA: u16 = 28;
pub(super) const DNS_TYPE_SRV: u16 = 33;
pub(super) const DNS_TYPE_HTTPS: u16 = 65;
const DNS_CLASS_IN: u16 = 1;
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(2);
const DNS_TTL_FALLBACK: Duration = Duration::from_secs(30);
const SYSTEM_NAMESERVER_CACHE_TTL: Duration = Duration::from_secs(60);

pub(crate) fn nameserver_cache_ttl(runtime: &qpx_core::config::RuntimeConfig) -> Duration {
    runtime
        .nameserver_cache_ttl_secs
        .map(Duration::from_secs)
        .unwrap_or(SYSTEM_NAMESERVER_CACHE_TTL)
}

pub(crate) fn dns_query_timeout(runtime: &qpx_core::config::RuntimeConfig) -> Duration {
    runtime
        .dns_query_timeout_ms
        .map(Duration::from_millis)
        .unwrap_or(DNS_QUERY_TIMEOUT)
}

pub(crate) fn dns_ttl_fallback(runtime: &qpx_core::config::RuntimeConfig) -> Duration {
    runtime
        .dns_ttl_fallback_secs
        .map(Duration::from_secs)
        .unwrap_or(DNS_TTL_FALLBACK)
}

#[derive(Clone)]
struct CachedSystemNameservers {
    loaded_at: Instant,
    nameservers: Vec<SocketAddr>,
}

/// Loader-owned state for the shared system-nameserver cache.
///
/// The in-flight slot lets concurrent callers join a single blocking load
/// instead of queueing one load each. The load itself is owned by a detached
/// publisher task (see [`publish_system_nameservers`]), so dropping or timing
/// out a waiting caller neither cancels the load nor loses its result.
struct SystemNameserverState {
    cache: Option<CachedSystemNameservers>,
    in_flight: Option<(u64, watch::Receiver<Option<SystemNameserverOutcome>>)>,
    next_load_id: u64,
}

/// Shared outcome of one system-nameserver load generation. Failures cross the
/// single-flight boundary as strings because [`anyhow::Error`] is not `Clone`;
/// they are never cached, so the next caller retries with a fresh load.
type SystemNameserverOutcome = Result<Vec<SocketAddr>, String>;

static SYSTEM_NAMESERVER_STATE: OnceLock<Mutex<SystemNameserverState>> = OnceLock::new();

fn system_nameserver_state() -> &'static Mutex<SystemNameserverState> {
    SYSTEM_NAMESERVER_STATE.get_or_init(|| {
        Mutex::new(SystemNameserverState {
            cache: None,
            in_flight: None,
            next_load_id: 0,
        })
    })
}

pub(crate) async fn discover_origin_endpoints(
    base_upstream: &str,
    config: &UpstreamDiscoveryConfig,
    nameserver_ttl: Duration,
    query_timeout: Duration,
    ttl_fallback: Duration,
    include_h3_alternatives: bool,
) -> Result<(Vec<OriginEndpoint>, Duration)> {
    let nameservers = system_nameservers(nameserver_ttl).await?;
    discover_origin_endpoints_with_nameservers(
        base_upstream,
        config,
        nameservers.as_slice(),
        query_timeout,
        ttl_fallback,
        include_h3_alternatives,
    )
    .await
}

pub(super) async fn discover_origin_endpoints_with_nameservers(
    base_upstream: &str,
    config: &UpstreamDiscoveryConfig,
    nameservers: &[SocketAddr],
    query_timeout: Duration,
    ttl_fallback: Duration,
    include_h3_alternatives: bool,
) -> Result<(Vec<OriginEndpoint>, Duration)> {
    let base = parse_origin_target(base_upstream)?;
    let logical_host = base.host.clone();
    let logical_port = base.port.unwrap_or_else(|| {
        base.scheme
            .as_deref()
            .map(default_port_for_scheme)
            .unwrap_or(443)
    });
    let connect_port = config.port.unwrap_or(logical_port);

    match config.kind {
        UpstreamDiscoveryKind::Dns => {
            let (records, delay) = resolve_host_records(
                logical_host.as_str(),
                nameservers,
                query_timeout,
                ttl_fallback,
            )
            .await?;
            let mut endpoints = records
                .into_iter()
                .map(|record| {
                    OriginEndpoint::discovered(
                        base_upstream,
                        record.addr.to_string(),
                        connect_port,
                        logical_host.clone(),
                        logical_port,
                        logical_host.clone(),
                    )
                })
                .collect::<Vec<_>>();
            let mut next_delay = delay;
            if include_h3_alternatives
                && matches!(base.scheme.as_deref(), Some("https" | "h3"))
                && let Ok((mut h3_endpoints, h3_delay)) = resolve_https_h3_endpoints(
                    logical_host.as_str(),
                    logical_port,
                    config.port,
                    nameservers,
                    query_timeout,
                    ttl_fallback,
                )
                .await
            {
                endpoints.append(&mut h3_endpoints);
                if let Some(h3_delay) = h3_delay {
                    next_delay = next_delay.min(h3_delay);
                }
            }
            Ok((endpoints, clamp_refresh_delay(next_delay, config)))
        }
        UpstreamDiscoveryKind::Srv => {
            let name = config
                .name
                .as_deref()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or(logical_host.as_str());
            let (srv_records, srv_delay) =
                query_srv_records(name, nameservers, query_timeout, ttl_fallback).await?;
            let mut endpoints = Vec::new();
            let mut ttl = Some(srv_delay);
            let mut first_error = None;
            for record in order_srv_records(srv_records) {
                let port = config.port.unwrap_or(record.port);
                let (records, delay) = match resolve_host_records(
                    record.target.as_str(),
                    nameservers,
                    query_timeout,
                    ttl_fallback,
                )
                .await
                {
                    Ok(resolved) => resolved,
                    Err(err) => {
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                        continue;
                    }
                };
                ttl = Some(match ttl {
                    Some(current) => current.min(delay),
                    None => delay,
                });
                for address in records {
                    endpoints.push(OriginEndpoint::discovered(
                        base_upstream,
                        address.addr.to_string(),
                        port,
                        logical_host.clone(),
                        logical_port,
                        logical_host.clone(),
                    ));
                }
            }
            if endpoints.is_empty()
                && let Some(err) = first_error
            {
                return Err(err);
            }
            Ok((
                endpoints,
                clamp_refresh_delay(ttl.unwrap_or(ttl_fallback), config),
            ))
        }
    }
}

#[cfg(feature = "http3")]
pub(crate) async fn resolve_upstream_socket_addrs(
    upstream: &str,
    default_port: u16,
    resolve_timeout: Duration,
) -> Result<Vec<SocketAddr>> {
    let parsed = parse_origin_target(upstream)?;
    let port = parsed
        .port
        .or_else(|| parsed.scheme.as_deref().map(default_port_for_scheme))
        .unwrap_or(default_port);
    let addrs: Vec<SocketAddr> =
        timeout(resolve_timeout, lookup_host((parsed.host.as_str(), port)))
            .await??
            .collect();
    if addrs.is_empty() {
        return Err(anyhow!("failed to resolve upstream address: {}", upstream));
    }
    Ok(addrs)
}

fn clamp_refresh_delay(delay: Duration, config: &UpstreamDiscoveryConfig) -> Duration {
    delay.clamp(
        Duration::from_millis(config.min_ttl_ms.max(1)),
        Duration::from_millis(config.max_ttl_ms.max(config.min_ttl_ms.max(1))),
    )
}

fn order_srv_records(mut records: Vec<DnsSrvRecord>) -> Vec<DnsSrvRecord> {
    records.sort_by_key(|record| record.priority);
    let mut ordered = Vec::with_capacity(records.len());
    let mut offset = 0usize;
    while offset < records.len() {
        let priority = records[offset].priority;
        let mut end = offset + 1;
        while end < records.len() && records[end].priority == priority {
            end += 1;
        }
        ordered.extend(weighted_srv_priority_group(records[offset..end].to_vec()));
        offset = end;
    }
    ordered
}

fn weighted_srv_priority_group(mut group: Vec<DnsSrvRecord>) -> Vec<DnsSrvRecord> {
    let mut ordered = Vec::with_capacity(group.len());
    while !group.is_empty() {
        let total = group.iter().map(|record| record.weight as u32).sum::<u32>();
        let index = if total == 0 {
            0
        } else {
            let mut cursor = random_mod(total);
            group
                .iter()
                .position(|record| {
                    let weight = record.weight as u32;
                    if cursor < weight {
                        true
                    } else {
                        cursor = cursor.saturating_sub(weight);
                        false
                    }
                })
                .unwrap_or(0)
        };
        ordered.push(group.remove(index));
    }
    ordered
}

fn random_mod(upper_exclusive: u32) -> u32 {
    let mut bytes = [0u8; 4];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        return 0;
    }
    u32::from_be_bytes(bytes) % upper_exclusive.max(1)
}

async fn resolve_host_records(
    host: &str,
    nameservers: &[SocketAddr],
    query_timeout: Duration,
    ttl_fallback: Duration,
) -> Result<(Vec<DnsARecord>, Duration)> {
    let mut records = Vec::new();
    let mut ttl = None::<Duration>;
    // RFC 8305 section 3: a failed family must not discard a usable answer
    // from the other family, so retain a nonempty successful family.
    let (a_result, aaaa_result) = tokio::join!(
        query_dns_records(host, DNS_TYPE_A, nameservers, query_timeout),
        query_dns_records(host, DNS_TYPE_AAAA, nameservers, query_timeout)
    );
    let (a_records, aaaa_records): (Vec<DnsARecord>, Vec<DnsARecord>) =
        match (a_result, aaaa_result) {
            (Ok(a), Ok(aaaa)) => (a, aaaa),
            (Ok(a), Err(_)) if !a.is_empty() => (a, Vec::new()),
            (Err(_), Ok(aaaa)) if !aaaa.is_empty() => (Vec::new(), aaaa),
            (Ok(_), Err(err)) => return Err(err),
            (Err(err), Ok(_)) => return Err(err),
            (Err(a_err), Err(_)) => return Err(a_err),
        };
    for resolved in [a_records, aaaa_records] {
        for record in resolved {
            ttl = Some(match ttl {
                Some(current) => current.min(Duration::from_secs(record.ttl_secs as u64)),
                None => Duration::from_secs(record.ttl_secs as u64),
            });
            records.push(record);
        }
    }
    Ok((records, ttl.unwrap_or(ttl_fallback)))
}

async fn query_srv_records(
    name: &str,
    nameservers: &[SocketAddr],
    query_timeout: Duration,
    ttl_fallback: Duration,
) -> Result<(Vec<DnsSrvRecord>, Duration)> {
    let mut ttl = None::<Duration>;
    let mut records = Vec::new();
    for record in query_dns_srv_records(name, nameservers, query_timeout).await? {
        ttl = Some(match ttl {
            Some(current) => current.min(Duration::from_secs(record.ttl_secs as u64)),
            None => Duration::from_secs(record.ttl_secs as u64),
        });
        records.push(record);
    }
    Ok((records, ttl.unwrap_or(ttl_fallback)))
}

async fn query_dns_records(
    name: &str,
    qtype: u16,
    nameservers: &[SocketAddr],
    query_timeout: Duration,
) -> Result<Vec<DnsARecord>> {
    let response = query_raw_dns(name, qtype, nameservers, query_timeout).await?;
    parse_address_records(response.as_slice(), qtype)
}

async fn query_dns_srv_records(
    name: &str,
    nameservers: &[SocketAddr],
    query_timeout: Duration,
) -> Result<Vec<DnsSrvRecord>> {
    let response = query_raw_dns(name, DNS_TYPE_SRV, nameservers, query_timeout).await?;
    parse_srv_records(response.as_slice())
}

async fn resolve_https_h3_endpoints(
    logical_host: &str,
    logical_port: u16,
    configured_port: Option<u16>,
    nameservers: &[SocketAddr],
    query_timeout: Duration,
    ttl_fallback: Duration,
) -> Result<(Vec<OriginEndpoint>, Option<Duration>)> {
    let mut records = query_dns_https_records(logical_host, nameservers, query_timeout).await?;
    let mut alias_ttl = records
        .iter()
        .filter(|record| record.priority == 0)
        .map(|record| Duration::from_secs(record.ttl_secs as u64))
        .min();
    let mut followed_aliases = HashSet::new();
    for _ in 0..4 {
        let aliases = records
            .iter()
            .filter(|record| record.priority == 0)
            .filter_map(|record| record.target.as_deref())
            .filter(|target| followed_aliases.insert(normalize_dns_name(target)))
            .map(str::to_string)
            .collect::<Vec<_>>();
        if aliases.is_empty() {
            break;
        }
        for alias in aliases {
            let alias_records =
                query_dns_https_records(alias.as_str(), nameservers, query_timeout).await?;
            for record in &alias_records {
                if record.priority == 0 {
                    alias_ttl = Some(match alias_ttl {
                        Some(current) => current.min(Duration::from_secs(record.ttl_secs as u64)),
                        None => Duration::from_secs(record.ttl_secs as u64),
                    });
                }
            }
            records.extend(alias_records);
        }
    }
    let mut endpoints = Vec::new();
    let mut saw_h3 = false;
    let mut ttl = alias_ttl;
    let mut service_records = records
        .into_iter()
        .filter(|record| record.priority != 0)
        .collect::<Vec<_>>();
    service_records.sort_by_key(|record| record.priority);
    for record in service_records {
        if !record
            .alpn
            .iter()
            .any(|alpn| alpn.eq_ignore_ascii_case(b"h3") || alpn.starts_with(b"h3-"))
        {
            continue;
        }
        saw_h3 = true;
        let connect_port = configured_port.or(record.port).unwrap_or(logical_port);
        let target = record
            .target
            .as_deref()
            .unwrap_or(record.owner_name.as_str());
        let h3_upstream = format!(
            "h3://{}",
            qpx_http::protocol::address::format_authority_host_port(logical_host, logical_port)
        );
        ttl = Some(match ttl {
            Some(current) => current.min(Duration::from_secs(record.ttl_secs as u64)),
            None => Duration::from_secs(record.ttl_secs as u64),
        });
        if record.ipv4_hints.is_empty() && record.ipv6_hints.is_empty() {
            let (addresses, address_delay) =
                resolve_host_records(target, nameservers, query_timeout, ttl_fallback).await?;
            ttl = Some(ttl.unwrap_or(address_delay).min(address_delay));
            endpoints.extend(addresses.into_iter().map(|address| {
                OriginEndpoint::discovered(
                    h3_upstream.as_str(),
                    address.addr.to_string(),
                    connect_port,
                    logical_host.to_string(),
                    logical_port,
                    logical_host.to_string(),
                )
            }));
        } else {
            endpoints.extend(record.ipv4_hints.iter().map(|addr| {
                OriginEndpoint::discovered(
                    h3_upstream.as_str(),
                    addr.to_string(),
                    connect_port,
                    logical_host.to_string(),
                    logical_port,
                    logical_host.to_string(),
                )
            }));
            endpoints.extend(record.ipv6_hints.iter().map(|addr| {
                OriginEndpoint::discovered(
                    h3_upstream.as_str(),
                    addr.to_string(),
                    connect_port,
                    logical_host.to_string(),
                    logical_port,
                    logical_host.to_string(),
                )
            }));
        }
    }
    Ok((endpoints, ttl.filter(|_| saw_h3)))
}

async fn query_dns_https_records(
    name: &str,
    nameservers: &[SocketAddr],
    query_timeout: Duration,
) -> Result<Vec<DnsHttpsRecord>> {
    let response = query_raw_dns(name, DNS_TYPE_HTTPS, nameservers, query_timeout).await?;
    parse_https_records(response.as_slice())
}

mod parser;
mod query;
use self::parser::{
    DnsARecord, DnsHttpsRecord, DnsResponseStatus, DnsSrvRecord, dns_response_is_truncated_match,
    dns_response_query_status, encode_dns_name as encode_dns_name_inner, normalize_dns_name,
    parse_address_records, parse_https_records, parse_srv_records,
};
#[cfg(test)]
pub(super) use self::parser::{dns_response_matches_query, encode_dns_name, parse_dns_name};
pub(crate) use query::*;

async fn system_nameservers(ttl: Duration) -> Result<Vec<SocketAddr>> {
    let state = system_nameserver_state();
    let (load_id, receiver) = {
        let mut guard = state
            .lock()
            .map_err(|_| anyhow!("system nameserver cache lock poisoned"))?;
        let now = Instant::now();
        if let Some(cached) = guard
            .cache
            .as_ref()
            .filter(|cached| now.duration_since(cached.loaded_at) < ttl)
            .cloned()
        {
            return Ok(cached.nameservers);
        }
        if let Some((load_id, receiver)) = guard.in_flight.as_ref() {
            (*load_id, receiver.clone())
        } else {
            let (sender, receiver) = watch::channel(None);
            let load_id = guard.next_load_id;
            guard.next_load_id = guard.next_load_id.wrapping_add(1);
            guard.in_flight = Some((load_id, receiver.clone()));
            tokio::spawn(publish_system_nameservers(load_id, sender));
            (load_id, receiver)
        }
    };
    await_system_nameserver_load(state, load_id, receiver).await
}

async fn await_system_nameserver_load(
    state: &'static Mutex<SystemNameserverState>,
    load_id: u64,
    mut receiver: watch::Receiver<Option<SystemNameserverOutcome>>,
) -> Result<Vec<SocketAddr>> {
    if receiver.wait_for(|slot| slot.is_some()).await.is_err() {
        // The publisher went away without publishing (it must send on every
        // path below, so this is a last-resort guard). Drop our generation so
        // a later caller retries instead of observing the dead channel.
        clear_system_nameserver_load(state, load_id);
        return Err(anyhow!("system nameserver loader went away"));
    }
    match receiver.borrow().clone() {
        Some(Ok(nameservers)) => Ok(nameservers),
        Some(Err(err)) => Err(anyhow!("{err}")),
        None => Err(anyhow!("system nameserver loader went away")),
    }
}

fn clear_system_nameserver_load(state: &'static Mutex<SystemNameserverState>, load_id: u64) {
    if let Ok(mut guard) = state.lock()
        && guard
            .in_flight
            .as_ref()
            .is_some_and(|(id, _)| *id == load_id)
    {
        guard.in_flight = None;
    }
}

/// Owns one system-nameserver load generation: runs the blocking file read to
/// completion even if every waiting caller has timed out, publishes a success
/// to the cache, wakes the joiners, and only then releases the in-flight slot
/// so a later caller either observes this result or starts a fresh load.
/// Failures are published to the joiners but never cached.
async fn publish_system_nameservers(
    load_id: u64,
    sender: watch::Sender<Option<SystemNameserverOutcome>>,
) {
    let outcome: SystemNameserverOutcome =
        match tokio::task::spawn_blocking(load_system_nameservers_blocking).await {
            Ok(Ok(nameservers)) => Ok(nameservers),
            Ok(Err(err)) => Err(format!("{err:#}")),
            Err(err) => Err(format!("system nameserver loader task failed: {err}")),
        };
    if let Ok(mut guard) = system_nameserver_state().lock() {
        if let Ok(nameservers) = outcome.as_ref() {
            guard.cache = Some(CachedSystemNameservers {
                loaded_at: Instant::now(),
                nameservers: nameservers.clone(),
            });
        }
        // Wake the joiners before releasing the slot: a caller arriving in
        // between still observes the published value instead of starting a
        // duplicate load.
        let _ = sender.send(Some(outcome));
        if guard
            .in_flight
            .as_ref()
            .is_some_and(|(id, _)| *id == load_id)
        {
            guard.in_flight = None;
        }
        return;
    }
    let _ = sender.send(Some(outcome));
}

fn load_system_nameservers_blocking() -> Result<Vec<SocketAddr>> {
    #[cfg(test)]
    if let Some(loader) = test_system_nameserver_loader() {
        return loader();
    }
    parse_system_nameservers()
}

#[cfg(test)]
use std::sync::Arc;

#[cfg(test)]
type TestSystemNameserverLoader = Arc<dyn Fn() -> Result<Vec<SocketAddr>> + Send + Sync + 'static>;

#[cfg(test)]
static TEST_SYSTEM_NAMESERVER_LOADER: OnceLock<Mutex<Option<TestSystemNameserverLoader>>> =
    OnceLock::new();

#[cfg(test)]
fn test_system_nameserver_loader() -> Option<TestSystemNameserverLoader> {
    TEST_SYSTEM_NAMESERVER_LOADER
        .get_or_init(|| Mutex::new(None))
        .lock()
        .ok()?
        .clone()
}

fn parse_system_nameservers() -> Result<Vec<SocketAddr>> {
    let mut out = Vec::new();
    let resolv = std::fs::read_to_string("/etc/resolv.conf")?;
    for line in resolv.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("nameserver") {
            let host = rest.trim();
            let addr = if host.contains(':') {
                format!("[{}]:53", host)
            } else {
                format!("{}:53", host)
            };
            if let Ok(addr) = addr.parse() {
                out.push(addr);
            }
        }
    }
    if out.is_empty() {
        return Err(anyhow!("no DNS nameservers found in /etc/resolv.conf"));
    }
    Ok(out)
}

#[cfg(test)]
mod dns_tuning_tests;

#[cfg(test)]
mod https_resolution_tests;

#[cfg(test)]
mod system_nameserver_tests;
