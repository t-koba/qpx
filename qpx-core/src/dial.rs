//! Staggered connection attempts over resolved addresses (RFC 8305).
//!
//! A name that resolves to several addresses must not let one broken address
//! family hide a working one. Attempts are ordered so the families alternate,
//! and each next attempt starts after a short delay while earlier attempts
//! keep running; the first success wins and drops the rest.

use anyhow::{Result, anyhow};
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::time::{Instant, sleep_until, timeout_at};

/// The dial deadline expired before any attempt connected. Callers
/// classify this by downcast instead of matching the message text.
#[derive(Debug)]
pub struct DialTimedOut(pub Option<SocketAddr>);

impl std::fmt::Display for DialTimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(address) => write!(f, "connect to {address} timed out"),
            None => write!(f, "connect timed out"),
        }
    }
}

impl std::error::Error for DialTimedOut {}

/// The recommended delay between starting attempts (RFC 8305 section 5).
pub const CONNECTION_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// Orders addresses so the families alternate, keeping the resolver's order
/// within each family.
///
/// RFC 8305 section 4 wants destination-address sorting first, but the
/// resolver's answer already arrives in its RFC 6724 order, so only the
/// family interleaving is added here.
pub fn interleave_addresses(addresses: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut first_is_v4 = None;
    for address in addresses {
        first_is_v4.get_or_insert(address.is_ipv4());
        if address.is_ipv4() {
            v4.push(address);
        } else {
            v6.push(address);
        }
    }
    let (first, second) = match first_is_v4 {
        Some(false) => (v6, v4),
        _ => (v4, v6),
    };
    let mut first = first.into_iter();
    let mut second = second.into_iter();
    let mut ordered = Vec::new();
    loop {
        let mut started = false;
        if let Some(address) = first.next() {
            ordered.push(address);
            started = true;
        }
        if let Some(address) = second.next() {
            ordered.push(address);
            started = true;
        }
        if !started {
            return ordered;
        }
    }
}

/// Starts one attempt per address, one every `attempt_delay`, and returns the
/// first success.
///
/// A started attempt keeps running while the next one starts, and a failed
/// attempt only removes itself. The delay shrinks so that an attempt starts
/// before an equal share of the remaining budget could be spent, and every
/// attempt is bounded by `deadline`. When none succeeds, the last error is
/// returned.
pub async fn connect_first_staggered<T, F, Fut>(
    addresses: impl IntoIterator<Item = SocketAddr>,
    attempt_delay: Duration,
    deadline: Instant,
    attempt: F,
) -> Result<T>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let mut addresses = interleave_addresses(addresses).into_iter();
    let mut left = addresses.len();
    let mut pending = FuturesUnordered::new();
    let mut last_error = None;
    let mut next_start = Instant::now();
    loop {
        while Instant::now() >= next_start {
            let Some(address) = addresses.next() else {
                break;
            };
            let share = deadline
                .saturating_duration_since(Instant::now())
                .checked_div(u32::try_from(left).unwrap_or(u32::MAX))
                .unwrap_or_default();
            next_start = Instant::now() + attempt_delay.min(share);
            left -= 1;
            let future = attempt(address);
            pending.push(async move {
                match timeout_at(deadline, future).await {
                    Ok(result) => result,
                    Err(_) => Err(anyhow::Error::new(DialTimedOut(Some(address)))),
                }
            });
        }
        if pending.is_empty() {
            if left == 0 || Instant::now() >= deadline {
                return Err(last_error.unwrap_or_else(|| anyhow!("no address to connect to")));
            }
            // Nothing is running, so a failed attempt must not delay the rest.
            next_start = Instant::now();
            continue;
        }
        let can_start_more = left > 0 && Instant::now() < deadline;
        tokio::select! {
            result = pending.next() => match result {
                Some(Ok(value)) => return Ok(value),
                Some(Err(err)) => last_error = Some(err),
                None => {}
            },
            _ = sleep_until(next_start), if can_start_more => {}
        }
    }
}

/// One TCP connect attempt to an already-resolved address. This is the
/// attempt passed to [`connect_first_staggered`]; callers needing a plain
/// connect to one address use [`connect_tcp_staggered`] with a one-element
/// list instead of dialing directly.
pub async fn connect_tcp_at(address: SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
    tokio::net::TcpStream::connect(address).await
}

/// Staggered connect over resolved addresses. With no finite budget the
/// deadline is a day out, so attempts are bounded only by the OS
/// per-address connect timeout, matching an unbounded sequential dial.
pub async fn connect_tcp_staggered(
    addresses: impl IntoIterator<Item = SocketAddr>,
    deadline: Option<Instant>,
) -> Result<tokio::net::TcpStream> {
    let deadline = deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(86_400));
    connect_first_staggered(
        addresses,
        CONNECTION_ATTEMPT_DELAY,
        deadline,
        |address| async move { Ok(tokio::net::TcpStream::connect(address).await?) },
    )
    .await
}

/// Resolves `authority` ("host:port") once and staggered-dials the answers,
/// sharing one deadline across lookup and dial when `timeout` is given.
pub async fn connect_authority_staggered(
    authority: &str,
    timeout: Option<Duration>,
) -> Result<tokio::net::TcpStream> {
    let deadline = timeout.map(|dur| Instant::now() + dur);
    let addresses: Result<Vec<SocketAddr>> = match deadline {
        Some(deadline) => timeout_at(deadline, tokio::net::lookup_host(authority))
            .await
            .map_err(|_| anyhow::Error::new(DialTimedOut(None)))?
            .map_err(anyhow::Error::from)
            .map(|addrs| addrs.collect()),
        None => tokio::net::lookup_host(authority)
            .await
            .map_err(anyhow::Error::from)
            .map(|addrs| addrs.collect()),
    };
    connect_tcp_staggered(addresses?, deadline).await
}

/// Resolves `(host, port)` once and staggered-dials the answers, sharing one
/// deadline across lookup and dial when `timeout` is given.
pub async fn connect_host_staggered(
    host: &str,
    port: u16,
    timeout: Option<Duration>,
) -> Result<tokio::net::TcpStream> {
    let deadline = timeout.map(|dur| Instant::now() + dur);
    let addresses: Result<Vec<SocketAddr>> = match deadline {
        Some(deadline) => timeout_at(deadline, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| anyhow::Error::new(DialTimedOut(None)))?
            .map_err(anyhow::Error::from)
            .map(|addrs| addrs.collect()),
        None => tokio::net::lookup_host((host, port))
            .await
            .map_err(anyhow::Error::from)
            .map(|addrs| addrs.collect()),
    };
    connect_tcp_staggered(addresses?, deadline).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(value: &str) -> SocketAddr {
        value.parse().unwrap()
    }

    #[test]
    fn families_alternate_starting_with_the_first_address() {
        let ordered = interleave_addresses(vec![
            addr("[2001:db8::1]:443"),
            addr("[2001:db8::2]:443"),
            addr("192.0.2.1:443"),
        ]);
        assert_eq!(
            ordered,
            vec![
                addr("[2001:db8::1]:443"),
                addr("192.0.2.1:443"),
                addr("[2001:db8::2]:443"),
            ]
        );
        let ordered = interleave_addresses(vec![addr("192.0.2.1:443"), addr("[2001:db8::1]:443")]);
        assert_eq!(
            ordered,
            vec![addr("192.0.2.1:443"), addr("[2001:db8::1]:443")]
        );
    }

    #[tokio::test]
    async fn a_stalled_address_does_not_hide_the_next_one() {
        let stalled = addr("192.0.2.1:443");
        let live = addr("192.0.2.2:443");
        let started = Instant::now();
        let connected = connect_first_staggered(
            vec![stalled, live],
            Duration::from_millis(10),
            started + Duration::from_millis(200),
            |address| async move {
                if address == stalled {
                    std::future::pending::<()>().await;
                }
                Ok(address)
            },
        )
        .await
        .unwrap();
        assert_eq!(connected, live);
        assert!(started.elapsed() < Duration::from_millis(150));
    }

    #[tokio::test]
    async fn authority_dial_connects_to_a_live_listener() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let stream = connect_authority_staggered(&authority, Some(Duration::from_secs(5)))
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap().to_string(), authority);
    }

    #[tokio::test]
    async fn every_attempt_is_bounded_by_the_deadline() {
        let started = Instant::now();
        let result = connect_first_staggered(
            vec![addr("192.0.2.1:443"), addr("[2001:db8::1]:443")],
            Duration::from_millis(10),
            started + Duration::from_millis(50),
            |_| async { std::future::pending::<Result<SocketAddr>>().await },
        )
        .await;
        let error = result.unwrap_err();
        assert!(error.downcast_ref::<DialTimedOut>().is_some());
        assert!(started.elapsed() >= Duration::from_millis(50));
    }

    #[tokio::test]
    async fn a_failing_attempt_returns_its_error_when_nothing_connects() {
        let result: Result<()> = connect_first_staggered(
            vec![addr("192.0.2.1:443")],
            Duration::from_millis(10),
            Instant::now() + Duration::from_millis(100),
            |address| async move { Err(anyhow!("refused by {address}")) },
        )
        .await;
        assert_eq!(result.unwrap_err().to_string(), "refused by 192.0.2.1:443");
    }
}
