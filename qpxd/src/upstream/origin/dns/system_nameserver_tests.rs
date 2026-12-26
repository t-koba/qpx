use super::*;
use std::sync::{
    Condvar,
    atomic::{AtomicUsize, Ordering},
};
use tokio::time::timeout;

/// A controllable stand-in for the blocking `/etc/resolv.conf` read: it
/// blocks until the test releases it and counts how often it was entered.
struct HeldSystemNameserverLoader {
    entries: AtomicUsize,
    gate: Mutex<bool>,
    release: Condvar,
    nameservers: Vec<SocketAddr>,
}

impl HeldSystemNameserverLoader {
    fn load(&self) -> Result<Vec<SocketAddr>> {
        self.entries.fetch_add(1, Ordering::SeqCst);
        let mut released = self.gate.lock().expect("test gate lock");
        while !*released {
            released = self.release.wait(released).expect("test gate wait");
        }
        Ok(self.nameservers.clone())
    }

    fn release(&self) {
        *self.gate.lock().expect("test gate lock") = true;
        self.release.notify_all();
    }

    fn entries(&self) -> usize {
        self.entries.load(Ordering::SeqCst)
    }
}

fn reset_system_nameserver_state_for_tests() {
    if let Ok(mut guard) = system_nameserver_state().lock() {
        guard.cache = None;
        guard.in_flight = None;
    }
    if let Ok(mut hook) = TEST_SYSTEM_NAMESERVER_LOADER
        .get_or_init(|| Mutex::new(None))
        .lock()
    {
        hook.take();
    }
}

async fn join_system_nameservers(
    handle: tokio::task::JoinHandle<Result<Vec<SocketAddr>>>,
) -> Result<Vec<SocketAddr>> {
    timeout(Duration::from_secs(5), handle)
        .await
        .map_err(|_| anyhow!("timed out waiting for joined load"))?
        .map_err(|err| anyhow!("joined load task failed: {err}"))?
}

#[tokio::test]
async fn system_nameserver_load_survives_caller_timeout_and_expires_at_configured_ttl() -> Result<()>
{
    reset_system_nameserver_state_for_tests();
    let expected: Vec<SocketAddr> = vec!["127.0.0.1:53".parse()?];
    let held = Arc::new(HeldSystemNameserverLoader {
        entries: AtomicUsize::new(0),
        gate: Mutex::new(false),
        release: Condvar::new(),
        nameservers: expected.clone(),
    });
    {
        let held = held.clone();
        let loader: TestSystemNameserverLoader = Arc::new(move || held.load());
        *TEST_SYSTEM_NAMESERVER_LOADER
            .get_or_init(|| Mutex::new(None))
            .lock()
            .expect("test loader lock") = Some(loader);
    }

    let ttl = nameserver_cache_ttl(&qpx_core::config::RuntimeConfig {
        nameserver_cache_ttl_secs: Some(1),
        ..Default::default()
    });
    // Caller A starts the load and stays held inside the blocking read.
    let initiator = tokio::spawn(system_nameservers(ttl));
    timeout(Duration::from_secs(5), async {
        while held.entries() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .map_err(|_| anyhow!("system nameserver load was not entered"))?;

    // Caller A times out: dropping (aborting) its future must neither
    // cancel the detached load nor lose its eventual result.
    initiator.abort();
    let _ = initiator.await;

    // Callers B and C arrive while the load is held and must join it
    // instead of starting additional blocking loads.
    let joiner_b = tokio::spawn(system_nameservers(ttl));
    let joiner_c = tokio::spawn(system_nameservers(ttl));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        held.entries(),
        1,
        "concurrent callers must join the in-flight load"
    );

    held.release();
    assert_eq!(join_system_nameservers(joiner_b).await?, expected);
    assert_eq!(join_system_nameservers(joiner_c).await?, expected);
    assert_eq!(
        held.entries(),
        1,
        "the held load must have run exactly once"
    );

    // Anchor the published entry to the paused clock after the blocking load.
    tokio::time::pause();
    system_nameserver_state()
        .lock()
        .unwrap()
        .cache
        .as_mut()
        .unwrap()
        .loaded_at = Instant::now();
    tokio::time::advance(Duration::from_millis(999)).await;
    assert_eq!(system_nameservers(ttl).await?, expected);
    assert_eq!(
        held.entries(),
        1,
        "the cached value must be served without reloading"
    );

    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(system_nameservers(ttl).await?, expected);
    assert_eq!(held.entries(), 2, "expired list must be reloaded");
    reset_system_nameserver_state_for_tests();
    Ok(())
}
