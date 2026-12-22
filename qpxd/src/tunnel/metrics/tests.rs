use super::*;
use metrics::{Counter, CounterFn, Gauge, Key, KeyName, Metadata, Recorder, SharedString, Unit};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Default)]
struct CountingRecorder {
    counters: Arc<Mutex<BTreeMap<String, u64>>>,
}

struct CountingCounter {
    name: String,
    counters: Arc<Mutex<BTreeMap<String, u64>>>,
}

impl CounterFn for CountingCounter {
    fn increment(&self, value: u64) {
        *self
            .counters
            .lock()
            .expect("recorder lock is not poisoned")
            .entry(self.name.clone())
            .or_insert(0) += value;
    }

    fn absolute(&self, value: u64) {
        self.counters
            .lock()
            .expect("recorder lock is not poisoned")
            .insert(self.name.clone(), value);
    }
}

impl Recorder for CountingRecorder {
    fn describe_counter(&self, _key: KeyName, _unit: Option<Unit>, _description: SharedString) {}

    fn describe_gauge(&self, _key: KeyName, _unit: Option<Unit>, _description: SharedString) {}

    fn describe_histogram(&self, _key: KeyName, _unit: Option<Unit>, _description: SharedString) {}

    fn register_counter(&self, key: &Key, _metadata: &Metadata<'_>) -> Counter {
        Counter::from_arc(Arc::new(CountingCounter {
            name: key.name().to_owned(),
            counters: Arc::clone(&self.counters),
        }))
    }

    fn register_gauge(&self, _key: &Key, _metadata: &Metadata<'_>) -> Gauge {
        Gauge::noop()
    }

    fn register_histogram(&self, _key: &Key, _metadata: &Metadata<'_>) -> Histogram {
        Histogram::noop()
    }
}

#[test]
fn idle_timeout_does_not_count_as_low_speed() {
    let recorder = CountingRecorder::default();
    let policy = TunnelPolicy::new(
        Some(Duration::from_secs(5)),
        None,
        None,
        "tcp",
        Arc::<str>::from("test-listener"),
    );
    let stats = TunnelStats {
        bytes_client_to_server: 10,
        bytes_server_to_client: 20,
        duration: Duration::from_secs(1),
        close_reason: TunnelCloseReason::IdleTimeout,
    };

    metrics::with_local_recorder(&recorder, || emit_tunnel_metrics(&policy, &stats));

    let counters = recorder
        .counters
        .lock()
        .expect("recorder lock is not poisoned");
    assert_eq!(counters.get("qpx_tunnel_idle_timeouts_total"), Some(&1));
    assert!(
        !counters.contains_key("qpx_tunnel_low_speed_timeouts_total"),
        "idle timeouts must not emit a low-speed timeout counter: {counters:?}"
    );
}
