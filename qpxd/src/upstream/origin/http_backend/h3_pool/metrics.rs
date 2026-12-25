use super::OriginKey;
use metrics::{counter, gauge, histogram};
use std::time::Duration;

pub(super) fn origin_label(key: &OriginKey) -> &str {
    key.server_name.as_str()
}

pub(super) fn inflight(origin: &str, count: usize) {
    gauge!("qpx_h3_origin_pool_inflight", "origin" => origin.to_owned()).set(count as f64);
}

pub(super) fn connections(key: &OriginKey, count: usize) {
    gauge!(
        "qpx_h3_origin_pool_connections",
        "origin" => origin_label(key).to_owned(),
        "state" => "open"
    )
    .set(count as f64);
}

pub(super) fn wait(key: &OriginKey, elapsed: Duration) {
    histogram!("qpx_h3_origin_pool_wait_seconds", "origin" => origin_label(key).to_owned())
        .record(elapsed.as_secs_f64());
}

pub(super) fn request_open(origin: &str, elapsed: Duration, outcome: &'static str) {
    histogram!(
        "qpx_h3_origin_pool_request_open_seconds",
        "origin" => origin.to_owned(),
        "outcome" => outcome
    )
    .record(elapsed.as_secs_f64());
}

pub(super) fn saturation_rejection(key: &OriginKey) {
    counter!(
        "qpx_h3_origin_pool_saturation_rejections_total",
        "origin" => origin_label(key).to_owned()
    )
    .increment(1);
}

pub(super) fn reuse(key: &OriginKey) {
    counter!("qpx_h3_origin_pool_reuse_total", "origin" => origin_label(key).to_owned())
        .increment(1);
}

pub(super) fn eviction(key: &OriginKey, reason: &'static str) {
    counter!(
        "qpx_h3_origin_pool_evictions_total",
        "origin" => origin_label(key).to_owned(),
        "reason" => reason
    )
    .increment(1);
}

pub(super) fn connection_error(key: &OriginKey, reason: &'static str) {
    counter!(
        "qpx_h3_origin_pool_connection_errors_total",
        "origin" => origin_label(key).to_owned(),
        "reason" => reason
    )
    .increment(1);
}

#[cfg(test)]
mod tests {
    use super::*;
    use metrics::{
        Counter, CounterFn, Gauge, Histogram, HistogramFn, Key, KeyName, Metadata, Recorder,
        SharedString, Unit,
    };
    use std::collections::BTreeSet;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct RecordingRecorder {
        counters: Arc<Mutex<BTreeSet<String>>>,
        histograms: Arc<Mutex<BTreeSet<String>>>,
    }

    fn key_string(key: &Key) -> String {
        let mut labels: Vec<String> = key
            .labels()
            .map(|label| format!("{}={}", label.key(), label.value()))
            .collect();
        labels.sort();
        format!("{}|{}", key.name(), labels.join(","))
    }

    struct RecordingMetric(Arc<Mutex<BTreeSet<String>>>, String);

    impl CounterFn for RecordingMetric {
        fn increment(&self, _value: u64) {
            self.0
                .lock()
                .expect("recorder lock is not poisoned")
                .insert(self.1.clone());
        }

        fn absolute(&self, _value: u64) {
            self.0
                .lock()
                .expect("recorder lock is not poisoned")
                .insert(self.1.clone());
        }
    }

    impl HistogramFn for RecordingMetric {
        fn record(&self, _value: f64) {
            self.0
                .lock()
                .expect("recorder lock is not poisoned")
                .insert(self.1.clone());
        }
    }

    impl Recorder for RecordingRecorder {
        fn describe_counter(&self, _key: KeyName, _unit: Option<Unit>, _description: SharedString) {
        }
        fn describe_gauge(&self, _key: KeyName, _unit: Option<Unit>, _description: SharedString) {}
        fn describe_histogram(
            &self,
            _key: KeyName,
            _unit: Option<Unit>,
            _description: SharedString,
        ) {
        }

        fn register_counter(&self, key: &Key, _metadata: &Metadata<'_>) -> Counter {
            Counter::from_arc(Arc::new(RecordingMetric(
                Arc::clone(&self.counters),
                key_string(key),
            )))
        }

        fn register_gauge(&self, _key: &Key, _metadata: &Metadata<'_>) -> Gauge {
            Gauge::noop()
        }

        fn register_histogram(&self, key: &Key, _metadata: &Metadata<'_>) -> Histogram {
            Histogram::from_arc(Arc::new(RecordingMetric(
                Arc::clone(&self.histograms),
                key_string(key),
            )))
        }
    }

    #[test]
    fn emits_request_open_latency_and_saturation_rejection_metrics() {
        let recorder = RecordingRecorder::default();
        let key = OriginKey {
            connect_authority: "origin.example:443".to_owned(),
            connect_addrs: None,
            server_name: "origin.example".to_owned(),
            trust_key: None,
            verify_upstream_cert: true,
        };

        metrics::with_local_recorder(&recorder, || {
            request_open("origin.example", Duration::from_millis(5), "success");
            request_open("origin.example", Duration::from_millis(7), "error");
            saturation_rejection(&key);
        });

        let histograms = recorder
            .histograms
            .lock()
            .expect("recorder lock is not poisoned");
        assert!(histograms.contains(
            "qpx_h3_origin_pool_request_open_seconds|origin=origin.example,outcome=error"
        ));
        assert!(histograms.contains(
            "qpx_h3_origin_pool_request_open_seconds|origin=origin.example,outcome=success"
        ));
        let counters = recorder
            .counters
            .lock()
            .expect("recorder lock is not poisoned");
        assert!(
            counters
                .contains("qpx_h3_origin_pool_saturation_rejections_total|origin=origin.example")
        );
    }
}
