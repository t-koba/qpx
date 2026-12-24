use metrics::{counter, histogram};

pub(crate) fn h3_response_send_error(stage: &'static str) {
    counter!(
        "qpx_h3_response_send_errors_total",
        "stage" => stage,
        "reason" => "error",
    )
    .increment(1);
}

pub(crate) fn h3_request_body_drain_started(listener: &str) {
    counter!(
        "qpx_h3_request_body_drains_started_total",
        "listener" => listener.to_owned(),
        "reason" => "body_drop",
    )
    .increment(1);
}

pub(crate) fn h3_request_body_drain_completed(listener: &str, seconds: f64) {
    counter!(
        "qpx_h3_request_body_drains_completed_total",
        "listener" => listener.to_owned(),
        "reason" => "body_drop",
    )
    .increment(1);
    histogram!(
        "qpx_h3_request_body_drain_duration_seconds",
        "listener" => listener.to_owned(),
    )
    .record(seconds);
}

pub(crate) fn h3_request_body_drain_aborted(listener: &str, reason: &'static str) {
    counter!(
        "qpx_h3_request_body_drains_aborted_total",
        "listener" => listener.to_owned(),
        "reason" => reason,
    )
    .increment(1);
}

pub(crate) fn h3_request_body_drain_limited(listener: &str) {
    counter!(
        "qpx_h3_request_body_drains_limited_total",
        "listener" => listener.to_owned(),
        "reason" => "semaphore",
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
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct RecordingRecorder {
        counters: Arc<Mutex<BTreeMap<String, u64>>>,
        histograms: Arc<Mutex<BTreeMap<String, u64>>>,
    }

    fn key_string(key: &Key) -> String {
        let mut labels: Vec<String> = key
            .labels()
            .map(|label| format!("{}={}", label.key(), label.value()))
            .collect();
        labels.sort();
        format!("{}|{}", key.name(), labels.join(","))
    }

    struct RecordingCounter {
        key: String,
        counters: Arc<Mutex<BTreeMap<String, u64>>>,
    }

    impl CounterFn for RecordingCounter {
        fn increment(&self, value: u64) {
            *self
                .counters
                .lock()
                .expect("recorder lock is not poisoned")
                .entry(self.key.clone())
                .or_insert(0) += value;
        }

        fn absolute(&self, value: u64) {
            self.counters
                .lock()
                .expect("recorder lock is not poisoned")
                .insert(self.key.clone(), value);
        }
    }

    struct RecordingHistogram {
        key: String,
        histograms: Arc<Mutex<BTreeMap<String, u64>>>,
    }

    impl HistogramFn for RecordingHistogram {
        fn record(&self, _value: f64) {
            *self
                .histograms
                .lock()
                .expect("recorder lock is not poisoned")
                .entry(self.key.clone())
                .or_insert(0) += 1;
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
            Counter::from_arc(Arc::new(RecordingCounter {
                key: key_string(key),
                counters: Arc::clone(&self.counters),
            }))
        }
        fn register_gauge(&self, _key: &Key, _metadata: &Metadata<'_>) -> Gauge {
            Gauge::noop()
        }
        fn register_histogram(&self, key: &Key, _metadata: &Metadata<'_>) -> Histogram {
            Histogram::from_arc(Arc::new(RecordingHistogram {
                key: key_string(key),
                histograms: Arc::clone(&self.histograms),
            }))
        }
    }

    #[test]
    fn drain_metrics_emit_documented_names_and_labels() {
        let recorder = RecordingRecorder::default();
        metrics::with_local_recorder(&recorder, || {
            h3_request_body_drain_started("drain-test");
            h3_request_body_drain_completed("drain-test", 0.25);
            h3_request_body_drain_aborted("drain-test", "timeout");
            h3_request_body_drain_limited("drain-test");
        });
        let counters = recorder
            .counters
            .lock()
            .expect("recorder lock is not poisoned")
            .clone();
        assert_eq!(
            counters.get(
                "qpx_h3_request_body_drains_started_total|listener=drain-test,reason=body_drop"
            ),
            Some(&1)
        );
        assert_eq!(
            counters.get(
                "qpx_h3_request_body_drains_completed_total|listener=drain-test,reason=body_drop"
            ),
            Some(&1)
        );
        assert_eq!(
            counters
                .get("qpx_h3_request_body_drains_aborted_total|listener=drain-test,reason=timeout"),
            Some(&1)
        );
        assert_eq!(
            counters.get(
                "qpx_h3_request_body_drains_limited_total|listener=drain-test,reason=semaphore"
            ),
            Some(&1)
        );
        let histograms = recorder
            .histograms
            .lock()
            .expect("recorder lock is not poisoned")
            .clone();
        assert_eq!(
            histograms.get("qpx_h3_request_body_drain_duration_seconds|listener=drain-test"),
            Some(&1)
        );
    }
}
