use bytes::Bytes;
use metrics::{counter, histogram};
use tokio::sync::mpsc;

pub(super) fn datagram_sent(listener: &str, payload_len: usize) {
    counter!(
        "qpx_datagram_sent_total",
        "transport" => "qpx_h3",
        "listener" => listener.to_owned()
    )
    .increment(1);
    counter!(
        "qpx_datagram_sent_bytes_total",
        "transport" => "qpx_h3",
        "listener" => listener.to_owned()
    )
    .increment(payload_len as u64);
}

pub(super) fn datagram_prefix_copy(payload_len: usize) {
    counter!(
        "qpx_datagram_prefix_copy_bytes_total",
        "transport" => "qpx_h3",
    )
    .increment(payload_len as u64);
    histogram!(
        "qpx_datagram_prefix_copy_payload_bytes",
        "transport" => "qpx_h3",
    )
    .record(payload_len as f64);
}

pub(super) fn datagram_received(listener: &str, len: u64) {
    counter!(
        "qpx_datagram_received_total",
        "transport" => "qpx_h3",
        "listener" => listener.to_owned()
    )
    .increment(1);
    counter!(
        "qpx_datagram_received_bytes_total",
        "transport" => "qpx_h3",
        "listener" => listener.to_owned()
    )
    .increment(len);
}

pub(super) fn datagram_dropped(listener: &str, reason: &'static str) {
    counter!(
        "qpx_datagram_dropped_total",
        "transport" => "qpx_h3",
        "listener" => listener.to_owned(),
        "reason" => reason
    )
    .increment(1);
}

pub(super) fn datagram_channel_utilization(listener: &str, tx: &mpsc::Sender<Bytes>) {
    let max = tx.max_capacity();
    if max == 0 {
        return;
    }
    let used = max.saturating_sub(tx.capacity());
    histogram!(
        "qpx_datagram_channel_utilization",
        "transport" => "qpx_h3",
        "listener" => listener.to_owned()
    )
    .record(used as f64 / max as f64);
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
    fn server_datagram_metrics_keep_the_configured_listener_label() {
        let recorder = RecordingRecorder::default();
        metrics::with_local_recorder(&recorder, || {
            datagram_sent("forward-blue", 12);
            datagram_received("forward-blue", 8);
            datagram_dropped("forward-blue", "disabled");
            let (tx, _rx) = mpsc::channel(2);
            datagram_channel_utilization("forward-blue", &tx);
        });

        let counters = recorder
            .counters
            .lock()
            .expect("recorder lock is not poisoned");
        assert_eq!(
            counters.get("qpx_datagram_sent_total|listener=forward-blue,transport=qpx_h3"),
            Some(&1)
        );
        assert_eq!(
            counters
                .get("qpx_datagram_received_bytes_total|listener=forward-blue,transport=qpx_h3"),
            Some(&8)
        );
        assert_eq!(
            counters.get(
                "qpx_datagram_dropped_total|listener=forward-blue,reason=disabled,transport=qpx_h3"
            ),
            Some(&1)
        );
        drop(counters);

        let histograms = recorder
            .histograms
            .lock()
            .expect("recorder lock is not poisoned");
        assert_eq!(
            histograms
                .get("qpx_datagram_channel_utilization|listener=forward-blue,transport=qpx_h3"),
            Some(&1)
        );
    }
}
