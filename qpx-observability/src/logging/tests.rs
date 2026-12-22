use super::{DIRECT_ACCESS_FLUSH_INTERVAL, DirectCombinedAccessWriter, request_spans_are_consumed};
use std::io::Write as _;
use std::sync::{Arc, Mutex};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::{Layer as _, SubscriberExt as _};

#[test]
fn request_spans_follow_configured_consumers() {
    assert!(!request_spans_are_consumed("json", false));
    assert!(request_spans_are_consumed("json", true));
    assert!(request_spans_are_consumed("pretty", false));
    assert!(request_spans_are_consumed("compact", false));
}

#[test]
fn absent_optional_layers_do_not_enable_filtered_callsites() {
    use tracing::Subscriber as _;
    struct FilterProbe;
    impl tracing::callsite::Callsite for FilterProbe {
        fn set_interest(&self, _: tracing::subscriber::Interest) {}
        fn metadata(&self) -> &tracing::Metadata<'_> {
            unreachable!("probe provides only an identifier")
        }
    }
    static PROBE: FilterProbe = FilterProbe;
    static FIELDS: &[&str] = &[];
    fn probe_metadata(level: tracing::Level) -> tracing::Metadata<'static> {
        tracing::Metadata::new(
            "qpx_optional_layer_filter_test",
            "qpx_optional_layer_filter_test",
            level,
            Some(file!()),
            Some(line!()),
            Some(module_path!()),
            tracing::field::FieldSet::new(FIELDS, tracing::callsite::Identifier(&PROBE)),
            tracing::metadata::Kind::EVENT,
        )
    }

    let system = tracing_subscriber::fmt::layer()
        .with_writer(std::io::sink)
        .with_filter(LevelFilter::WARN);
    let system = system.boxed();
    let active_layers = vec![system];
    let subscriber = tracing_subscriber::registry().with(active_layers);

    // Query the composed subscriber directly. `tracing::enabled!` consults the
    // process-global callsite-interest cache, which races when other tests run
    // with different dispatchers on parallel threads; `register_callsite`
    // bypasses that cache while still exercising the static filter decision
    // for both levels.
    let trace_interest =
        subscriber.register_callsite(Box::leak(Box::new(probe_metadata(tracing::Level::TRACE))));
    assert!(trace_interest.is_never());
    let warn_interest =
        subscriber.register_callsite(Box::leak(Box::new(probe_metadata(tracing::Level::WARN))));
    assert!(warn_interest.is_always());
}

#[derive(Clone, Debug)]
struct SharedSink(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for SharedSink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("shared sink lock")
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn direct_access_writer_delivers_owned_buffers_before_shutdown() {
    let output = Arc::new(Mutex::new(Vec::new()));
    let (writer, guard) =
        DirectCombinedAccessWriter::new(SharedSink(output.clone())).expect("writer");
    assert!(writer.recycled.is_empty());
    assert!(
        writer
            .states
            .iter()
            .all(|state| state.0.lock().bytes.capacity() == 0)
    );
    writer.write(|bytes| bytes.extend_from_slice(b"first\n"));
    writer.write(|bytes| bytes.write_all(b"second\n").expect("buffer write"));
    drop(guard);

    let output = output.lock().expect("shared sink lock");
    assert_eq!(output.as_slice(), b"first\nsecond\n");
}

#[test]
fn direct_access_writer_flushes_partial_buffers_on_interval() {
    let output = Arc::new(Mutex::new(Vec::new()));
    let (writer, guard) =
        DirectCombinedAccessWriter::new(SharedSink(output.clone())).expect("writer");
    writer.write(|bytes| bytes.extend_from_slice(b"periodic\n"));

    let deadline = std::time::Instant::now() + DIRECT_ACCESS_FLUSH_INTERVAL * 4;
    loop {
        if output.lock().expect("shared sink lock").as_slice() == b"periodic\n" {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "partial access-log buffer was not flushed on schedule"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    drop(guard);
}
