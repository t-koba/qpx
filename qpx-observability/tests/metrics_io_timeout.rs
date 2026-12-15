use qpx_core::config::MetricsConfig;
use qpx_observability::start_metrics;
use tokio::io::AsyncReadExt;

// Stalling client (connect, send nothing) with a 100ms I/O timeout: the
// server read deadline must fire and close the connection promptly (<1s),
// well under the 5s default.
#[test]
fn stalling_metrics_client_is_closed_promptly() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let config = MetricsConfig {
        listen: addr.to_string(),
        path: "/metrics".into(),
        allow: Vec::new(),
        max_concurrent_connections: 1,
        io_timeout_ms: Some(100),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let task = start_metrics(&config, Some(listener)).unwrap();
        let start = std::time::Instant::now();
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_to_end(&mut buf),
        )
        .await
        .expect("server did not close stalling connection")
        .expect("read failed");
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "stalling client not closed promptly: {elapsed:?}"
        );
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.starts_with("HTTP/1.1 400 "),
            "unexpected response: {text:?}"
        );
        task.abort();
    });
}
