use qpx_core::config::MetricsConfig;
use qpx_observability::{metrics_enabled, start_metrics};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// Exercise all attempts in sequence: the recorder is process-global.
#[test]
fn failed_starts_leave_metrics_retryable() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let config = MetricsConfig {
        listen: addr.to_string(),
        path: "/metrics".into(),
        allow: Vec::new(),
        max_concurrent_connections: 1,
        io_timeout_ms: None,
    };
    start_metrics(&config, Some(listener.try_clone().unwrap())).expect_err("no runtime");
    assert!(!metrics_enabled());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        start_metrics(&config, None).expect_err("port occupied");
        assert!(!metrics_enabled());
        let task = start_metrics(&config, Some(listener)).unwrap();
        assert!(metrics_enabled());
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).await.unwrap();
            assert!(response.starts_with("HTTP/1.1 200 "));
        })
        .await
        .unwrap();
        task.abort();
    });
}
