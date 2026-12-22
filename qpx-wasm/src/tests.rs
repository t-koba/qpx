use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

pub(super) fn temp_file(name: &str, bytes: &[u8]) -> PathBuf {
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("qpx-wasm-test-{}-{id}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join(name);
    std::fs::write(&path, bytes).expect("write temp wasm");
    path
}

pub(super) fn test_config(module: PathBuf, precompile: bool) -> WasmExecutorConfig {
    WasmExecutorConfig {
        module,
        precompile,
        max_module_bytes: DEFAULT_MAX_MODULE_BYTES,
        max_memory_bytes: 16 * 1024 * 1024,
        timeout_ms: 1_000,
        env: HashMap::new(),
        max_stdin_bytes: 1024,
        max_stdout_bytes: 1024,
        max_stderr_bytes: 1024,
        idle_instances: if precompile { 1 } else { 0 },
    }
}

async fn wait_for_idle(executor: &WasmExecutor, expected: usize) {
    for _ in 0..50 {
        if executor.idle_instances.lock().await.len() >= expected {
            return;
        }
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
    }
    panic!("idle WASM instance pool did not reach {expected}");
}

async fn wait_for_ticker_stop(ticker: &tokio::task::AbortHandle) {
    tokio::time::timeout(tokio::time::Duration::from_secs(1), async {
        while !ticker.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("epoch ticker did not stop");
}

#[tokio::test]
async fn dropping_executor_without_work_stops_epoch_ticker() {
    let module = temp_file("unused.wat", br#"(module (func (export "_start")))"#);
    let executor = WasmExecutor::new(test_config(module, false)).expect("create executor");
    let ticker = executor.epoch_ticker.abort.clone();
    // Let the ticker start so this also covers cancelling its interval wait.
    tokio::task::yield_now().await;
    assert!(!ticker.is_finished());

    drop(executor);
    wait_for_ticker_stop(&ticker).await;
}

#[tokio::test]
async fn active_execution_keeps_epoch_ticker_until_aborted() {
    let module = temp_file(
        "pending-stdin.wat",
        br#"(module
                (import "wasi_snapshot_preview1" "fd_write"
                    (func $write (param i32 i32 i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "fd_read"
                    (func $read (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (data (i32.const 16) "ready")
                (func (export "_start")
                    (i32.store (i32.const 0) (i32.const 16))
                    (i32.store (i32.const 4) (i32.const 5))
                    (drop (call $write (i32.const 1) (i32.const 0)
                        (i32.const 1) (i32.const 8)))
                    (drop (call $read (i32.const 0) (i32.const 0)
                        (i32.const 1) (i32.const 8)))))"#,
    );
    let mut config = test_config(module, true);
    config.idle_instances = 0;
    let executor = WasmExecutor::new(config).expect("create executor");
    let ticker = executor.epoch_ticker.abort.clone();
    let mut execution = executor
        .start(WasmRequest {
            script_name: "/test".into(),
            path_info: String::new(),
            query_string: String::new(),
            request_method: "GET".into(),
            content_type: String::new(),
            content_length: 0,
            server_protocol: "HTTP/1.1".into(),
            server_name: "localhost".into(),
            server_port: 80,
            remote_addr: None,
            remote_port: None,
            http_headers: RequestHeaders::default(),
            identity_env: HashMap::new(),
        })
        .await
        .expect("start execution");
    let ready = tokio::time::timeout(tokio::time::Duration::from_secs(1), execution.stdout.recv())
        .await
        .expect("guest did not start")
        .expect("guest stdout closed");
    assert_eq!(ready, Bytes::from_static(b"ready"));

    // Keep stdin open without supplying bytes, leaving fd_read pending.
    drop(executor);
    tokio::time::sleep(tokio::time::Duration::from_millis(30)).await;
    assert!(!execution.done.is_finished(), "guest must still be waiting");
    assert!(!ticker.is_finished(), "active guest lost its epoch ticker");

    execution.abort.send(()).expect("signal execution abort");
    let err = tokio::time::timeout(tokio::time::Duration::from_secs(1), &mut execution.done)
        .await
        .expect("execution did not finish after abort")
        .expect("join aborted execution")
        .expect_err("execution should report abort");
    assert!(
        err.chain()
            .any(|cause| cause.to_string().contains("WASM request aborted")),
        "unexpected error chain: {err:?}"
    );
    wait_for_ticker_stop(&ticker).await;
}

#[tokio::test]
async fn precompile_true_rejects_invalid_module_at_startup() {
    let module = temp_file("invalid.wasm", b"not a wasm module");
    let err = match WasmExecutor::new(test_config(module, true)) {
        Ok(_) => panic!("invalid wasm unexpectedly loaded"),
        Err(err) => err,
    };
    assert!(
        err.chain()
            .any(|cause| cause.to_string().contains("WASM precompile failed")),
        "unexpected error chain: {err:?}"
    );
}

#[tokio::test]
async fn precompile_false_defers_invalid_module_until_request() {
    let module = temp_file("deferred-invalid.wasm", b"not a wasm module");
    let executor =
        WasmExecutor::new(test_config(module, false)).expect("lazy invalid wasm config loads");
    let execution = executor
        .start(WasmRequest {
            script_name: "/test".into(),
            path_info: String::new(),
            query_string: String::new(),
            request_method: "GET".into(),
            content_type: String::new(),
            content_length: 0,
            server_protocol: "HTTP/1.1".into(),
            server_name: "localhost".into(),
            server_port: 80,
            remote_addr: None,
            remote_port: None,
            http_headers: RequestHeaders::default(),
            identity_env: HashMap::new(),
        })
        .await
        .expect("start execution");
    drop(execution.stdin);
    let err = execution
        .done
        .await
        .expect("join lazy invalid wasm")
        .expect_err("lazy compile fails on request");
    assert!(
        err.chain()
            .any(|cause| cause.to_string().contains("WASM compile failed")),
        "unexpected error chain: {err:?}"
    );
}

#[test]
fn bounded_module_read_stops_after_limit_plus_one_byte() {
    let mut source = io::Cursor::new(vec![b'x'; 32]);
    let error = read_bounded_module_bytes(&mut source, Path::new("bounded.wasm"), 8)
        .expect_err("over-limit module");
    assert!(
        error
            .chain()
            .any(|cause| cause.to_string().contains("exceeds max_module_bytes")),
        "unexpected error: {error:?}"
    );
    assert_eq!(
        source.position(),
        9,
        "bounded reader must stop at limit + 1 byte"
    );
}

#[test]
fn compiled_module_and_start_flag_share_one_snapshot() {
    let module_path = temp_file(
        "start-flag.wat",
        br#"(module (func $init) (start $init) (func (export "_start")))"#,
    );
    let engine = Engine::default();
    let compiled = load_compiled_module(&module_path, &engine, DEFAULT_MAX_MODULE_BYTES)
        .expect("load compiled module");
    assert!(compiled.has_core_start);

    std::fs::write(&module_path, br#"(module (func (export "_start")))"#)
        .expect("replace module file");
    assert!(
        compiled.has_core_start,
        "cached classification must describe the compiled module"
    );
    let replacement =
        load_compiled_module(&module_path, &engine, DEFAULT_MAX_MODULE_BYTES).unwrap();
    assert!(!replacement.has_core_start);
}

#[tokio::test]
async fn idle_pool_prepares_instances_without_core_start_sections() {
    const SENTINEL: i32 = 0x515058;
    let module = temp_file(
        "prepared.wat",
        br#"(module
                (global $sentinel (export "sentinel") (mut i32) (i32.const 0))
                (func (export "_start")
                    (if (i32.ne (global.get $sentinel) (i32.const 0x515058))
                        (then unreachable))))"#,
    );
    let executor = WasmExecutor::new(test_config(module, true)).expect("create executor");
    wait_for_idle(&executor, 1).await;

    let mut idle = executor.idle_instances.lock().await;
    let prepared = idle
        .first_mut()
        .expect("start-free module should have a prepared instance");
    let instance = prepared.instance.as_ref().expect("prepared instance");
    instance
        .get_global(&mut prepared.store, "sentinel")
        .expect("exported sentinel global")
        .set(&mut prepared.store, Val::I32(SENTINEL))
        .expect("set sentinel global");
    drop(idle);

    let execution = executor
        .start(WasmRequest {
            script_name: "/test".into(),
            path_info: String::new(),
            query_string: String::new(),
            request_method: "GET".into(),
            content_type: String::new(),
            content_length: 0,
            server_protocol: "HTTP/1.1".into(),
            server_name: "localhost".into(),
            server_port: 80,
            remote_addr: None,
            remote_port: None,
            http_headers: RequestHeaders::default(),
            identity_env: HashMap::new(),
        })
        .await
        .expect("start execution");
    drop(execution.stdin);
    execution
        .done
        .await
        .expect("join prepared-instance wasm")
        .expect("request should reuse the prepared instance with its sentinel set");
}

#[tokio::test]
async fn idle_instance_initializes_with_request_environment() {
    // A core start section runs at instantiation time. Prewarming must
    // not run it with an empty WASI environment, because a pooled
    // request cannot rerun it after installing its own context.
    let module = temp_file(
        "start-env.wat",
        br#"(module
                (import "wasi_snapshot_preview1" "environ_sizes_get"
                    (func $sizes (param i32 i32) (result i32)))
                (memory (export "memory") 1)
                (func $init
                    (drop (call $sizes (i32.const 0) (i32.const 4))))
                (start $init)
                (func (export "_start")
                    (if (i32.eqz (i32.load (i32.const 0)))
                        (then unreachable))))"#,
    );
    let executor = WasmExecutor::new(test_config(module, true)).expect("create executor");
    wait_for_idle(&executor, 1).await;

    let execution = executor
        .start(WasmRequest {
            script_name: "/test".into(),
            path_info: String::new(),
            query_string: String::new(),
            request_method: "GET".into(),
            content_type: String::new(),
            content_length: 0,
            server_protocol: "HTTP/1.1".into(),
            server_name: "localhost".into(),
            server_port: 80,
            remote_addr: None,
            remote_port: None,
            http_headers: RequestHeaders::default(),
            identity_env: HashMap::new(),
        })
        .await
        .expect("start execution");
    drop(execution.stdin);
    execution
        .done
        .await
        .expect("join start-env wasm")
        .expect("guest start should see the request WASI environment");
}

#[tokio::test]
async fn precompile_true_prewarms_and_replenishes_idle_instance() {
    let module = temp_file("empty.wat", br#"(module (func (export "_start")))"#);
    let mut config = test_config(module, true);
    config.idle_instances = 1;
    let executor = WasmExecutor::new(config).expect("precompiled wasm config loads");
    wait_for_idle(&executor, 1).await;

    let execution = executor
        .start(WasmRequest {
            script_name: "/test".into(),
            path_info: String::new(),
            query_string: String::new(),
            request_method: "GET".into(),
            content_type: String::new(),
            content_length: 0,
            server_protocol: "HTTP/1.1".into(),
            server_name: "localhost".into(),
            server_port: 80,
            remote_addr: None,
            remote_port: None,
            http_headers: RequestHeaders::default(),
            identity_env: HashMap::new(),
        })
        .await
        .expect("start execution");
    drop(execution.stdin);
    execution
        .done
        .await
        .expect("join empty wasm")
        .expect("empty wasm succeeds");

    wait_for_idle(&executor, 1).await;
}
