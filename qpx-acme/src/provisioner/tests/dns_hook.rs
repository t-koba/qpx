use super::*;

#[tokio::test]
async fn dns_hook_rejects_empty_and_unsuccessful_commands() {
    let deadline = Duration::from_secs(5);
    assert!(
        run_dns_hook("  ", "example.com", "value", deadline)
            .await
            .unwrap_err()
            .to_string()
            .contains("must not be empty")
    );
    assert!(
        run_dns_hook("exit 7", "example.com", "value", deadline)
            .await
            .unwrap_err()
            .to_string()
            .contains("failed with status")
    );
}

#[cfg(windows)]
#[tokio::test]
async fn dns_hook_windows_timeout_supervises_cmd() {
    let error = run_dns_hook(
        "ping -n 30 127.0.0.1 >NUL",
        "example.com",
        "value",
        Duration::from_secs(1),
    )
    .await
    .expect_err("hook must time out");
    assert!(error.to_string().contains("timed out"), "{error:#}");
}

#[cfg(windows)]
#[tokio::test]
async fn dns_hook_windows_cancellation_supervises_cmd() {
    let task = tokio::spawn(async {
        run_dns_hook(
            "ping -n 30 127.0.0.1 >NUL",
            "example.com",
            "value",
            Duration::from_secs(30),
        )
        .await
    });
    sleep(Duration::from_millis(250)).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
}

#[cfg(unix)]
#[tokio::test]
async fn dns_hook_timeout_and_cancellation_kill_tree_and_reap_shell() {
    for cancel in [false, true] {
        let mut fixture = HookTreeFixture::new();
        let command = fixture.command(false);
        if cancel {
            let task = tokio::spawn(async move {
                run_dns_hook(&command, "example.com", "value", Duration::from_secs(30)).await
            });
            fixture.ready().await;
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            let error = run_dns_hook(&command, "example.com", "value", Duration::from_secs(1))
                .await
                .expect_err("hook must time out");
            assert!(error.to_string().contains("timed out"), "{error:#}");
            fixture.ready().await;
        }
        fixture.assert_stopped().await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn dns_hook_success_preserves_detached_descendant() {
    let mut fixture = HookTreeFixture::new();
    run_dns_hook(
        &fixture.command(true),
        "example.com",
        "value",
        Duration::from_secs(5),
    )
    .await
    .expect("successful hook");
    fixture.ready().await;
    assert!(HookTreeFixture::running(fixture.pids[1]));
}

#[cfg(unix)]
#[tokio::test]
async fn dns_hook_clear_uses_configured_timeout() {
    let mut fixture = CertFixture::new();
    fixture.0.dns_hook = Some(qpx_core::config::AcmeDnsHookConfig {
        set_command: "true".to_string(),
        clear_command: "sleep 30".to_string(),
        propagation_wait_secs: 0,
        timeout_secs: 1,
    });
    let started = std::time::Instant::now();
    cleanup_challenges(
        &fixture.0,
        vec![ChallengeCleanup::Dns01Record {
            domain: "example.com".to_string(),
            value: "txt-value".to_string(),
        }],
    )
    .await;
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[cfg(unix)]
#[tokio::test]
async fn dns_hook_receives_domain_and_txt_value_env() {
    let path = std::env::temp_dir().join(format!(
        "qpx-acme-dns-hook-{}-{}.txt",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    let command = format!(
        "printf '%s|%s' \"$QPX_ACME_DOMAIN\" \"$QPX_ACME_TXT_VALUE\" > {}",
        path.display()
    );
    run_dns_hook(&command, "example.com", "txt-value", Duration::from_secs(5))
        .await
        .expect("hook");
    let text = std::fs::read_to_string(&path).expect("read hook output");
    assert_eq!(text, "example.com|txt-value");
    let _ = std::fs::remove_file(path);
}
