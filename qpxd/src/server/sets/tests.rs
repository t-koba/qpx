use super::*;
use std::time::Duration;
use tokio::sync::oneshot;

#[tokio::test]
async fn drain_predicate_waits_for_every_tracked_generation() {
    use crate::runtime::{TrackedConnectionSemaphore, all_generations_drained};
    use std::sync::Arc;
    use tokio::sync::Semaphore;

    // Two generations at max 2 each, mirroring one in-place reload.
    let old = Arc::new(Semaphore::new(2));
    let new = Arc::new(Semaphore::new(2));
    let snapshot = vec![
        TrackedConnectionSemaphore {
            semaphore: old.clone(),
            max_permits: 2,
        },
        TrackedConnectionSemaphore {
            semaphore: new.clone(),
            max_permits: 2,
        },
    ];
    assert!(all_generations_drained(&snapshot));
    // A pre-reload connection still holds an old-generation permit.
    let held = old.clone().acquire_owned().await.expect("hold old permit");
    assert!(!all_generations_drained(&snapshot));
    drop(held);
    assert!(all_generations_drained(&snapshot));
}

async fn ready_success() -> JoinSet<(String, Result<()>)> {
    let mut tasks = JoinSet::new();
    let child = tasks.spawn(async { ("completed".to_owned(), Ok(())) });
    // Wait for actual task completion, not just a notification before return.
    tokio::time::timeout(Duration::from_secs(5), async {
        while !child.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("child completed");
    tasks
}

async fn select_success_first<T>(
    tasks: &mut JoinSet<(String, Result<()>)>,
    control: &mut watch::Receiver<T>,
) -> String {
    assert!(control.has_changed().unwrap_or(true));
    // Both branches are ready. Deliberately take the ordering that caused the
    // race, then exercise the same completion helper as the production arms.
    tokio::select! {
        biased;
        joined = tasks.join_next() => {
            let (label, result) = joined.expect("child").expect("join");
            result.expect("success");
            label
        }
        _ = control.changed() => panic!("completed child was not ready"),
    }
}

async fn assert_orderly_completion<T>(
    mut tasks: JoinSet<(String, Result<()>)>,
    control: &mut watch::Receiver<T>,
    should_stop: impl FnOnce(&T) -> bool,
) {
    let (release, wait) = oneshot::channel();
    let (finished, did_finish) = oneshot::channel();
    tasks.spawn(async move {
        wait.await.expect("release sibling");
        finished.send(()).expect("report sibling completion");
        ("sibling".to_owned(), Ok(()))
    });
    let label = select_success_first(&mut tasks, control).await;
    let completion = finish_server_tasks_after_success(tasks, &label, control, should_stop);
    tokio::pin!(completion);
    // Poll once while the sibling is gated: success must wait, not abort it.
    assert!(
        std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(completion.as_mut(), cx))
        })
        .await
        .is_pending()
    );
    release.send(()).expect("sibling not aborted");
    tokio::time::timeout(Duration::from_secs(5), completion)
        .await
        .expect("drain completed")
        .expect("orderly completion");
    did_finish.await.expect("sibling finished normally");
}

async fn assert_pending<F: std::future::Future>(mut future: std::pin::Pin<&mut F>) {
    assert!(
        std::future::poll_fn(|cx| { std::task::Poll::Ready(future.as_mut().poll(cx)) })
            .await
            .is_pending()
    );
}

async fn assert_supervisor_stop<T: Clone>(running: T, stop: T, should_stop: fn(&T) -> bool) {
    for empty in [false, true] {
        for close_sender in [false, true] {
            let (sender, control) = watch::channel(running.clone());
            let mut tasks = JoinSet::new();
            let (release, wait) = oneshot::channel();
            let (finished, did_finish) = oneshot::channel();
            if !empty {
                tasks.spawn(async move {
                    wait.await.expect("release child");
                    finished.send(()).expect("report completion");
                    ("gated".to_owned(), Ok(()))
                });
            }
            let supervision = await_server_tasks(tasks, control, should_stop, "no tasks");
            tokio::pin!(supervision);
            assert_pending(supervision.as_mut()).await;
            assert!(sender.send(running.clone()).is_ok(), "still supervising");
            assert_pending(supervision.as_mut()).await;
            if close_sender {
                drop(sender);
            } else {
                assert!(sender.send(stop.clone()).is_ok(), "request stop");
            }
            if !empty {
                // Stop must drain the gated child, not cancel it or return early.
                assert_pending(supervision.as_mut()).await;
                release.send(()).expect("child not aborted");
            }
            tokio::time::timeout(Duration::from_secs(5), supervision)
                .await
                .expect("supervisor completed")
                .expect("orderly stop");
            if !empty {
                did_finish.await.expect("child finished normally");
            }
        }
    }
}

#[tokio::test]
async fn supervisor_waits_and_drains_for_both_control_types() {
    assert_supervisor_stop(false, true, |stop| *stop).await;
    for stop in [SidecarControl::Stop, SidecarControl::ExportForUpgrade] {
        assert_supervisor_stop(SidecarControl::Running, stop, |mode| mode.should_stop()).await;
    }
}

async fn assert_supervisor_success_race<T>(stop: T, should_stop: fn(&T) -> bool) {
    let mut tasks = ready_success().await;
    let (release, wait) = oneshot::channel();
    tasks.spawn(async move {
        wait.await.expect("release sibling");
        ("sibling".to_owned(), Ok(()))
    });
    let (_sender, control) = watch::channel(stop);
    // No changed() notification: only the completed child is ready. The
    // supervisor must inspect the current control value and drain its sibling.
    let supervision = await_server_tasks(tasks, control, should_stop, "no tasks");
    tokio::pin!(supervision);
    assert_pending(supervision.as_mut()).await;
    release.send(()).expect("sibling not aborted");
    tokio::time::timeout(Duration::from_secs(5), supervision)
        .await
        .expect("drain completed")
        .expect("current stop permits success");
}

#[tokio::test]
async fn supervisor_success_checks_current_stop_for_both_control_types() {
    assert_supervisor_success_race(true, |stop| *stop).await;
    for stop in [SidecarControl::Stop, SidecarControl::ExportForUpgrade] {
        assert_supervisor_success_race(stop, |mode| mode.should_stop()).await;
    }
}

async fn assert_supervisor_errors<T: Clone>(running: T, stop: T, should_stop: fn(&T) -> bool) {
    for stopping in [false, true] {
        for failure in 0..3 {
            if stopping && failure == 0 {
                continue; // Successful exits during stop are tested above.
            }
            let (sender, mut control) = watch::channel(running.clone());
            if stopping {
                assert!(sender.send(stop.clone()).is_ok(), "request stop");
                control.borrow_and_update(); // Force the join/completion path.
            }
            let mut tasks = JoinSet::new();
            let (guard, dropped) = oneshot::channel::<()>();
            tasks.spawn(async move {
                let _guard = guard;
                std::future::pending::<()>().await;
                ("pending sibling".to_owned(), Ok(()))
            });
            tasks.spawn(async move {
                assert_ne!(failure, 2, "child panic");
                let result = if failure == 1 {
                    Err(anyhow::anyhow!("child failure"))
                } else {
                    Ok(())
                };
                ("child".to_owned(), result)
            });
            let err = tokio::time::timeout(
                Duration::from_secs(5),
                await_server_tasks(tasks, control, should_stop, "no tasks"),
            )
            .await
            .expect("supervisor completed")
            .expect_err("unexpected success or failure is fatal");
            match failure {
                0 => assert_eq!(err.to_string(), "child exited"),
                1 => assert_eq!(format!("{err:#}"), "child failed: child failure"),
                _ => {
                    assert!(err.to_string().starts_with("task join failed:"));
                    assert!(err.to_string().contains("child panic"));
                }
            }
            tokio::time::timeout(Duration::from_secs(5), dropped)
                .await
                .expect("sibling aborted")
                .expect_err("sibling guard dropped without completion");
        }
    }
}

#[tokio::test]
async fn supervisor_preserves_errors_and_aborts_siblings_for_both_control_types() {
    assert_supervisor_errors(false, true, |stop| *stop).await;
    assert_supervisor_errors(SidecarControl::Running, SidecarControl::Stop, |mode| {
        mode.should_stop()
    })
    .await;
}

#[tokio::test]
async fn empty_server_set_wait_exits_on_stop_request() {
    let (sender, mut shutdown) = watch::channel(false);
    sender.send(true).expect("request shutdown");
    tokio::time::timeout(
        Duration::from_secs(5),
        wait_for_empty_server_set_stop(&mut shutdown, |stop| *stop),
    )
    .await
    .expect("TCP stop request exits");

    let (sender, mut control) = watch::channel(SidecarControl::Running);
    sender
        .send(SidecarControl::Stop)
        .expect("request sidecar stop");
    tokio::time::timeout(
        Duration::from_secs(5),
        wait_for_empty_server_set_stop(&mut control, |mode| mode.should_stop()),
    )
    .await
    .expect("sidecar stop request exits");
}

#[tokio::test]
async fn empty_server_set_wait_exits_on_sender_closure() {
    let (sender, mut shutdown) = watch::channel(false);
    drop(sender);
    tokio::time::timeout(
        Duration::from_secs(5),
        wait_for_empty_server_set_stop(&mut shutdown, |stop| *stop),
    )
    .await
    .expect("closed TCP sender exits");

    let (sender, mut control) = watch::channel(SidecarControl::Running);
    drop(sender);
    tokio::time::timeout(
        Duration::from_secs(5),
        wait_for_empty_server_set_stop(&mut control, |mode| mode.should_stop()),
    )
    .await
    .expect("closed sidecar sender exits");
}

#[tokio::test]
async fn tcp_success_with_ready_shutdown_or_closed_sender_drains() {
    for close_sender in [false, true] {
        let tasks = ready_success().await;
        let (sender, mut shutdown) = watch::channel(false);
        if close_sender {
            drop(sender);
        } else {
            sender.send(true).expect("request shutdown");
        }
        assert_orderly_completion(tasks, &mut shutdown, |stop| *stop).await;
    }
}

#[tokio::test]
async fn sidecar_success_with_ready_stop_export_or_closed_sender_drains() {
    for mode in [
        Some(SidecarControl::Stop),
        Some(SidecarControl::ExportForUpgrade),
        None,
    ] {
        let tasks = ready_success().await;
        let (sender, mut control) = watch::channel(SidecarControl::Running);
        if let Some(mode) = mode {
            sender.send(mode).expect("request stop/export");
        } else {
            drop(sender);
        }
        assert_orderly_completion(tasks, &mut control, |mode| mode.should_stop()).await;
    }
}

#[tokio::test]
async fn successful_exit_while_running_is_unexpected() {
    let mut tasks = ready_success().await;
    let (_sender, control) = watch::channel(false);
    let (label, result) = tasks.join_next().await.unwrap().unwrap();
    result.unwrap();
    let err = finish_server_tasks_after_success(tasks, &label, &control, |stop| *stop)
        .await
        .expect_err("TCP exit while running");
    assert_eq!(err.to_string(), "completed exited");

    let tasks = ready_success().await;
    let (_sender, control) = watch::channel(SidecarControl::Running);
    let err = await_exportable_sidecar_tasks(tasks, control)
        .await
        .expect_err("sidecar exit while running");
    assert_eq!(err.to_string(), "completed exited");
}

#[tokio::test]
async fn exportable_sidecar_success_checks_current_stop_not_local_mode() {
    for mode in [SidecarControl::Stop, SidecarControl::ExportForUpgrade] {
        let tasks = ready_success().await;
        let (sender, mut control) = watch::channel(SidecarControl::Running);
        sender.send(mode).expect("request stop/export");
        // Make changed() pending so the real supervisor must process the
        // successful join while its local stop_mode is still Running.
        assert_eq!(*control.borrow_and_update(), mode);
        tokio::time::timeout(
            Duration::from_secs(5),
            await_exportable_sidecar_tasks(tasks, control),
        )
        .await
        .expect("supervisor completed")
        .expect("current stop request permits success");
    }
}

#[tokio::test]
async fn drain_preserves_child_and_join_errors_during_stop() {
    let (sender, control) = watch::channel(false);
    sender.send(true).unwrap();
    let mut tasks = JoinSet::new();
    tasks.spawn(async { ("failing".to_owned(), Err(anyhow::anyhow!("child failure"))) });
    let err = finish_server_tasks_after_success(tasks, "completed", &control, |stop| *stop)
        .await
        .expect_err("child error remains fatal");
    assert_eq!(format!("{err:#}"), "failing failed: child failure");

    let mut tasks = JoinSet::new();
    tasks.spawn(async { panic!("child panic") });
    let err = finish_server_tasks_after_success(tasks, "completed", &control, |stop| *stop)
        .await
        .expect_err("join error remains fatal");
    assert!(err.to_string().starts_with("task join failed:"));
    assert!(err.to_string().contains("child panic"));
}

#[tokio::test]
async fn exportable_sidecar_errors_remain_fatal_with_stop_ready() {
    for panic in [false, true] {
        let (sender, control) = watch::channel(SidecarControl::Running);
        sender.send(SidecarControl::Stop).unwrap();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            assert!(!panic, "sidecar panic");
            ("sidecar".to_owned(), Err(anyhow::anyhow!("child failure")))
        });
        let err = await_exportable_sidecar_tasks(tasks, control)
            .await
            .expect_err("errors remain fatal during stop");
        if panic {
            assert!(err.to_string().starts_with("task join failed:"));
        } else {
            assert_eq!(format!("{err:#}"), "sidecar failed: child failure");
        }
    }
}
