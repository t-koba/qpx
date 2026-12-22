use super::*;

#[tokio::test]
async fn buffered_priority_update_does_not_change_admission_bucket() {
    use crate::protocol::{FRAME_PRIORITY_UPDATE_REQUEST, PeerControlState, StreamPriority};

    let control = PeerControlState::default();
    let mut payload = vec![4];
    payload.extend_from_slice(b"u=0, i=?1");
    control
        .handle_control_frame(FRAME_PRIORITY_UPDATE_REQUEST, &payload, false)
        .await
        .unwrap();

    let (admission_priority, _guard) = control.register_server_request(
        4,
        Some(StreamPriority {
            urgency: 7,
            incremental: false,
        }),
    );
    assert_eq!(
        control.latest_priority_for_request(4),
        Some(StreamPriority {
            urgency: 0,
            incremental: true,
        })
    );

    let mut queue = AdmissionQueue::new();
    queue.enqueue("header", admission_priority.urgency, 0);
    queue.enqueue("default", 3, 1);
    assert_eq!(queue.next_task(), Some("default"));
    assert_eq!(queue.next_task(), Some("header"));
}

#[test]
fn prefers_urgency_and_preserves_fifo_within_urgency() {
    let mut queue = AdmissionQueue::new();
    queue.enqueue("low-first", 7, 0);
    queue.enqueue("high", 0, 1);
    queue.enqueue("low-second", 7, 2);
    queue.enqueue("default", 3, 3);

    assert_eq!(queue.next_task(), Some("high"));
    assert_eq!(queue.next_task(), Some("default"));
    assert_eq!(queue.next_task(), Some("low-first"));
    assert_eq!(queue.next_task(), Some("low-second"));
    assert_eq!(queue.next_task(), None);
}

#[test]
fn equal_urgency_preserves_accept_order_when_decodes_complete_out_of_order() {
    let mut queue = AdmissionQueue::new();
    // Enqueue order opposes accept order (`seq`): concurrent decodes may
    // complete in either order, but admission must stay FIFO by `seq`.
    queue.enqueue("second", 3, 1);
    queue.enqueue("first", 3, 0);
    assert_eq!(queue.next_task(), Some("first"));
    assert_eq!(queue.next_task(), Some("second"));
}

#[test]
fn clamps_out_of_range_urgency_to_least_urgent() {
    let mut queue = AdmissionQueue::new();
    queue.enqueue("clamped", 255, 0);
    queue.enqueue("urgent", 0, 1);
    assert_eq!(queue.next_task(), Some("urgent"));
    assert_eq!(queue.next_task(), Some("clamped"));
}

#[test]
fn low_urgency_makes_progress_under_sustained_high_arrivals() {
    let mut queue = AdmissionQueue::new();
    queue.enqueue("low", 7, 0);
    // Simulate a sustained burst of higher-urgency arrivals with later seq.
    for seq in 1..=(MAX_ADMISSION_BYPASS as u64 + 4) {
        queue.enqueue("high", 0, seq);
    }
    let mut seen_low_at: Option<usize> = None;
    let mut served = 0usize;
    while let Some(task) = queue.next_task() {
        if task == "low" {
            seen_low_at = Some(served);
            break;
        }
        served += 1;
    }
    let served_before_low = seen_low_at.expect("low urgency must be served");
    assert!(
        served_before_low <= MAX_ADMISSION_BYPASS,
        "low urgency waited {served_before_low} bypasses, bound is {MAX_ADMISSION_BYPASS}"
    );
}

#[test]
fn progress_is_bounded_with_multiple_starving_urgencies() {
    let mut queue: AdmissionQueue<&str> = AdmissionQueue::new();
    for urgency in 0..8 {
        let task = if urgency == 7 { "low" } else { "older" };
        queue.enqueue(task, urgency, urgency as u64);
    }

    let mut seq = 8u64;
    let mut bypasses = 0usize;
    loop {
        let task = queue.next_task().expect("low urgency must be served");
        if task == "low" {
            break;
        }
        bypasses += 1;
        queue.enqueue("high", 0, seq);
        seq += 1;
        assert!(
            bypasses <= MAX_ADMISSION_BYPASS + 7,
            "low urgency waited {bypasses} bypasses"
        );
    }
    assert!(bypasses <= MAX_ADMISSION_BYPASS + 7);
}

#[test]
fn bypass_counter_resets_once_oldest_is_served() {
    let mut queue = AdmissionQueue::new();
    queue.enqueue("low".to_string(), 7, 0);
    for seq in 1..=(MAX_ADMISSION_BYPASS as u64) {
        queue.enqueue(format!("high-{seq}"), 0, seq);
    }
    // Drain until the forced-fairness pick serves the oldest low request.
    let mut served_high = 0usize;
    while let Some(task) = queue.next_task() {
        if task == "low" {
            break;
        }
        served_high += 1;
    }
    assert_eq!(served_high, MAX_ADMISSION_BYPASS);
    // After the fairness pick the counter resets, so the next pick again
    // prefers urgency rather than sticking to old order.
    queue.enqueue("low-new".to_string(), 7, 100);
    queue.enqueue("high-new".to_string(), 0, 101);
    assert_eq!(queue.next_task(), Some("high-new".to_string()));
}

#[test]
fn later_low_arrival_still_bounded_when_highs_keep_arriving() {
    let mut queue: AdmissionQueue<&str> = AdmissionQueue::new();
    let mut seq = 0u64;
    // A high-urgency backlog arrives first and exceeds the bypass bound.
    for _ in 0..(MAX_ADMISSION_BYPASS + 4) {
        queue.enqueue("high", 0, seq);
        seq += 1;
    }
    // The low-urgency request arrives after the backlog.
    queue.enqueue("low", 7, seq);
    seq += 1;
    // High arrivals continue while draining: each admission is immediately
    // followed by a fresh high-urgency arrival with a later seq.
    let mut served_before_low = 0usize;
    loop {
        let task = queue.next_task().expect("low must eventually be served");
        if task == "low" {
            break;
        }
        served_before_low += 1;
        queue.enqueue("high", 0, seq);
        seq += 1;
        assert!(
            served_before_low <= MAX_ADMISSION_BYPASS,
            "later low starved by continuous highs: waited {served_before_low} bypasses, bound is {MAX_ADMISSION_BYPASS}"
        );
    }
    assert!(
        served_before_low <= MAX_ADMISSION_BYPASS,
        "later low waited {served_before_low} bypasses, bound is {MAX_ADMISSION_BYPASS}"
    );
}
