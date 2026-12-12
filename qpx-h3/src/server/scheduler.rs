//! Initial-urgency admission scheduling for the qpx-H3 server path.
//!
//! Only the initial RFC 9218 `Priority` urgency (`u`, default 3) observed in
//! the request HEADERS influences which already-accepted request takes the
//! next free processing slot. The incremental flag (`i`) is intentionally
//! ignored here: it never drives response-byte fairness. Dynamic
//! `PRIORITY_UPDATE` frames are still tracked for observation via
//! [`crate::protocol::PriorityUpdates`] but do not reorder queued admissions.
//!
//! The queue is bounded by the existing per-connection
//! `max_concurrent_streams_per_connection` budget (no new knob): decode permits
//! travel with queued admissions, so the number of decoding plus queued
//! streams never exceeds a fixed multiple of that budget. Selection is FIFO
//! within one urgency level and strictly prefers lower urgency values until an urgency has been
//! bypassed for [`MAX_ADMISSION_BYPASS`] consecutive admissions. That urgency
//! then becomes fairness-eligible; the oldest eligible queue wins. With eight
//! urgency levels, at most seven already-eligible buckets can take a turn
//! before a continuously waiting bucket, giving a maximum of 15 bypasses.

use std::collections::VecDeque;

/// Consecutive bypasses after which a waiting urgency becomes eligible for a
/// fairness turn. Up to seven other eligible urgency buckets may be served
/// first, so the maximum total bypass bound is 15 admissions.
pub(crate) const MAX_ADMISSION_BYPASS: usize = 8;

struct Queued<T> {
    seq: u64,
    task: T,
}

/// Bounded initial-urgency admission queue.
///
/// urgency `0` is most urgent, `7` least; values above `7` are clamped to `7`.
/// `seq` is the per-connection accept order and breaks ties within one
/// urgency level (FIFO). The `i` parameter is never consulted.
pub(crate) struct AdmissionQueue<T> {
    queues: [VecDeque<Queued<T>>; 8],
    waits: [usize; 8],
}

impl<T> AdmissionQueue<T> {
    pub(crate) fn new() -> Self {
        Self {
            queues: std::array::from_fn(|_| VecDeque::new()),
            waits: [0; 8],
        }
    }

    pub(crate) fn enqueue(&mut self, task: T, urgency: u8, seq: u64) {
        let idx = urgency.min(7) as usize;
        // Keep FIFO by accept order (`seq`) even when concurrent head decodes
        // complete out of order. The queue stays small (bounded by the pending
        // budget), so a linear insert is cheap and keeps the front the oldest.
        let queue = &mut self.queues[idx];
        let pos = queue
            .iter()
            .position(|queued| queued.seq > seq)
            .unwrap_or(queue.len());
        queue.insert(pos, Queued { seq, task });
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.queues.iter().all(|q| q.is_empty())
    }

    /// Selects the next queued task.
    ///
    /// Prefers the lowest urgency value with FIFO within that urgency. A
    /// continuously waiting urgency becomes eligible after
    /// [`MAX_ADMISSION_BYPASS`] bypasses; among eligible queues the oldest
    /// head is served first, bounding total bypasses to 15 across eight levels.
    pub(crate) fn next_task(&mut self) -> Option<T> {
        let best = self.queues.iter().position(|q| !q.is_empty())?;
        // Oldest continuously waiting urgency that hit the bypass bound wins
        // over urgency preference. Scanning eight fixed queues keeps memory
        // bounded while guaranteeing every queued urgency bounded progress.
        let mut victim: Option<usize> = None;
        let mut victim_seq = u64::MAX;
        for (idx, queue) in self.queues.iter().enumerate() {
            if queue.is_empty() {
                continue;
            }
            if self.waits[idx] < MAX_ADMISSION_BYPASS {
                continue;
            }
            if let Some(front) = queue.front()
                && front.seq < victim_seq
            {
                victim_seq = front.seq;
                victim = Some(idx);
            }
        }
        let chosen = victim.unwrap_or(best);
        let task = self.queues[chosen].pop_front().map(|queued| queued.task);
        // The served urgency restarts its wait; every other urgency that is
        // still waiting accrues one more bypass, while empty urgencies stay
        // at zero so later arrivals start fresh.
        for (idx, queue) in self.queues.iter().enumerate() {
            if idx == chosen || queue.is_empty() {
                self.waits[idx] = 0;
            } else {
                self.waits[idx] = self.waits[idx].saturating_add(1);
            }
        }
        task
    }
}

#[cfg(test)]
mod tests {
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
}
