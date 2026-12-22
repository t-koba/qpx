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
mod tests;
