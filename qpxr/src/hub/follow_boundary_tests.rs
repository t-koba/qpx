use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

struct TrackedPayload {
    data: [u8; 32],
    drops: Arc<AtomicUsize>,
}

impl AsRef<[u8]> for TrackedPayload {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for TrackedPayload {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn follow_boundary_conversion_releases_payloads_and_keeps_sequences() {
    let drops = Arc::new(AtomicUsize::new(0));
    let snapshot = HistorySnapshot {
        published_seq: 5,
        entries: [0u64, 2, 5]
            .into_iter()
            .map(|seq| SequencedBlock {
                seq,
                bytes: Bytes::from_owner(TrackedPayload {
                    data: [seq as u8; 32],
                    drops: drops.clone(),
                }),
            })
            .collect(),
    };
    let handoff = snapshot.blocks();
    assert_eq!(drops.load(Ordering::SeqCst), 0, "handoff owns its clones");

    let boundary = snapshot.into_boundary();
    drop(handoff);

    assert_eq!(
        drops.load(Ordering::SeqCst),
        3,
        "post-handoff boundary must not retain payload allocations"
    );
    assert!(!boundary.is_already_sent(1));
    assert!(boundary.is_already_sent(2));
    assert!(!boundary.is_already_sent(6));
    assert!(!boundary.is_past(5));
    assert!(boundary.is_past(6));
}
