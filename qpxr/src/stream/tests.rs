use super::*;

#[test]
fn follow_handoff_drain_does_not_collect_new_publications() {
    let (tx, mut rx) = broadcast::channel::<SequencedBlock>(32);
    for seq in 0..3 {
        tx.send(SequencedBlock {
            seq,
            bytes: bytes::Bytes::from_static(b"initial"),
        })
        .expect("initial publication");
    }
    let published = std::sync::atomic::AtomicUsize::new(0);
    let publisher = tx.clone();
    let (queued, pending) = drain_live_handoff(&mut rx, Some(2), 32, || {
        let offset = published.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if offset < 4 {
            publisher
                .send(SequencedBlock {
                    seq: 3 + offset as u64,
                    bytes: bytes::Bytes::from_static(b"during handoff"),
                })
                .expect("publication during handoff");
        }
    });

    assert_eq!(
        queued.iter().map(|block| block.seq).collect::<Vec<_>>(),
        vec![0, 1, 2],
        "only the pre-existing live buffer belongs in the initial handoff"
    );
    assert_eq!(
        pending.map(|block| block.seq),
        Some(3),
        "the boundary-crossing publication must stay in the live stream"
    );
}

#[test]
fn follow_handoff_lag_exhausts_the_snapshot_budget() {
    let (tx, mut rx) = broadcast::channel::<SequencedBlock>(2);
    let publisher = tx.clone();
    let calls = std::cell::Cell::new(0u64);

    let (queued, pending) = drain_live_handoff(&mut rx, Some(1), 2, || {
        let call = calls.get() + 1;
        calls.set(call);
        if call <= 8 {
            for offset in 0..3 {
                publisher
                    .send(SequencedBlock {
                        seq: 10 + (call - 1) * 3 + offset,
                        bytes: bytes::Bytes::from_static(b"during handoff"),
                    })
                    .expect("publication during handoff");
            }
        }
    });

    assert!(
        calls.get() <= 3,
        "repeated lag must exhaust the fixed handoff budget, got {} receives",
        calls.get()
    );
    assert!(queued.is_empty(), "no in-range block survived the lag");
    assert_eq!(pending.map(|block| block.seq), None);
}

#[test]
fn follow_handoff_lag_budget_is_independent_of_sequence_number() {
    let (tx, mut rx) = broadcast::channel::<SequencedBlock>(2);
    let capacity = 2usize;
    let publisher = tx.clone();
    let calls = std::cell::Cell::new(0u64);
    let max_seq = 20_000u64;

    let (_queued, _pending) = drain_live_handoff(&mut rx, Some(max_seq), capacity, || {
        let call = calls.get() + 1;
        calls.set(call);
        if call <= 8 {
            for offset in 0..3 {
                publisher
                    .send(SequencedBlock {
                        seq: max_seq - 3 + (call - 1) * 3 + offset,
                        bytes: bytes::Bytes::from_static(b"during handoff"),
                    })
                    .expect("publication during handoff");
            }
        }
    });

    assert!(
        calls.get() <= capacity as u64 + 1,
        "handoff must be bounded by ring capacity, not lifetime sequence: {} receives",
        calls.get()
    );
}

#[test]
fn follow_handoff_merges_unretained_pre_snapshot_blocks() {
    let (tx, mut rx) = broadcast::channel::<SequencedBlock>(16);
    for (seq, payload) in [(41, b"A"), (42, b"B"), (43, b"C")] {
        tx.send(SequencedBlock {
            seq,
            bytes: bytes::Bytes::from_static(payload),
        })
        .expect("publication");
    }
    let snapshot = HistorySnapshot {
        entries: Vec::new(),
        published_seq: 42,
    };

    let (queued, pending) = drain_live_handoff(&mut rx, Some(snapshot.published_seq), 16, || {});
    assert_eq!(
        queued.iter().map(|block| block.seq).collect::<Vec<_>>(),
        vec![41, 42],
        "surviving pre-snapshot live blocks must be part of the handoff"
    );
    assert_eq!(pending.map(|block| block.seq), Some(43));
    assert_eq!(
        follow_handoff_blocks(&snapshot, queued),
        vec![
            bytes::Bytes::from_static(b"A"),
            bytes::Bytes::from_static(b"B")
        ]
    );

    let boundary = snapshot.into_boundary();
    assert!(!boundary.is_already_sent(41));
    assert!(!boundary.is_past(42));
    assert!(boundary.is_past(43));
}

#[test]
fn follow_handoff_blocks_preserves_evicted_block_order() {
    let snapshot = HistorySnapshot {
        published_seq: 1,
        entries: vec![SequencedBlock {
            seq: 1,
            bytes: bytes::Bytes::from_static(b"B"),
        }],
    };
    let queued = vec![
        SequencedBlock {
            seq: 0,
            bytes: bytes::Bytes::from_static(b"A"),
        },
        SequencedBlock {
            seq: 1,
            bytes: bytes::Bytes::from_static(b"B"),
        },
    ];

    assert_eq!(
        follow_handoff_blocks(&snapshot, queued),
        vec![
            bytes::Bytes::from_static(b"A"),
            bytes::Bytes::from_static(b"B")
        ],
        "handoff must stay ordered by sequence"
    );
}

#[test]
fn follow_handoff_blocks_keeps_queued_block_from_history_gap() {
    let snapshot = HistorySnapshot {
        published_seq: 2,
        entries: vec![
            SequencedBlock {
                seq: 0,
                bytes: bytes::Bytes::from_static(b"A"),
            },
            SequencedBlock {
                seq: 2,
                bytes: bytes::Bytes::from_static(b"C"),
            },
        ],
    };
    let queued = vec![
        SequencedBlock {
            seq: 0,
            bytes: bytes::Bytes::from_static(b"A"),
        },
        SequencedBlock {
            seq: 1,
            bytes: bytes::Bytes::from_static(b"B"),
        },
        SequencedBlock {
            seq: 2,
            bytes: bytes::Bytes::from_static(b"C"),
        },
    ];

    assert_eq!(
        follow_handoff_blocks(&snapshot, queued),
        vec![
            bytes::Bytes::from_static(b"A"),
            bytes::Bytes::from_static(b"B"),
            bytes::Bytes::from_static(b"C")
        ],
        "a gap in timestamp-filtered history must not suppress a queued live block"
    );
}

#[test]
fn parse_mode_accepts_follow() {
    assert!(matches!(
        parse_mode(b"MODE FOLLOW").unwrap(),
        StreamMode::Follow
    ));
}

#[test]
fn parse_mode_accepts_history() {
    assert!(matches!(
        parse_mode(b"MODE HISTORY").unwrap(),
        StreamMode::History
    ));
}

#[test]
fn parse_mode_accepts_live() {
    assert!(matches!(
        parse_mode(b"MODE LIVE").unwrap(),
        StreamMode::Live
    ));
}

#[test]
fn parse_mode_case_insensitive() {
    assert!(matches!(
        parse_mode(b"MODE follow").unwrap(),
        StreamMode::Follow
    ));
    assert!(matches!(
        parse_mode(b"MODE Live").unwrap(),
        StreamMode::Live
    ));
}

#[test]
fn parse_mode_without_prefix() {
    assert!(matches!(parse_mode(b"FOLLOW").unwrap(), StreamMode::Follow));
}

#[test]
fn parse_mode_rejects_unknown() {
    assert!(parse_mode(b"MODE INVALID").is_err());
}

#[test]
fn parse_mode_trims_whitespace() {
    assert!(matches!(
        parse_mode(b"  MODE FOLLOW  ").unwrap(),
        StreamMode::Follow
    ));
}

#[test]
fn follow_handoff_keeps_surviving_live_blocks_after_broadcast_lag() {
    let (tx, mut rx) = broadcast::channel::<SequencedBlock>(2);
    // The receiver never reads until after the buffer has overflowed.
    for seq in 0..5u64 {
        tx.send(SequencedBlock {
            seq,
            bytes: bytes::Bytes::from(vec![seq as u8]),
        })
        .expect("live publication");
    }

    let snapshot = HistorySnapshot {
        published_seq: 4,
        entries: vec![0, 2, 3, 4]
            .into_iter()
            .map(|seq| SequencedBlock {
                seq,
                bytes: bytes::Bytes::from(vec![seq as u8]),
            })
            .collect(),
    };
    let (queued, pending) = drain_live_handoff(&mut rx, Some(4), 16, || {});
    assert!(
        pending.is_none(),
        "lagged survivors are inside the snapshot"
    );
    let handoff = follow_handoff_blocks(&snapshot, queued);

    let seqs: Vec<u64> = handoff.iter().map(|bytes| bytes[0] as u64).collect();
    assert_eq!(
        seqs,
        vec![0, 2, 3, 4],
        "surviving live entries must merge with gapped history in publication order"
    );
}
