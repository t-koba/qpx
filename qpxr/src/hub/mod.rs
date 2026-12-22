use anyhow::{Result, anyhow};
use bytes::Bytes;
use qpx_core::exporter::{CaptureDirection, CapturePlane};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, RwLock, broadcast, mpsc};
use tokio::task::spawn_blocking;
use tracing::warn;

const MAX_SEQUENCE_KEYS: usize = 100_000;
const SEQUENCE_GC_INTERVAL_NANOS: u64 = 5_000_000_000;

#[derive(Clone)]
pub(crate) struct ExporterHub {
    pub(super) sequences: Arc<Mutex<SequencesState>>,
    pub(super) history: Arc<RwLock<HistoryState>>,
    file_sink: Option<mpsc::Sender<Bytes>>,
    pub(super) live_tx: broadcast::Sender<SequencedBlock>,
    history_limit_bytes: usize,
    history_limit_age: Duration,
    pub(super) pcap_preface: Arc<Vec<u8>>,
    pub(super) max_payload_bytes: usize,
}

pub(super) struct SequencesState {
    pub(super) sequences: HashMap<SequenceKey, SequenceState>,
    sequences_last_gc_unix_nanos: u64,
}

pub(super) struct HistoryState {
    history: VecDeque<HistoryItem>,
    history_bytes: usize,
    next_seq: u64,
}

struct HistoryItem {
    seq: u64,
    ts_unix_nanos: u64,
    bytes: Bytes,
}

/// Capacity of the live broadcast ring. It also bounds FOLLOW's initial
/// handoff work, independent of the lifetime publication sequence.
pub(super) const LIVE_CHANNEL_CAPACITY: usize = 4096;

/// A live publication tagged with its history position so FOLLOW can skip
/// the overlap between its pre-read subscription and its snapshot.
#[derive(Clone, Debug)]
pub(super) struct SequencedBlock {
    pub(super) seq: u64,
    pub(super) bytes: Bytes,
}

/// A history read plus the boundary FOLLOW needs for exactly-once handoff.
pub(super) struct HistorySnapshot {
    pub(super) entries: Vec<SequencedBlock>,
    /// Last publication sequence observed while the history lock was held,
    /// including blocks that history did not retain.
    pub(super) published_seq: u64,
}

impl HistorySnapshot {
    pub(super) fn blocks(&self) -> Vec<Bytes> {
        self.entries
            .iter()
            .map(|entry| entry.bytes.clone())
            .collect()
    }

    /// Called after the handoff writes finish: keeps only the sequence
    /// membership FOLLOW needs for overlap suppression and releases every
    /// cloned payload so an evicted capture is no longer pinned by this
    /// subscription.
    pub(super) fn into_boundary(self) -> FollowBoundary {
        FollowBoundary {
            seqs: self.entries.into_iter().map(|entry| entry.seq).collect(),
            max_seq: Some(self.published_seq),
        }
    }
}

/// Sequence-only state left after the FOLLOW handoff. It can suppress
/// duplicates from the pre-read subscription without owning capture bytes.
pub(super) struct FollowBoundary {
    seqs: Vec<u64>,
    max_seq: Option<u64>,
}

impl FollowBoundary {
    /// A FOLLOW client only needs to skip sequences actually present in the
    /// snapshot. Timestamp filtering can leave interior gaps, and history
    /// eviction can remove earlier blocks still queued in the live subscription.
    /// History is append-only by sequence and filtering preserves that order,
    /// so membership is a binary search rather than a scan of the whole history.
    pub(super) fn is_already_sent(&self, seq: u64) -> bool {
        self.seqs.binary_search(&seq).is_ok()
    }

    /// Live publications are ordered by seq, so one past the handoff maximum
    /// means no later publication can belong to the snapshot.
    pub(super) fn is_past(&self, seq: u64) -> bool {
        self.max_seq.is_none_or(|max| seq > max)
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct SequenceKey {
    pub(super) session_id: String,
    pub(super) plane: CapturePlane,
    pub(super) direction: CaptureDirection,
}

#[derive(Clone, Copy)]
pub(super) struct SequenceState {
    pub(super) next: u32,
    pub(super) last_seen_unix_nanos: u64,
}

struct RotatingFileSink {
    dir: PathBuf,
    rotate_bytes: u64,
    current_size: u64,
    index: u64,
    file: File,
    preface: Arc<Vec<u8>>,
    blocks_since_flush: usize,
}

impl ExporterHub {
    pub(crate) fn new(
        save_dir: Option<PathBuf>,
        rotate_bytes: u64,
        history_limit_bytes: usize,
        history_limit_age: Duration,
        pcap_preface: Arc<Vec<u8>>,
        max_payload_bytes: usize,
    ) -> Result<Self> {
        let file_sink = match save_dir {
            Some(dir) => {
                const FILE_SINK_QUEUE: usize = 4096;
                let sink = RotatingFileSink::new(dir, rotate_bytes.max(1), pcap_preface.clone())?;
                let (tx, mut rx) = mpsc::channel::<Bytes>(FILE_SINK_QUEUE);
                spawn_blocking(move || {
                    let mut sink = sink;
                    while let Some(block) = rx.blocking_recv() {
                        if let Err(err) = sink.write_block(block.as_ref()) {
                            warn!(error = ?err, "failed to persist pcapng block");
                        }
                    }
                });
                Some(tx)
            }
            None => None,
        };
        let (live_tx, _) = broadcast::channel::<SequencedBlock>(LIVE_CHANNEL_CAPACITY);
        Ok(Self {
            sequences: Arc::new(Mutex::new(SequencesState {
                sequences: HashMap::new(),
                sequences_last_gc_unix_nanos: 0,
            })),
            history: Arc::new(RwLock::new(HistoryState {
                history: VecDeque::new(),
                history_bytes: 0,
                next_seq: 0,
            })),
            file_sink,
            live_tx,
            history_limit_bytes,
            history_limit_age,
            pcap_preface,
            max_payload_bytes,
        })
    }

    pub(super) async fn publish_encoded_block(&self, ts_unix_nanos: u64, encoded: Bytes) {
        {
            let mut history = self.history.write().await;
            let seq = self.push_history_locked(&mut history, ts_unix_nanos, encoded.clone());
            // Publish to live subscribers in the same critical section as
            // the history push so both orders always agree; broadcast::send
            // is synchronous and never blocks. FOLLOW relies on this shared
            // order for its exactly-once handoff.
            let _ = self.live_tx.send(SequencedBlock {
                seq,
                bytes: encoded.clone(),
            });
        }
        if let Some(tx) = self.file_sink.as_ref()
            && let Err(err) = tx.try_send(encoded)
        {
            warn!(error = ?err, "pcapng file sink dropped block");
        }
    }

    fn push_history_locked(
        &self,
        state: &mut HistoryState,
        ts_unix_nanos: u64,
        bytes: Bytes,
    ) -> u64 {
        let seq = state.next_seq;
        state.next_seq = state.next_seq.saturating_add(1);
        if self.history_limit_bytes == 0 {
            return seq;
        }
        state.history_bytes += bytes.len();
        state.history.push_back(HistoryItem {
            seq,
            ts_unix_nanos,
            bytes,
        });
        self.evict_history_locked(state, ts_unix_nanos);
        seq
    }

    fn evict_history_locked(&self, state: &mut HistoryState, now_unix_nanos: u64) {
        let history_limit_nanos = duration_as_saturating_nanos(self.history_limit_age);
        let min_ts = now_unix_nanos.saturating_sub(history_limit_nanos);
        while let Some(front) = state.history.front() {
            if front.ts_unix_nanos >= min_ts {
                break;
            }
            if let Some(old) = state.history.pop_front() {
                state.history_bytes = state.history_bytes.saturating_sub(old.bytes.len());
            }
        }
        while state.history_bytes > self.history_limit_bytes {
            if let Some(old) = state.history.pop_front() {
                state.history_bytes = state.history_bytes.saturating_sub(old.bytes.len());
            } else {
                break;
            }
        }
    }

    pub(super) async fn history_snapshot(&self) -> HistorySnapshot {
        // Age is enforced at read time as well: eviction otherwise runs
        // only on publish, so an idle hub would serve captures older than
        // --history-secs indefinitely. Storage is still reclaimed on the
        // next publish; the byte cap bounds idle retention.
        let now_unix_nanos = system_now_unix_nanos();
        let min_ts =
            now_unix_nanos.saturating_sub(duration_as_saturating_nanos(self.history_limit_age));
        let state = self.history.read().await;
        let entries = state
            .history
            .iter()
            .filter(|item| item.ts_unix_nanos >= min_ts)
            .map(|item| SequencedBlock {
                seq: item.seq,
                bytes: item.bytes.clone(),
            })
            .collect();
        HistorySnapshot {
            entries,
            published_seq: state.next_seq.saturating_sub(1),
        }
    }

    pub(super) fn gc_sequences_locked(&self, state: &mut SequencesState, now_unix_nanos: u64) {
        if state.sequences.len() <= MAX_SEQUENCE_KEYS
            && now_unix_nanos.saturating_sub(state.sequences_last_gc_unix_nanos)
                < SEQUENCE_GC_INTERVAL_NANOS
        {
            return;
        }
        state.sequences_last_gc_unix_nanos = now_unix_nanos;

        let cutoff =
            now_unix_nanos.saturating_sub(duration_as_saturating_nanos(self.history_limit_age));
        state
            .sequences
            .retain(|_, v| v.last_seen_unix_nanos >= cutoff);

        if state.sequences.len() > MAX_SEQUENCE_KEYS {
            warn!(
                sequences = state.sequences.len(),
                max = MAX_SEQUENCE_KEYS,
                "sequence state too large; clearing"
            );
            state.sequences.clear();
        }
    }
}

impl RotatingFileSink {
    fn new(dir: PathBuf, rotate_bytes: u64, preface: Arc<Vec<u8>>) -> Result<Self> {
        ensure_dir_secure(&dir)?;
        let tmp = dir.join(".bootstrap.tmp");
        let file = open_secure_file(&tmp)?;
        let mut sink = Self {
            dir,
            rotate_bytes,
            current_size: 0,
            index: 0,
            file,
            preface,
            blocks_since_flush: 0,
        };
        sink.rotate()?;
        let _ = fs::remove_file(tmp);
        Ok(sink)
    }

    fn write_block(&mut self, block: &[u8]) -> Result<()> {
        const FLUSH_EVERY_BLOCKS: usize = 128;
        let block_len = block.len() as u64;
        if should_rotate_capture_file(self.current_size, block_len, self.rotate_bytes) {
            self.rotate()?;
        }
        self.file.write_all(block)?;
        self.current_size = self.current_size.saturating_add(block_len);
        self.blocks_since_flush = self.blocks_since_flush.saturating_add(1);
        if self.blocks_since_flush >= FLUSH_EVERY_BLOCKS {
            self.file.flush()?;
            self.blocks_since_flush = 0;
        }
        Ok(())
    }

    fn rotate(&mut self) -> Result<()> {
        self.rotate_at(time::OffsetDateTime::from(std::time::SystemTime::now()))
    }

    fn rotate_at(&mut self, now: time::OffsetDateTime) -> Result<()> {
        let mut index = self.index;
        let (index, file) = loop {
            let next = index
                .checked_add(1)
                .ok_or_else(|| anyhow!("capture file index exhausted"))?;
            let path = self.dir.join(capture_file_name(now, next));
            match qpx_core::secure_file::open_secure_new_file(&path) {
                Ok(file) => break (next, file),
                Err(qpx_core::secure_file::SecureFileError::Open { source, .. })
                    if source.kind() == std::io::ErrorKind::AlreadyExists =>
                {
                    index = next;
                }
                Err(err) => {
                    return Err(anyhow!(
                        "failed to create secure pcapng file {}: {err}",
                        path.display()
                    ));
                }
            }
        };
        self.index = index;
        self.file = file;
        self.current_size = 0;
        self.file.write_all(&self.preface)?;
        self.file.flush()?;
        self.current_size = self.preface.len() as u64;
        self.blocks_since_flush = 0;
        Ok(())
    }
}

fn capture_file_name(now: time::OffsetDateTime, index: u64) -> String {
    format!(
        "capture-{:04}{:02}{:02}{:02}{:02}{:02}-{:06}.pcapng",
        now.year(),
        now.month() as u8,
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        index
    )
}

fn system_now_unix_nanos() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

fn duration_as_saturating_nanos(duration: Duration) -> u64 {
    duration.as_nanos().min(u64::MAX as u128) as u64
}

fn should_rotate_capture_file(current_size: u64, block_len: u64, rotate_bytes: u64) -> bool {
    current_size > 0
        && current_size
            .checked_add(block_len)
            .map(|size| size > rotate_bytes)
            .unwrap_or(true)
}

fn ensure_dir_secure(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        qpx_core::secure_dir::ensure_private_dir(dir, "save dir")?;
    }
    #[cfg(not(unix))]
    {
        use anyhow::Context;
        ensure_not_symlink(dir, "save dir")?;
        fs::create_dir_all(dir).with_context(|| format!("failed to create {}", dir.display()))?;
    }
    Ok(())
}

fn open_secure_file(path: &Path) -> Result<File> {
    qpx_core::secure_file::open_secure_output_file(path).map_err(|err| {
        anyhow!(
            "failed to open secure pcapng file {}: {err}",
            path.display()
        )
    })
}

#[cfg(not(unix))]
fn ensure_not_symlink(path: &Path, label: &str) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(anyhow!("{label} must not be a symlink: {}", path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod history_age_tests;

#[cfg(test)]
mod follow_handoff_tests;

#[cfg(test)]
mod follow_boundary_tests;
