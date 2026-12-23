use memmap2::MmapMut;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::time::{sleep, timeout};

use doorbell::*;
use secure_fs::*;

type Result<T> = std::result::Result<T, ShmRingError>;

/// Error returned by shared-memory ring operations.
#[derive(Debug, thiserror::Error)]
pub enum ShmRingError {
    /// Underlying I/O failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// NUL byte in an OS string passed to a platform primitive.
    #[error(transparent)]
    Nul(#[from] std::ffi::NulError),
    /// Higher-level shared-memory backend failure.
    #[error(transparent)]
    Backend(#[from] anyhow::Error),
}

macro_rules! anyhow {
    ($($arg:tt)*) => {
        ShmRingError::Backend(anyhow::anyhow!($($arg)*))
    };
}

const HEADER_SIZE: usize = 80; // Ring header size (bytes)
const READ_IDX_OFFSET: usize = 0; // 8 bytes for read_idx (AtomicUsize)
const WRITE_IDX_OFFSET: usize = 8; // 8 bytes for write_idx (AtomicUsize)
const QUEUE_SIZE_OFFSET: usize = 16; // 8 bytes for queue capacity (AtomicUsize)
const INIT_STATE_OFFSET: usize = 24; // 4 bytes for init state (AtomicU32)
const MAGIC_OFFSET: usize = 32; // 8 bytes magic
const VERSION_OFFSET: usize = 40; // 4 bytes version (u32 LE)
const HEADER_LEN_OFFSET: usize = 44; // 4 bytes header size (u32 LE)
const MAX_MSG_BYTES_OFFSET: usize = 48; // 8 bytes max message size (AtomicUsize)
const CONSUMER_WAITING_OFFSET: usize = 56; // 4 bytes (AtomicU32)
const PRODUCER_WAITING_OFFSET: usize = 60; // 4 bytes (AtomicU32)
const PRODUCER_NEED_BYTES_OFFSET: usize = 64; // 8 bytes (AtomicUsize)

const INIT_STATE_UNINIT: u32 = 0;
const INIT_STATE_INITING: u32 = 1;
const INIT_STATE_READY: u32 = 2;

const SHM_MAGIC: [u8; 8] = *b"QPXSHM2\0";
const SHM_VERSION: u32 = 2;
const DOORBELL_POLL_MIN_INTERVAL: Duration = Duration::from_millis(1);
const DOORBELL_POLL_MAX_INTERVAL: Duration = Duration::from_millis(16);

// Shared-memory layout invariants:
// - every mapping is exactly HEADER_SIZE + capacity bytes;
// - header offsets stay aligned for AtomicUsize / AtomicU32 on supported targets;
// - init_or_validate_header gates all typed atomic references into the mmap;
// - only this module creates typed references from the mapping;
// - atomic typed access goes through atomic_usize_at / atomic_u32_at;
// - the payload area is always addressed through normal slices modulo the validated capacity.

/// Prevent pathological allocations if the ring gets corrupted or incorrectly sized.
const MAX_MESSAGE_BYTES: usize = 1024 * 1024; // 1 MiB

mod doorbell;
mod secure_fs;

/// Fixed-size shared-memory ring with async doorbells for producer/consumer use.
pub struct ShmRingBuffer {
    mmap: MmapMut,
    capacity: usize,
    data_doorbell: ShmDoorbell,
    space_doorbell: ShmDoorbell,
}

impl Drop for ShmRingBuffer {
    fn drop(&mut self) {
        // Best-effort cancellation safety: wake any blocked waiters so aborted tasks don't leave
        // blocking threads stuck in sem_wait/WaitForSingleObject indefinitely.
        let _ = self.data_doorbell.signal();
        let _ = self.space_doorbell.signal();
    }
}

impl ShmRingBuffer {
    /// Returns the default directory used for qpx shared-memory files.
    pub fn default_shm_dir() -> PathBuf {
        #[cfg(unix)]
        {
            std::env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .or_else(|| dirs_next::home_dir().map(|home| home.join(".qpx").join("run")))
                .unwrap_or_else(|| {
                    let user = std::env::var("USER").unwrap_or_else(|_| "local-user".to_string());
                    std::env::temp_dir().join(format!("qpx-{user}"))
                })
        }
        #[cfg(not(unix))]
        {
            std::env::temp_dir().join("qpx")
        }
    }

    /// Returns the default capture ring path.
    pub fn default_capture_shm_path() -> PathBuf {
        Self::default_shm_dir().join("capture.shm")
    }

    /// Creates or opens a ring at `path` with total file size `size_bytes`.
    pub fn create_or_open<P: AsRef<Path>>(path: P, size_bytes: usize) -> Result<Self> {
        if size_bytes <= HEADER_SIZE {
            return Err(anyhow!(
                "size_bytes must be larger than HEADER_SIZE ({})",
                HEADER_SIZE
            ));
        }

        let path = path.as_ref();
        let file = open_shm_file(path)?;
        let current_len = file.metadata()?.len() as usize;

        let capacity = size_bytes - HEADER_SIZE;

        if current_len == 0 {
            file.set_len(size_bytes as u64)?;
        } else if current_len != size_bytes {
            return Err(anyhow!(
                "Shared memory file size mismatch. Expected {}, found {}: {}",
                size_bytes,
                current_len,
                path.display()
            ));
        }

        // SAFETY: `file` is opened read/write, has been sized to exactly `size_bytes`, and
        // remains alive until the mapping is created. All typed access into the mapping is kept
        // inside this module and guarded by header validation below.
        let mut mmap = unsafe { MmapMut::map_mut(&file)? };
        init_or_validate_header(&mut mmap, capacity)?;
        let data_doorbell = ShmDoorbell::create_or_open(path, DoorbellKind::Data)?;
        let space_doorbell = ShmDoorbell::create_or_open(path, DoorbellKind::Space)?;
        Ok(Self {
            mmap,
            capacity,
            data_doorbell,
            space_doorbell,
        })
    }

    fn read_idx(&self) -> &AtomicUsize {
        atomic_usize_at(&self.mmap, READ_IDX_OFFSET)
    }

    fn write_idx(&self) -> &AtomicUsize {
        atomic_usize_at(&self.mmap, WRITE_IDX_OFFSET)
    }

    fn max_msg_bytes(&self) -> &AtomicUsize {
        atomic_usize_at(&self.mmap, MAX_MSG_BYTES_OFFSET)
    }

    fn consumer_waiting(&self) -> &AtomicU32 {
        atomic_u32_at(&self.mmap, CONSUMER_WAITING_OFFSET)
    }

    fn producer_waiting(&self) -> &AtomicU32 {
        atomic_u32_at(&self.mmap, PRODUCER_WAITING_OFFSET)
    }

    fn producer_need_bytes(&self) -> &AtomicUsize {
        atomic_usize_at(&self.mmap, PRODUCER_NEED_BYTES_OFFSET)
    }

    /// Try to write data to the ring buffer. Returns Ok(true) if successful, Ok(false) if full.
    pub fn try_push(&mut self, data: &[u8]) -> Result<bool> {
        self.try_push_vectored(&[data])
    }

    /// Try to write a message from multiple contiguous parts.
    ///
    /// This keeps callers that already own separate header/payload buffers from first
    /// materializing another temporary Vec before the ring copy.
    pub fn try_push_vectored(&mut self, parts: &[&[u8]]) -> Result<bool> {
        let msg_len = parts.iter().try_fold(0usize, |total, part| {
            total
                .checked_add(part.len())
                .ok_or_else(|| anyhow!("message length overflow"))
        })?;
        let required_space = msg_len
            .checked_add(4)
            .ok_or_else(|| anyhow!("message length overflow"))?; // 4 bytes for length prefix + payload

        let max_msg = self.max_msg_bytes().load(Ordering::Relaxed);
        if msg_len > max_msg {
            return Err(anyhow!(
                "Message too large for ring buffer (len={} max={})",
                msg_len,
                max_msg
            ));
        }
        if msg_len > u32::MAX as usize {
            return Err(anyhow!("Message length exceeds u32: {}", msg_len));
        }

        if required_space >= self.capacity {
            return Err(anyhow!("Message is larger than ring buffer capacity"));
        }

        let r = self.read_idx().load(Ordering::Acquire);
        let mut w = self.write_idx().load(Ordering::Acquire);

        let available_space = available_space(self.capacity, r, w);

        if available_space < required_space {
            return Ok(false); // Buffer is full
        }

        // We have enough space. Let's write the length prefix (4 bytes, little-endian)
        let len_bytes = (msg_len as u32).to_le_bytes();
        self.write_bytes_at(w, &len_bytes);
        w = (w + 4) % self.capacity;

        // Write the payload
        for part in parts.iter().filter(|part| !part.is_empty()) {
            self.write_bytes_at(w, part);
            w = (w + part.len()) % self.capacity;
        }

        // Publish the new write index
        self.write_idx().store(w, Ordering::Release);

        // A consumer may drain the last message after our initial index snapshot
        // and register while this write is being copied. Re-check the waiter flag
        // after publishing instead of gating notification on the stale `was_empty`.
        if self.consumer_waiting().swap(0, Ordering::AcqRel) == 1 {
            self.data_doorbell.signal()?;
        }

        Ok(true)
    }

    /// Try to read a message from the ring buffer. Returns Ok(Some(data)) if successful, Ok(None) if empty.
    pub fn try_pop(&mut self) -> Result<Option<Vec<u8>>> {
        let mut data = Vec::new();
        if self.try_pop_into(&mut data)? {
            Ok(Some(data))
        } else {
            Ok(None)
        }
    }

    /// Try to read a message into a caller-owned buffer.
    ///
    /// Returns `Ok(true)` when a message was read and `Ok(false)` when the ring is empty.
    /// Reusing `out` avoids one heap allocation per message in hot IPC/capture loops.
    pub fn try_pop_into(&mut self, out: &mut Vec<u8>) -> Result<bool> {
        let r = self.read_idx().load(Ordering::Acquire);
        let w = self.write_idx().load(Ordering::Acquire);

        if r == w {
            return Ok(false); // Buffer is empty
        }

        let unread_bytes = if w >= r { w - r } else { self.capacity - r + w };

        // We have data, first read the 4-byte length prefix
        let mut len_bytes = [0u8; 4];
        self.read_bytes_at(r, &mut len_bytes);
        let msg_len = u32::from_le_bytes(len_bytes) as usize;

        let max_msg = self.max_msg_bytes().load(Ordering::Relaxed);
        if msg_len > max_msg {
            return Err(anyhow!(
                "Corrupted ring buffer: message length {} exceeds max {}",
                msg_len,
                max_msg
            ));
        }
        if msg_len > self.capacity.saturating_sub(4) {
            return Err(anyhow!(
                "Corrupted ring buffer: message length {} exceeds capacity {}",
                msg_len,
                self.capacity
            ));
        }
        let required = 4usize
            .checked_add(msg_len)
            .ok_or_else(|| anyhow!("message length overflow"))?;
        if unread_bytes < required {
            return Err(anyhow!(
                "Corrupted ring buffer: truncated message (need {} bytes, have {})",
                required,
                unread_bytes
            ));
        }

        let mut new_r = (r + 4) % self.capacity;

        // Read the payload
        out.clear();
        out.resize(msg_len, 0);
        self.read_bytes_at(new_r, out);
        new_r = (new_r + msg_len) % self.capacity;

        // Publish the new read index
        self.read_idx().store(new_r, Ordering::Release);

        if self.producer_waiting().load(Ordering::Acquire) != 0 {
            let w2 = self.write_idx().load(Ordering::Acquire);
            let available_space = available_space(self.capacity, new_r, w2);
            let need = self.producer_need_bytes().load(Ordering::Acquire);
            if available_space >= need && self.producer_waiting().swap(0, Ordering::AcqRel) == 1 {
                self.space_doorbell.signal()?;
            }
        }

        Ok(true)
    }

    /// Waits until at least one unread message is available.
    pub async fn wait_for_data(&self) -> Result<()> {
        loop {
            let r = self.read_idx().load(Ordering::Acquire);
            let w = self.write_idx().load(Ordering::Acquire);
            if r != w {
                self.consumer_waiting().store(0, Ordering::Release);
                return Ok(());
            }

            self.consumer_waiting().store(1, Ordering::Release);

            let r2 = self.read_idx().load(Ordering::Acquire);
            let w2 = self.write_idx().load(Ordering::Acquire);
            if r2 != w2 {
                self.consumer_waiting().store(0, Ordering::Release);
                return Ok(());
            }

            wait_for_doorbell_or_recheck(&self.data_doorbell).await?;
        }
    }

    /// Waits until the ring can accept a message with `msg_len` payload bytes.
    pub async fn wait_for_space(&self, msg_len: usize) -> Result<()> {
        let required_space = msg_len
            .checked_add(4)
            .ok_or_else(|| anyhow!("message length overflow"))?;

        let max_msg = self.max_msg_bytes().load(Ordering::Relaxed);
        if msg_len > max_msg {
            return Err(anyhow!(
                "Message too large for ring buffer (len={} max={})",
                msg_len,
                max_msg
            ));
        }
        if required_space >= self.capacity {
            return Err(anyhow!("Message is larger than ring buffer capacity"));
        }

        loop {
            let r = self.read_idx().load(Ordering::Acquire);
            let w = self.write_idx().load(Ordering::Acquire);
            if available_space(self.capacity, r, w) >= required_space {
                self.producer_waiting().store(0, Ordering::Release);
                return Ok(());
            }

            self.producer_need_bytes()
                .store(required_space, Ordering::Release);
            self.producer_waiting().store(1, Ordering::Release);

            let r2 = self.read_idx().load(Ordering::Acquire);
            let w2 = self.write_idx().load(Ordering::Acquire);
            if available_space(self.capacity, r2, w2) >= required_space {
                self.producer_waiting().store(0, Ordering::Release);
                return Ok(());
            }

            wait_for_doorbell_or_recheck(&self.space_doorbell).await?;
        }
    }

    /// Removes platform doorbell resources associated with this ring.
    pub fn unlink_doorbells(&self) -> Result<()> {
        self.data_doorbell.unlink()?;
        self.space_doorbell.unlink()?;
        Ok(())
    }

    /// Clears producer/consumer indexes and wait flags without resizing the ring.
    pub fn reset(&mut self) {
        self.read_idx().store(0, Ordering::Release);
        self.write_idx().store(0, Ordering::Release);
        self.consumer_waiting().store(0, Ordering::Release);
        self.producer_waiting().store(0, Ordering::Release);
        self.producer_need_bytes().store(0, Ordering::Release);
        let _ = self.data_doorbell.signal();
        let _ = self.space_doorbell.signal();
    }

    fn write_bytes_at(&mut self, offset: usize, data: &[u8]) {
        let end_idx = offset + data.len();
        let payload_slice = &mut self.mmap[HEADER_SIZE..HEADER_SIZE + self.capacity];

        if end_idx <= self.capacity {
            // Contiguous write
            payload_slice[offset..end_idx].copy_from_slice(data);
        } else {
            // Write wraps around
            let chunk1_len = self.capacity - offset;
            payload_slice[offset..].copy_from_slice(&data[..chunk1_len]);
            payload_slice[..data.len() - chunk1_len].copy_from_slice(&data[chunk1_len..]);
        }
    }

    fn read_bytes_at(&self, offset: usize, out_buf: &mut [u8]) {
        let end_idx = offset + out_buf.len();
        let payload_slice = &self.mmap[HEADER_SIZE..HEADER_SIZE + self.capacity];

        if end_idx <= self.capacity {
            // Contiguous read
            out_buf.copy_from_slice(&payload_slice[offset..end_idx]);
        } else {
            // Read wraps around
            let chunk1_len = self.capacity - offset;
            let (out1, out2) = out_buf.split_at_mut(chunk1_len);
            out1.copy_from_slice(&payload_slice[offset..]);
            out2.copy_from_slice(&payload_slice[..out2.len()]);
        }
    }
}

fn available_space(capacity: usize, r: usize, w: usize) -> usize {
    // The condition w >= r means the unread data is contiguous from r to w.
    // If w < r, the unread data wraps around the end of the buffer.
    if w >= r {
        capacity - w + r - 1
    } else {
        r - w - 1
    }
}

fn atomic_usize_at(mmap: &[u8], offset: usize) -> &AtomicUsize {
    debug_assert!(offset + std::mem::size_of::<AtomicUsize>() <= HEADER_SIZE);
    debug_assert_eq!(
        (mmap.as_ptr() as usize + offset) % std::mem::align_of::<AtomicUsize>(),
        0
    );
    // SAFETY: all callers use fixed header offsets covered by the shared-memory layout
    // invariants. mmap allocations are page-aligned, usize offsets are aligned by construction,
    // and AtomicUsize has no invalid bit pattern for persisted header bytes.
    unsafe { &*(mmap.as_ptr().add(offset) as *const AtomicUsize) }
}

fn atomic_u32_at(mmap: &[u8], offset: usize) -> &AtomicU32 {
    debug_assert!(offset + std::mem::size_of::<AtomicU32>() <= HEADER_SIZE);
    debug_assert_eq!(
        (mmap.as_ptr() as usize + offset) % std::mem::align_of::<AtomicU32>(),
        0
    );
    // SAFETY: all callers use fixed header offsets covered by the shared-memory layout
    // invariants. mmap allocations are page-aligned, u32 offsets are aligned by construction,
    // and AtomicU32 has no invalid bit pattern for persisted header bytes.
    unsafe { &*(mmap.as_ptr().add(offset) as *const AtomicU32) }
}

#[cfg(test)]
mod tests;
