use anyhow::{Result, anyhow};
use bytes::{Bytes, BytesMut};
use qpx_http::body::Body;
use qpx_http::body::spool::SpoolFile;
use std::sync::Arc;
use std::time::Duration;
use tokio::fs::File as TokioFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::time::timeout;

const CACHE_BODY_MEMORY_BYTES: usize = 64 * 1024;
const CACHE_BODY_FILE_CHUNK_BYTES: usize = 64 * 1024;

/// Streaming handle to a stored cache body, pairing the body with its expected
/// length and the backend producer's completion signal.
///
/// Backends return this from `CacheBackend::get_object_stream`.
#[derive(Debug)]
pub struct CachedBodyStream {
    pub(crate) len: u64,
    pub(crate) body: Body,
    pub(crate) producer_done: oneshot::Receiver<()>,
}

impl CachedBodyStream {
    /// A materialized body with no producer using backend resources.
    #[doc(hidden)]
    pub fn from_body_for_backend(len: u64, body: Body) -> Self {
        let (done, producer_done) = oneshot::channel();
        let _ = done.send(());
        Self {
            len,
            body,
            producer_done,
        }
    }

    /// The producer must signal only after it stops using the stored object and
    /// releases backend resources (including operation permits). Dropping the
    /// body must stop a backpressured producer. A closed signal means failure.
    #[doc(hidden)]
    pub fn from_producer_for_backend(
        len: u64,
        body: Body,
        producer_done: oneshot::Receiver<()>,
    ) -> Self {
        Self {
            len,
            body,
            producer_done,
        }
    }
}

/// Cached response body storage representation.
#[derive(Debug, Clone)]
pub enum CachedBody {
    /// Body bytes held in memory.
    Memory(Bytes),
    /// Body spooled to a temporary file and shared lazily through `Arc`.
    File(Arc<CachedBodyFile>),
}

#[derive(Debug)]
pub struct CachedBodyFile {
    spool: SpoolFile<TokioFile>,
    len: u64,
}

impl Default for CachedBody {
    fn default() -> Self {
        Self::Memory(Bytes::new())
    }
}

impl CachedBody {
    pub(crate) fn from_bytes(bytes: Bytes) -> Self {
        Self::Memory(bytes)
    }

    pub(crate) fn from_spooled_file(spool: SpoolFile<TokioFile>, len: u64) -> Self {
        Self::File(Arc::new(CachedBodyFile { spool, len }))
    }

    pub(crate) fn len(&self) -> u64 {
        match self {
            Self::Memory(bytes) => bytes.len() as u64,
            Self::File(file) => file.len,
        }
    }

    pub(crate) fn to_body(&self) -> Body {
        match self {
            // Cache envelopes do not persist trailers, so memory bodies are safe to
            // replay without wrapping them in a trailer-sanitizing stream.
            Self::Memory(bytes) => Body::from(bytes.clone()).mark_trailers_sanitized(),
            Self::File(file) => file.body(None),
        }
    }

    pub(crate) fn slice_to_body(&self, start: u64, end_inclusive: u64) -> Body {
        match self {
            Self::Memory(bytes) => {
                let start = start as usize;
                let end = end_inclusive as usize;
                Body::from(bytes.slice(start..end + 1)).mark_trailers_sanitized()
            }
            Self::File(file) => file.body(Some((start, end_inclusive))),
        }
    }

    pub(crate) async fn from_body_limited(
        mut body: Body,
        max_body_bytes: usize,
        body_read_timeout: Duration,
    ) -> Result<Self> {
        let mut chunks = Vec::new();
        let mut file: Option<SpoolFile<TokioFile>> = None;
        let mut size = 0usize;
        while let Some(chunk) = timeout(body_read_timeout, body.data())
            .await
            .map_err(|_| anyhow!("cache object body read timed out"))?
        {
            let chunk = chunk?;
            let next = size
                .checked_add(chunk.len())
                .ok_or_else(|| anyhow!("cache object length overflow"))?;
            if next > max_body_bytes {
                return Err(anyhow!(
                    "cache object exceeds configured limit: {} bytes",
                    max_body_bytes
                ));
            }
            size = next;
            if file.is_none() && size <= CACHE_BODY_MEMORY_BYTES {
                chunks.push(chunk);
                continue;
            }
            if file.is_none() {
                let mut spool = create_cache_body_spool()?;
                for existing in chunks.drain(..) {
                    spool.handle_mut().write_all(existing.as_ref()).await?;
                }
                file = Some(spool);
            }
            if let Some(spool) = file.as_mut() {
                spool.handle_mut().write_all(chunk.as_ref()).await?;
            }
        }
        if let Some(mut spool) = file {
            spool.handle_mut().flush().await?;
            spool.close();
            return Ok(Self::File(Arc::new(CachedBodyFile {
                spool,
                len: size as u64,
            })));
        }
        Ok(Self::Memory(bytes_from_chunks(chunks)))
    }
}

impl CachedBodyFile {
    fn body(self: &Arc<Self>, range: Option<(u64, u64)>) -> Body {
        let (mut sender, body) = Body::channel_with_capacity(16);
        let file_ref = self.clone();
        tokio::spawn(async move {
            let result = async {
                let mut file = TokioFile::open(file_ref.spool.path()).await?;
                let mut remaining = match range {
                    Some((start, end)) => {
                        use tokio::io::AsyncSeekExt;
                        file.seek(std::io::SeekFrom::Start(start)).await?;
                        end.saturating_sub(start).saturating_add(1)
                    }
                    None => file_ref.len,
                };
                let mut buf = BytesMut::with_capacity(CACHE_BODY_FILE_CHUNK_BYTES);
                while remaining > 0 {
                    let want = remaining.min(CACHE_BODY_FILE_CHUNK_BYTES as u64) as usize;
                    buf.clear();
                    buf.reserve(want);
                    let read = (&mut file).take(want as u64).read_buf(&mut buf).await?;
                    if read == 0 {
                        break;
                    }
                    remaining = remaining.saturating_sub(read as u64);
                    if sender.send_data(buf.split().freeze()).await.is_err() {
                        return Ok::<_, anyhow::Error>(());
                    }
                }
                Ok(())
            }
            .await;
            if result.is_err() {
                sender.abort();
            }
        });
        body
    }
}

pub(crate) fn bounded_cache_body_stream(
    mut source: Body,
    max_body_bytes: usize,
    body_read_timeout: Duration,
) -> (Body, oneshot::Receiver<Result<u64>>) {
    let (mut sender, body) = Body::channel_with_capacity(16);
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let result = async {
            let mut size = 0usize;
            while let Some(chunk) = timeout(body_read_timeout, source.data())
                .await
                .map_err(|_| anyhow!("cache object body read timed out"))?
            {
                let chunk = chunk?;
                let next = size
                    .checked_add(chunk.len())
                    .ok_or_else(|| anyhow!("cache object length overflow"))?;
                if next > max_body_bytes {
                    return Err(anyhow!(
                        "cache object exceeds configured limit: {} bytes",
                        max_body_bytes
                    ));
                }
                size = next;
                if sender.send_data(chunk).await.is_err() {
                    return Ok(size as u64);
                }
            }
            Ok(size as u64)
        }
        .await;
        if result.is_err() {
            sender.abort();
        }
        let _ = tx.send(result);
    });
    (body, rx)
}

fn create_cache_body_spool() -> Result<SpoolFile<TokioFile>> {
    let (file, path) = qpx_core::secure_file::create_secure_temp_file("qpx-cache-body", ".body")?;
    #[cfg(test)]
    spool_registry::record(&path);
    Ok(SpoolFile::new(
        TokioFile::from_std(file),
        path,
        "response",
        "cache_body",
    ))
}

fn bytes_from_chunks(chunks: Vec<Bytes>) -> Bytes {
    if chunks.is_empty() {
        return Bytes::new();
    }
    if chunks.len() == 1 {
        return chunks.into_iter().next().unwrap_or_default();
    }
    let len = chunks.iter().map(Bytes::len).sum();
    let mut out = Vec::with_capacity(len);
    for chunk in chunks {
        out.extend_from_slice(chunk.as_ref());
    }
    Bytes::from(out)
}

/// Records the spool files a collection creates, so that a test can observe
/// exactly the files of its own collection.
#[cfg(test)]
pub(crate) mod spool_registry {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    thread_local! {
        static CREATED_SPOOL_PATHS: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    }

    pub(crate) fn record(path: &Path) {
        CREATED_SPOOL_PATHS.with(|paths| {
            paths.borrow_mut().push(path.to_path_buf());
        });
    }

    /// The spool files created on this thread so far, in creation order.
    pub(crate) fn created() -> Vec<PathBuf> {
        CREATED_SPOOL_PATHS.with(|paths| paths.borrow().clone())
    }
}
