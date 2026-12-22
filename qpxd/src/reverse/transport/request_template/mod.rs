use anyhow::{Result, anyhow};
use bytes::{Bytes, BytesMut};
use hyper::Uri;
use qpx_core::http_message::{Headers, OrdinaryHeaderName, Request as OwnerRequest};
use qpx_http::body::Body;
use qpx_http::body::spool::SpoolFile;
use std::sync::Arc;
use std::time::Duration;
use tokio::fs::File as TokioFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, oneshot};
use tokio::time::timeout;

const RETRY_TEMPLATE_MEMORY_BYTES: usize = 64 * 1024;
const RETRY_TEMPLATE_FILE_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub(super) struct ReverseRequestTemplate {
    method: http::Method,
    uri: Uri,
    version: http::Version,
    headers: Headers,
    body: ReverseRequestTemplateBody,
    trailers: Option<http::HeaderMap>,
}

#[derive(Clone)]
enum ReverseRequestTemplateBody {
    Memory {
        chunks: Arc<[Bytes]>,
    },
    File {
        file: Arc<SpooledTemplateFile>,
        len: usize,
    },
}

struct SpooledTemplateFile {
    guard: SpoolFile<TokioFile>,
}

#[derive(Clone)]
pub(super) struct ReverseRequestHeadTemplate {
    method: http::Method,
    uri: Uri,
    version: http::Version,
    headers: Headers,
}

#[derive(Clone)]
pub(super) struct ReverseReplayRecorder {
    state: Arc<Mutex<ReverseReplayRecorderState>>,
}

enum ReverseReplayRecorderState {
    Pending(Option<oneshot::Receiver<Result<ReverseRequestTemplate>>>),
    Ready(Arc<ReverseRequestTemplate>),
    Failed,
}

impl ReverseRequestTemplate {
    pub(super) fn without_body(req: &OwnerRequest<Body>) -> Self {
        Self {
            method: req.method().clone(),
            uri: req.uri().clone(),
            version: req.version(),
            headers: req.headers().clone(),
            trailers: None,
            body: ReverseRequestTemplateBody::Memory {
                chunks: Arc::from([]),
            },
        }
    }

    #[cfg(test)]
    pub(super) async fn from_request(
        req: OwnerRequest<Body>,
        max_body_bytes: usize,
        body_read_timeout: Duration,
    ) -> Result<Self> {
        let (head, body) = req.into_head_and_body();
        stream_and_record_body(
            body,
            ReverseRequestHeadTemplate::from_head(&head),
            max_body_bytes,
            body_read_timeout,
            None,
        )
        .await
    }

    pub(super) fn body_len(&self) -> usize {
        match &self.body {
            ReverseRequestTemplateBody::Memory { chunks } => {
                chunks.iter().map(|chunk| chunk.len()).sum()
            }
            ReverseRequestTemplateBody::File { len, .. } => *len,
        }
    }

    pub(super) fn build(&self) -> Result<OwnerRequest<Body>> {
        let mut req = OwnerRequest::new(self.body.build(self.trailers.clone()));
        *req.method_mut() = self.method.clone();
        *req.uri_mut() = self.uri.clone();
        *req.version_mut() = self.version;
        *req.headers_mut() = self.headers.clone();
        Ok(req)
    }
}

impl ReverseReplayRecorder {
    pub(super) fn wrap_first_request(
        req: OwnerRequest<Body>,
        max_body_bytes: usize,
        body_read_timeout: Duration,
        channel_capacity: usize,
    ) -> (OwnerRequest<Body>, Self) {
        let (head, body) = req.into_head_and_body();
        let head_template = ReverseRequestHeadTemplate::from_head(&head);
        let (mut sender, replay_body) = Body::channel_with_capacity(channel_capacity.max(1));
        let (result_tx, result_rx) = oneshot::channel();
        tokio::spawn(async move {
            let result = stream_and_record_body(
                body,
                head_template,
                max_body_bytes,
                body_read_timeout,
                Some(&mut sender),
            )
            .await;
            if result.is_err() {
                sender.abort();
            }
            let _ = result_tx.send(result);
        });
        (
            head.map_body(|()| replay_body),
            Self {
                state: Arc::new(Mutex::new(ReverseReplayRecorderState::Pending(Some(
                    result_rx,
                )))),
            },
        )
    }

    pub(super) async fn template(&self) -> Option<Arc<ReverseRequestTemplate>> {
        let receiver = {
            let mut state = self.state.lock().await;
            match &mut *state {
                ReverseReplayRecorderState::Ready(template) => return Some(template.clone()),
                ReverseReplayRecorderState::Failed => return None,
                ReverseReplayRecorderState::Pending(receiver) => receiver.take(),
            }
        };
        let receiver = receiver?;
        let result = receiver.await.ok().and_then(Result::ok).map(Arc::new);
        let mut state = self.state.lock().await;
        match result {
            Some(template) => {
                *state = ReverseReplayRecorderState::Ready(template.clone());
                Some(template)
            }
            None => {
                *state = ReverseReplayRecorderState::Failed;
                None
            }
        }
    }
}

impl ReverseRequestTemplateBody {
    fn build(&self, trailers: Option<http::HeaderMap>) -> Body {
        match self {
            Self::Memory { chunks } => {
                Body::replay_chunks(chunks.iter().cloned().collect(), trailers)
            }
            Self::File { file, .. } => file.body(trailers),
        }
    }
}

struct TemplateBodyRecorder {
    chunks: Vec<Bytes>,
    file: Option<SpoolFile<TokioFile>>,
    seen: usize,
    max_body_bytes: usize,
}

impl TemplateBodyRecorder {
    fn new(max_body_bytes: usize) -> Self {
        Self {
            chunks: Vec::new(),
            file: None,
            seen: 0,
            max_body_bytes,
        }
    }

    async fn record_chunk(&mut self, chunk: &Bytes) -> Result<()> {
        let next = self
            .seen
            .checked_add(chunk.len())
            .ok_or_else(|| anyhow!("reverse request body length overflow"))?;
        if next > self.max_body_bytes {
            return Err(anyhow!(
                "reverse retry template body exceeds limit: {} bytes",
                self.max_body_bytes
            ));
        }
        self.seen = next;
        if self.file.is_none() && self.seen <= RETRY_TEMPLATE_MEMORY_BYTES {
            self.chunks.push(chunk.clone());
            return Ok(());
        }
        if self.file.is_none() {
            // The guard exists from the moment the spool file is created, so a
            // write failure below drops it and unlinks the file.
            let mut spool = create_template_spool().await?;
            for existing in self.chunks.drain(..) {
                spool.handle_mut().write_all(existing.as_ref()).await?;
            }
            self.file = Some(spool);
        }
        if let Some(spool) = self.file.as_mut() {
            spool.handle_mut().write_all(chunk.as_ref()).await?;
        }
        Ok(())
    }

    async fn finish(self) -> Result<ReverseRequestTemplateBody> {
        if let Some(mut spool) = self.file {
            spool.handle_mut().flush().await?;
            spool.close();
            return Ok(ReverseRequestTemplateBody::File {
                file: Arc::new(SpooledTemplateFile { guard: spool }),
                len: self.seen,
            });
        }
        Ok(ReverseRequestTemplateBody::Memory {
            chunks: Arc::from(self.chunks),
        })
    }
}

async fn stream_and_record_body(
    mut body: Body,
    head: ReverseRequestHeadTemplate,
    max_body_bytes: usize,
    body_read_timeout: Duration,
    mut sender: Option<&mut qpx_http::body::Sender>,
) -> Result<ReverseRequestTemplate> {
    let mut recorder = TemplateBodyRecorder::new(max_body_bytes);
    while let Some(frame) = timeout(body_read_timeout, body.data())
        .await
        .map_err(|_| anyhow!("reverse request body read timed out"))?
    {
        let chunk = frame?;
        recorder.record_chunk(&chunk).await?;
        // The first upstream can fail before the client finishes uploading.
        // Stop relaying on disconnect, but keep recording for retries and mirrors.
        if let Some(relay) = &mut sender
            && relay.send_data(chunk).await.is_err()
        {
            sender = None;
        }
    }
    let trailers = timeout(body_read_timeout, body.trailers())
        .await
        .map_err(|_| anyhow!("reverse request trailers read timed out"))??;
    if let (Some(relay), Some(trailers)) = (sender, &trailers) {
        let _ = relay.send_trailers(trailers.clone()).await;
    }
    let body = recorder.finish().await?;
    Ok(ReverseRequestTemplate {
        method: head.method,
        uri: head.uri,
        version: head.version,
        headers: head.headers,
        body,
        trailers,
    })
}

impl SpooledTemplateFile {
    fn body(self: &Arc<Self>, trailers: Option<http::HeaderMap>) -> Body {
        let (mut sender, body) = Body::channel_with_capacity(16);
        // This reader is detached and outlives the borrow of `self`. Keep the
        // owning guard with it so the spool file is not unlinked before the
        // reader opens it. Release the guard before the sender closes, so the
        // file is removed by the time the body reports completion.
        let guard = Arc::clone(self);
        let path = guard.guard.path().to_path_buf();
        tokio::spawn(async move {
            let result = async {
                let mut file = TokioFile::open(path).await?;
                let mut buf = BytesMut::with_capacity(RETRY_TEMPLATE_FILE_CHUNK_BYTES);
                loop {
                    buf.clear();
                    buf.reserve(RETRY_TEMPLATE_FILE_CHUNK_BYTES);
                    let read = file.read_buf(&mut buf).await?;
                    if read == 0 {
                        if let Some(trailers) = trailers {
                            let _ = sender.send_trailers(trailers).await;
                        }
                        return Ok::<_, anyhow::Error>(());
                    }
                    if sender.send_data(buf.split().freeze()).await.is_err() {
                        return Ok(());
                    }
                }
            }
            .await;
            if result.is_err() {
                sender.abort();
            }
            drop(guard);
            drop(sender);
        });
        body
    }
}

impl ReverseRequestHeadTemplate {
    pub(super) fn from_head(head: &OwnerRequest<()>) -> Self {
        Self {
            method: head.method().clone(),
            uri: head.uri().clone(),
            version: head.version(),
            headers: head.headers().clone(),
        }
    }

    pub(super) fn build_with_body(&self, body: Body) -> Result<OwnerRequest<Body>> {
        let mut req = OwnerRequest::new(body);
        *req.method_mut() = self.method.clone();
        *req.uri_mut() = self.uri.clone();
        *req.version_mut() = self.version;
        *req.headers_mut() = self.headers.clone();
        Ok(req)
    }
}

pub(super) fn request_is_retryable(
    req: &OwnerRequest<Body>,
    method: &http::Method,
    body_threshold_bytes: usize,
) -> bool {
    if req.version() != http::Version::HTTP_11 || !is_retryable_method(method) {
        return false;
    }
    if !http_body::Body::is_end_stream(req.body()) {
        // A body that has not ended may carry anything, and the length it
        // declares is the one the threshold applies to.
        return content_length(req).is_some_and(|len| len <= body_threshold_bytes as u64);
    }
    if req.headers().contains_key(
        &OrdinaryHeaderName::try_from(http::header::TRANSFER_ENCODING)
            .expect("transfer-encoding is ordinary"),
    ) {
        // A chunked body has no declared length, so the threshold cannot be
        // applied to it and the request is not retried.
        return false;
    }
    // The declaration answers both questions this decision asks - whether
    // the request may carry a body, and whether that body is within the
    // threshold - so it is read once and both answers come from that read.
    let declared = req.headers().declared_content_length();
    if !declaration_allows_a_body(declared) {
        return true;
    }
    match declared {
        Ok(Some(length)) => length <= body_threshold_bytes as u64,
        Ok(None) | Err(_) => false,
    }
}

fn is_retryable_method(method: &http::Method) -> bool {
    qpx_http::protocol::method::method_semantics(method).idempotent
}

pub(super) fn request_may_have_body(req: &OwnerRequest<Body>) -> bool {
    if !http_body::Body::is_end_stream(req.body())
        || req.headers().contains_key(
            &OrdinaryHeaderName::try_from(http::header::TRANSFER_ENCODING)
                .expect("transfer-encoding is ordinary"),
        )
    {
        return true;
    }
    declaration_allows_a_body(req.headers().declared_content_length())
}

/// Whether the declaration says the request may carry a body.
///
/// A declaration the grammar does not have names no length, so the request
/// is treated as one that may carry a body.
fn declaration_allows_a_body(
    declared: Result<Option<u64>, qpx_core::http_content_length::ContentLengthError>,
) -> bool {
    match declared {
        Ok(Some(length)) => length > 0,
        Ok(None) => false,
        Err(_) => true,
    }
}

fn content_length(req: &OwnerRequest<Body>) -> Option<u64> {
    if req.headers().contains_key(
        &OrdinaryHeaderName::try_from(http::header::TRANSFER_ENCODING)
            .expect("transfer-encoding is ordinary"),
    ) {
        return None;
    }
    req.headers().declared_content_length().ok().flatten()
}

async fn create_template_spool() -> Result<SpoolFile<TokioFile>> {
    let (file, path) =
        qpx_core::secure_file::create_secure_temp_file("qpx-retry-template", ".body")?;
    Ok(SpoolFile::new(
        TokioFile::from_std(file),
        path,
        "request",
        "retry_template",
    ))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod spool_guard_tests;
