use super::codec;
use super::dynamic_table::DecoderState;
use super::encoder_stream::{EncoderStreamBuffer, EncoderStreamError};
use super::field_reader::FieldPayloadReader;
use super::fields::{
    DecodedField, FieldSink, RequestHeadSink, ResponseHeadSink, TrailerSink, push_decoded_field,
};
use super::static_table::static_field;
use super::{
    DECODER_INSTRUCTION_QUEUE_DEPTH, DecodedRequestHead, DecodedResponseHead, HeaderDecodeError,
};
use crate::H3Result as Result;
use crate::protocol::{
    ConnectionClose, H3_CLOSED_CRITICAL_STREAM, PeerControlState, QPACK_ENCODER_STREAM_ERROR,
    STREAM_QPACK_DECODER, STREAM_QPACK_ENCODER,
};
use anyhow::anyhow;
use bytes::Bytes;
use http::HeaderMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Notify, mpsc};
use tokio::time::timeout;

#[derive(Clone)]
pub(crate) struct QpackConnection {
    state: Arc<Mutex<DecoderState>>,
    decoder_instructions: mpsc::Sender<Bytes>,
    notify: Arc<Notify>,
    max_encoder_stream_buffer_bytes: usize,
}

impl std::fmt::Debug for QpackConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QpackConnection").finish_non_exhaustive()
    }
}

impl QpackConnection {
    pub(crate) fn new(
        decoder_send: quinn::SendStream,
        max_table_capacity: usize,
        max_blocked_streams: u64,
        max_field_section_size: u64,
        max_encoder_stream_buffer_bytes: usize,
    ) -> Self {
        let (decoder_instructions, decoder_instruction_rx) =
            mpsc::channel(DECODER_INSTRUCTION_QUEUE_DEPTH);
        tokio::spawn(decoder_instruction_writer(
            decoder_send,
            decoder_instruction_rx,
        ));
        Self {
            state: Arc::new(Mutex::new(DecoderState::new(
                max_table_capacity,
                max_blocked_streams,
                max_field_section_size,
            ))),
            decoder_instructions,
            notify: Arc::new(Notify::new()),
            max_encoder_stream_buffer_bytes,
        }
    }

    pub(crate) async fn process_encoder_stream(
        &self,
        mut recv: quinn::RecvStream,
    ) -> std::result::Result<(), EncoderStreamError> {
        let mut buffered = EncoderStreamBuffer::new(self.max_encoder_stream_buffer_bytes);
        loop {
            let chunk = match recv
                .read_chunk(self.max_encoder_stream_buffer_bytes.max(1), true)
                .await
                .map_err(|err| EncoderStreamError::closed(err.to_string()))?
            {
                Some(chunk) => chunk.bytes,
                None => {
                    return Err(EncoderStreamError::closed(
                        "peer closed QPACK encoder stream",
                    ));
                }
            };

            buffered.push(chunk)?;
            let mut decoder_instructions = Vec::new();
            while let Some(instruction) = buffered.parse_next_instruction()? {
                let inserted_delta = self
                    .state
                    .lock()
                    .await
                    .apply_encoder_instruction(instruction)
                    .map_err(|err| EncoderStreamError::invalid(err.to_string()))?;
                if inserted_delta > 0 {
                    decoder_instructions.push(Bytes::from(codec::encode_insert_count_increment(
                        inserted_delta,
                    )));
                    self.notify.notify_waiters();
                }
            }
            for instruction in decoder_instructions {
                self.send_decoder_instruction(instruction)
                    .await
                    .map_err(|err| EncoderStreamError::invalid(err.to_string()))?;
            }
        }
    }

    pub(crate) async fn consume_peer_uni_stream(
        &self,
        stream_type: u64,
        mut recv: quinn::RecvStream,
        control_state: &PeerControlState,
    ) -> std::result::Result<(), ConnectionClose> {
        match stream_type {
            STREAM_QPACK_ENCODER => {
                control_state.register_encoder_stream().await?;
                self.process_encoder_stream(recv)
                    .await
                    .map_err(|err| match err {
                        EncoderStreamError::Closed(message) => {
                            ConnectionClose::new(H3_CLOSED_CRITICAL_STREAM, message)
                        }
                        EncoderStreamError::Invalid(message) => {
                            ConnectionClose::new(QPACK_ENCODER_STREAM_ERROR, message)
                        }
                    })
            }
            STREAM_QPACK_DECODER => {
                control_state.register_decoder_stream().await?;
                let mut buf = [0u8; 4096];
                loop {
                    let Some(_) = recv.read(&mut buf).await.map_err(|err| {
                        ConnectionClose::new(H3_CLOSED_CRITICAL_STREAM, err.to_string())
                    })?
                    else {
                        return Err(ConnectionClose::new(
                            H3_CLOSED_CRITICAL_STREAM,
                            "peer closed QPACK decoder stream",
                        ));
                    };
                }
            }
            _ => unreachable!("only QPACK unidirectional stream types are handled"),
        }
    }

    pub(crate) async fn decode_request_head_from_reader(
        &self,
        stream_id: u64,
        reader: &mut quinn::RecvStream,
        len: usize,
        wait_timeout: Duration,
    ) -> std::result::Result<DecodedRequestHead, HeaderDecodeError> {
        self.decode_field_section_from_reader(
            stream_id,
            reader,
            len,
            wait_timeout,
            RequestHeadSink::default(),
        )
        .await
    }

    pub(crate) async fn decode_response_head_from_reader(
        &self,
        stream_id: u64,
        reader: &mut quinn::RecvStream,
        len: usize,
        wait_timeout: Duration,
    ) -> std::result::Result<DecodedResponseHead, HeaderDecodeError> {
        self.decode_field_section_from_reader(
            stream_id,
            reader,
            len,
            wait_timeout,
            ResponseHeadSink::default(),
        )
        .await
    }

    pub(crate) async fn decode_trailers_from_reader(
        &self,
        stream_id: u64,
        reader: &mut quinn::RecvStream,
        len: usize,
        wait_timeout: Duration,
    ) -> std::result::Result<HeaderMap, HeaderDecodeError> {
        self.decode_field_section_from_reader(
            stream_id,
            reader,
            len,
            wait_timeout,
            TrailerSink::default(),
        )
        .await
    }

    async fn decode_field_section_from_reader<S>(
        &self,
        stream_id: u64,
        reader: &mut quinn::RecvStream,
        len: usize,
        wait_timeout: Duration,
        mut sink: S,
    ) -> std::result::Result<S::Output, HeaderDecodeError>
    where
        S: FieldSink,
    {
        let mut reader = FieldPayloadReader::new(reader, len, wait_timeout);
        let (_, encoded_insert_count) = reader.read_prefixed_int(8).await?;
        let (sign_bit, delta_base) = reader.read_prefixed_int(7).await?;
        let mut blocked_registered = false;
        let prefix = loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let result = {
                let mut state = self.state.lock().await;
                match state.decode_field_section_prefix_values(
                    encoded_insert_count as usize,
                    sign_bit,
                    delta_base as usize,
                ) {
                    Ok(prefix) if prefix.required_insert_count <= state.total_inserted() => {
                        Ok((Some(prefix), prefix.required_insert_count))
                    }
                    Ok(prefix) => {
                        if !blocked_registered {
                            match state.register_blocked_stream(stream_id) {
                                Ok(()) => blocked_registered = true,
                                Err(err) => return Err(HeaderDecodeError::qpack(err)),
                            }
                        }
                        Ok((None, prefix.required_insert_count))
                    }
                    Err(err) => Err(HeaderDecodeError::qpack(err.to_string())),
                }
            };
            let (ready_prefix, required_refs) = match result {
                Ok(check) => check,
                Err(err) => {
                    if blocked_registered {
                        self.state.lock().await.unregister_blocked_stream(stream_id);
                    }
                    return Err(err);
                }
            };
            if let Some(prefix) = ready_prefix {
                break prefix;
            }
            if let Err(err) = reader.ensure_complete().await {
                if blocked_registered {
                    self.state.lock().await.unregister_blocked_stream(stream_id);
                }
                return Err(err);
            }
            let still_blocked = self.state.lock().await.total_inserted() < required_refs;
            if still_blocked && timeout(wait_timeout, &mut notified).await.is_err() {
                if blocked_registered {
                    self.state.lock().await.unregister_blocked_stream(stream_id);
                }
                return Err(HeaderDecodeError::qpack(format!(
                    "timed out waiting for QPACK dynamic state ({required_refs} refs)"
                )));
            }
        };

        let (max_field_section_size, dynamic_snapshot) = {
            let state = self.state.lock().await;
            (
                state.max_field_section_size(),
                state.dynamic_table_snapshot(),
            )
        };
        let decode_result = async {
            let mut field_section_size = 0u64;
            while reader.remaining() != 0 {
                let first = reader.read_u8().await?;
                if (first & 0x80) != 0 {
                    let (flags, index) = reader.read_prefixed_int_after_first(first, 6).await?;
                    let field = match flags {
                        0b11 => {
                            let (name, value) = static_field(index as usize).ok_or_else(|| {
                                HeaderDecodeError::qpack(format!(
                                    "unknown static QPACK table index {index}"
                                ))
                            })?;
                            DecodedField::static_field(name, value)
                        }
                        0b10 => {
                            let (name, value) = dynamic_snapshot
                                .get_relative_from_base_shared(prefix.base, index as usize)
                                .map_err(|err| HeaderDecodeError::qpack(err.to_string()))?;
                            DecodedField::shared(name, value)
                        }
                        _ => {
                            return Err(HeaderDecodeError::qpack(format!(
                                "invalid indexed QPACK field flags {flags:#b}"
                            )));
                        }
                    };
                    push_decoded_field(
                        &mut sink,
                        &mut field_section_size,
                        field,
                        max_field_section_size,
                    )?;
                    continue;
                }
                if (first & 0xf0) == 0x10 {
                    let (flags, index) = reader.read_prefixed_int_after_first(first, 4).await?;
                    if flags != 0b0001 {
                        return Err(HeaderDecodeError::qpack(format!(
                            "invalid post-base indexed QPACK flags {flags:#b}"
                        )));
                    }
                    let (name, value) = dynamic_snapshot
                        .get_post_base_shared(prefix.base, index as usize)
                        .map_err(|err| HeaderDecodeError::qpack(err.to_string()))?;
                    let field = DecodedField::shared(name, value);
                    push_decoded_field(
                        &mut sink,
                        &mut field_section_size,
                        field,
                        max_field_section_size,
                    )?;
                    continue;
                }
                if (first & 0xc0) == 0x40 {
                    let (flags, index) = reader.read_prefixed_int_after_first(first, 4).await?;
                    let value = reader.read_string(8).await?;
                    let field = match flags {
                        flag if (flag & 0b0101) == 0b0101 => {
                            let (name, _) = static_field(index as usize).ok_or_else(|| {
                                HeaderDecodeError::qpack(format!(
                                    "unknown static QPACK name index {index}"
                                ))
                            })?;
                            DecodedField::owned(name.to_string(), value)
                        }
                        flag if (flag & 0b0101) == 0b0100 => {
                            let (name, _) = dynamic_snapshot
                                .get_relative_from_base_shared(prefix.base, index as usize)
                                .map_err(|err| HeaderDecodeError::qpack(err.to_string()))?;
                            DecodedField::owned(name.to_string(), value)
                        }
                        _ => {
                            return Err(HeaderDecodeError::qpack(format!(
                                "invalid QPACK name-reference flags {flags:#b}"
                            )));
                        }
                    }
                    .with_sensitive((first & 0x20) != 0);
                    push_decoded_field(
                        &mut sink,
                        &mut field_section_size,
                        field,
                        max_field_section_size,
                    )?;
                    continue;
                }
                if (first & 0xf0) == 0x00 {
                    let (flags, index) = reader.read_prefixed_int_after_first(first, 3).await?;
                    if flags > 1 {
                        return Err(HeaderDecodeError::qpack(format!(
                            "invalid QPACK post-base name-reference flags {flags:#b}"
                        )));
                    }
                    let (name, _) = dynamic_snapshot
                        .get_post_base_shared(prefix.base, index as usize)
                        .map_err(|err| HeaderDecodeError::qpack(err.to_string()))?;
                    let value = reader.read_string(8).await?;
                    let field = DecodedField::owned(name.to_string(), value)
                        .with_sensitive((first & 0x08) != 0);
                    push_decoded_field(
                        &mut sink,
                        &mut field_section_size,
                        field,
                        max_field_section_size,
                    )?;
                    continue;
                }
                if (first & 0xe0) == 0x20 {
                    let name = reader.read_string_after_first(first, 4).await?;
                    let value = reader.read_string(8).await?;
                    let field = DecodedField::owned(
                        String::from_utf8(name.to_vec())
                            .map_err(|err| HeaderDecodeError::qpack(err.to_string()))?,
                        value,
                    )
                    .with_sensitive((first & 0x10) != 0);
                    push_decoded_field(
                        &mut sink,
                        &mut field_section_size,
                        field,
                        max_field_section_size,
                    )?;
                    continue;
                }
                return Err(HeaderDecodeError::qpack(format!(
                    "unsupported QPACK field representation: 0x{first:02x}"
                )));
            }
            sink.finish()
        }
        .await;
        if blocked_registered {
            self.state.lock().await.unregister_blocked_stream(stream_id);
        }
        let output = decode_result?;
        if prefix.required_insert_count != 0 {
            self.send_decoder_instruction(Bytes::from(codec::encode_header_ack(stream_id)))
                .await
                .map_err(|err| HeaderDecodeError::qpack(err.to_string()))?;
        }
        Ok(output)
    }

    async fn send_decoder_instruction(&self, payload: Bytes) -> Result<()> {
        if payload.is_empty() {
            return Ok(());
        }
        self.decoder_instructions
            .send(payload)
            .await
            .map_err(|_| anyhow!("QPACK decoder instruction stream closed"))?;
        Ok(())
    }
}

async fn decoder_instruction_writer(mut send: quinn::SendStream, mut rx: mpsc::Receiver<Bytes>) {
    while let Some(first) = rx.recv().await {
        if send.write_all(first.as_ref()).await.is_err() {
            break;
        }
        let mut written = first.len();
        while let Ok(next) = rx.try_recv() {
            written = written.saturating_add(next.len());
            if send.write_all(next.as_ref()).await.is_err() {
                return;
            }
            if written >= 16 * 1024 {
                break;
            }
        }
    }
}
