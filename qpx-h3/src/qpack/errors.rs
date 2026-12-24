use crate::protocol::QPACK_DECOMPRESSION_FAILED;

#[derive(Debug)]
pub(crate) enum FieldDecodeError {
    MissingRefs(usize),
    DecompressionFailed(String),
}

impl FieldDecodeError {
    pub(super) fn decompression_failed(message: impl Into<String>) -> Self {
        Self::DecompressionFailed(message.into())
    }
}

impl From<anyhow::Error> for FieldDecodeError {
    fn from(error: anyhow::Error) -> Self {
        Self::DecompressionFailed(error.to_string())
    }
}

impl From<crate::H3Error> for FieldDecodeError {
    fn from(error: crate::H3Error) -> Self {
        Self::DecompressionFailed(error.to_string())
    }
}

impl From<FieldDecodeError> for crate::H3Error {
    fn from(error: FieldDecodeError) -> Self {
        anyhow::anyhow!(error.to_string()).into()
    }
}

impl std::fmt::Display for FieldDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingRefs(required) => {
                write!(f, "missing QPACK dynamic references: {required}")
            }
            Self::DecompressionFailed(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for FieldDecodeError {}

#[derive(Debug)]
pub(crate) enum HeaderDecodeError {
    Qpack(String),
    Message(String),
    FrameTruncated,
}

impl HeaderDecodeError {
    pub(super) fn qpack(message: impl Into<String>) -> Self {
        Self::Qpack(message.into())
    }

    pub(crate) fn message(message: impl Into<String>) -> Self {
        Self::Message(message.into())
    }

    pub(super) fn frame_truncated() -> Self {
        Self::FrameTruncated
    }

    pub(crate) fn is_frame_truncated(&self) -> bool {
        matches!(self, Self::FrameTruncated)
    }

    pub(crate) fn code(&self) -> u64 {
        match self {
            Self::Qpack(_) => QPACK_DECOMPRESSION_FAILED,
            Self::Message(_) => crate::protocol::H3_MESSAGE_ERROR,
            Self::FrameTruncated => crate::protocol::H3_FRAME_ERROR,
        }
    }
}

impl std::fmt::Display for HeaderDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Qpack(message) | Self::Message(message) => f.write_str(message),
            Self::FrameTruncated => f.write_str("truncated HTTP/3 HEADERS frame payload"),
        }
    }
}

impl std::error::Error for HeaderDecodeError {}

impl From<HeaderDecodeError> for crate::H3Error {
    fn from(error: HeaderDecodeError) -> Self {
        anyhow::anyhow!(error.to_string()).into()
    }
}
