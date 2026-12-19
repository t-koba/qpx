pub(crate) mod capsule;
/// Maximum size of a decoded H3 header field section, shared by the ingress
/// server and the H3 origin client.
#[cfg(feature = "http3-backend-h3")]
pub(crate) const H3_MAX_FIELD_SECTION_SIZE: u64 = 128 * 1024;
#[cfg(feature = "http3")]
pub(crate) mod codec;
#[cfg(all(
    feature = "http3",
    feature = "http3-backend-h3",
    not(feature = "http3-backend-qpx")
))]
pub(crate) mod datagram;
#[cfg(all(
    feature = "http3",
    feature = "http3-backend-h3",
    not(feature = "http3-backend-qpx")
))]
pub(crate) mod listener;
#[cfg(feature = "http3")]
pub(crate) mod metrics;
#[cfg(all(
    feature = "http3",
    feature = "http3-backend-h3",
    not(feature = "http3-backend-qpx")
))]
pub(crate) mod priority;
#[cfg(all(feature = "http3", feature = "http3-backend-qpx"))]
pub(crate) mod qpx_listener;
#[cfg(all(feature = "http3", feature = "http3-backend-qpx"))]
pub(crate) mod qpx_stream;
#[cfg(feature = "http3")]
pub(crate) mod quic;
pub(crate) mod quic_packet;
#[cfg(feature = "http3-backend-h3")]
pub(crate) mod quinn_adapter;
pub(crate) mod quinn_socket;
#[cfg(feature = "http3")]
pub(crate) mod response_error;
#[cfg(feature = "http3")]
pub(crate) mod response_options;
#[cfg(feature = "http3")]
pub(crate) mod response_rpc;
#[cfg(feature = "http3")]
pub(crate) mod response_sse;
#[cfg(all(
    feature = "http3",
    feature = "http3-backend-h3",
    not(feature = "http3-backend-qpx")
))]
pub(crate) mod server;
#[cfg(feature = "http3")]
pub(crate) mod stream_limits;

#[cfg(feature = "http3-backend-h3")]
pub(crate) fn h3_buf_to_bytes(mut buf: impl bytes::Buf) -> bytes::Bytes {
    let len = buf.remaining();
    buf.copy_to_bytes(len)
}
