#[cfg(feature = "http3")]
pub(crate) mod passthrough;

#[cfg(feature = "http3")]
mod streaming;

#[cfg(feature = "http3")]
mod terminate_socket;

#[cfg(feature = "http3")]
mod terminate_tls;

#[cfg(feature = "http3")]
mod terminate_qpx;
#[cfg(feature = "http3")]
pub(crate) mod terminate {
    pub(crate) use super::terminate_qpx::*;

    #[cfg(test)]
    mod tests;
}
