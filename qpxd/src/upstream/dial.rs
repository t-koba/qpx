//! The staggered dialer lives in `qpx_core::dial` so every binary crate
//! (qpxd, qpxf) shares one owner; this module re-exports it for qpxd paths.
pub(crate) use qpx_core::dial::*;
