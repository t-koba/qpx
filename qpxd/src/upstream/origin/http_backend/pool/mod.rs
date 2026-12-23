//! Per-runtime direct-origin connection pools: sharded idle HTTP/1 storage,
//! plain and TLS origin slots, HTTP/2 pool state and TLS acquisition.

mod acquire;
mod connection;
mod idle;
mod key;
mod registry;
mod slot;

pub(crate) use self::acquire::*;
pub(crate) use self::connection::*;
pub(crate) use self::idle::*;
pub(crate) use self::key::*;
pub(crate) use self::registry::*;
pub(crate) use self::slot::*;

#[cfg(test)]
mod tests;
