//! Dev-only dependency unification for the qpx workspace.
//!
//! This crate carries no code: its dependencies exist so dev and test builds
//! resolve one feature set for the crates they share. It is a dev-dependency
//! only and must never be added to a shipped crate's normal dependencies.
