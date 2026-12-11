//! Embedding surface for the r2s command layer.

pub mod allocator;
pub mod opened;
pub mod refused;
pub mod threads;

#[cfg(feature = "radare2")]
pub mod host;
