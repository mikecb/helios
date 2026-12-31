//! Receivers (DESIGN 5.1): the protocols records arrive by, and the step that
//! makes a record durable before its sender is told it was received.

pub mod http;
pub mod otlp;
mod pipeline;
mod stats;
pub mod syslog;

pub use pipeline::{Ingest, IngestConfig, Segment, SubmitError, start};
pub use stats::{IngestStats, StatsSnapshot};
