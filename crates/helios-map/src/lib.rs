//! Mappings: from a parsed record to an OCSF event (DESIGN 5.2).

mod build;
mod columns;
mod mapping;
mod pack;

pub use build::{Builder, Placed, Row, UNPLACED};
pub use columns::{Column, Columns, Kind, NoColumn};
pub use mapping::{Mapped, Mapper, Mapping, RAW_BASE64, STACK_BYTES};
pub use pack::{Dataset, Measured, Pack, SAMPLE_RECEIVED_AT, Sample, SampleResult, events_as_json};
