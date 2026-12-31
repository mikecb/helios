//! Mappings: from a parsed record to an OCSF event (DESIGN 5.2).

mod build;
mod columns;
mod mapping;
mod pack;
mod trial;

pub use build::{Builder, Placed, Row, UNPLACED};
pub use columns::{Column, Columns, Kind, NoColumn};
pub use mapping::{Mapped, Mapper, Mapping, RAW_BASE64, STACK_BYTES, from_json};
pub use pack::{
    Dataset, Measured, Pack, SAMPLE_RECEIVED_AT, Sample, SampleResult, Sigma, SigmaSource,
    events_as_json,
};
pub use trial::{
    Change, Effect, Example, Trial, Tried, TriedAttack, TriedDerivation, TriedRule, TriedSample,
    try_pack,
};
/// An event as a mapping leaves it, for what finishes one itself
/// ([`Mapper::map_with`]).
pub use vrl::value::{ObjectMap, Value};
