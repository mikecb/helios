//! Derived events (DESIGN 6): what happened, made from the events that
//! report it.
//!
//! A derivation is data in a pack. It says which events it reads, what a
//! group of them is a group of, and what event a group is. Helios runs it
//! over events as they arrive and keeps what it makes as events of a
//! dataset of their own, which rules, people and other derivations read as
//! they read any other.
//!
//! So far: the aggregate, the span, and what appears and what goes silent.

pub mod aggregate;
pub mod define;
pub mod derivation;
pub mod engine;
pub mod ordered;
pub mod pack;
mod read;
pub mod rules;

pub use aggregate::Counts;
pub use define::{Change, Definition, Kind, Span};
pub use derivation::{Derivation, PRODUCT, Readable, SOURCE};
pub use engine::{Engine, Made, Refused, Running, Snapshot, Source, compile};
pub use pack::{Case, DerivationResult, PackDerivation};
