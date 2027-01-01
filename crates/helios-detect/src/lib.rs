//! Detections (DESIGN 9): rules on one event.
//!
//! Sigma is read as it is written. A rule is compiled for a dataset, whose
//! pack says which kinds of log it is and which of the log's field names
//! are which columns, and all the rules of a dataset are run together over
//! a batch of its events.
//!
//! ```text
//! rule.yml ──► sigma::parse ──► Rule ──┐
//!                                      ├─► Matcher::add ──► Matcher::matches(batch)
//! the dataset's columns and names  ────┘
//! ```

pub mod attack;
mod compile;
pub mod condition;
mod eval;
pub mod indicator;
pub mod measure;
pub mod pack;
pub mod pattern;
mod plan;
mod record;
pub mod score;
pub mod sigma;
pub mod signal;

pub use attack::{Attack, AttackResult, PackAttack};
pub use compile::{Dataset, Matcher, NATIVE, Place, column, is_for};
pub use pack::{Case, Counted, PackRule, RuleResult};
pub use sigma::{Correlation, Counts, Level, Logsource, Rule, parse};
pub use signal::Detection;
