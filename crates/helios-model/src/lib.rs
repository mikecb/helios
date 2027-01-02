//! Models: what scores instead of matching (DESIGN 9.3).
//!
//! A rule says whether an event is a thing somebody thought of beforehand.
//! A model says how unlike what is usual something is, and so can point at
//! what nobody thought of; the price is that "unlike" is not "bad", and a
//! model left to itself points at every customer with a new habit.
//!
//! Three things here keep a model honest:
//!
//! - **Its baseline.** Every model has beside it the simplest thing that
//!   could do its work: for the order of things done, how rare each is by
//!   itself. Both are run on the same events, each with a line drawn the
//!   same way, and what each says is told of side by side. A model that
//!   says only what its baseline says is not worth what it costs.
//! - **Its line.** A score means nothing alone. Each model scores a
//!   stretch of what was usual that it was not fitted on, and says
//!   something only of what scores beyond what nearly all of that did.
//!   Where there was too little to say what is usual, it says nothing.
//! - **Its cases.** A pack keeps each model with cases, as it keeps a rule
//!   with them: what is usual, what is then done, and what the model and
//!   its baseline are each to say of it.
//!
//! A model finds nothing by itself: it makes signals, and what becomes of
//! signals is decided where every signal's is (DESIGN 9.5).

pub mod calibrate;
pub mod define;
pub mod judge;
pub mod pack;
pub mod read;
pub mod sequence;

pub use define::{Definition, Kind};
pub use judge::{Apart, Asked, Did, Found, Judged, judge};
pub use pack::{ModelResult, PackModel};
