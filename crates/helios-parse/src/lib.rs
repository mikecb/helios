//! Parsers: bytes in, fields out (DESIGN 5.2).
//!
//! Phase 1 finds an event time and whatever structure the format itself gives.
//! There is no mapping to a schema yet. A record that cannot be parsed is kept
//! with the reason; it is never dropped.

mod json;
mod path;
mod syslog;
mod time;

use helios_types::Format;

pub use path::json_path;
pub use time::{parse_epoch, parse_rfc3339};

/// What a parser made of one record.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Parsed {
    /// When the record says it happened, in microseconds since the epoch.
    /// `None` where it does not say, or says something unreadable.
    pub time: Option<i64>,
    /// The fields found, as the text of one JSON object. `None` for a JSON
    /// record, whose raw text already is that object, and for free text.
    pub fields: Option<String>,
    /// Why the record could not be read as its format, if it could not.
    pub error: Option<String>,
}

/// Parses one record. `received_at` is used only where the format leaves the
/// date incomplete, as RFC 3164 does by omitting the year.
pub fn parse(format: Format, body: &[u8], received_at: i64) -> Parsed {
    match format {
        Format::Json => json::parse(body),
        Format::Syslog => syslog::parse(body, received_at),
        Format::Text => Parsed::default(),
    }
}
