//! Parsers: bytes in, fields out (DESIGN 5.2).
//!
//! A parser finds an event time and whatever structure the format itself
//! gives. What the fields mean is a mapping's business (`helios-map`). A
//! record that cannot be parsed is kept with the reason; it is never dropped.

mod json;
mod path;
mod syslog;
mod time;

use helios_types::Format;

pub use path::json_path;
pub use time::{parse_epoch, parse_rfc3339};

/// The fields of one record: a JSON object.
pub type Fields = serde_json::Map<String, serde_json::Value>;

/// What a parser made of one record.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Parsed {
    /// When the record says it happened, in microseconds since the epoch.
    /// `None` where it does not say, or says something unreadable.
    pub time: Option<i64>,
    /// The fields found. For a JSON record, the record's own object; for
    /// syslog, the parts of the message. `None` for free text and for JSON
    /// that could not be read.
    pub fields: Option<Fields>,
    /// Why the record could not be read as its format, if it could not.
    pub error: Option<String>,
}

impl Parsed {
    /// The fields as the text of one JSON object.
    pub fn fields_json(&self) -> Option<String> {
        let fields = self.fields.as_ref()?;
        Some(serde_json::to_string(fields).expect("a JSON object can be written as JSON"))
    }
}

/// Parses one record. `received_at` is used only where the format leaves the
/// date incomplete, as RFC 3164 does by omitting the year.
pub fn parse(format: Format, body: &[u8], received_at: i64) -> Parsed {
    match format {
        Format::Json => json::parse(body),
        Format::Syslog => syslog::parse(body, received_at),
        Format::Text | Format::Follow => Parsed::default(),
    }
}
