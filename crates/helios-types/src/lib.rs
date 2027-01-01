//! The types every other crate shares.

use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;

/// How the bytes of a record are to be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    /// One JSON value.
    Json,
    /// One syslog message, RFC 5424 or RFC 3164.
    Syslog,
    /// Free text with no structure known.
    Text,
    /// Not a record anybody sent: a note Helios writes in its own log of
    /// events another node committed, for it to take (DESIGN 15). No
    /// receiver makes one, and none has a name to be asked for by.
    Follow,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Json => "json",
            Format::Syslog => "syslog",
            Format::Text => "text",
            Format::Follow => "follow",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "json" => Some(Format::Json),
            "syslog" => Some(Format::Syslog),
            "text" => Some(Format::Text),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        match self {
            Format::Json => 1,
            Format::Syslog => 2,
            Format::Text => 3,
            Format::Follow => 4,
        }
    }

    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            1 => Some(Format::Json),
            2 => Some(Format::Syslog),
            3 => Some(Format::Text),
            4 => Some(Format::Follow),
            _ => None,
        }
    }
}

/// One thing as received. Never changed after this point (DESIGN 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub dataset: String,
    /// Who sent it: a name the sender gave, or its address.
    pub source: String,
    /// Microseconds since the Unix epoch, UTC, by Helios's clock.
    pub received_at: i64,
    pub format: Format,
    pub body: Bytes,
}

impl Record {
    /// Bytes this record costs to hold, for batching and backpressure.
    pub fn size(&self) -> usize {
        self.body.len() + self.dataset.len() + self.source.len() + 16
    }
}

pub fn now_micros() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

/// A dataset name is 1 to 64 of `a-z 0-9 _ . -`, starting with a letter or digit.
/// It appears in paths and in SQL, so nothing else is let through.
pub fn valid_dataset(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dataset_names() {
        for ok in ["okta", "cloudtrail", "a", "dns.query", "vpc-flow_2", "0day"] {
            assert!(valid_dataset(ok), "{ok}");
        }
        for bad in [
            "",
            "Okta",
            "a b",
            "../x",
            "a/b",
            ".hidden",
            "-x",
            &"a".repeat(65),
        ] {
            assert!(!valid_dataset(bad), "{bad}");
        }
    }

    #[test]
    fn format_round_trip() {
        for f in [Format::Json, Format::Syslog, Format::Text] {
            assert_eq!(Format::from_u8(f.as_u8()), Some(f));
        }
        assert_eq!(Format::from_u8(0), None);
    }
}

/// How far a record's own time may be from the time it was received and still
/// be used. Outside that, the time received is used and the reason recorded.
///
/// Tables are partitioned by the hour of event time, so without a bound one
/// sender could create a partition, and a file, for every hour it cared to name.
#[derive(Debug, Clone, Copy)]
pub struct TimeBounds {
    pub max_age_micros: i64,
    pub max_ahead_micros: i64,
}

/// What is recorded beside an event whose own time was not believed.
pub const TIME_OUT_OF_RANGE: &str = "event time out of range; time received used";

impl Default for TimeBounds {
    fn default() -> Self {
        const DAY: i64 = 86_400_000_000;
        Self {
            max_age_micros: 400 * DAY,
            max_ahead_micros: DAY,
        }
    }
}

impl TimeBounds {
    /// The time to file an event under: the time it claims, if it claims one
    /// within the bounds, and otherwise the time it was received. The second
    /// value says whether a claimed time was set aside.
    pub fn event_time(&self, claimed: Option<i64>, received_at: i64) -> (i64, bool) {
        match claimed {
            Some(t)
                if t >= received_at.saturating_sub(self.max_age_micros)
                    && t <= received_at.saturating_add(self.max_ahead_micros) =>
            {
                (t, false)
            }
            Some(_) => (received_at, true),
            None => (received_at, false),
        }
    }
}
