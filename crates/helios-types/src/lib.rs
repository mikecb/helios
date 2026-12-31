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
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Json => "json",
            Format::Syslog => "syslog",
            Format::Text => "text",
        }
    }

    pub fn as_u8(self) -> u8 {
        match self {
            Format::Json => 1,
            Format::Syslog => 2,
            Format::Text => 3,
        }
    }

    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            1 => Some(Format::Json),
            2 => Some(Format::Syslog),
            3 => Some(Format::Text),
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
