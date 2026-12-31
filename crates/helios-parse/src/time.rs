use chrono::DateTime;

/// An RFC 3339 timestamp, as microseconds since the epoch.
pub fn parse_rfc3339(s: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(s.trim())
        .ok()
        .map(|t| t.timestamp_micros())
}

/// A number of seconds, milliseconds, microseconds or nanoseconds since the
/// epoch, told apart by size: anything below 1e11 is seconds (to the year 5138),
/// below 1e14 milliseconds, below 1e17 microseconds, and otherwise nanoseconds.
pub fn parse_epoch(n: f64) -> Option<i64> {
    if !n.is_finite() || n <= 0.0 {
        return None;
    }
    let micros = if n < 1e11 {
        n * 1e6
    } else if n < 1e14 {
        n * 1e3
    } else if n < 1e17 {
        n
    } else {
        n / 1e3
    };
    (micros < i64::MAX as f64).then_some(micros as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339() {
        assert_eq!(
            parse_rfc3339("2026-12-30T12:00:00Z"),
            Some(1_798_632_000_000_000)
        );
        assert_eq!(
            parse_rfc3339("2026-12-30T13:00:00.5+01:00"),
            Some(1_798_632_000_500_000)
        );
        assert_eq!(parse_rfc3339("yesterday"), None);
    }

    #[test]
    fn epoch_units() {
        let want = Some(1_798_632_000_000_000);
        assert_eq!(parse_epoch(1_798_632_000.0), want);
        assert_eq!(parse_epoch(1_798_632_000_000.0), want);
        assert_eq!(parse_epoch(1_798_632_000_000_000.0), want);
        assert_eq!(parse_epoch(1_798_632_000_000_000_000.0), want);
        assert_eq!(parse_epoch(1_798_632_000.25), Some(1_798_632_000_250_000));
        assert_eq!(parse_epoch(0.0), None);
        assert_eq!(parse_epoch(-5.0), None);
        assert_eq!(parse_epoch(f64::NAN), None);
    }
}
