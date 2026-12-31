//! Times parse without a panic, and a time that parses means what it says.
#![no_main]

use chrono::{DateTime, SecondsFormat};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (&str, f64)| {
    let (text, number) = input;

    if let Some(micros) = helios_parse::parse_rfc3339(text) {
        // Written back out and read again, it is the same instant.
        let again = DateTime::from_timestamp_micros(micros)
            .expect("a parsed time is a representable one")
            .to_rfc3339_opts(SecondsFormat::Micros, true);
        assert_eq!(
            helios_parse::parse_rfc3339(&again),
            Some(micros),
            "{text:?} -> {again}"
        );
    }

    if let Some(micros) = helios_parse::parse_epoch(number) {
        assert!(micros >= 0, "{number} -> {micros}");
        // Whatever unit the number was taken to be in, the result is that
        // number scaled by a power of a thousand and cut to a whole
        // microsecond, never something else.
        let close = |scale: f64| {
            let exact = number * scale;
            (micros as f64 - exact).abs() <= 1.0 + exact.abs() * 1e-9
        };
        assert!(
            [1e6, 1e3, 1.0, 1e-3].into_iter().any(close),
            "{number} -> {micros}"
        );
    }
});
