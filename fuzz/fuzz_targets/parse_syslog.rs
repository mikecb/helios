//! Any bytes, received at any time, parse as syslog without a panic, and what
//! the parser reports is well formed.
#![no_main]

use helios_types::Format;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|input: (i64, &[u8])| {
    let (received_at, body) = input;
    let parsed = helios_parse::parse(Format::Syslog, body, received_at);

    // The fields are always given, and can be written as one JSON object.
    let fields = parsed.fields.as_ref().expect("syslog always yields fields");
    let text = parsed.fields_json().expect("fields can be written");
    let read: Value = serde_json::from_str(&text).expect("fields are JSON");
    assert_eq!(read.as_object(), Some(fields));

    // A record the parser could not read says why and claims no time.
    if parsed.error.is_some() {
        assert_eq!(parsed.time, None);
    } else {
        for key in ["facility", "severity"] {
            assert!(fields[key].is_u64(), "{key} is missing");
        }
        assert!(fields["severity"].as_u64().unwrap() < 8);
    }
    // The same bytes always parse the same way.
    assert_eq!(
        parsed,
        helios_parse::parse(Format::Syslog, body, received_at)
    );
});
