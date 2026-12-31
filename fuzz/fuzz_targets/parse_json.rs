//! Any bytes parse as a JSON record without a panic, and the parser agrees
//! with a plain JSON parser about which records are objects.
#![no_main]

use helios_types::Format;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|body: &[u8]| {
    let parsed = helios_parse::parse(Format::Json, body, 0);
    // The fields are the record's own object, or there are none.
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(object)) => {
            assert_eq!(parsed.error, None);
            assert_eq!(parsed.fields, Some(object));
        }
        _ => {
            assert!(parsed.error.is_some());
            assert_eq!(parsed.fields, None);
            assert_eq!(parsed.time, None);
        }
    }
});
