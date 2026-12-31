//! Any bytes parse as a JSON record without a panic, and the parser agrees
//! with a plain JSON parser about which records are objects.
#![no_main]

use helios_types::Format;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|body: &[u8]| {
    let parsed = helios_parse::parse(Format::Json, body, 0);
    let is_object = matches!(serde_json::from_slice::<Value>(body), Ok(Value::Object(_)));
    assert_eq!(parsed.error.is_none(), is_object);
    assert_eq!(parsed.fields, None);
    if !is_object {
        assert_eq!(parsed.time, None);
    }
});
