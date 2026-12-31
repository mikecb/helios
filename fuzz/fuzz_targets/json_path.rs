//! `json_get` takes both its document and its path from outside. Neither can
//! make it panic, and it never finds a value in what is not JSON.
#![no_main]

use helios_parse::json_path;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|input: (&str, &str)| {
    let (doc, path) = input;
    let found = json_path(doc, path);
    let parsed: Result<Value, _> = serde_json::from_str(doc);

    match &parsed {
        Err(_) => assert_eq!(found, None, "found a value in what is not JSON"),
        Ok(value) => {
            // The empty path is the whole document.
            let whole = match value {
                Value::Null => None,
                Value::String(s) => Some(s.clone()),
                other => Some(other.to_string()),
            };
            assert_eq!(json_path(doc, ""), whole);
            // A key with no dot in it is looked up as it stands.
            if let Value::Object(map) = value
                && !path.is_empty()
                && !path.contains('.')
            {
                let direct = match map.get(path) {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) => Some(s.clone()),
                    Some(other) => Some(other.to_string()),
                };
                assert_eq!(found, direct);
            }
        }
    }
});
