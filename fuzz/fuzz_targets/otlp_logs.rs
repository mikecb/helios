//! An OTLP logs request, as protobuf or as JSON. Whatever decodes becomes one
//! record for each log record in it, each a JSON object that stands alone,
//! filed under a dataset's name, with the time the sender gave.
#![no_main]

use helios_ingest::otlp::{DATASET, Encoding, MAX_EXPANDED_BYTES, decode, records};
use helios_types::{Format, valid_dataset};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    // The first byte says which encoding the rest is in.
    let Some((first, body)) = data.split_first() else {
        return;
    };
    let encoding = if first % 2 == 0 {
        Encoding::Protobuf
    } else {
        Encoding::Json
    };
    let Ok(request) = decode(encoding, body) else {
        return;
    };

    // What should come out, read from the request before it is used up.
    let mut expected = Vec::new();
    for resource_logs in &request.resource_logs {
        let named = resource_logs.resource.is_some();
        for scope_logs in &resource_logs.scope_logs {
            for log in &scope_logs.log_records {
                let time = match (log.time_unix_nano, log.observed_time_unix_nano) {
                    (0, observed) => observed,
                    (time, _) => time,
                };
                expected.push((named, time, log.attributes.is_empty()));
            }
        }
    }

    // A request this small cannot grow past the bound.
    assert!(data.len() * 64 < MAX_EXPANDED_BYTES);
    let records = records(request, 7, "peer").expect("a small request was called too large");
    assert_eq!(records.len(), expected.len());

    for (record, (named, time, bare)) in records.iter().zip(expected) {
        assert!(valid_dataset(&record.dataset), "{:?}", record.dataset);
        assert!(named || record.dataset == DATASET);
        assert!(!record.source.is_empty() && !record.source.chars().any(char::is_control));
        assert!(named || record.source == "peer");
        assert_eq!((record.received_at, record.format), (7, Format::Json));

        let value: Value = serde_json::from_slice(&record.body).expect("a record is JSON");
        let object = value.as_object().expect("a record is an object");
        assert_eq!(object.contains_key("attributes"), !bare);
        for key in ["resource", "scope", "attributes"] {
            assert!(object.get(key).is_none_or(Value::is_object), "{key}");
        }

        // The time the sender gave is the time Helios reads back, to the
        // microsecond it keeps.
        let parsed = helios_parse::parse(Format::Json, &record.body, 7);
        assert!(parsed.error.is_none(), "{:?}", parsed.error);
        if time == 0 {
            assert!(!object.contains_key("time"));
        } else {
            assert_eq!(parsed.time, Some((time / 1000) as i64));
        }
    }
});
