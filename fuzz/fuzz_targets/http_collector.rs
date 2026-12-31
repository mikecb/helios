//! A Splunk collector request is JSON objects one after another. Each event
//! kept is exactly the bytes that were sent for it, the events are the ones a
//! plain JSON parser finds, and a body that is not all events yields none.
#![no_main]

use bytes::Bytes;
use helios_ingest::http::collector_events;
use helios_types::valid_dataset;
use libfuzzer_sys::fuzz_target;
use serde::de::IgnoredAny;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let body = Bytes::copy_from_slice(data);
    let Ok(events) = collector_events(&body) else {
        return;
    };

    // How many JSON values the body holds, counted without reading them into
    // anything, since JSON allows numbers too large for any type to hold.
    let count = serde_json::Deserializer::from_slice(data)
        .into_iter::<IgnoredAny>()
        .collect::<Result<Vec<_>, _>>()
        .expect("accepted a body that is not a run of JSON values")
        .len();
    assert_eq!(events.len(), count);

    let mut last_end = 0;
    for event in &events {
        assert!(
            event.body.starts_with(b"{"),
            "an event that is not an object"
        );
        assert!(valid_dataset(&event.dataset), "{:?}", event.dataset);
        // The event is a slice of the request, after the one before it, with
        // only whitespace skipped between, and is one whole JSON value.
        let start = event.body.as_ptr() as usize - body.as_ptr() as usize;
        assert!(start >= last_end);
        assert!(data[last_end..start].iter().all(u8::is_ascii_whitespace));
        last_end = start + event.body.len();
        assert_eq!(&data[start..last_end], &event.body[..]);
        serde_json::from_slice::<IgnoredAny>(&event.body).expect("an event is one JSON value");
        // Where it names a dataset that is a valid name, that is the one used.
        if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&event.body) {
            let named = ["index", "sourcetype"]
                .into_iter()
                .filter_map(|key| map.get(key)?.as_str())
                .find(|name| valid_dataset(name));
            assert_eq!(event.dataset, named.unwrap_or("hec"));
        }
    }
    assert!(data[last_end..].iter().all(u8::is_ascii_whitespace));
});
