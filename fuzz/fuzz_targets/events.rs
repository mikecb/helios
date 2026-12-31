//! From bytes off the wire to a row in the table: whatever arrives, in
//! whatever format, becomes exactly one row, the row holds the bytes that
//! arrived, and its time is one the table can be partitioned by.
#![no_main]

use std::sync::OnceLock;

use arbitrary::Arbitrary;
use arrow::array::{Array, AsArray};
use arrow::datatypes::{DataType, SchemaRef, TimestampMicrosecondType};
use bytes::Bytes;
use helios_store::{TimeBounds, build_batch, records_schema};
use helios_types::{Format, Record};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    format: u8,
    received_at: i64,
    body: Vec<u8>,
}

fn schema() -> &'static SchemaRef {
    static SCHEMA: OnceLock<SchemaRef> = OnceLock::new();
    SCHEMA.get_or_init(|| records_schema().expect("the schema of the table of records"))
}

fuzz_target!(|inputs: Vec<Input>| {
    let records: Vec<Record> = inputs
        .into_iter()
        .map(|i| Record {
            dataset: "fuzz".to_string(),
            source: "fuzz".to_string(),
            received_at: i.received_at,
            format: Format::from_u8(i.format % 3 + 1).expect("three formats"),
            body: Bytes::from(i.body),
        })
        .collect();
    let parsed: Vec<_> = records
        .iter()
        .map(|r| helios_parse::parse(r.format, &r.body, r.received_at))
        .collect();
    let bounds = TimeBounds::default();
    let batch = build_batch(schema(), &records, &parsed, bounds).expect("any records make a batch");
    assert_eq!(batch.num_rows(), records.len());

    let column = |name: &str| batch.column_by_name(name).unwrap();
    let time = column("time").as_primitive::<TimestampMicrosecondType>();
    let raw = arrow::compute::cast(column("raw"), &DataType::Utf8).unwrap();
    let raw = raw.as_string::<i32>();
    let raw_bytes = arrow::compute::cast(column("raw_bytes"), &DataType::Binary).unwrap();
    let raw_bytes = raw_bytes.as_binary::<i32>();

    for (row, record) in records.iter().enumerate() {
        // The bytes that arrived can always be had back exactly.
        match std::str::from_utf8(&record.body) {
            Ok(text) => {
                assert_eq!(raw.value(row), text);
                assert!(raw_bytes.is_null(row));
            }
            Err(_) => assert_eq!(raw_bytes.value(row), &record.body[..]),
        }
        // The time is the record's own only when it is near the time received.
        let time = time.value(row);
        let received = record.received_at;
        assert!(
            time >= received.saturating_sub(bounds.max_age_micros),
            "{time} long before {received}"
        );
        assert!(
            time <= received.saturating_add(bounds.max_ahead_micros),
            "{time} long after {received}"
        );
    }
});
