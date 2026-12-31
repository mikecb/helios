//! Any records written to the log are read back the same.
#![no_main]

use arbitrary::Arbitrary;
use bytes::Bytes;
use helios_types::{Format, Record};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    dataset: String,
    source: String,
    received_at: i64,
    format: u8,
    body: Vec<u8>,
}

fuzz_target!(|inputs: Vec<Input>| {
    let records: Vec<Record> = inputs
        .into_iter()
        .map(|i| Record {
            dataset: i.dataset,
            source: i.source,
            received_at: i.received_at,
            format: Format::from_u8(i.format % 3 + 1).expect("three formats"),
            body: Bytes::from(i.body),
        })
        .collect();
    let segment = helios_wal::encode(&records);
    assert_eq!(helios_wal::decode(&segment).as_deref(), Ok(&records[..]));

    // One flipped bit anywhere is noticed.
    if let Some(first) = records.first() {
        let mut damaged = segment.clone();
        let at = first.received_at.unsigned_abs() as usize % damaged.len();
        damaged[at] ^= 1 << (first.format.as_u8() % 8);
        assert!(helios_wal::decode(&damaged).is_err());
    }
});
