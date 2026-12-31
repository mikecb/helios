//! Makes a store whose table has been appended to, compacted, appended to
//! again and compacted again, for another implementation of Iceberg to read.
//! `interop/read.py` is the reader; it is told what to expect by what this
//! prints.
//!
//! ```text
//! cargo run -p helios-store --example compacted -- <an empty directory>
//! ```

use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use helios_parse::parse;
use helios_store::{Compaction, RECORDS, Store, TimeBounds, build_batch};
use helios_types::{Format, Record};

/// Noon on the 30th of December 2026, in microseconds, and an hour.
const NOON: i64 = 1_798_632_000_000_000;
const HOUR: i64 = 3_600_000_000;

fn append(store: &Store, seq: u64, rows: &[(i64, String)]) -> anyhow::Result<()> {
    let records: Vec<Record> = rows
        .iter()
        .map(|(at, body)| Record {
            dataset: "interop".into(),
            source: "example".into(),
            received_at: *at,
            format: Format::Json,
            body: Bytes::copy_from_slice(body.as_bytes()),
        })
        .collect();
    let parsed: Vec<_> = records
        .iter()
        .map(|r| parse(r.format, &r.body, r.received_at))
        .collect();
    let schema = store.schema(RECORDS).expect("the table of records");
    let batch = build_batch(&schema, &records, &parsed, TimeBounds::default())?;
    store.append(Some(seq), vec![(RECORDS.to_string(), batch)])?;
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let dir = std::env::args().nth(1).expect("a directory to write to");
    let store = Store::open(std::path::Path::new(&dir)).await?;
    let clock = |hours: i64| UNIX_EPOCH + Duration::from_micros((NOON + hours * HOUR) as u64);
    let policy = Compaction::default();
    // What each snapshot should hold, oldest first.
    let mut rows = 0;
    let mut expect = Vec::new();

    // Twelve commits of rows in two hours.
    for seq in 1..=12u64 {
        let at = NOON + seq as i64 * 1_000_000;
        append(
            &store,
            seq,
            &[
                (at, format!(r#"{{"n":{seq},"hour":"noon"}}"#)),
                (at + 1, format!(r#"{{"n":{seq},"again":true}}"#)),
                (at + HOUR, format!(r#"{{"n":{seq},"hour":"one"}}"#)),
            ],
        )?;
        store.flush().await?;
        rows += 3;
        expect.push(("append", rows));
    }
    // Each hour compacted as it settles.
    for hour in [2, 3] {
        let done = store.compact(&policy, clock(hour)).await?;
        assert_eq!((done.hours, done.files_in, done.files_out), (1, 12, 1));
        expect.push(("replace", rows));
    }
    // Late rows for an hour already compacted, and that hour compacted
    // again: the file compaction wrote is itself an input.
    for seq in 13..=16u64 {
        append(
            &store,
            seq,
            &[(NOON + seq as i64, format!(r#"{{"late":{seq}}}"#))],
        )?;
        store.flush().await?;
        rows += 1;
        expect.push(("append", rows));
    }
    let done = store.compact(&policy, clock(3)).await?;
    assert_eq!((done.hours, done.files_in, done.files_out), (1, 5, 1));
    expect.push(("replace", rows));

    let table = std::path::Path::new(&dir)
        .canonicalize()?
        .join("warehouse/helios")
        .join(RECORDS);
    let snapshots: Vec<_> = expect
        .iter()
        .map(|(operation, rows)| serde_json::json!({ "operation": operation, "rows": rows }))
        .collect();
    println!(
        "{}",
        serde_json::json!({
            "table": table,
            // Two live files, and five that the last compaction replaced.
            "files": 2,
            "replaced": done.files_in,
            "snapshots": snapshots,
        })
    );
    Ok(())
}
