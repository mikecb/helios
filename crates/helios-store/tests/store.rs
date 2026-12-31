use arrow::array::{Array, AsArray, RecordBatch};
use arrow::compute::concat_batches;
use arrow::datatypes::TimestampMicrosecondType;
use bytes::Bytes;
use futures::TryStreamExt;
use helios_parse::parse;
use helios_store::{Flushed, Store, TimeBounds, build_batch};
use helios_types::{Format, Record};

// 2026-12-30T12:00:00Z
const NOON: i64 = 1_798_632_000_000_000;
const HOUR: i64 = 3_600_000_000;

fn json(dataset: &str, received_at: i64, body: &str) -> Record {
    Record {
        dataset: dataset.into(),
        source: "test".into(),
        received_at,
        format: Format::Json,
        body: Bytes::copy_from_slice(body.as_bytes()),
    }
}

fn batch(store: &Store, records: &[Record]) -> RecordBatch {
    let parsed: Vec<_> = records
        .iter()
        .map(|r| parse(r.format, &r.body, r.received_at))
        .collect();
    build_batch(&store.schema(), records, &parsed, TimeBounds::default()).unwrap()
}

/// Everything in the committed table, by Iceberg's own reader.
async fn committed(store: &Store) -> RecordBatch {
    let view = store.view();
    let batches: Vec<RecordBatch> = view
        .table
        .scan()
        .build()
        .unwrap()
        .to_arrow()
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    concat_batches(&view.schema, &batches).unwrap()
}

fn strings(batch: &RecordBatch, column: &str) -> Vec<Option<String>> {
    let col = batch.column_by_name(column).unwrap();
    let col = arrow::compute::cast(col, &arrow::datatypes::DataType::Utf8).unwrap();
    col.as_string::<i32>()
        .iter()
        .map(|v| v.map(str::to_string))
        .collect()
}

fn times(batch: &RecordBatch, column: &str) -> Vec<i64> {
    batch
        .column_by_name(column)
        .unwrap()
        .as_primitive::<TimestampMicrosecondType>()
        .values()
        .to_vec()
}

#[tokio::test]
async fn buffered_then_committed_and_never_both() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).await.unwrap();
    assert_eq!(store.committed_wal_seq(), None);
    assert_eq!(store.flush().await.unwrap(), None);

    let records = vec![
        json("a", NOON, r#"{"n":1}"#),
        json("a", NOON + 1, r#"{"n":2}"#),
    ];
    store.append(batch(&store, &records), Some(4));

    let view = store.view();
    assert_eq!(view.buffered.iter().map(|b| b.num_rows()).sum::<usize>(), 2);
    assert_eq!(committed(&store).await.num_rows(), 0);
    assert_eq!(store.buffered().rows, 2);

    let flushed = store.flush().await.unwrap().unwrap();
    assert_eq!(flushed.rows, 2);
    assert_eq!(flushed.files, 1);
    assert_eq!(flushed.wal_seq, Some(4));
    assert!(flushed.bytes > 0);

    assert!(store.view().buffered.is_empty());
    assert_eq!(store.buffered().rows, 0);
    let all = committed(&store).await;
    assert_eq!(all.num_rows(), 2);
    assert_eq!(
        strings(&all, "raw"),
        vec![Some(r#"{"n":1}"#.into()), Some(r#"{"n":2}"#.into())]
    );
    assert_eq!(store.committed_wal_seq(), Some(4));
}

#[tokio::test]
async fn reopening_finds_the_table_and_how_far_the_log_was_covered() {
    let dir = tempfile::tempdir().unwrap();
    {
        let store = Store::open(dir.path()).await.unwrap();
        store.append(batch(&store, &[json("a", NOON, r#"{"n":1}"#)]), Some(9));
        store.flush().await.unwrap();
        // Appended but never flushed: lost with the process, as the buffer is.
        store.append(batch(&store, &[json("a", NOON, r#"{"n":2}"#)]), Some(10));
    }
    let store = Store::open(dir.path()).await.unwrap();
    assert_eq!(store.committed_wal_seq(), Some(9));
    assert_eq!(committed(&store).await.num_rows(), 1);

    // A flush with no log position of its own carries the last one forward.
    store.append(batch(&store, &[json("a", NOON, r#"{"n":3}"#)]), None);
    let flushed = store.flush().await.unwrap().unwrap();
    assert_eq!(flushed.wal_seq, Some(9));
    assert_eq!(store.committed_wal_seq(), Some(9));
    assert_eq!(committed(&store).await.num_rows(), 2);
}

#[tokio::test]
async fn one_file_per_hour_of_event_time_sorted_within() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).await.unwrap();
    let at = |t: i64| format!(r#"{{"ts":{}}}"#, t / 1_000_000);
    let records = vec![
        json("b", NOON + HOUR, &at(NOON + 10_000_000)),
        json("a", NOON + HOUR, &at(NOON + 20_000_000)),
        json("a", NOON + HOUR, &at(NOON - HOUR + 5_000_000)),
        json("a", NOON + HOUR, &at(NOON + 5_000_000)),
    ];
    store.append(batch(&store, &records), Some(1));
    let flushed: Flushed = store.flush().await.unwrap().unwrap();
    assert_eq!(flushed.files, 2, "11:00 and 12:00");

    let all = committed(&store).await;
    let mut seen: Vec<(String, i64)> = strings(&all, "dataset")
        .into_iter()
        .map(Option::unwrap)
        .zip(times(&all, "time"))
        .collect();
    seen.sort();
    assert_eq!(
        seen,
        vec![
            ("a".to_string(), NOON - HOUR + 5_000_000),
            ("a".to_string(), NOON + 5_000_000),
            ("a".to_string(), NOON + 20_000_000),
            ("b".to_string(), NOON + 10_000_000),
        ]
    );
    assert!(times(&all, "received_at").iter().all(|t| *t == NOON + HOUR));
}

#[tokio::test]
async fn a_time_out_of_range_is_not_used_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).await.unwrap();
    let records = vec![
        json("a", NOON, r#"{"ts":946684800}"#),  // the year 2000
        json("a", NOON, r#"{"ts":4102444800}"#), // the year 2100
        json(
            "a",
            NOON,
            &format!(r#"{{"ts":{}}}"#, (NOON - 300 * 24 * HOUR) / 1_000_000),
        ),
        json("a", NOON, "{broken"),
    ];
    let b = batch(&store, &records);
    assert_eq!(
        times(&b, "time"),
        vec![NOON, NOON, NOON - 300 * 24 * HOUR, NOON]
    );
    let errors = strings(&b, "error");
    assert!(errors[0].as_ref().unwrap().contains("out of range"));
    assert!(errors[1].as_ref().unwrap().contains("out of range"));
    assert_eq!(errors[2], None);
    assert!(errors[3].as_ref().unwrap().starts_with("not json"));
}

#[tokio::test]
async fn a_time_received_outside_the_calendar_still_makes_a_row() {
    // Found by fuzzing. No clock should say this, but if one did, failing to
    // build the batch would stop everything behind it.
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).await.unwrap();
    for received_at in [i64::MAX, i64::MAX - 1_000_000_000_000, i64::MIN, 0] {
        let b = batch(&store, &[json("a", received_at, r#"{"ts":1798632000}"#)]);
        assert_eq!(b.num_rows(), 1);
        assert_eq!(times(&b, "received_at"), vec![received_at]);
        assert_eq!(b.column_by_name("time").unwrap().null_count(), 0);
    }
}

#[tokio::test]
async fn bytes_that_are_not_utf8_are_kept_exactly() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).await.unwrap();
    let body: &[u8] = &[b'<', b'1', b'3', b'>', b'h', 0xff, b'i'];
    let records = vec![
        Record {
            dataset: "s".into(),
            source: "10.0.0.1".into(),
            received_at: NOON,
            format: Format::Syslog,
            body: Bytes::copy_from_slice(body),
        },
        Record {
            dataset: "s".into(),
            source: "10.0.0.1".into(),
            received_at: NOON,
            format: Format::Syslog,
            body: Bytes::from_static(b"<13>plain"),
        },
    ];
    store.append(batch(&store, &records), Some(1));
    store.flush().await.unwrap();
    let all = committed(&store).await;

    assert_eq!(strings(&all, "raw")[0].as_deref(), Some("<13>h\u{fffd}i"));
    let raw_bytes = all.column_by_name("raw_bytes").unwrap();
    let raw_bytes = arrow::compute::cast(raw_bytes, &arrow::datatypes::DataType::Binary).unwrap();
    let raw_bytes = raw_bytes.as_binary::<i32>();
    assert_eq!(raw_bytes.value(0), body);
    assert!(raw_bytes.is_null(1));

    let fields: serde_json::Value =
        serde_json::from_str(strings(&all, "fields")[1].as_ref().unwrap()).unwrap();
    assert_eq!(fields["message"], "plain");
}
