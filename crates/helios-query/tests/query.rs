use bytes::Bytes;
use datafusion::arrow::array::{AsArray, RecordBatch};
use datafusion::arrow::datatypes::Int64Type;
use futures::TryStreamExt;
use helios_parse::parse;
use helios_query::{Limits, query};
use helios_store::{Store, TimeBounds, build_batch};
use helios_types::{Format, Record};

const NOON: i64 = 1_798_632_000_000_000;

fn record(dataset: &str, format: Format, body: &str) -> Record {
    Record {
        dataset: dataset.into(),
        source: "test".into(),
        received_at: NOON,
        format,
        body: Bytes::copy_from_slice(body.as_bytes()),
    }
}

fn append(store: &Store, records: &[Record], seq: u64) {
    let parsed: Vec<_> = records
        .iter()
        .map(|r| parse(r.format, &r.body, r.received_at))
        .collect();
    let batch = build_batch(&store.schema(), records, &parsed, TimeBounds::default()).unwrap();
    store.append(batch, Some(seq));
}

async fn rows(store: &Store, sql: &str) -> Vec<RecordBatch> {
    query(store, sql, &Limits::default())
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap()
}

async fn count(store: &Store, sql: &str) -> i64 {
    let batches = rows(store, sql).await;
    batches[0].column(0).as_primitive::<Int64Type>().value(0)
}

async fn texts(store: &Store, sql: &str) -> Vec<String> {
    let mut out = Vec::new();
    for batch in rows(store, sql).await {
        let col = datafusion::arrow::compute::cast(
            batch.column(0),
            &datafusion::arrow::datatypes::DataType::Utf8,
        )
        .unwrap();
        out.extend(
            col.as_string::<i32>()
                .iter()
                .map(|v| v.unwrap_or("NULL").to_string()),
        );
    }
    out
}

#[tokio::test]
async fn events_are_seen_once_whether_buffered_or_committed() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).await.unwrap();
    assert_eq!(count(&store, "SELECT count(*) FROM events").await, 0);

    append(
        &store,
        &[
            record("a", Format::Json, r#"{"n":1}"#),
            record("a", Format::Json, r#"{"n":2}"#),
        ],
        1,
    );
    assert_eq!(count(&store, "SELECT count(*) FROM events").await, 2);

    store.flush().await.unwrap();
    assert_eq!(count(&store, "SELECT count(*) FROM events").await, 2);

    append(&store, &[record("b", Format::Json, r#"{"n":3}"#)], 2);
    assert_eq!(count(&store, "SELECT count(*) FROM events").await, 3);
    assert_eq!(
        count(&store, "SELECT count(*) FROM events WHERE dataset = 'a'").await,
        2
    );
    assert_eq!(
        texts(&store, "SELECT raw FROM events ORDER BY json_get(raw, 'n')").await,
        vec![r#"{"n":1}"#, r#"{"n":2}"#, r#"{"n":3}"#]
    );
}

#[tokio::test]
async fn fields_are_reached_with_json_get_and_time_is_a_timestamp() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).await.unwrap();
    append(
        &store,
        &[
            record(
                "okta",
                Format::Json,
                r#"{"ts":1798632000,"actor":{"name":"jo"},"outcome":"FAILURE"}"#,
            ),
            record(
                "okta",
                Format::Json,
                r#"{"ts":1798632060,"actor":{"name":"sam"},"outcome":"SUCCESS"}"#,
            ),
            record(
                "sys",
                Format::Syslog,
                "<38>Dec 30 12:00:30 gate sshd[1]: Failed password for jo",
            ),
        ],
        1,
    );
    // Half buffered, half committed, to cross both sides of the view.
    store.flush().await.unwrap();
    append(
        &store,
        &[record(
            "okta",
            Format::Json,
            r#"{"ts":1798632120,"actor":{"name":"jo"},"outcome":"SUCCESS"}"#,
        )],
        2,
    );

    assert_eq!(
        texts(&store, "SELECT json_get(raw, 'outcome') FROM events WHERE json_get(raw, 'actor.name') = 'jo' ORDER BY time").await,
        vec!["FAILURE", "SUCCESS"]
    );
    assert_eq!(
        texts(
            &store,
            "SELECT json_get(fields, 'app') FROM events WHERE dataset = 'sys'"
        )
        .await,
        vec!["sshd"]
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM events WHERE time >= '2026-12-30T12:01:00Z'"
        )
        .await,
        2
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM events WHERE raw LIKE '%Failed password%'"
        )
        .await,
        1
    );
    assert_eq!(
        texts(
            &store,
            "SELECT dataset FROM events GROUP BY dataset ORDER BY count(*) DESC, dataset"
        )
        .await,
        vec!["okta", "sys"]
    );
}

#[tokio::test]
async fn counting_needs_no_columns_and_still_counts_right() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).await.unwrap();
    let records: Vec<Record> = (0..5000)
        .map(|n| {
            record(
                if n % 5 == 0 { "a" } else { "b" },
                Format::Json,
                &format!(r#"{{"n":{n}}}"#),
            )
        })
        .collect();
    append(&store, &records[..3000], 1);
    store.flush().await.unwrap();
    append(&store, &records[3000..], 2);

    assert_eq!(count(&store, "SELECT count(*) FROM events").await, 5000);
    assert_eq!(
        count(&store, "SELECT count(*) FROM events_committed").await,
        3000
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM events WHERE dataset = 'a'").await,
        1000
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM (SELECT 1 FROM events LIMIT 1234)"
        )
        .await,
        1234
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM events a CROSS JOIN (SELECT 1 FROM events LIMIT 2) b"
        )
        .await,
        10000
    );
    // The plan reads one column of the table, not all nine.
    let plan: String = rows(&store, "EXPLAIN SELECT count(*) FROM events_committed")
        .await
        .iter()
        .flat_map(|b| {
            b.column(1)
                .as_string::<i32>()
                .iter()
                .flatten()
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(
        plan.contains("IcebergTableScan projection:[format]"),
        "{plan}"
    );
}

#[tokio::test]
async fn nothing_but_reading_is_allowed() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).await.unwrap();
    for sql in [
        "CREATE TABLE t (a INT)",
        "DROP VIEW events",
        "INSERT INTO events_buffered SELECT * FROM events_buffered",
        "DELETE FROM events",
        "SET datafusion.execution.batch_size = 1",
        "COPY (SELECT 1) TO '/tmp/helios-should-not-exist.csv'",
        "CREATE EXTERNAL TABLE p STORED AS CSV LOCATION '/etc/passwd'",
        "SELECT * FROM '/etc/hostname'",
        "SELECT * FROM read_csv('/etc/hostname')",
    ] {
        assert!(
            query(&store, sql, &Limits::default()).await.is_err(),
            "{sql}"
        );
    }
    assert!(!std::path::Path::new("/tmp/helios-should-not-exist.csv").exists());
    assert!(
        query(&store, "SELECT nonsense FROM events", &Limits::default())
            .await
            .is_err()
    );
    assert!(
        query(&store, "not sql at all", &Limits::default())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_query_that_wants_too_much_memory_fails_and_does_not_take_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).await.unwrap();
    let records: Vec<Record> = (0..20_000)
        .map(|n| {
            record(
                "a",
                Format::Json,
                &format!(r#"{{"n":{n},"pad":"{}"}}"#, "x".repeat(200)),
            )
        })
        .collect();
    append(&store, &records, 1);
    let sql = "SELECT a.raw, b.raw FROM events a JOIN events b ON a.raw = b.raw ORDER BY 1";
    let tight = Limits {
        memory_bytes: Some(64 * 1024),
    };
    let result: Result<Vec<RecordBatch>, _> = match query(&store, sql, &tight).await {
        Ok(stream) => stream.try_collect().await,
        Err(e) => panic!("planning failed: {e}"),
    };
    let error = result.expect_err("should run out of memory").to_string();
    assert!(error.contains("Resources exhausted"), "{error}");
    // The same query with room runs.
    let roomy = Limits {
        memory_bytes: Some(512 << 20),
    };
    let rows: Vec<RecordBatch> = query(&store, sql, &roomy)
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(rows.iter().map(|b| b.num_rows()).sum::<usize>(), 20_000);
}
