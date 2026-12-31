use std::collections::HashMap;

use bytes::Bytes;
use datafusion::arrow::array::{AsArray, RecordBatch};
use datafusion::arrow::datatypes::{Fields, Int64Type};
use futures::TryStreamExt;
use helios_map::{Columns, Mapper, Mapping};
use helios_parse::parse;
use helios_query::{Limits, query};
use helios_store::index::INDEX_PROPERTY;
use helios_store::{Compaction, RECORDS, Retention, Store, TimeBounds, build_batch, conform};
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
    let schema = store.schema(RECORDS).unwrap();
    let batch = build_batch(&schema, records, &parsed, TimeBounds::default()).unwrap();
    store
        .append(Some(seq), vec![(RECORDS.to_string(), batch)])
        .unwrap();
}

/// The columns every event has.
fn every_event() -> Fields {
    Columns::base(helios_ocsf::schema(helios_ocsf::CURRENT).unwrap()).fields()
}

async fn rows(store: &Store, sql: &str) -> Vec<RecordBatch> {
    query(store, &every_event(), sql, &Limits::default())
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
    assert_eq!(count(&store, "SELECT count(*) FROM records").await, 0);

    append(
        &store,
        &[
            record("a", Format::Json, r#"{"n":1}"#),
            record("a", Format::Json, r#"{"n":2}"#),
        ],
        1,
    );
    assert_eq!(count(&store, "SELECT count(*) FROM records").await, 2);

    store.flush().await.unwrap();
    assert_eq!(count(&store, "SELECT count(*) FROM records").await, 2);

    append(&store, &[record("b", Format::Json, r#"{"n":3}"#)], 2);
    assert_eq!(count(&store, "SELECT count(*) FROM records").await, 3);
    assert_eq!(
        count(&store, "SELECT count(*) FROM records WHERE dataset = 'a'").await,
        2
    );
    assert_eq!(
        texts(
            &store,
            "SELECT raw FROM records ORDER BY json_get(raw, 'n')"
        )
        .await,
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
        texts(&store, "SELECT json_get(raw, 'outcome') FROM records WHERE json_get(raw, 'actor.name') = 'jo' ORDER BY time").await,
        vec!["FAILURE", "SUCCESS"]
    );
    assert_eq!(
        texts(
            &store,
            "SELECT json_get(fields, 'app') FROM records WHERE dataset = 'sys'"
        )
        .await,
        vec!["sshd"]
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM records WHERE time >= '2026-12-30T12:01:00Z'"
        )
        .await,
        2
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM records WHERE raw LIKE '%Failed password%'"
        )
        .await,
        1
    );
    assert_eq!(
        texts(
            &store,
            "SELECT dataset FROM records GROUP BY dataset ORDER BY count(*) DESC, dataset"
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

    assert_eq!(count(&store, "SELECT count(*) FROM records").await, 5000);
    assert_eq!(
        count(&store, "SELECT count(*) FROM records WHERE dataset = 'a'").await,
        1000
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM (SELECT 1 FROM records LIMIT 1234)"
        )
        .await,
        1234
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM records a CROSS JOIN (SELECT 1 FROM records LIMIT 2) b"
        )
        .await,
        10000
    );
    // Counting what is committed reads no column of it.
    let plan = plan(&store, "SELECT count(*) FROM records").await;
    assert!(plan.contains("projection=[]"), "{plan}");
}

async fn plan(store: &Store, sql: &str) -> String {
    rows(store, &format!("EXPLAIN {sql}"))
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
        .collect()
}

#[tokio::test]
async fn a_data_directory_may_be_called_anything() {
    // DataFusion reads some characters in a path as a pattern. A directory's
    // name is not one.
    let dir = tempfile::tempdir().unwrap();
    let odd = dir.path().join("data [1]* ?#%20");
    let store = Store::open(&odd).await.unwrap();
    append(&store, &[record("a", Format::Json, r#"{"n":1}"#)], 1);
    store.flush().await.unwrap();
    assert_eq!(count(&store, "SELECT count(*) FROM records").await, 1);
    assert_eq!(
        texts(&store, "SELECT raw FROM records").await,
        [r#"{"n":1}"#]
    );
}

#[tokio::test]
async fn nothing_but_reading_is_allowed() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).await.unwrap();
    for sql in [
        "CREATE TABLE t (a INT)",
        "DROP VIEW events",
        "DROP TABLE records",
        "INSERT INTO records SELECT * FROM records",
        "DELETE FROM records",
        "SET datafusion.execution.batch_size = 1",
        "COPY (SELECT 1) TO '/tmp/helios-should-not-exist.csv'",
        "CREATE EXTERNAL TABLE p STORED AS CSV LOCATION '/etc/passwd'",
        "SELECT * FROM '/etc/hostname'",
        "SELECT * FROM read_csv('/etc/hostname')",
    ] {
        assert!(
            query(&store, &every_event(), sql, &Limits::default())
                .await
                .is_err(),
            "{sql}"
        );
    }
    assert!(!std::path::Path::new("/tmp/helios-should-not-exist.csv").exists());
    assert!(
        query(
            &store,
            &every_event(),
            "SELECT nonsense FROM records",
            &Limits::default()
        )
        .await
        .is_err()
    );
    assert!(
        query(&store, &every_event(), "not sql at all", &Limits::default())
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
    let sql = "SELECT a.raw, b.raw FROM records a JOIN records b ON a.raw = b.raw ORDER BY 1";
    let tight = Limits {
        memory_bytes: Some(64 * 1024),
    };
    let result: Result<Vec<RecordBatch>, _> = match query(&store, &every_event(), sql, &tight).await
    {
        Ok(stream) => stream.try_collect().await,
        Err(e) => panic!("planning failed: {e}"),
    };
    let error = result.expect_err("should run out of memory").to_string();
    assert!(error.contains("Resources exhausted"), "{error}");
    // The same query with room runs.
    let roomy = Limits {
        memory_bytes: Some(512 << 20),
    };
    let rows: Vec<RecordBatch> = query(&store, &every_event(), sql, &roomy)
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(rows.iter().map(|b| b.num_rows()).sum::<usize>(), 20_000);
}

// What follows is about events: datasets with a mapping, each in its table.

/// Makes or widens the table for a dataset with this mapping, and returns
/// what is needed to put events in it.
async fn table_for(store: &Store, dataset: &str, source: &str) -> (Mapping, Columns) {
    let mapping = Mapping::compile(source, helios_ocsf::CURRENT).unwrap();
    let mut columns = Columns::base(mapping.schema());
    columns.merge(mapping.columns());
    store
        .ensure_table(dataset, dataset, &columns.fields(), Default::default())
        .await
        .unwrap();
    (mapping, columns)
}

fn map(store: &Store, table: &str, to: &(Mapping, Columns), bodies: &[&str], seq: u64) {
    let mut mapper = Mapper::new(&to.0, &to.1, TimeBounds::default());
    for body in bodies {
        let r = record(table, Format::Json, body);
        mapper.map(&r, &parse(r.format, &r.body, r.received_at));
    }
    let fields = mapper.fields().clone();
    let batch = conform(&fields, &mapper.finish(), &store.schema(table).unwrap()).unwrap();
    store
        .append(Some(seq), vec![(table.to_string(), batch)])
        .unwrap();
}

const DOOR: &str = r#"
    .class_uid = 3002
    .activity_id = 1
    .user.name = del(.record.who)
"#;

#[tokio::test]
async fn each_mapped_dataset_is_a_table_and_events_is_all_of_them() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).await.unwrap();
    // Before any dataset has a mapping there are no events, and that is not
    // an error.
    assert_eq!(count(&store, "SELECT count(*) FROM events").await, 0);
    assert_eq!(
        texts(
            &store,
            "SELECT class_name FROM events WHERE dataset = 'door'"
        )
        .await,
        Vec::<String>::new()
    );

    let door = table_for(&store, "door", DOOR).await;
    let net = table_for(
        &store,
        "net",
        // With a column that sorts before the ones every event has, so
        // that this table numbers those differently than the other does.
        ".class_uid = 4001\n.action_id = 1\n.src_endpoint.ip = del(.record.from)",
    )
    .await;
    let at = |hour: i64, rest: &str| {
        let seconds = (NOON + hour * 3_600_000_000) / 1_000_000;
        format!(r#"{{"ts":{seconds},{rest}}}"#)
    };
    map(&store, "door", &door, &[&at(0, r#""who":"jo""#)], 1);
    map(&store, "net", &net, &[&at(1, r#""from":"10.0.0.5""#)], 2);
    store.flush().await.unwrap();
    // One committed and one still buffered in each.
    map(
        &store,
        "door",
        &door,
        &[&at(2, r#""who":"sam","badge":7"#)],
        3,
    );
    map(&store, "net", &net, &[&at(3, r#""from":"10.0.0.6""#)], 4);
    append(&store, &[record("other", Format::Json, "{}")], 5);

    assert_eq!(count(&store, "SELECT count(*) FROM events").await, 4);
    assert_eq!(count(&store, "SELECT count(*) FROM door").await, 2);
    assert_eq!(count(&store, "SELECT count(*) FROM records").await, 1);
    // What every event has, from every table, in one order.
    assert_eq!(
        texts(
            &store,
            "SELECT dataset || ' ' || class_name || ' ' || type_uid || ' ' || metadata.log_format \
             FROM events ORDER BY time"
        )
        .await,
        [
            "door Authentication 300201 json",
            "net Network Activity 400100 json",
            "door Authentication 300201 json",
            "net Network Activity 400100 json",
        ]
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM events WHERE dataset = 'net'").await,
        2
    );
    // Grouped, joined and sorted across tables, whose files number their
    // columns differently: no table's own numbering may show in `events`.
    assert_eq!(
        texts(
            &store,
            "SELECT dataset || ' ' || class_name || ' ' || count(*) FROM events \
             GROUP BY dataset, class_name ORDER BY dataset"
        )
        .await,
        ["door Authentication 2", "net Network Activity 2"]
    );
    assert_eq!(
        texts(
            &store,
            "SELECT a.dataset || ' ' || b.dataset || ' ' || a.metadata.log_format \
             FROM events a JOIN events b ON a.time = b.time AND a.dataset <> b.dataset \
             ORDER BY 1"
        )
        .await,
        Vec::<String>::new()
    );
    assert_eq!(
        texts(
            &store,
            "SELECT severity || ' ' || count(DISTINCT metadata.log_source) FROM events \
             GROUP BY severity"
        )
        .await
        .len(),
        1
    );
    // What only one dataset has is in its own table,
    assert_eq!(
        texts(&store, "SELECT \"user\".name FROM door ORDER BY time").await,
        ["jo", "sam"]
    );
    assert_eq!(
        texts(&store, "SELECT src_endpoint.ip FROM net ORDER BY time").await,
        ["10.0.0.5", "10.0.0.6"]
    );
    assert_eq!(
        texts(
            &store,
            "SELECT json_get(unmapped, 'badge') FROM door ORDER BY time"
        )
        .await,
        ["NULL", "7"]
    );
    // and not in the table of them all.
    let all = &every_event();
    let limits = Limits::default();
    let no_such = query(&store, all, "SELECT \"user\" FROM events", &limits).await;
    assert!(no_such.is_err());
    let no_such = query(&store, all, "SELECT metadata.product FROM events", &limits).await;
    assert!(no_such.is_err());
}

#[tokio::test]
async fn a_query_reads_only_the_hours_it_asks_for_and_old_files_after_a_column_is_added() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).await.unwrap();
    let door = table_for(&store, "door", DOOR).await;
    let at = |hour: i64, who: &str| {
        let seconds = (NOON + hour * 3_600_000_000) / 1_000_000;
        format!(r#"{{"ts":{seconds},"who":"{who}","of":"staff"}}"#)
    };
    let bodies: Vec<String> = (0..4).map(|hour| at(hour, &format!("u{hour}"))).collect();
    let bodies: Vec<&str> = bodies.iter().map(String::as_str).collect();
    map(&store, "door", &door, &bodies, 1);
    store.flush().await.unwrap();

    // Four hours, so four files, and a query for one hour is shown one.
    let files = |plan: &str| plan.matches(".parquet").count();
    assert_eq!(files(&plan(&store, "SELECT * FROM door").await), 4);
    let one_hour = "SELECT \"user\".name FROM door \
                    WHERE time >= '2026-12-30T14:00:00Z' AND time < '2026-12-30T15:00:00Z'";
    assert_eq!(files(&plan(&store, one_hour).await), 1);
    assert_eq!(texts(&store, one_hour).await, ["u2"]);
    // The same through the table of every event.
    let one_hour = "SELECT class_name FROM events WHERE time >= '2026-12-30T14:30:00Z'";
    assert_eq!(files(&plan(&store, one_hour).await), 1);
    assert_eq!(texts(&store, one_hour).await, ["Authentication"]);

    // The mapping learns to fill more: a column of its own at the top, and
    // one inside an object the table already had.
    let wider = format!("{DOOR}\n.user.domain = del(.record.of)\n.status = \"ok\"");
    let door = table_for(&store, "door", &wider).await;
    map(&store, "door", &door, &[&at(4, "u4")], 2);
    store.flush().await.unwrap();
    map(&store, "door", &door, &[&at(5, "u5")], 3);
    // Files from before the columns read as null there, at either depth.
    assert_eq!(
        texts(&store, "SELECT \"user\".domain FROM door ORDER BY time").await,
        ["NULL", "NULL", "NULL", "NULL", "staff", "staff"]
    );
    assert_eq!(
        texts(
            &store,
            "SELECT \"user\".name FROM door WHERE status = 'ok' ORDER BY time"
        )
        .await,
        ["u4", "u5"]
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM door WHERE \"user\".domain IS NULL"
        )
        .await,
        4
    );
    assert_eq!(count(&store, "SELECT count(*) FROM events").await, 6);
}

/// How many files searches have asked the filters of, and how many those
/// let them leave unopened, since `before`.
fn asked_and_skipped(store: &Store, before: (u64, u64)) -> (u64, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    let counts = store.skipped();
    (
        counts.asked.load(Relaxed) - before.0,
        counts.skipped.load(Relaxed) - before.1,
    )
}

#[tokio::test]
async fn a_search_for_a_value_opens_only_the_files_that_could_hold_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).await.unwrap();
    const NET: &str = "
        .class_uid = 4001
        .src_endpoint.ip = del(.record.from)
        .dst_endpoint.ip = del(.record.to)
        .actor.user.name = del(.record.who)
    ";
    let at = |hour: i64, rest: &str| {
        let seconds = (NOON + hour * 3_600_000_000) / 1_000_000;
        format!(r#"{{"ts":{seconds},{rest}}}"#)
    };
    let row = |n: i64| {
        at(
            n,
            &format!(r#""from":"10.0.0.{n}","to":"192.0.2.{n}","who":"user{n}""#),
        )
    };

    // The first two files are written before the dataset names any column,
    // and so carry no filters.
    let net = table_for(&store, "net", NET).await;
    for n in 0..2 {
        map(&store, "net", &net, &[&row(n)], n as u64 + 1);
        store.flush().await.unwrap();
    }
    // Then it names two, one of them two objects down.
    let index = HashMap::from([(
        INDEX_PROPERTY.to_string(),
        "src_endpoint.ip,actor.user.name".to_string(),
    )]);
    store
        .ensure_table("net", "net", &net.1.fields(), index)
        .await
        .unwrap();
    for n in 2..10 {
        map(&store, "net", &net, &[&row(n)], n as u64 + 1);
        store.flush().await.unwrap();
    }
    // And one row not yet in any file.
    map(&store, "net", &net, &[&row(10)], 11);

    // One address: ten files could hold a row of any hour, and the filters
    // of the eight that have them rule out seven.
    let seen = asked_and_skipped(&store, (0, 0));
    assert_eq!(seen, (0, 0));
    let found = texts(
        &store,
        "SELECT actor.\"user\".name FROM net WHERE src_endpoint.ip = '10.0.0.7'",
    )
    .await;
    assert_eq!(found, vec!["user7"]);
    assert_eq!(asked_and_skipped(&store, seen), (10, 7));

    // A column two objects down, and one of several values.
    let seen = asked_and_skipped(&store, (0, 0));
    let found = texts(
        &store,
        "SELECT src_endpoint.ip FROM net \
         WHERE actor.\"user\".name IN ('user3', 'user8', 'nobody') ORDER BY 1",
    )
    .await;
    assert_eq!(found, vec!["10.0.0.3", "10.0.0.8"]);
    assert_eq!(asked_and_skipped(&store, seen), (10, 6));

    // A value in no file is still found where it is: in a file with no
    // filter, and among the rows still buffered.
    for (ip, who) in [("10.0.0.1", "user1"), ("10.0.0.10", "user10")] {
        let sql = format!("SELECT actor.\"user\".name FROM net WHERE src_endpoint.ip = '{ip}'");
        assert_eq!(texts(&store, &sql).await, vec![who]);
    }
    // And a value nowhere opens only the files that cannot say.
    let seen = asked_and_skipped(&store, (0, 0));
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM net WHERE src_endpoint.ip = '10.9.9.9'"
        )
        .await,
        0
    );
    assert_eq!(asked_and_skipped(&store, seen), (10, 8));

    // Both conditions must hold, so either can rule a file out.
    let seen = asked_and_skipped(&store, (0, 0));
    let sql = "SELECT count(*) FROM net \
               WHERE src_endpoint.ip = '10.0.0.4' AND actor.\"user\".name = 'user5'";
    assert_eq!(count(&store, sql).await, 0);
    assert_eq!(asked_and_skipped(&store, seen), (10, 8));

    // A column the dataset has not named is searched as before, with no
    // file asked anything; nor is any where no value is required.
    let seen = asked_and_skipped(&store, (0, 0));
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM net WHERE dst_endpoint.ip = '192.0.2.4'"
        )
        .await,
        1
    );
    assert_eq!(asked_and_skipped(&store, seen), (0, 0));
    let seen = asked_and_skipped(&store, (0, 0));
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM net WHERE src_endpoint.ip <> '10.0.0.4'"
        )
        .await,
        10
    );
    assert_eq!(asked_and_skipped(&store, seen), (0, 0));

    // Compaction writes the filters of the file it makes: the hours here
    // are single files, so make one hour of several and merge it.
    for n in 0..4 {
        let body = at(20, &format!(r#""from":"10.1.0.{n}","who":"late{n}""#));
        map(&store, "net", &net, &[&body], 12 + n as u64);
        store.flush().await.unwrap();
    }
    let now = std::time::UNIX_EPOCH
        + std::time::Duration::from_micros((NOON + 30 * 3_600_000_000) as u64);
    let done = store.compact(&Compaction::default(), now).await.unwrap();
    assert_eq!((done.files_in, done.files_out), (4, 1));
    let seen = asked_and_skipped(&store, (0, 0));
    let sql = "SELECT actor.\"user\".name FROM net WHERE src_endpoint.ip = '10.1.0.2'";
    assert_eq!(texts(&store, sql).await, vec!["late2"]);
    // Eleven files with a row for the row buffered before, now flushed:
    // two with no filter, and the merged one, are opened.
    assert_eq!(asked_and_skipped(&store, seen), (12, 9));
}

fn words_asked_and_skipped(store: &Store, before: (u64, u64)) -> (u64, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    let counts = store.skipped();
    (
        counts.words_asked.load(Relaxed) - before.0,
        counts.words_skipped.load(Relaxed) - before.1,
    )
}

fn files_in(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).into_iter().flatten() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                dirs.push(entry.path());
            } else {
                found.push(entry.path());
            }
        }
    }
    found.sort();
    found
}

#[tokio::test]
async fn a_search_for_a_word_opens_only_the_files_whose_records_could_hold_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).await.unwrap();
    let line = |n: u64| format!("Failed password for user{n} from 10.0.{n}.7 port 4242 ssh2");
    // Eight files of records as they came, one line in each.
    for n in 0..8 {
        append(&store, &[record("auth", Format::Text, &line(n))], n + 1);
        store.flush().await.unwrap();
    }
    // And one line not yet in a file.
    append(&store, &[record("auth", Format::Text, &line(8))], 9);
    let table = dir.path().join("warehouse/helios/records");
    assert_eq!(files_in(&table.join("index")).len(), 8);

    let search = |needle: &str| format!("SELECT raw FROM records WHERE has_word(raw, '{needle}')");
    // A word in one file: the other seven are left shut.
    let seen = words_asked_and_skipped(&store, (0, 0));
    assert_eq!(texts(&store, &search("user5")).await, vec![line(5)]);
    assert_eq!(words_asked_and_skipped(&store, seen), (8, 7));
    // An address, which is words every file has, joined as one file has
    // them. In either case, and with the words around it.
    for needle in ["10.0.3.7", "USER3 from 10.0.3.7", "0.3.7 port"] {
        let seen = words_asked_and_skipped(&store, (0, 0));
        assert_eq!(
            texts(&store, &search(needle)).await,
            vec![line(3)],
            "{needle}"
        );
        assert_eq!(words_asked_and_skipped(&store, seen), (8, 7), "{needle}");
    }
    // A word every file has opens every file, and the buffered row is
    // found with the rest.
    let seen = words_asked_and_skipped(&store, (0, 0));
    assert_eq!(
        count(
            &store,
            &search("password").replace("raw FROM", "count(*) FROM")
        )
        .await,
        9
    );
    assert_eq!(words_asked_and_skipped(&store, seen), (8, 0));
    assert_eq!(texts(&store, &search("user8")).await, vec![line(8)]);
    // Part of a word is not the word: nothing is found, where LIKE finds it
    // by reading everything.
    let seen = words_asked_and_skipped(&store, (0, 0));
    assert_eq!(texts(&store, &search("user")).await, Vec::<String>::new());
    assert_eq!(words_asked_and_skipped(&store, seen), (8, 8));
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM records WHERE raw LIKE '%user%'"
        )
        .await,
        9
    );
    // Two words: both must be there, and each rules out the files of the
    // other.
    let both =
        "SELECT count(*) FROM records WHERE has_word(raw, 'user1') AND has_word(raw, 'user2')";
    let seen = words_asked_and_skipped(&store, (0, 0));
    assert_eq!(count(&store, both).await, 0);
    assert_eq!(words_asked_and_skipped(&store, seen), (8, 8));

    // A file whose filter is gone is read like any other.
    let gone = files_in(&table.join("index")).remove(0);
    std::fs::remove_file(gone).unwrap();
    let seen = words_asked_and_skipped(&store, (0, 0));
    assert_eq!(
        count(
            &store,
            &search("nobody").replace("raw FROM", "count(*) FROM")
        )
        .await,
        0
    );
    assert_eq!(words_asked_and_skipped(&store, seen), (8, 7));
    for n in 0..9 {
        assert_eq!(
            texts(&store, &search(&format!("user{n}"))).await,
            vec![line(n)]
        );
    }

    // An event keeps its record too, and is searched the same way.
    let door = table_for(&store, "door", DOOR).await;
    for n in 0..3 {
        let body = format!(
            r#"{{"ts":{},"who":"guest{n}","door":"north"}}"#,
            NOON / 1_000_000
        );
        map(&store, "door", &door, &[&body], 10 + n);
        store.flush().await.unwrap();
    }
    let seen = words_asked_and_skipped(&store, (0, 0));
    let found = texts(
        &store,
        "SELECT \"user\".name FROM door WHERE has_word(raw_data, 'guest1')",
    )
    .await;
    assert_eq!(found, vec!["guest1"]);
    assert_eq!(words_asked_and_skipped(&store, seen), (3, 2));

    // Compaction makes the filter of the file it writes, and the filters
    // of the files it replaced go when those do.
    let now = std::time::UNIX_EPOCH
        + std::time::Duration::from_micros((NOON + 30 * 3_600_000_000) as u64);
    let policy = Compaction {
        min_files: 3,
        ..Compaction::default()
    };
    let done = store.compact(&policy, now).await.unwrap();
    // The three of the door, and the nine of the records beside them.
    assert_eq!((done.files_in, done.files_out), (12, 2));
    assert_eq!(texts(&store, &search("user0")).await, vec![line(0)]);
    let seen = words_asked_and_skipped(&store, (0, 0));
    let sql = "SELECT count(*) FROM door WHERE has_word(raw_data, 'guest2')";
    assert_eq!(count(&store, sql).await, 1);
    assert_eq!(words_asked_and_skipped(&store, seen), (1, 0));
    let seen = words_asked_and_skipped(&store, (0, 0));
    let sql = "SELECT count(*) FROM door WHERE has_word(raw_data, 'guest9')";
    assert_eq!(count(&store, sql).await, 0);
    assert_eq!(words_asked_and_skipped(&store, seen), (1, 1));

    let door_dir = dir.path().join("warehouse/helios/door");
    assert_eq!(files_in(&door_dir.join("index")).len(), 4);
    let retention = Retention {
        snapshots: std::time::Duration::ZERO,
        keep_snapshots: 1,
        unreferenced: std::time::Duration::ZERO,
    };
    store
        .tidy(
            &retention,
            std::time::SystemTime::now() + std::time::Duration::from_secs(60),
        )
        .await
        .unwrap();
    assert_eq!(files_in(&door_dir.join("data")).len(), 1);
    assert_eq!(files_in(&door_dir.join("index")).len(), 1);
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM door WHERE has_word(raw_data, 'north')"
        )
        .await,
        3
    );
}
