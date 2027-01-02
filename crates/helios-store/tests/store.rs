use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use arrow::array::{
    Array, ArrayRef, AsArray, Int32Array, ListArray, RecordBatch, StringArray, StructArray,
    TimestampMicrosecondArray,
};
use arrow::buffer::OffsetBuffer;
use arrow::compute::concat_batches;
use arrow::datatypes::{DataType, Field, Fields, TimeUnit, TimestampMicrosecondType};
use bytes::Bytes;
use futures::TryStreamExt;
use helios_parse::parse;
use helios_store::{
    Compaction, Flushed, Kept, RECORDS, Retention, Store, Tidied, TimeBounds, build_batch, conform,
};
use helios_types::{Format, Record};
use object_store::{ObjectStore, ObjectStoreExt};

/// Where a test's store keeps its catalog.
///
/// With nothing said that is SQLite in the data directory. With
/// `HELIOS_TEST_POSTGRES` set to a PostgreSQL server these tests may make
/// databases in, as `postgres://user@host:port`, every test here runs with
/// its catalog there instead: each data directory has a database of its
/// own, named for the directory, so that opening the directory again finds
/// the same catalog.
///
/// And with `HELIOS_TEST_FILES` set to a bucket they may fill, as
/// `s3://bucket`, every test runs with its tables' files there, under a
/// prefix named for the directory, reached as the environment says.
async fn kept(dir: &Path) -> Kept {
    let name = named(dir);
    let files = bucket().map(|bucket| format!("{bucket}/{name}"));
    let Some(server) = set("HELIOS_TEST_POSTGRES") else {
        return Kept {
            files,
            ..Kept::default()
        };
    };
    use sqlx::Connection;
    sqlx::any::install_default_drivers();
    let mut admin = sqlx::AnyConnection::connect(&format!("{server}/postgres"))
        .await
        .expect("HELIOS_TEST_POSTGRES names a server that can be reached");
    let there = sqlx::query("SELECT 1 FROM pg_database WHERE datname = $1")
        .bind(&name)
        .fetch_optional(&mut admin)
        .await
        .unwrap()
        .is_some();
    if !there {
        // From the template nothing is ever connected to, so that tests
        // making theirs at once do not stop each other.
        sqlx::query(&format!("CREATE DATABASE {name} TEMPLATE template0"))
            .execute(&mut admin)
            .await
            .unwrap();
    }
    admin.close().await.unwrap();
    Kept {
        catalog: Some(format!("{server}/{name}")),
        files,
        ..Kept::default()
    }
}

fn set(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// What a data directory's catalog and files are called wherever they are
/// kept outside it.
fn named(dir: &Path) -> String {
    use std::hash::{Hash, Hasher};
    std::fs::create_dir_all(dir).unwrap();
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    dir.canonicalize().unwrap().hash(&mut hasher);
    format!("helios_test_{:016x}", hasher.finish())
}

/// The bucket these tests keep their tables' files in, where that is not
/// the data directory.
fn bucket() -> Option<String> {
    set("HELIOS_TEST_FILES").map(|bucket| bucket.trim_end_matches('/').to_string())
}

/// A client of that bucket, and the bucket as objects are named in it.
fn objects() -> (Arc<dyn ObjectStore>, String) {
    let bucket = bucket().expect("these tests' files are in a bucket");
    let client = object_store::aws::AmazonS3Builder::from_env()
        .with_url(&bucket)
        .build()
        .unwrap();
    (Arc::new(client), bucket)
}

/// An object, by the name a table gives it.
fn object(location: &str) -> object_store::path::Path {
    let (_, bucket) = objects();
    object_store::path::Path::parse(location.strip_prefix(&format!("{bucket}/")).unwrap()).unwrap()
}

/// Runs what would be waited for, where nothing can be: on a thread of
/// its own.
fn waited<T: Send + 'static>(doing: impl Future<Output = T> + Send + 'static) -> T {
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(doing)
    })
    .join()
    .unwrap()
}

async fn open(dir: &Path) -> anyhow::Result<Store> {
    Store::open_kept(dir, &kept(dir).await, None).await
}

async fn open_with_log(dir: &Path, log: &[u64]) -> anyhow::Result<Store> {
    Store::open_kept(dir, &kept(dir).await, Some(log)).await
}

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
    let schema = store.schema(RECORDS).unwrap();
    build_batch(&schema, records, &parsed, TimeBounds::default()).unwrap()
}

/// Appends records to the table of records.
fn append(store: &Store, records: &[Record], wal_seq: Option<u64>) {
    store
        .append(wal_seq, vec![(RECORDS.to_string(), batch(store, records))])
        .unwrap();
}

/// Everything in the committed table of records, by Iceberg's own reader.
async fn committed(store: &Store) -> RecordBatch {
    committed_in(store, RECORDS).await
}

async fn committed_in(store: &Store, table: &str) -> RecordBatch {
    let view = store.view();
    let view = view.tables.into_iter().find(|t| t.name == table).unwrap();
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
    let store = open(dir.path()).await.unwrap();
    assert_eq!(store.committed_wal_seq(RECORDS), None);
    assert_eq!(store.flush().await.unwrap(), None);

    let records = vec![
        json("a", NOON, r#"{"n":1}"#),
        json("a", NOON + 1, r#"{"n":2}"#),
    ];
    append(&store, &records, Some(4));

    let view = store.view();
    let buffered = &view.tables[0].buffered;
    assert_eq!(buffered.iter().map(|b| b.num_rows()).sum::<usize>(), 2);
    assert_eq!(committed(&store).await.num_rows(), 0);
    assert_eq!(store.buffered().rows, 2);

    let flushed = store.flush().await.unwrap().unwrap();
    assert_eq!(flushed.rows, 2);
    assert_eq!(flushed.files, 1);
    assert_eq!(flushed.wal_seq, Some(4));
    assert!(flushed.bytes > 0);

    assert!(store.view().tables[0].buffered.is_empty());
    assert_eq!(store.buffered().rows, 0);
    let all = committed(&store).await;
    assert_eq!(all.num_rows(), 2);
    assert_eq!(
        strings(&all, "raw"),
        vec![Some(r#"{"n":1}"#.into()), Some(r#"{"n":2}"#.into())]
    );
    assert_eq!(store.committed_wal_seq(RECORDS), Some(4));
    // Nothing more to write, and nothing new to say about the log.
    assert_eq!(store.flush().await.unwrap(), None);
}

#[tokio::test]
async fn reopening_finds_the_table_and_how_far_the_log_was_covered() {
    let dir = tempfile::tempdir().unwrap();
    {
        let store = open(dir.path()).await.unwrap();
        append(&store, &[json("a", NOON, r#"{"n":1}"#)], Some(9));
        store.flush().await.unwrap();
        // Appended but never flushed: lost with the process, as the buffer is.
        append(&store, &[json("a", NOON, r#"{"n":2}"#)], Some(10));
    }
    let store = open(dir.path()).await.unwrap();
    assert_eq!(store.committed_wal_seq(RECORDS), Some(9));
    assert_eq!(committed(&store).await.num_rows(), 1);

    // A flush with no log position of its own carries the last one forward.
    append(&store, &[json("a", NOON, r#"{"n":3}"#)], None);
    let flushed = store.flush().await.unwrap().unwrap();
    assert_eq!(flushed.wal_seq, None);
    assert_eq!(store.committed_wal_seq(RECORDS), Some(9));
    assert_eq!(committed(&store).await.num_rows(), 2);
}

#[tokio::test]
async fn one_file_per_hour_of_event_time_sorted_within() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path()).await.unwrap();
    let at = |t: i64| format!(r#"{{"ts":{}}}"#, t / 1_000_000);
    let records = vec![
        json("b", NOON + HOUR, &at(NOON + 10_000_000)),
        json("a", NOON + HOUR, &at(NOON + 20_000_000)),
        json("a", NOON + HOUR, &at(NOON - HOUR + 5_000_000)),
        json("a", NOON + HOUR, &at(NOON + 5_000_000)),
    ];
    append(&store, &records, Some(1));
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
async fn rows_of_many_hours_told_at_once_are_a_file_for_each_hour() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path()).await.unwrap();
    // Two datasets, each with a row in each of two hundred hours, told
    // newest first: sorted by dataset and then time, every hour comes
    // round twice.
    let mut records = Vec::new();
    for back in 0..200 {
        for dataset in ["a", "b"] {
            let at = NOON - back * HOUR + 7_000_000;
            records.push(json(
                dataset,
                NOON + HOUR,
                &format!(r#"{{"ts":{}}}"#, at / 1_000_000),
            ));
        }
    }
    append(&store, &records, Some(1));
    let flushed: Flushed = store.flush().await.unwrap().unwrap();
    assert_eq!(flushed.files, 200);
    assert_eq!(flushed.rows, 400);

    let all = committed(&store).await;
    let mut seen: Vec<(i64, String)> = times(&all, "time")
        .into_iter()
        .zip(strings(&all, "dataset").into_iter().map(Option::unwrap))
        .collect();
    seen.sort();
    let mut told: Vec<(i64, String)> = (0..200)
        .flat_map(|back| {
            ["a", "b"].map(|dataset| (NOON - back * HOUR + 7_000_000, dataset.to_string()))
        })
        .collect();
    told.sort();
    assert_eq!(seen, told);
}

#[tokio::test]
async fn a_time_out_of_range_is_not_used_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path()).await.unwrap();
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
    let store = open(dir.path()).await.unwrap();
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
    let store = open(dir.path()).await.unwrap();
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
    append(&store, &records, Some(1));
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

// What follows is about tables of events: one for each dataset with a mapping.

fn utf8(name: &str) -> Field {
    Field::new(name, DataType::Utf8, true)
}

fn time_field() -> Field {
    let zoned = DataType::Timestamp(TimeUnit::Microsecond, Some("+00:00".into()));
    Field::new("time", zoned, false)
}

/// Columns as something that builds events would give them: by name, in its
/// own order, with no numbers on them.
fn door_fields(with_more: bool) -> Fields {
    let mut user = vec![utf8("name")];
    let mut tag = vec![utf8("name")];
    let mut fields = vec![
        Field::new("class_uid", DataType::Int32, false),
        time_field(),
    ];
    if with_more {
        user.insert(0, utf8("domain"));
        tag.push(utf8("value"));
        fields.insert(0, Field::new("activity_id", DataType::Int32, true));
    }
    let tag = Field::new("element", DataType::Struct(tag.into()), true);
    fields.push(Field::new("tags", DataType::List(Arc::new(tag)), true));
    fields.push(Field::new("user", DataType::Struct(user.into()), true));
    fields.into()
}

/// Two events in those columns.
fn door_columns(fields: &Fields, times: [i64; 2]) -> Vec<ArrayRef> {
    fn build(field: &Field, times: [i64; 2]) -> ArrayRef {
        match field.data_type() {
            DataType::Int32 => Arc::new(Int32Array::from(vec![3002, 3002])),
            DataType::Utf8 => Arc::new(StringArray::from(vec![
                format!("{} 1", field.name()),
                format!("{} 2", field.name()),
            ])),
            DataType::Timestamp(_, zone) => Arc::new(
                TimestampMicrosecondArray::from(times.to_vec()).with_timezone_opt(zone.clone()),
            ),
            DataType::Struct(children) => {
                let columns = children.iter().map(|c| build(c, times)).collect();
                Arc::new(StructArray::new(children.clone(), columns, None))
            }
            // One element in each row's list.
            DataType::List(element) => Arc::new(ListArray::new(
                element.clone(),
                OffsetBuffer::from_lengths([1, 1]),
                build(element, times),
                None,
            )),
            other => panic!("{other}"),
        }
    }
    fields.iter().map(|f| build(f, times)).collect()
}

fn door(store: &Store, fields: &Fields, times: [i64; 2]) -> RecordBatch {
    let schema = store.schema("door").unwrap();
    conform(fields, &door_columns(fields, times), &schema).unwrap()
}

fn json_rows(batch: &RecordBatch) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let mut writer = arrow::json::ArrayWriter::new(&mut out);
    writer.write(batch).unwrap();
    writer.finish().unwrap();
    serde_json::from_slice(&out).unwrap()
}

/// The rows of a table's data files, oldest file first, each file read as
/// what it holds. Iceberg's reader does not read a file written before a
/// column was added inside an object; queries read by name (the query
/// crate's tests cover that), and this looks at what was written.
async fn rows_of_files(store: &Store, table: &str) -> Vec<serde_json::Value> {
    let view = store.view();
    let view = view.tables.into_iter().find(|t| t.name == table).unwrap();
    let mut files: Vec<String> = view
        .table
        .scan()
        .build()
        .unwrap()
        .plan_files()
        .await
        .unwrap()
        .map_ok(|task| task.data_file_path().to_string())
        .try_collect()
        .await
        .unwrap();
    // Names begin with a UUID of version 7, which sorts by when it was made.
    files.sort_by_key(|path| path.rsplit('/').next().unwrap().to_string());
    let mut rows = Vec::new();
    for file in files {
        use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
        let batches: Vec<RecordBatch> = if bucket().is_some() {
            let whole = objects().0.get(&object(&file)).await.unwrap();
            ParquetRecordBatchReaderBuilder::try_new(whole.bytes().await.unwrap())
                .unwrap()
                .build()
                .unwrap()
                .map(Result::unwrap)
                .collect()
        } else {
            let file = std::fs::File::open(file.trim_start_matches("file://")).unwrap();
            ParquetRecordBatchReaderBuilder::try_new(file)
                .unwrap()
                .build()
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        for batch in &batches {
            rows.extend(json_rows(batch));
        }
    }
    rows
}

#[tokio::test]
async fn a_dataset_with_a_mapping_has_a_table_of_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path()).await.unwrap();
    let fields = door_fields(false);
    let props = HashMap::from([("helios.ocsf".to_string(), "1.9.0".to_string())]);
    store
        .ensure_table("door", "door", &fields, props)
        .await
        .unwrap();

    // One segment of the log had rows for both tables. They arrive together.
    store
        .append(
            Some(7),
            vec![
                ("door".to_string(), door(&store, &fields, [NOON + 1, NOON])),
                (
                    RECORDS.to_string(),
                    batch(&store, &[json("a", NOON, r#"{"n":1}"#)]),
                ),
            ],
        )
        .unwrap();
    assert_eq!(store.buffered().rows, 3);
    let flushed = store.flush().await.unwrap().unwrap();
    assert_eq!((flushed.rows, flushed.files), (3, 2));
    assert_eq!(flushed.wal_seq, Some(7));
    assert_eq!(store.committed_wal_seq("door"), Some(7));
    assert_eq!(store.committed_wal_seq(RECORDS), Some(7));

    // Sorted by time, and read back as it was built.
    let rows = json_rows(&committed_in(&store, "door").await);
    assert_eq!(
        rows[0],
        serde_json::json!({
            "class_uid": 3002,
            "time": "2026-12-30T12:00:00Z",
            "tags": [{"name": "name 2"}],
            "user": {"name": "name 2"}
        })
    );
    assert_eq!(rows[1]["user"]["name"], "name 1");

    // A segment with rows for one table only. The other has nothing to
    // commit, and the log is still covered: it had nothing of that segment.
    store
        .append(
            Some(8),
            vec![("door".to_string(), door(&store, &fields, [NOON, NOON]))],
        )
        .unwrap();
    assert_eq!(store.flush().await.unwrap().unwrap().wal_seq, Some(8));
    assert_eq!(store.committed_wal_seq("door"), Some(8));
    assert_eq!(store.committed_wal_seq(RECORDS), Some(7));

    // A segment whose every row was already in its table still moves the log.
    store.append(Some(9), Vec::new()).unwrap();
    let flushed = store.flush().await.unwrap().unwrap();
    assert_eq!((flushed.rows, flushed.wal_seq), (0, Some(9)));
    assert_eq!(store.flush().await.unwrap(), None);

    // The tables are found again, with what each knows of itself.
    drop(store);
    let store = open(dir.path()).await.unwrap();
    let tables = store.tables();
    let names: Vec<&str> = tables.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["door", "records"]);
    assert_eq!(tables[0].dataset.as_deref(), Some("door"));
    assert_eq!(tables[0].properties["helios.ocsf"], "1.9.0");
    assert_eq!(tables[0].wal_seq, Some(8));
    assert_eq!(tables[1].dataset, None);
    assert_eq!(committed_in(&store, "door").await.num_rows(), 4);
}

#[tokio::test]
async fn a_table_gains_columns_and_keeps_what_it_had() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path()).await.unwrap();
    let narrow = door_fields(false);
    store
        .ensure_table("door", "door", &narrow, HashMap::new())
        .await
        .unwrap();
    store
        .append(
            Some(1),
            vec![("door".to_string(), door(&store, &narrow, [NOON, NOON]))],
        )
        .unwrap();
    // Not while rows of the old shape are waiting.
    let wide = door_fields(true);
    let refused = store
        .ensure_table("door", "door", &wide, HashMap::new())
        .await;
    assert!(format!("{:#}", refused.unwrap_err()).contains("rows waiting"));
    store.flush().await.unwrap();

    // A column at the top, one inside an object, one inside each of a list.
    let props = HashMap::from([("helios.syslog-app".to_string(), "door".to_string())]);
    store
        .ensure_table("door", "door", &wide, props)
        .await
        .unwrap();
    // Asking again for what is there changes nothing.
    let before = store.view().tables[0].table.metadata().last_updated_ms();
    store
        .ensure_table("door", "door", &narrow, HashMap::new())
        .await
        .unwrap();
    assert_eq!(
        store.view().tables[0].table.metadata().last_updated_ms(),
        before
    );
    assert_eq!(store.tables()[0].properties["helios.syslog-app"], "door");

    // Columns built for the old shape still fit: the new ones are null.
    store
        .append(
            Some(2),
            vec![
                (
                    "door".to_string(),
                    door(&store, &narrow, [NOON + 1, NOON + 1]),
                ),
                (
                    "door".to_string(),
                    door(&store, &wide, [NOON + 2, NOON + 2]),
                ),
            ],
        )
        .unwrap();
    store.flush().await.unwrap();
    let rows = rows_of_files(&store, "door").await;
    assert_eq!(rows.len(), 6);
    let old = serde_json::json!({
        "class_uid": 3002,
        "tags": [{"name": "name 1"}],
        "user": {"name": "name 1"}
    });
    let strip = |row: &serde_json::Value| {
        let mut row = row.clone();
        row.as_object_mut().unwrap().remove("time");
        row
    };
    // Written before the columns were, and after without them.
    assert_eq!(strip(&rows[0]), old);
    assert_eq!(strip(&rows[2]), old);
    assert_eq!(
        strip(&rows[4]),
        serde_json::json!({
            "activity_id": 3002,
            "class_uid": 3002,
            "tags": [{"name": "name 1", "value": "value 1"}],
            "user": {"domain": "domain 1", "name": "name 1"}
        })
    );

    // A column does not change its type, and a table keeps its dataset.
    let mut other: Vec<Field> = narrow.iter().map(|f| f.as_ref().clone()).collect();
    other[0] = Field::new("class_uid", DataType::Utf8, false);
    let refused = store
        .ensure_table("door", "door", &other.into(), HashMap::new())
        .await;
    let why = format!("{:#}", refused.unwrap_err());
    assert!(
        why.contains("class_uid") && why.contains("does not change its type"),
        "{why}"
    );
    let refused = store
        .ensure_table("door", "window", &narrow, HashMap::new())
        .await;
    assert!(format!("{:#}", refused.unwrap_err()).contains("not the dataset window"));
    for reserved in ["records", "events"] {
        let refused = store
            .ensure_table(reserved, "x", &narrow, HashMap::new())
            .await;
        assert!(refused.is_err(), "{reserved}");
    }
}

#[tokio::test]
async fn columns_that_do_not_fit_a_table_are_refused_not_written() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path()).await.unwrap();
    let narrow = door_fields(false);
    let schema = store
        .ensure_table("door", "door", &narrow, HashMap::new())
        .await
        .unwrap();
    // A column the table does not have.
    let wide = door_fields(true);
    let why = conform(&wide, &door_columns(&wide, [NOON, NOON]), &schema).unwrap_err();
    assert!(why.to_string().contains("no column"), "{why}");
    // A column the table must have.
    let fewer: Fields = narrow.iter().skip(1).cloned().collect();
    let why = conform(&fewer, &door_columns(&fewer, [NOON, NOON]), &schema).unwrap_err();
    assert!(
        why.to_string()
            .contains("nothing was given for the column class_uid")
    );
    // A batch for a table there is not, or in another table's shape.
    let batch = door(&store, &narrow, [NOON, NOON]);
    assert!(
        store
            .append(None, vec![("window".to_string(), batch.clone())])
            .is_err()
    );
    assert!(
        store
            .append(None, vec![(RECORDS.to_string(), batch)])
            .is_err()
    );
    assert_eq!(store.buffered().rows, 0);
}

#[tokio::test]
async fn a_store_from_before_tables_of_events_keeps_its_records() {
    // Records were kept in a table called `events`. It is the table of
    // records under another name, and is renamed, not copied.
    use iceberg::{Catalog, CatalogBuilder, NamespaceIdent, TableIdent};
    use iceberg_catalog_sql::{
        SQL_CATALOG_PROP_BIND_STYLE, SQL_CATALOG_PROP_URI, SQL_CATALOG_PROP_WAREHOUSE,
        SqlBindStyle, SqlCatalogBuilder,
    };

    let dir = tempfile::tempdir().unwrap();
    {
        let store = open(dir.path()).await.unwrap();
        append(&store, &[json("a", NOON, r#"{"n":1}"#)], Some(3));
        store.flush().await.unwrap();
    }
    {
        let root = dir.path().canonicalize().unwrap();
        let props = HashMap::from([
            (
                SQL_CATALOG_PROP_URI.to_string(),
                match kept(&root).await.catalog {
                    Some(postgres) => postgres,
                    None => format!("sqlite:{}", root.join("catalog.sqlite").display()),
                },
            ),
            (
                SQL_CATALOG_PROP_WAREHOUSE.to_string(),
                root.join("warehouse").display().to_string(),
            ),
            (
                SQL_CATALOG_PROP_BIND_STYLE.to_string(),
                SqlBindStyle::DollarNumeric.to_string(),
            ),
        ]);
        let catalog = SqlCatalogBuilder::default()
            .with_storage_factory(Arc::new(iceberg::io::LocalFsStorageFactory))
            .load("helios", props)
            .await
            .unwrap();
        let namespace = NamespaceIdent::new("helios".to_string());
        catalog
            .rename_table(
                &TableIdent::new(namespace.clone(), "records".to_string()),
                &TableIdent::new(namespace, "events".to_string()),
            )
            .await
            .unwrap();
    }
    let store = open(dir.path()).await.unwrap();
    assert_eq!(store.tables().len(), 1);
    assert_eq!(store.committed_wal_seq(RECORDS), Some(3));
    assert_eq!(committed(&store).await.num_rows(), 1);
}

/// The files under `dir` whose names end in `suffix`, and what they come to.
fn files_under(dir: &std::path::Path, suffix: &str) -> (Vec<std::path::PathBuf>, u64) {
    let mut found = Vec::new();
    let mut bytes = 0;
    if bucket().is_some() {
        // The tables' files are objects: those under the prefix that is
        // this directory's, by the names the tables give them.
        let (client, bucket) = objects();
        let prefix = object_store::path::Path::parse(named(dir)).unwrap();
        let suffix = suffix.to_string();
        return waited(async move {
            let all: Vec<_> = client.list(Some(&prefix)).try_collect().await.unwrap();
            for one in all {
                if one.location.as_ref().ends_with(&suffix) {
                    bytes += one.size;
                    found.push(std::path::PathBuf::from(format!(
                        "{bucket}/{}",
                        one.location
                    )));
                }
            }
            found.sort();
            (found, bytes)
        });
    }
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                dirs.push(entry.path());
            } else if entry.file_name().to_str().unwrap().ends_with(suffix) {
                bytes += entry.metadata().unwrap().len();
                found.push(entry.path());
            }
        }
    }
    found.sort();
    (found, bytes)
}

fn hours(n: u64) -> std::time::Duration {
    std::time::Duration::from_secs(n * 3600)
}

/// Makes a file look as if it was last written `ago` before now. An
/// object cannot be made to: a test that runs on objects too also moves
/// the clock on, past when they were written.
fn age(path: &std::path::Path, ago: std::time::Duration) {
    if bucket().is_some() {
        return;
    }
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(std::time::SystemTime::now() - ago)
        .unwrap();
}

#[tokio::test]
async fn old_snapshots_are_expired_and_what_only_they_needed_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path()).await.unwrap();
    // More commits than a table remembers earlier metadata files for.
    const COMMITS: u64 = 105;
    for seq in 1..=COMMITS {
        let body = format!(r#"{{"n":{seq}}}"#);
        append(&store, &[json("a", NOON + seq as i64, &body)], Some(seq));
        store.flush().await.unwrap().unwrap();
    }
    let (data_before, _) = files_under(dir.path(), ".parquet");
    let (metadata_before, metadata_bytes_before) = files_under(dir.path(), ".metadata.json");
    let (lists_before, _) = files_under(dir.path(), ".avro");
    assert_eq!(data_before.len() as u64, COMMITS);
    assert!(metadata_before.len() as u64 > COMMITS);

    // Nothing is old yet, so nothing goes.
    let retention = Retention::default();
    let now = std::time::SystemTime::now();
    assert_eq!(
        store.tidy(&retention, now).await.unwrap(),
        Tidied::default()
    );
    assert_eq!(files_under(dir.path(), ".metadata.json").0, metadata_before);

    // Seven hours on: all but the newest snapshots have had their time, and
    // so have the files only they needed.
    let later = now + hours(7);
    let tidied = store.tidy(&retention, later).await.unwrap();
    assert_eq!(tidied.snapshots as u64, COMMITS - 2);
    let (data_after, _) = files_under(dir.path(), ".parquet");
    let (metadata_after, _) = files_under(dir.path(), ".metadata.json");
    let (lists_after, _) = files_under(dir.path(), ".avro");
    // Every row is in the newest snapshot, so no data goes.
    assert_eq!(data_after, data_before);
    // A manifest for each commit still, and a manifest list for each
    // snapshot kept.
    assert_eq!(lists_after.len() as u64, COMMITS + 2);
    assert!(lists_before.len() as u64 >= 2 * COMMITS);
    // The metadata file of now, and the hundred before it that it names.
    assert_eq!(metadata_after.len(), 101);
    assert_eq!(
        tidied.files,
        (lists_before.len() - lists_after.len()) + (metadata_before.len() + 1 - 101)
    );
    assert!(tidied.bytes > 0);
    // The newest metadata file lists two snapshots, where it listed them
    // all. What is left of it is mostly the names of the hundred before it.
    let newest = metadata_after
        .iter()
        .map(|p| {
            if bucket().is_some() {
                let at = object(p.to_str().unwrap());
                waited(async move { objects().0.head(&at).await.unwrap().size })
            } else {
                std::fs::metadata(p).unwrap().len()
            }
        })
        .min()
        .unwrap();
    assert!(
        newest * 2 < metadata_bytes_before / metadata_before.len() as u64,
        "{newest} bytes, where the files averaged {}",
        metadata_bytes_before / metadata_before.len() as u64
    );

    // Everything is still there, and how far the log is covered.
    let all = committed(&store).await;
    assert_eq!(all.num_rows() as u64, COMMITS);
    assert_eq!(store.committed_wal_seq(RECORDS), Some(COMMITS));
    // A second tidying finds nothing more.
    assert_eq!(
        store.tidy(&retention, later).await.unwrap(),
        Tidied::default()
    );

    // The table takes commits as before, and reopens.
    append(&store, &[json("a", NOON, r#"{"n":0}"#)], Some(COMMITS + 1));
    store.flush().await.unwrap().unwrap();
    drop(store);
    let store = open(dir.path()).await.unwrap();
    assert_eq!(committed(&store).await.num_rows() as u64, COMMITS + 1);
    assert_eq!(store.committed_wal_seq(RECORDS), Some(COMMITS + 1));
}

#[tokio::test]
async fn a_file_nothing_refers_to_is_removed_only_if_old_and_of_a_kind_helios_writes() {
    // Of a disk, and of nothing else: what object storage has answered
    // for it keeps, and a file cannot be made to look old there.
    if bucket().is_some() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let store = open(dir.path()).await.unwrap();
    append(&store, &[json("a", NOON, r#"{"n":1}"#)], Some(1));
    store.flush().await.unwrap().unwrap();
    let (data, _) = files_under(dir.path(), ".parquet");
    let partition = data[0].parent().unwrap();
    let metadata = files_under(dir.path(), ".metadata.json").0[0]
        .parent()
        .unwrap()
        .to_path_buf();

    // Left by a flush that failed, long ago and just now.
    let old = partition.join("left-behind.parquet");
    let new = partition.join("just-written.parquet");
    // Not Helios's to judge.
    let notes = partition.join("notes.txt");
    let manifest = metadata.join("left-behind.avro");
    let earlier = metadata.join("00000-left-behind.metadata.json");
    // A link to a file elsewhere, under a name Helios would remove.
    let elsewhere = outside.path().join("precious.parquet");
    let link = partition.join("link.parquet");
    for path in [&old, &new, &notes, &manifest, &earlier, &elsewhere] {
        std::fs::write(path, b"not really").unwrap();
    }
    std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
    for path in [&old, &notes, &manifest, &earlier, &elsewhere] {
        age(path, hours(2));
    }
    // The table's own files are old too, and are referred to.
    for path in files_under(dir.path(), "").0 {
        if path != new && path != link && !path.to_str().unwrap().contains("catalog") {
            age(&path, hours(2));
        }
    }

    let tidied = store
        .tidy(&Retention::default(), std::time::SystemTime::now())
        .await
        .unwrap();
    assert_eq!((tidied.snapshots, tidied.files, tidied.bytes), (0, 3, 30));
    for gone in [&old, &manifest, &earlier] {
        assert!(!gone.exists(), "{}", gone.display());
    }
    for kept in [&new, &notes, &elsewhere, &data[0]] {
        assert!(kept.exists(), "{}", kept.display());
    }
    assert!(link.symlink_metadata().is_ok());
    assert_eq!(committed(&store).await.num_rows(), 1);
}

#[tokio::test]
async fn nothing_is_removed_while_a_file_the_table_needs_is_missing() {
    // Of a disk, and of nothing else: what object storage has answered
    // for it keeps, and a file cannot be made to look old there.
    if bucket().is_some() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path()).await.unwrap();
    for seq in 1..=3 {
        append(&store, &[json("a", NOON + seq * HOUR, r#"{"n":1}"#)], None);
        store.flush().await.unwrap().unwrap();
    }
    let (data, _) = files_under(dir.path(), ".parquet");
    let stray = data[0].parent().unwrap().join("left-behind.parquet");
    std::fs::write(&stray, b"x").unwrap();
    age(&stray, hours(2));
    std::fs::remove_file(&data[1]).unwrap();

    // Snapshots may still be expired: that removes no file. But with a file
    // missing, what the table says of its files cannot be trusted to say
    // which are not its own.
    let later = std::time::SystemTime::now() + hours(7);
    let failed = store.tidy(&Retention::default(), later).await.unwrap_err();
    assert!(format!("{failed:#}").contains("is missing"), "{failed:#}");
    assert!(stray.exists());
    assert_eq!(files_under(dir.path(), ".parquet").0.len(), 3);
}

/// A store with two commits to the table of records, the first covering the
/// log to segment 1 and the second to segment 2, closed. Returns the data
/// file the second commit wrote.
async fn two_commits(dir: &std::path::Path) -> std::path::PathBuf {
    let store = open(dir).await.unwrap();
    append(&store, &[json("a", NOON, r#"{"n":1}"#)], Some(1));
    store.flush().await.unwrap().unwrap();
    let (first, _) = files_under(dir, ".parquet");
    append(&store, &[json("a", NOON + HOUR, r#"{"n":2}"#)], Some(2));
    store.flush().await.unwrap().unwrap();
    let (both, _) = files_under(dir, ".parquet");
    both.into_iter().find(|f| !first.contains(f)).unwrap()
}

fn newest_metadata(dir: &std::path::Path) -> std::path::PathBuf {
    files_under(dir, ".metadata.json").0.pop().unwrap()
}

async fn failure(opening: impl Future<Output = anyhow::Result<Store>>) -> String {
    match opening.await {
        Ok(_) => panic!("the store opened"),
        Err(e) => format!("{e:#}"),
    }
}

#[tokio::test]
async fn a_commit_whose_metadata_never_reached_the_disk_is_stepped_back_for_the_log_to_replay() {
    // Of a disk, and of nothing else: what object storage has answered
    // for it keeps, and a file cannot be made to look old there.
    if bucket().is_some() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    two_commits(dir.path()).await;
    // A power cut just after the second commit: the catalog has it, and the
    // file it names was never written out.
    let lost = newest_metadata(dir.path());
    std::fs::write(&lost, b"").unwrap();

    // With no log to make up for it, that is an error, and says what.
    let said = failure(open(dir.path())).await;
    assert!(said.contains("is not all on the disk"), "{said}");
    assert!(said.contains("missing or cut short"), "{said}");
    // So it is if the log has been trimmed past what the commit before
    // covers: then the rows were synced once, and this is other damage.
    for log in [&[][..], &[3], &[3, 4]] {
        let said = failure(open_with_log(dir.path(), log)).await;
        assert!(said.contains("Nothing has been changed"), "{log:?}: {said}");
    }

    // The log still holds segment 2, so the table goes back to the commit
    // that covers segment 1.
    let store = open_with_log(dir.path(), &[2]).await.unwrap();
    let back = store.stepped_back();
    assert_eq!(back.len(), 1);
    assert_eq!(back[0].table, RECORDS);
    assert!(
        back[0]
            .from
            .ends_with(lost.file_name().unwrap().to_str().unwrap())
    );
    assert_ne!(back[0].from, back[0].to);
    assert_eq!(store.committed_wal_seq(RECORDS), Some(1));
    assert_eq!(
        strings(&committed(&store).await, "raw"),
        [Some(r#"{"n":1}"#.into())]
    );

    // The log is replayed, and the table goes on from there.
    append(&store, &[json("a", NOON + HOUR, r#"{"n":2}"#)], Some(2));
    store.flush().await.unwrap().unwrap();
    drop(store);
    let store = open(dir.path()).await.unwrap();
    assert!(store.stepped_back().is_empty());
    assert_eq!(committed(&store).await.num_rows(), 2);
    assert_eq!(store.committed_wal_seq(RECORDS), Some(2));
}

#[tokio::test]
async fn a_commit_whose_data_never_reached_the_disk_is_stepped_back_too() {
    // Of a disk, and of nothing else: what object storage has answered
    // for it keeps, and a file cannot be made to look old there.
    if bucket().is_some() {
        return;
    }
    for cut_short in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let data = two_commits(dir.path()).await;
        if cut_short {
            let whole = std::fs::read(&data).unwrap();
            std::fs::write(&data, &whole[..whole.len() / 2]).unwrap();
        } else {
            std::fs::remove_file(&data).unwrap();
        }

        // The commit itself can be read, and says it covers segment 2. A
        // log with no segment 2 means the commit was synced and the log
        // trimmed, so this is not a commit that failed to reach the disk and
        // there is nothing to rebuild it from. The table is left as it is,
        // and said to be damaged; so it is where there is no log at all.
        for log in [None, Some(&[][..]), Some(&[3][..])] {
            let store = match log {
                None => open(dir.path()).await.unwrap(),
                Some(log) => open_with_log(dir.path(), log).await.unwrap(),
            };
            assert!(store.stepped_back().is_empty(), "{log:?}");
            let damaged = store.damaged();
            assert_eq!(damaged.len(), 1, "{log:?}");
            assert_eq!(damaged[0].table, RECORDS);
            let why = &damaged[0].why;
            let wanted = if cut_short {
                "bytes and was written as"
            } else {
                "is missing"
            };
            assert!(why.contains(wanted), "{why}");
            assert_eq!(store.committed_wal_seq(RECORDS), Some(2));
            // Nothing is removed from a table in that state.
            let later = std::time::SystemTime::now() + hours(7);
            if !cut_short {
                assert!(store.tidy(&Retention::default(), later).await.is_err());
            }
        }

        let store = open_with_log(dir.path(), &[2, 3]).await.unwrap();
        assert_eq!(store.stepped_back().len(), 1);
        assert!(store.damaged().is_empty());
        assert_eq!(store.committed_wal_seq(RECORDS), Some(1));
        assert_eq!(committed(&store).await.num_rows(), 1);
    }
}

#[tokio::test]
async fn a_lost_commit_that_only_expired_snapshots_is_stepped_back_too() {
    // Of a disk, and of nothing else: what object storage has answered
    // for it keeps, and a file cannot be made to look old there.
    if bucket().is_some() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    two_commits(dir.path()).await;
    let store = open(dir.path()).await.unwrap();
    append(&store, &[json("a", NOON, r#"{"n":3}"#)], Some(3));
    store.flush().await.unwrap().unwrap();
    // Expiring snapshots is a commit too, and holds no rows.
    let later = std::time::SystemTime::now() + hours(7);
    let tidied = store.tidy(&Retention::default(), later).await.unwrap();
    assert_eq!(tidied.snapshots, 1);
    drop(store);
    std::fs::write(newest_metadata(dir.path()), b"").unwrap();

    // What the lost commit covered cannot be read from it. The commit before
    // it covers segment 3, and the log begins at 4, so nothing is missing.
    let store = open_with_log(dir.path(), &[4]).await.unwrap();
    assert_eq!(store.stepped_back().len(), 1);
    assert_eq!(store.committed_wal_seq(RECORDS), Some(3));
    assert_eq!(committed(&store).await.num_rows(), 3);
    // The snapshots are expired again in time, and the table reopens.
    assert_eq!(
        store
            .tidy(&Retention::default(), later)
            .await
            .unwrap()
            .snapshots,
        1
    );
    drop(store);
    let store = open(dir.path()).await.unwrap();
    assert_eq!(committed(&store).await.num_rows(), 3);
}

/// Rows put in order of their hour, and otherwise left as they were.
fn by_hour(rows: &[serde_json::Value]) -> Vec<serde_json::Value> {
    let mut rows = rows.to_vec();
    rows.sort_by_key(|row| row["time"].as_str().unwrap()[..13].to_string());
    rows
}

async fn rows_of_files_by_hour(store: &Store, table: &str) -> Vec<serde_json::Value> {
    by_hour(&rows_of_files(store, table).await)
}

/// The time `hours` after noon, as a clock would give it.
fn clock(hours_after_noon: i64) -> std::time::SystemTime {
    std::time::UNIX_EPOCH
        + std::time::Duration::from_micros((NOON + hours_after_noon * HOUR) as u64)
}

async fn manifests_of(store: &Store, table: &str) -> usize {
    let view = store.view();
    let view = view.tables.into_iter().find(|t| t.name == table).unwrap();
    let metadata = view.table.metadata();
    let snapshot = metadata.current_snapshot().unwrap();
    view.table
        .manifest_list_reader(snapshot)
        .load()
        .await
        .unwrap()
        .entries()
        .len()
}

#[tokio::test]
async fn the_small_files_of_a_settled_hour_become_one_and_no_row_changes() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path()).await.unwrap();
    // Twelve flushes, each with rows of the noon hour and of the hour
    // after: twenty-four files and twelve manifests.
    const FLUSHES: u64 = 12;
    for seq in 1..=FLUSHES {
        let at = NOON + seq as i64 * 1_000_000;
        append(
            &store,
            &[
                json("a", at, &format!(r#"{{"n":{seq},"hour":"noon"}}"#)),
                json("a", at + 1, &format!(r#"{{"n":{seq},"again":true}}"#)),
                json("b", at + HOUR, &format!(r#"{{"n":{seq},"hour":"one"}}"#)),
            ],
            Some(seq),
        );
        store.flush().await.unwrap().unwrap();
    }
    let before = rows_of_files(&store, RECORDS).await;
    // What Iceberg's own reader gives, in no order it promises.
    let sorted = |batch: RecordBatch| {
        let mut rows: Vec<String> = json_rows(&batch).iter().map(|r| r.to_string()).collect();
        rows.sort();
        rows
    };
    let queried_before = sorted(committed(&store).await);
    assert_eq!(before.len() as u64, 3 * FLUSHES);
    assert_eq!(
        files_under(dir.path(), ".parquet").0.len() as u64,
        2 * FLUSHES
    );
    assert_eq!(manifests_of(&store, RECORDS).await as u64, FLUSHES);

    // An hour is left alone until an hour after it ended.
    let policy = Compaction::default();
    let nothing = store.compact(&policy, clock(1)).await.unwrap();
    assert_eq!((nothing.hours, nothing.files_in), (0, 0));

    // At two, the noon hour has settled and the hour after has not.
    let done = store.compact(&policy, clock(2)).await.unwrap();
    assert_eq!(
        (done.hours, done.files_in, done.files_out, done.rows),
        (1, FLUSHES as usize, 1, 2 * FLUSHES)
    );
    assert!(done.bytes_out < done.bytes_in, "{done:?}");
    // The same rows in the same order, in thirteen files where there were
    // twenty-four, and the manifests of twelve commits made two.
    assert_eq!(
        rows_of_files_by_hour(&store, RECORDS).await,
        by_hour(&before)
    );
    assert_eq!(sorted(committed(&store).await), queried_before);
    assert_eq!(manifests_of(&store, RECORDS).await, 2);
    assert_eq!(store.committed_wal_seq(RECORDS), Some(FLUSHES));
    // The files that were replaced stay for the snapshots that name them.
    assert_eq!(
        files_under(dir.path(), ".parquet").0.len() as u64,
        2 * FLUSHES + 1
    );

    // Nothing more to do for that hour; then the other settles.
    let again = store.compact(&policy, clock(2)).await.unwrap();
    assert_eq!(again.hours, 0);
    let done = store.compact(&policy, clock(3)).await.unwrap();
    assert_eq!((done.hours, done.files_in, done.files_out), (1, 12, 1));
    assert_eq!(
        rows_of_files_by_hour(&store, RECORDS).await,
        by_hour(&before)
    );
    assert_eq!(manifests_of(&store, RECORDS).await, 2);

    // Rows go on arriving, for the hour compacted too, and a flush commits
    // on top of what compaction left.
    append(
        &store,
        &[json("a", NOON + 5, r#"{"n":99,"late":true}"#)],
        Some(FLUSHES + 1),
    );
    store.flush().await.unwrap().unwrap();
    assert_eq!(committed(&store).await.num_rows() as u64, 3 * FLUSHES + 1);
    assert_eq!(store.committed_wal_seq(RECORDS), Some(FLUSHES + 1));

    // Once the snapshots from before have had their time, the files they
    // alone needed go: two for the compacted hours and one for the late row.
    let later = std::time::SystemTime::now() + hours(7);
    for path in files_under(dir.path(), "").0 {
        age(&path, hours(2));
    }
    let tidied = store.tidy(&Retention::default(), later).await.unwrap();
    assert!(tidied.files as u64 >= 2 * FLUSHES, "{tidied:?}");
    assert_eq!(files_under(dir.path(), ".parquet").0.len(), 3);
    assert_eq!(committed(&store).await.num_rows() as u64, 3 * FLUSHES + 1);

    // And it is all there for a store opened on it afresh.
    drop(store);
    let store = open(dir.path()).await.unwrap();
    assert!(store.damaged().is_empty() && store.stepped_back().is_empty());
    assert_eq!(committed(&store).await.num_rows() as u64, 3 * FLUSHES + 1);
    assert_eq!(store.committed_wal_seq(RECORDS), Some(FLUSHES + 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compaction_and_flushes_go_on_together_and_every_row_is_there_once() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(open(dir.path()).await.unwrap());
    const FIRST: u64 = 20;
    const MORE: u64 = 40;
    let row = |seq: u64| json("a", NOON + seq as i64, &format!(r#"{{"n":{seq}}}"#));
    for seq in 1..=FIRST {
        append(&store, &[row(seq)], Some(seq));
        store.flush().await.unwrap().unwrap();
    }

    // Flushes for the same hour while it is compacted, over and over. A
    // commit of either kind is made on the table as the other left it.
    let flushing = {
        let store = store.clone();
        tokio::spawn(async move {
            for seq in FIRST + 1..=FIRST + MORE {
                append(&store, &[row(seq)], Some(seq));
                store.flush().await.unwrap().unwrap();
            }
        })
    };
    let policy = Compaction::default();
    let mut compactions = 0;
    while !flushing.is_finished() {
        compactions += store.compact(&policy, clock(2)).await.unwrap().hours;
        tokio::task::yield_now().await;
    }
    flushing.await.unwrap();
    assert!(
        compactions > 1,
        "{compactions} compactions ran beside the flushes"
    );
    store.compact(&policy, clock(2)).await.unwrap();

    let all = committed(&store).await;
    let mut raw: Vec<_> = strings(&all, "raw").into_iter().flatten().collect();
    raw.sort();
    let mut expected: Vec<_> = (1..=FIRST + MORE)
        .map(|n| format!(r#"{{"n":{n}}}"#))
        .collect();
    expected.sort();
    assert_eq!(raw, expected);
    assert_eq!(store.committed_wal_seq(RECORDS), Some(FIRST + MORE));
    // In order of time still, since the files were merged in the order
    // they were committed.
    let in_files = rows_of_files(&store, RECORDS).await;
    let live: Vec<_> = in_files
        .iter()
        .map(|r| r["raw"].as_str().unwrap())
        .collect();
    assert_eq!(live.len() as u64, FIRST + MORE);
    // One manifest for what was merged, and one for each file that came
    // after the last merge: fewer of those than would have been merged.
    assert!(manifests_of(&store, RECORDS).await < policy.min_files);

    drop(store);
    let store = open(dir.path()).await.unwrap();
    assert!(store.damaged().is_empty() && store.stepped_back().is_empty());
    assert_eq!(committed(&store).await.num_rows() as u64, FIRST + MORE);
}

#[tokio::test]
async fn a_table_compacted_by_a_clock_that_runs_ahead_still_takes_commits() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path()).await.unwrap();
    for seq in 1..=4u64 {
        append(
            &store,
            &[json("a", NOON + seq as i64, r#"{"n":1}"#)],
            Some(seq),
        );
        store.flush().await.unwrap().unwrap();
    }
    // Hours are reckoned from a time a year on. The snapshot compaction
    // makes is dated by the clock all the same, so what follows it is not
    // refused as coming before it: a flush, and an expiry.
    let done = store
        .compact(&Compaction::default(), clock(24 * 365))
        .await
        .unwrap();
    assert_eq!((done.files_in, done.files_out), (4, 1));
    append(&store, &[json("a", NOON, r#"{"n":2}"#)], Some(5));
    store.flush().await.unwrap().unwrap();
    let later = std::time::SystemTime::now() + hours(7);
    let tidied = store.tidy(&Retention::default(), later).await.unwrap();
    assert_eq!(tidied.snapshots, 4);
    assert_eq!(committed(&store).await.num_rows(), 5);
}

#[tokio::test]
async fn a_catalog_that_is_another_stores_is_refused_and_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    {
        let store = open(dir.path()).await.unwrap();
        append(&store, &[json("a", NOON, r#"{"n":1}"#)], Some(1));
        store.flush().await.unwrap().unwrap();
    }
    // A second Helios is given the first one's catalog and a data directory
    // of its own. With SQLite that is a directory copied to somewhere else;
    // with a database that serves every node it is one setting copied.
    let other = tempfile::tempdir().unwrap();
    let theirs = kept(dir.path()).await;
    if theirs.catalog.is_none() {
        std::fs::copy(
            dir.path().join("catalog.sqlite"),
            other.path().join("catalog.sqlite"),
        )
        .unwrap();
    }
    // Where the files are objects the second can read them all, and is
    // one more node of the same store: see the tests of two nodes.
    if bucket().is_some() {
        return;
    }
    let said = failure(Store::open_kept(other.path(), &theirs, Some(&[]))).await;
    assert!(
        said.contains("holds the table records at")
            && said.contains("A catalog is one store's")
            && said.contains("nothing has been changed"),
        "{said}"
    );
    // It found none of the first one's files, and with a log to make up for
    // them would have stepped each table back. Nothing was: the first opens
    // as it was.
    let store = open(dir.path()).await.unwrap();
    assert!(store.stepped_back().is_empty() && store.damaged().is_empty());
    assert_eq!(committed(&store).await.num_rows(), 1);
}

/// Where these tests have a catalog and a bucket that two nodes can share:
/// what the first of two data directories is given, for the second to be
/// given too.
async fn shared(dir: &Path) -> Option<Kept> {
    let kept = kept(dir).await;
    (kept.catalog.is_some() && kept.files.is_some()).then_some(kept)
}

/// How many rows a table's files hold.
async fn rows_in(store: &Store, table: &str) -> usize {
    rows_of_files(store, table).await.len()
}

#[tokio::test]
async fn two_nodes_write_one_store_and_each_log_is_its_own() {
    let (dir, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let Some(kept) = shared(dir.path()).await else {
        return;
    };
    let a = Arc::new(
        Store::open_kept(dir.path(), &kept, Some(&[]))
            .await
            .unwrap(),
    );
    // Three segments of the first one's log are written before the second
    // is there at all.
    append(&a, &[json("a", NOON, r#"{"of":"a","n":0}"#)], Some(3));
    a.flush().await.unwrap().unwrap();

    // The second has a log of its own, numbered from one. None of it is
    // written, whatever the table says of the first one's.
    let b = Arc::new(
        Store::open_kept(other.path(), &kept, Some(&[]))
            .await
            .unwrap(),
    );
    assert!(a.keeps() && !b.keeps());
    assert_ne!(a.node(), b.node());
    assert_eq!(a.committed_wal_seq(RECORDS), Some(3));
    assert_eq!(b.committed_wal_seq(RECORDS), None);
    assert_eq!(rows_in(&b, RECORDS).await, 1);

    // Both flush the same table, over and over, at once. A commit that
    // loses the race is made again on what won.
    const EACH: u64 = 12;
    let writing = |store: Arc<Store>, of: &'static str, from: u64| {
        tokio::spawn(async move {
            for n in 1..=EACH {
                let body = format!(r#"{{"of":"{of}","n":{n}}}"#);
                append(&store, &[json("a", NOON + n as i64, &body)], Some(from + n));
                store.flush().await.unwrap().unwrap();
            }
        })
    };
    let (first, second) = (writing(a.clone(), "a", 3), writing(b.clone(), "b", 0));
    first.await.unwrap();
    second.await.unwrap();

    // Neither has seen the other's last commits until it looks.
    assert!(a.refresh().await.unwrap() + b.refresh().await.unwrap() > 0);
    assert_eq!(a.refresh().await.unwrap(), 0);
    for store in [&a, &b] {
        let mut raw: Vec<String> = rows_of_files(store, RECORDS)
            .await
            .iter()
            .map(|row| row["raw"].as_str().unwrap().to_string())
            .collect();
        raw.sort();
        let mut expected = vec![r#"{"of":"a","n":0}"#.to_string()];
        for of in ["a", "b"] {
            expected.extend((1..=EACH).map(|n| format!(r#"{{"of":"{of}","n":{n}}}"#)));
        }
        expected.sort();
        assert_eq!(raw, expected);
    }
    // Each table says of each log how far it is written, and of no other.
    assert_eq!(a.committed_wal_seq(RECORDS), Some(3 + EACH));
    assert_eq!(b.committed_wal_seq(RECORDS), Some(EACH));

    // And says so to each when it starts again.
    let (a, b) = (Arc::into_inner(a).unwrap(), Arc::into_inner(b).unwrap());
    drop((a, b));
    let b = Store::open_kept(other.path(), &kept, Some(&[]))
        .await
        .unwrap();
    let a = Store::open_kept(dir.path(), &kept, Some(&[]))
        .await
        .unwrap();
    assert!(a.keeps() && !b.keeps());
    assert_eq!(a.committed_wal_seq(RECORDS), Some(3 + EACH));
    assert_eq!(b.committed_wal_seq(RECORDS), Some(EACH));
    assert_eq!(rows_in(&a, RECORDS).await as u64, 1 + 2 * EACH);
}

#[tokio::test]
async fn one_node_keeps_the_store_while_another_writes_it() {
    let (dir, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let Some(kept) = shared(dir.path()).await else {
        return;
    };
    let a = Arc::new(
        Store::open_kept(dir.path(), &kept, Some(&[]))
            .await
            .unwrap(),
    );
    let b = Arc::new(
        Store::open_kept(other.path(), &kept, Some(&[]))
            .await
            .unwrap(),
    );
    const FIRST: u64 = 6;
    const MORE: u64 = 14;
    let row = |seq: u64| json("a", NOON + seq as i64, &format!(r#"{{"n":{seq}}}"#));
    for seq in 1..=FIRST {
        append(&b, &[row(seq)], Some(seq));
        b.flush().await.unwrap().unwrap();
    }

    // The second writes a settled hour while the first, which has written
    // none of it, merges its files. The one that is not the keeper merges
    // nothing and removes nothing, whenever it is asked.
    let flushing = {
        let b = b.clone();
        tokio::spawn(async move {
            for seq in FIRST + 1..=FIRST + MORE {
                append(&b, &[row(seq)], Some(seq));
                b.flush().await.unwrap().unwrap();
                // A node flushes about once a minute. Even this often, a
                // merge can lose the race for its commit every time it
                // tries; it says so, has changed nothing, and is asked
                // again.
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            }
        })
    };
    let policy = Compaction::default();
    let mut merged = 0;
    while !flushing.is_finished() {
        match a.compact(&policy, clock(2)).await {
            Ok(done) => merged += done.hours,
            Err(e) => assert!(format!("{e:#}").contains("changed meanwhile"), "{e:#}"),
        }
        assert_eq!(b.compact(&policy, clock(2)).await.unwrap().hours, 0);
        tokio::task::yield_now().await;
    }
    flushing.await.unwrap();
    merged += a.compact(&policy, clock(2)).await.unwrap().hours;
    assert!(merged > 0, "the keeper merged nothing");

    b.refresh().await.unwrap();
    for store in [&a, &b] {
        let mut raw: Vec<String> = rows_of_files(store, RECORDS)
            .await
            .iter()
            .map(|row| row["raw"].as_str().unwrap().to_string())
            .collect();
        raw.sort();
        let mut expected: Vec<String> = (1..=FIRST + MORE)
            .map(|n| format!(r#"{{"n":{n}}}"#))
            .collect();
        expected.sort();
        assert_eq!(raw, expected);
    }
    assert!(manifests_of(&a, RECORDS).await < FIRST as usize + MORE as usize);
    // Merging says nothing of anyone's log: the second one's is written
    // as far as it was.
    assert_eq!(b.committed_wal_seq(RECORDS), Some(FIRST + MORE));
    assert_eq!(a.committed_wal_seq(RECORDS), None);

    // What the merges replaced goes when the keeper tidies, and not when
    // the other is asked to.
    let retention = Retention {
        snapshots: std::time::Duration::ZERO,
        keep_snapshots: 1,
        unreferenced: std::time::Duration::ZERO,
    };
    let later = std::time::SystemTime::now() + hours(7);
    assert_eq!(b.tidy(&retention, later).await.unwrap(), Tidied::default());
    let tidied = a.tidy(&retention, later).await.unwrap();
    assert!(tidied.files > 0, "{tidied:?}");
    b.refresh().await.unwrap();
    assert_eq!(rows_in(&b, RECORDS).await as u64, FIRST + MORE);
}

#[tokio::test]
async fn a_table_another_node_widens_is_written_in_the_columns_a_node_asked_for() {
    let (dir, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let Some(kept) = shared(dir.path()).await else {
        return;
    };
    let a = Store::open_kept(dir.path(), &kept, Some(&[]))
        .await
        .unwrap();
    let b = Store::open_kept(other.path(), &kept, Some(&[]))
        .await
        .unwrap();
    // Both make the same table at once, and both have it.
    let narrow = door_fields(false);
    let (made, also) = tokio::join!(
        a.ensure_table("door", "door", &narrow, HashMap::new()),
        b.ensure_table("door", "door", &narrow, HashMap::new()),
    );
    assert_eq!(made.unwrap(), also.unwrap());

    // The second holds rows of that shape when the first, started again
    // with a newer pack, adds columns and writes rows with them.
    b.append(
        Some(1),
        vec![("door".to_string(), door(&b, &narrow, [NOON, NOON]))],
    )
    .unwrap();
    let wide = door_fields(true);
    a.ensure_table("door", "door", &wide, HashMap::new())
        .await
        .unwrap();
    a.append(
        Some(1),
        vec![("door".to_string(), door(&a, &wide, [NOON + 1, NOON + 1]))],
    )
    .unwrap();
    a.flush().await.unwrap().unwrap();

    // The second learns of it, and goes on in the columns it asked for:
    // its rows are written, and the first one's are there for it to read.
    assert_eq!(b.refresh().await.unwrap(), 1);
    assert_eq!(b.schema("door").unwrap().fields().len(), narrow.len());
    b.flush().await.unwrap().unwrap();
    b.append(
        Some(2),
        vec![("door".to_string(), door(&b, &narrow, [NOON + 2, NOON + 2]))],
    )
    .unwrap();
    b.flush().await.unwrap().unwrap();
    assert_eq!(b.committed_wal_seq("door"), Some(2));
    a.refresh().await.unwrap();
    assert_eq!(rows_in(&a, "door").await, 6);
    assert_eq!(rows_in(&b, "door").await, 6);
    let view = a.view();
    let table = &view.tables.iter().find(|t| t.name == "door").unwrap().table;
    assert_eq!(
        table.metadata().current_schema().as_struct().fields().len(),
        wide.len()
    );

    // Started again and asking for the same columns, it is given the
    // table's, and a table it never asked about is read as it is.
    drop(b);
    let b = Store::open_kept(other.path(), &kept, Some(&[]))
        .await
        .unwrap();
    assert_eq!(b.schema("door").unwrap().fields().len(), wide.len());
    b.ensure_table("door", "door", &narrow, HashMap::new())
        .await
        .unwrap();
    assert_eq!(b.schema("door").unwrap().fields().len(), wide.len());
}

#[tokio::test]
async fn a_keeper_that_is_gone_is_replaced_by_name() {
    let (dir, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let Some(kept) = shared(dir.path()).await else {
        return;
    };
    let first = {
        let a = Store::open_kept(dir.path(), &kept, Some(&[]))
            .await
            .unwrap();
        append(&a, &[json("a", NOON, r#"{"n":1}"#)], Some(1));
        a.flush().await.unwrap().unwrap();
        a.node().to_string()
    };
    // A second node is one more writer, and does not keep the store.
    let b = Store::open_kept(other.path(), &kept, Some(&[]))
        .await
        .unwrap();
    assert!(!b.keeps());
    drop(b);

    // The first is gone for good, and the second is told to take its
    // place, by name. Told the wrong name it is refused.
    let taking = |from: &str| Kept {
        take_over: Some(from.to_string()),
        ..kept.clone()
    };
    let said = failure(Store::open_kept(
        other.path(),
        &taking("somebody-else"),
        None,
    ))
    .await;
    assert!(
        said.contains(&format!("says {first} keeps it"))
            && said.contains("Nothing has been changed"),
        "{said}"
    );
    // Nor may it with a log of its own that holds records: a table from
    // before nodes had names would take them for the first one's.
    let said = failure(Store::open_kept(other.path(), &taking(&first), Some(&[1]))).await;
    assert!(said.contains("its own log holds records"), "{said}");
    let b = Store::open_kept(other.path(), &taking(&first), Some(&[]))
        .await
        .unwrap();
    assert!(b.keeps());
    assert_eq!(rows_in(&b, RECORDS).await, 1);
    // Its log is its own: none of it is written yet.
    assert_eq!(b.committed_wal_seq(RECORDS), None);
    append(&b, &[json("a", NOON, r#"{"n":2}"#)], Some(1));
    b.flush().await.unwrap().unwrap();
    drop(b);
    // It keeps the store from then on with nothing said, and the first,
    // should it come back, is a writer like any other.
    let b = Store::open_kept(other.path(), &kept, None).await.unwrap();
    assert!(b.keeps());
    let a = Store::open_kept(dir.path(), &kept, Some(&[]))
        .await
        .unwrap();
    assert!(!a.keeps());
    assert_eq!(a.committed_wal_seq(RECORDS), Some(1));
    assert_eq!(rows_in(&a, RECORDS).await, 2);
}

#[tokio::test]
async fn an_object_nothing_refers_to_is_removed_only_if_old_and_of_a_kind_helios_writes() {
    // The same as of a file on a disk, for a table kept in object storage.
    if bucket().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path()).await.unwrap();
    for seq in 1..=2 {
        append(&store, &[json("a", NOON + seq * HOUR, r#"{"n":1}"#)], None);
        store.flush().await.unwrap().unwrap();
    }
    let (data, _) = files_under(dir.path(), ".parquet");
    let partition = data[0].parent().unwrap().to_str().unwrap().to_string();
    let metadata = files_under(dir.path(), ".metadata.json").0[0]
        .parent()
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let (client, _) = objects();
    let put = |location: String| {
        let client = client.clone();
        async move {
            client
                .put(&object(&location), "not really".into())
                .await
                .unwrap();
            location
        }
    };
    let there = |location: String| {
        let client = client.clone();
        async move { client.head(&object(&location)).await.is_ok() }
    };

    // Left by a flush that failed, a while ago and just now. Nothing can
    // be made to look old here, so a while is two seconds.
    let old = put(format!("{partition}/left-behind.parquet")).await;
    // Not Helios's to judge.
    let notes = put(format!("{partition}/notes.txt")).await;
    let manifest = put(format!("{metadata}/left-behind.avro")).await;
    let earlier = put(format!("{metadata}/00000-left-behind.metadata.json")).await;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    let new = put(format!("{partition}/just-written.parquet")).await;
    let retention = Retention {
        unreferenced: std::time::Duration::from_secs(2),
        ..Retention::default()
    };

    let tidied = store
        .tidy(&retention, std::time::SystemTime::now())
        .await
        .unwrap();
    assert_eq!((tidied.snapshots, tidied.files, tidied.bytes), (0, 3, 30));
    for gone in [&old, &manifest, &earlier] {
        assert!(!there(gone.clone()).await, "{gone}");
    }
    for kept in [&new, &notes, &data[0].to_str().unwrap().to_string()] {
        assert!(there(kept.clone()).await, "{kept}");
    }
    assert_eq!(committed(&store).await.num_rows(), 2);

    // With an object the table needs missing, what the table says of its
    // objects cannot be trusted to say which are not its own: nothing
    // goes, however old.
    client
        .delete(&object(data[1].to_str().unwrap()))
        .await
        .unwrap();
    let later = std::time::SystemTime::now() + hours(7);
    let failed = store.tidy(&retention, later).await.unwrap_err();
    assert!(format!("{failed:#}").contains("is missing"), "{failed:#}");
    assert!(there(new.clone()).await);
}

#[tokio::test]
async fn a_catalog_that_cannot_be_used_says_which_without_what_lets_one_in() {
    let dir = tempfile::tempdir().unwrap();
    // Nothing listens there.
    let kept = Kept {
        catalog: Some("postgres://helios:not-to-be-said@127.0.0.1:9/helios?sslmode=disable".into()),
        ..Kept::default()
    };
    let said = failure(Store::open_kept(dir.path(), &kept, None)).await;
    assert!(
        said.contains("postgres://127.0.0.1:9/helios") && !said.contains("not-to-be-said"),
        "{said}"
    );
    // And a kind of database Helios keeps no catalog in.
    let kept = Kept {
        catalog: Some("mysql://helios:not-to-be-said@127.0.0.1/helios".into()),
        ..Kept::default()
    };
    let said = failure(Store::open_kept(dir.path(), &kept, None)).await;
    assert!(
        said.contains("is not one Helios keeps") && !said.contains("not-to-be-said"),
        "{said}"
    );
}

#[tokio::test]
async fn what_other_nodes_commit_can_be_followed_a_commit_at_a_time() {
    use helios_store::follow::Through;
    let (dir, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let Some(kept) = shared(dir.path()).await else {
        return;
    };
    let a = Store::open_kept(dir.path(), &kept, Some(&[]))
        .await
        .unwrap();
    // The second is told never to keep the store, and does not come to.
    let never = Kept {
        never_keeps: true,
        ..kept.clone()
    };
    let b = Store::open_kept(other.path(), &never, Some(&[]))
        .await
        .unwrap();
    assert!(a.keeps() && !b.keeps());
    let row = |n: i64| json("a", NOON + n, &format!(r#"{{"n":{n}}}"#));

    // Nothing is anywhere yet, and following from before anything finds
    // every commit there comes to be.
    assert_eq!(a.followed_to(RECORDS), None);
    let first = Through {
        snapshot: i64::MIN,
        at_ms: i64::MIN,
    };
    append(&a, &[row(0)], Some(1));
    a.flush().await.unwrap().unwrap();
    append(&b, &[row(1), row(2)], Some(1));
    b.flush().await.unwrap().unwrap();
    append(&b, &[row(3)], Some(2));
    b.flush().await.unwrap().unwrap();
    // Not before this node has learned of them.
    let (commits, now) = a.others_since(RECORDS, first).await.unwrap();
    assert!(commits.is_empty());
    assert_eq!(a.refresh().await.unwrap(), 1);
    let (commits, end) = a.others_since(RECORDS, first).await.unwrap();
    assert_ne!(now, end);
    // The other node's two commits, oldest first, and not its own.
    assert_eq!(commits.len(), 2);
    assert!(commits.iter().all(|c| c.node == b.node()));
    let rows: Vec<u64> = commits
        .iter()
        .map(|c| c.files.iter().map(|f| f.rows).sum())
        .collect();
    assert_eq!(rows, [2, 1]);
    assert_eq!(Some(commits[1].through), end);
    // A commit's files hold its rows, in this node's columns.
    let read = a.rows_of(RECORDS, &commits[0].files[0].file).await.unwrap();
    assert_eq!(read.iter().map(|batch| batch.num_rows()).sum::<usize>(), 2);
    assert_eq!(read[0].schema(), a.schema(RECORDS).unwrap());
    assert!(
        a.rows_of(RECORDS, "s3://nowhere/at-all.parquet")
            .await
            .is_err()
    );

    // From a commit on, only what came after it.
    let (after, _) = a.others_since(RECORDS, commits[0].through).await.unwrap();
    assert_eq!(after, commits[1..]);
    let (after, _) = a.others_since(RECORDS, end.unwrap()).await.unwrap();
    assert!(after.is_empty());
    // And where that commit is no longer in the table's history, what was
    // made after it was.
    let gone = Through {
        snapshot: 1,
        at_ms: commits[0].through.at_ms,
    };
    let (after, _) = a.others_since(RECORDS, gone).await.unwrap();
    assert_eq!(after, commits[1..]);

    // A merge brings no rows, whoever makes it, and is nobody's to follow.
    for n in 4..4 + Compaction::default().min_files as i64 {
        append(&b, &[row(n)], Some(n as u64));
        b.flush().await.unwrap().unwrap();
    }
    a.refresh().await.unwrap();
    let (before, at) = a.others_since(RECORDS, end.unwrap()).await.unwrap();
    assert_eq!(before.len(), Compaction::default().min_files);
    assert!(
        a.compact(&Compaction::default(), clock(2))
            .await
            .unwrap()
            .hours
            > 0
    );
    let (merged, after) = a.others_since(RECORDS, at.unwrap()).await.unwrap();
    assert!(merged.is_empty());
    assert_ne!(at, after);

    // Segments that gave no table a row are still said to be written, so
    // that their numbers are not given out again.
    assert_eq!(a.committed_wal_seq(RECORDS), Some(1));
    a.append(Some(7), Vec::new()).unwrap();
    let flushed = a.flush().await.unwrap().unwrap();
    assert_eq!((flushed.rows, flushed.wal_seq), (0, Some(7)));
    assert_eq!(a.committed_wal_seq(RECORDS), Some(7));
    drop(a);
    let a = Store::open_kept(dir.path(), &kept, Some(&[]))
        .await
        .unwrap();
    assert_eq!(a.committed_wal_seq(RECORDS), Some(7));
}
