//! From a record to an OCSF event: whatever a source sends, a mapping makes
//! exactly one row of it, the row fits its table, and the same record is
//! always the same row.
//!
//! The first byte of the input chooses the mapping and how records are read;
//! each line after it is a record. One mapping is the sshd pack's, as shipped.
//! The other hands whatever the record holds to columns of every kind, which
//! is what a careless mapping does with a hostile record.
#![no_main]

use std::sync::{Arc, OnceLock};

use arrow::array::{Array, AsArray, RecordBatch};
use arrow::datatypes::{DataType, Field, Int32Type, Int64Type, Schema, TimestampMicrosecondType};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use helios_map::{Columns, Mapper, Mapping};
use helios_types::{Format, Record, TimeBounds};
use libfuzzer_sys::fuzz_target;

/// 2026-01-01T00:00:00Z.
const RECEIVED: i64 = 1_767_225_600_000_000;
const DAY: i64 = 86_400_000_000;

const CARELESS: &str = r#"
.class_uid = .record.class
.activity_id = .record.activity
.activity_name = .record.activity_name
.severity_id = .record.severity
.time = .record.time
.start_time = .record.start
.message = .record.message
.is_remote = .record.remote
.src_endpoint = .record.src
.traffic = .record.traffic
.observables = .record.observables
.api.request.data = .record.data
.metadata = .record.metadata
.unmapped = .record.unmapped
"#;

struct Table {
    mapping: Mapping,
    columns: Columns,
}

fn tables() -> &'static [Table; 2] {
    static TABLES: OnceLock<[Table; 2]> = OnceLock::new();
    TABLES.get_or_init(|| {
        let sshd = Mapping::compile(include_str!("../../packs/sshd/sshd.vrl"), "1.9.0")
            .expect("the sshd mapping compiles");
        let careless = Mapping::compile(CARELESS, "1.9.0").expect("the careless mapping compiles");
        // The program gives whole objects, so its columns cannot be read from
        // it: this is a table that earlier mappings gave these columns.
        let mut columns = careless.columns().clone();
        for path in [
            "src_endpoint.ip",
            "src_endpoint.port",
            "src_endpoint.location.lat",
            "src_endpoint.location.coordinates",
            "traffic.bytes",
            "observables.name",
            "observables.type_id",
            "observables.reputation.score",
            "metadata.product.name",
            "metadata.labels",
            "metadata.logged_time",
        ] {
            let path: Vec<&str> = path.split('.').collect();
            columns
                .add(careless.schema(), &path)
                .expect("an OCSF attribute");
        }
        [
            Table {
                columns: sshd.columns().clone(),
                mapping: sshd,
            },
            Table {
                mapping: careless,
                columns,
            },
        ]
    })
}

fn build(table: &Table, records: &[Record]) -> (RecordBatch, Vec<Option<String>>) {
    let mut mapper = Mapper::new(&table.mapping, &table.columns, TimeBounds::default());
    let mut errors = Vec::with_capacity(records.len());
    for record in records {
        let parsed = helios_parse::parse(record.format, &record.body, record.received_at);
        let mapped = mapper.map(record, &parsed);
        assert_eq!(mapper.len(), errors.len() + 1, "one row for one record");
        errors.push(mapped.error);
    }
    let fields = mapper.fields().clone();
    let columns = mapper.finish();
    // As a table would take them: in its own order, with a column these do
    // not have, since a table keeps every column it ever had.
    let mut table: Vec<Arc<Field>> = fields.iter().rev().cloned().collect();
    table.push(Arc::new(Field::new("added_later", DataType::Utf8, true)));
    let table = Arc::new(Schema::new(table));
    let arranged = helios_store::conform(&fields, &columns, &table).expect("events fit a table");
    assert_eq!(arranged.num_rows(), records.len());
    for column in arranged.columns() {
        column
            .to_data()
            .validate_full()
            .expect("a valid column for the table");
    }
    let schema = Arc::new(Schema::new(fields));
    let batch = RecordBatch::try_new(schema, columns).expect("the rows fit their table");
    (batch, errors)
}

fuzz_target!(|data: &[u8]| {
    let Some((choice, rest)) = data.split_first() else {
        return;
    };
    let table = &tables()[usize::from(choice & 1)];
    let format = Format::from_u8((choice >> 1) % 3 + 1).expect("three formats");
    let records: Vec<Record> = rest
        .split(|b| *b == b'\n')
        .take(64)
        .map(|line| Record {
            dataset: "fuzz".to_string(),
            source: "fuzz".to_string(),
            received_at: RECEIVED,
            format,
            body: Bytes::copy_from_slice(line),
        })
        .collect();

    let (batch, errors) = build(table, &records);
    assert_eq!(batch.num_rows(), records.len());
    for column in batch.columns() {
        column
            .to_data()
            .validate_full()
            .expect("a column that is what it says it is");
    }

    let column = |name: &str| batch.column_by_name(name).unwrap();
    let time = column("time").as_primitive::<TimestampMicrosecondType>();
    let class = column("class_uid").as_primitive::<Int32Type>();
    let activity = column("activity_id").as_primitive::<Int32Type>();
    let kind = column("type_uid").as_primitive::<Int64Type>();
    let raw = column("raw_data").as_string::<i32>();
    let unmapped = column("unmapped").as_string::<i32>();
    let schema = table.mapping.schema();
    for (row, record) in records.iter().enumerate() {
        // An event's time is one a table can be partitioned by: near when it
        // was received, whatever the record claimed.
        let t = time.value(row);
        assert!(
            (RECEIVED - 400 * DAY..=RECEIVED + DAY).contains(&t),
            "time {t}"
        );
        // It is in a class OCSF has, and its type follows from that.
        let class = class.value(row);
        assert!(schema.class(i64::from(class)).is_some(), "class {class}");
        let activity = activity.value(row);
        assert!((0..=99).contains(&activity));
        assert_eq!(
            kind.value(row),
            i64::from(class) * 100 + i64::from(activity)
        );
        // The record itself is kept beside what was made of it.
        assert_eq!(raw.value(row), String::from_utf8_lossy(&record.body));
        // What had no column is kept as JSON that can be read back.
        let held: serde_json::Value = if unmapped.is_null(row) {
            serde_json::Value::Null
        } else {
            serde_json::from_str(unmapped.value(row)).expect("unmapped is JSON")
        };
        assert!(held.is_null() || held.is_object());
        // `raw_data` is text. A record that is not is kept exactly as well.
        let exact = held.get(helios_map::RAW_BASE64).and_then(|v| v.as_str());
        match std::str::from_utf8(&record.body) {
            Ok(_) => assert_eq!(exact, None),
            Err(_) => assert_eq!(
                BASE64
                    .decode(exact.expect("the bytes as they were"))
                    .unwrap(),
                record.body
            ),
        }
    }

    // The same records are the same events, or replaying history proves
    // nothing.
    let (again, errors_again) = build(table, &records);
    assert_eq!(batch, again);
    assert_eq!(errors, errors_again);
});
