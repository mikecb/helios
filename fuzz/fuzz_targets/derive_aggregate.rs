//! Groups of events over windows: what an aggregate makes of its events
//! does not depend on the order they came in, on how they were cut into
//! batches, or on Helios having stopped and started between two of them.
//! Fed as a server feeds it, by a clock that only goes forward, a window is
//! told of as closed once, and every event read is in a group told of or
//! counted as left out.
//!
//! The derivation's own text is not fuzzed: its `emit` is a VRL program,
//! and the README says why those are not.
#![no_main]

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use arbitrary::Arbitrary;
use arrow::array::{
    ArrayRef, Int32Array, Int64Array, RecordBatch, StringArray, StructArray,
    TimestampMicrosecondArray,
};
use arrow::datatypes::{DataType, Field, Fields, Schema, TimeUnit};
use helios_derive::{Engine, Made, Source};
use helios_detect::{Dataset, Logsource};
use helios_types::TimeBounds;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

/// 2026-01-01T00:00:00Z.
const START: i64 = 1_767_225_600_000_000;
const SECOND: i64 = 1_000_000;

#[derive(Arbitrary, Debug, Clone)]
struct Event {
    /// Seconds after the start it happened, and after that it was received.
    at: u16,
    lag: u8,
    user: Option<u8>,
    address: Option<u8>,
    bytes: Option<i16>,
    failed: bool,
}

#[derive(Arbitrary, Debug)]
struct Input {
    within: u8,
    wait: u8,
    at_least: u8,
    /// Whether the bound is on how many addresses, and not how many events.
    on_addresses: bool,
    most: Option<u8>,
    /// Whether it is fed by a clock, as a server feeds it.
    clocked: bool,
    events: Vec<Event>,
    /// How the events are shuffled and cut for the second telling, and
    /// after which batch Helios stops and starts.
    swaps: Vec<(u8, u8)>,
    cut: u8,
    stop_after: u8,
}

fn timestamp() -> DataType {
    DataType::Timestamp(TimeUnit::Microsecond, Some("UTC".into()))
}

fn schema() -> Arc<Schema> {
    let within = |name: &str, kind: DataType| {
        Field::new(
            name,
            DataType::Struct(Fields::from(vec![Field::new(
                match name {
                    "metadata" => "logged_time",
                    "user" => "name",
                    _ => "ip",
                },
                kind,
                true,
            )])),
            true,
        )
    };
    Arc::new(Schema::new(vec![
        Field::new("time", timestamp(), true),
        within("metadata", timestamp()),
        Field::new("status_id", DataType::Int32, true),
        within("user", DataType::Utf8),
        within("src_endpoint", DataType::Utf8),
        Field::new("bytes", DataType::Int64, true),
        Field::new("raw_data", DataType::Utf8, true),
    ]))
}

fn batch(events: &[Event], clocked: bool) -> RecordBatch {
    let schema = schema();
    let one = |at: usize, column: ArrayRef| -> ArrayRef {
        let DataType::Struct(fields) = schema.field(at).data_type() else {
            unreachable!("it is declared a struct above")
        };
        Arc::new(StructArray::new(fields.clone(), vec![column], None))
    };
    let time = |event: &Event| START + event.at as i64 * SECOND;
    let logged = |event: &Event| {
        time(event)
            + if clocked {
                event.lag as i64 * SECOND
            } else {
                0
            }
    };
    let times: TimestampMicrosecondArray = events.iter().map(|e| Some(time(e))).collect();
    let received: TimestampMicrosecondArray = events.iter().map(|e| Some(logged(e))).collect();
    let status: Int32Array = events.iter().map(|e| Some(1 + e.failed as i32)).collect();
    let users: StringArray = events
        .iter()
        .map(|e| e.user.map(|user| format!("user-{}", user % 4)))
        .collect();
    let addresses: StringArray = events
        .iter()
        .map(|e| e.address.map(|a| format!("203.0.113.{}", a % 8)))
        .collect();
    let bytes: Int64Array = events.iter().map(|e| e.bytes.map(i64::from)).collect();
    let raw: StringArray = events.iter().map(|_| Some("{}")).collect();
    RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(times.with_timezone("UTC")),
            one(1, Arc::new(received.with_timezone("UTC"))),
            Arc::new(status),
            one(3, Arc::new(users)),
            one(4, Arc::new(addresses)),
            Arc::new(bytes),
            Arc::new(raw),
        ],
    )
    .expect("the columns are the schema's")
}

fn engine(input: &Input) -> Engine {
    let within = 1 + input.within as u32 % 120;
    let wait = input.wait as u32 % 60;
    let at_least = 1 + input.at_least % 4;
    let bound = if input.on_addresses {
        "addresses"
    } else {
        "count"
    };
    let most = match input.most {
        // Few enough to be reached, where there is a clock to count by.
        Some(most) if input.clocked => format!("most: {}\n", 1 + most % 8),
        _ => String::new(),
    };
    let text = format!(
        "title: Failures\nkind: aggregate\ndataset: fuzz.failures\nreads: fuzz\n\
         where:\n  failed:\n    status_id: 2\n  condition: failed\n\
         key:\n  user: user.name\nwithin: {within}s\nwait: {wait}s\n\
         measures:\n  addresses:\n    distinct: src_endpoint.ip\n  bytes:\n    sum: bytes\n\
         carry:\n  address: src_endpoint.ip\n\
         when:\n  {bound}:\n    gte: {at_least}\n{most}\
         emit: |\n  .class_uid = 3002\n  .activity_id = 1\n  .user.name = .record.key.user\n  \
         .unmapped.bytes = .record.measures.bytes\n  .src_endpoint.ip = .record.last.address\n"
    );
    let dataset = Dataset {
        name: "fuzz".to_string(),
        logsources: vec![Logsource {
            category: None,
            product: Some("helios".to_string()),
            service: Some("fuzz".to_string()),
        }],
        fields: BTreeMap::new(),
        columns: schema().fields().clone(),
        raw_column: "raw_data".to_string(),
        json: true,
    };
    let sources = [Source {
        name: "fuzz/failures".to_string(),
        text,
        ocsf: helios_ocsf::CURRENT.to_string(),
        definition: None,
    }];
    let (compiled, refused) =
        helios_derive::compile(&sources, &BTreeMap::from([("fuzz".to_string(), dataset)]));
    assert!(refused.is_empty(), "{refused:?}");
    Engine::new(compiled)
}

/// The events made, each as JSON.
fn events(made: &[Made]) -> Vec<Value> {
    made.iter()
        .flat_map(|made| helios_derive::pack::as_json(&made.batch).expect("events are JSON"))
        .collect()
}

fn is_open(event: &Value) -> bool {
    event["helios"]["is_open"] == Value::Bool(true)
}

/// The closed events by their ids, and how many were told of while open.
fn told(all: &[Value]) -> (BTreeMap<String, Value>, usize) {
    let mut closed = BTreeMap::new();
    let mut open = 0;
    for event in all {
        if is_open(event) {
            open += 1;
            continue;
        }
        let id = event["metadata"]["uid"]
            .as_str()
            .expect("an id")
            .to_string();
        assert!(closed.insert(id, event.clone()).is_none(), "closed twice");
    }
    (closed, open)
}

fuzz_target!(|input: Input| {
    let bounds = TimeBounds::default();
    let all = &input.events[..input.events.len().min(48)];
    let within = (1 + input.within as i64 % 120) * SECOND;

    if input.clocked {
        // As a server feeds it: a batch at a time, the clock at the newest
        // record received, and never back.
        let mut engine = engine(&input);
        let mut made = Vec::new();
        let mut clock = i64::MIN;
        for events in all.chunks(1 + input.cut as usize % 8) {
            made.extend(engine.take("fuzz", &batch(events, true), bounds));
            let newest = events
                .iter()
                .map(|e| START + (e.at as i64 + e.lag as i64) * SECOND)
                .max()
                .expect("a chunk is not empty");
            clock = clock.max(newest);
            made.extend(engine.close(clock, bounds));
        }
        made.extend(engine.close(i64::MAX, bounds));
        let all_made = events(&made);
        let (closed, _) = told(&all_made);
        // A window open is one that closes, with at least what it had.
        let mut open: HashMap<&str, i64> = HashMap::new();
        for event in all_made.iter().filter(|event| is_open(event)) {
            let id = event["metadata"]["uid"].as_str().expect("an id");
            assert_eq!(event["helios"]["revision"], 1);
            assert!(open.insert(id, event["count"].as_i64().unwrap()).is_none());
        }
        for (id, event) in &closed {
            let before = open.remove(id.as_str());
            assert_eq!(event["helios"]["revision"], 1 + before.is_some() as i64);
            assert!(event["count"].as_i64().unwrap() >= before.unwrap_or(1));
            // A group is within one window, which is as long as it says.
            let start = event["start_time"].as_str().unwrap();
            let end = event["end_time"].as_str().unwrap();
            assert!(start <= end);
            assert!(event["duration"].as_i64().unwrap() < within / 1000);
        }
        assert!(open.is_empty(), "told of while open and never closed");
        // Every event read is in a group told of, or is counted as left out.
        let counts = engine.running()[0].counts().clone();
        let failed = all.iter().filter(|e| e.failed).count() as u64;
        assert_eq!(counts.read, all.len() as u64);
        assert_eq!(counts.picked, failed);
        assert_eq!(counts.failed, 0);
        assert_eq!(counts.made, all_made.len() as u64);
        let in_groups: u64 = closed.values().map(|e| e["count"].as_u64().unwrap()).sum();
        let left_out = counts.without_key + counts.late + counts.missed + counts.over;
        if input.at_least % 4 == 0 && !input.on_addresses {
            assert_eq!(in_groups + left_out, counts.picked);
        } else {
            assert!(in_groups + left_out <= counts.picked);
        }
        assert_eq!(engine.running()[0].held(), 0);
        return;
    }

    // All at once.
    let mut whole = engine(&input);
    let mut made = whole.take("fuzz", &batch(all, false), bounds);
    made.extend(whole.close(i64::MAX, bounds));
    let (wanted, wanted_open) = told(&events(&made));

    // In another order, a few at a time, with a stop and a start between
    // two batches: what is held is written out and read back.
    let mut shuffled = all.to_vec();
    if !shuffled.is_empty() {
        for (a, b) in input.swaps.iter().take(64) {
            let (a, b) = (*a as usize % shuffled.len(), *b as usize % shuffled.len());
            shuffled.swap(a, b);
        }
    }
    let mut again = engine(&input);
    let mut made = Vec::new();
    for (at, events) in shuffled.chunks(1 + input.cut as usize % 8).enumerate() {
        made.extend(again.take("fuzz", &batch(events, false), bounds));
        if at == input.stop_after as usize % 8 {
            let kept = serde_json::to_vec(&again.keep()).expect("what is held is JSON");
            again = engine(&input);
            again.restore(serde_json::from_slice(&kept).expect("and reads back"));
        }
    }
    made.extend(again.close(i64::MAX, bounds));
    let (found, found_open) = told(&events(&made));
    assert_eq!(found_open, wanted_open);
    assert_eq!(found, wanted);
    // Nothing is held once everything has closed. (What became of the
    // events read is counted since the start, and so not compared.)
    assert_eq!(again.running()[0].held(), 0);
    assert_eq!(whole.running()[0].held(), 0);
});
