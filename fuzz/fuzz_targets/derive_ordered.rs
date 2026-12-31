//! Spans, state changes, sequences and fusions take their events in the
//! order they happened, whatever order they arrive in. So the same events
//! give the same spans however they are shuffled and cut into batches, and
//! with a stop and a start between two of them; a span told of as open is
//! closed once; and every event read is in a span or counted as left out.
//!
//! A sequence is found exactly where trying every way finds one. Every
//! account a fusion takes is in one event, and none of them runs longer
//! than it may.
//!
//! The derivation's own text is not fuzzed: its `emit` is a VRL program,
//! and the README says why those are not.
#![no_main]

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use arbitrary::Arbitrary;
use arrow::array::{
    ArrayRef, Int32Array, RecordBatch, StringArray, StructArray, TimestampMicrosecondArray,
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
    /// Seconds after the start it happened.
    at: u16,
    user: Option<u8>,
    /// What it does: 1 begins, 2 ends, anything else is neither.
    does: u8,
    /// Whether `where` takes it.
    taken: bool,
}

#[derive(Arbitrary, Debug)]
enum Kind {
    /// From what begins one to what ends one.
    Bounded {
        gap: Option<u8>,
    },
    /// A run of events, ended by nothing coming.
    Run {
        gap: u8,
    },
    Appeared {
        learn: u8,
    },
    Silent {
        after: u8,
    },
    /// Two steps or three, each the events that do one thing.
    Sequence {
        three: bool,
    },
    /// Two datasets' accounts: what does an even thing is the one's.
    Fusion {
        both: bool,
    },
}

impl Kind {
    /// How many steps, of a sequence.
    fn steps(&self) -> Option<usize> {
        match self {
            Kind::Sequence { three } => Some(2 + *three as usize),
            _ => None,
        }
    }
}

/// The other dataset a fusion reads.
const OTHER: &str = "fuzz.other";

#[derive(Arbitrary, Debug)]
struct Input {
    kind: Kind,
    within: u16,
    wait: u8,
    events: Vec<Event>,
    swaps: Vec<(u8, u8)>,
    cut: u8,
    stop_after: u8,
}

fn timestamp() -> DataType {
    DataType::Timestamp(TimeUnit::Microsecond, Some("UTC".into()))
}

fn schema() -> Arc<Schema> {
    let within = |name: &str, inner: &str, kind: DataType| {
        Field::new(
            name,
            DataType::Struct(Fields::from(vec![Field::new(inner, kind, true)])),
            true,
        )
    };
    Arc::new(Schema::new(vec![
        Field::new("time", timestamp(), true),
        within("metadata", "logged_time", timestamp()),
        Field::new("activity_id", DataType::Int32, true),
        Field::new("status_id", DataType::Int32, true),
        within("user", "name", DataType::Utf8),
        Field::new("raw_data", DataType::Utf8, true),
    ]))
}

fn batch(events: &[Event]) -> RecordBatch {
    let schema = schema();
    let one = |at: usize, column: ArrayRef| -> ArrayRef {
        let DataType::Struct(fields) = schema.field(at).data_type() else {
            unreachable!("it is declared a struct above")
        };
        Arc::new(StructArray::new(fields.clone(), vec![column], None))
    };
    let time = |event: &Event| Some(START + event.at as i64 * SECOND);
    let times: TimestampMicrosecondArray = events.iter().map(time).collect();
    let received: TimestampMicrosecondArray = events.iter().map(time).collect();
    let does: Int32Array = events.iter().map(|e| Some(e.does as i32 % 4)).collect();
    let taken: Int32Array = events.iter().map(|e| Some(1 + e.taken as i32)).collect();
    let users: StringArray = events
        .iter()
        .map(|e| e.user.map(|user| format!("user-{}", user % 3)))
        .collect();
    let raw: StringArray = events.iter().map(|_| Some("{}")).collect();
    RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(times.with_timezone("UTC")),
            one(1, Arc::new(received.with_timezone("UTC"))),
            Arc::new(does),
            Arc::new(taken),
            one(4, Arc::new(users)),
            Arc::new(raw),
        ],
    )
    .expect("the columns are the schema's")
}

fn engine(input: &Input) -> Engine {
    let within = 1 + input.within as u32 % 3_600;
    let wait = input.wait as u32 % 60;
    const STARTS: &str = "starts:\n  s:\n    activity_id: 1\n  condition: s\n";
    const ENDS: &str = "ends:\n  e:\n    activity_id: 2\n  condition: e\n";
    let gap = |gap: u8| format!("gap: {}s\n", 1 + gap as u32 % within.min(120));
    let (kind, more) = match &input.kind {
        Kind::Bounded { gap: None } => ("span", format!("{STARTS}{ENDS}")),
        Kind::Bounded { gap: Some(quiet) } => ("span", format!("{STARTS}{ENDS}{}", gap(*quiet))),
        Kind::Run { gap: quiet } => ("span", gap(*quiet)),
        Kind::Appeared { learn } => (
            "state_change",
            format!("change: appeared\nlearn: {}s\n", *learn as u32 % 120),
        ),
        Kind::Silent { after } => (
            "state_change",
            format!("change: silent\nafter: {}\n", 1 + after % 3),
        ),
        Kind::Sequence { .. } => {
            let steps: String = (0..input.kind.steps().unwrap_or(0))
                .map(|at| {
                    format!(
                        "  - name: s{at}\n    where:\n      is:\n        activity_id: {at}\n      \
                         condition: is\n"
                    )
                })
                .collect();
            ("sequence", format!("steps:\n{steps}"))
        }
        Kind::Fusion { both: true } => ("fusion", "when:\n  sources:\n    gte: 2\n".to_string()),
        Kind::Fusion { both: false } => ("fusion", String::new()),
    };
    let reads = match input.kind {
        Kind::Fusion { .. } => format!("[fuzz, {OTHER}]"),
        _ => "fuzz".to_string(),
    };
    let text = format!(
        "title: Fuzzed\nkind: {kind}\ndataset: fuzz.made\nreads: {reads}\n\
         where:\n  taken:\n    status_id: 2\n  condition: taken\n\
         key:\n  user: user.name\nwithin: {within}s\nwait: {wait}s\n{more}\
         emit: |\n  .class_uid = 3002\n  .activity_id = 1\n  .user.name = .record.key.user\n  \
         .status_detail = .record.outcome\n"
    );
    let dataset = |name: &str| Dataset {
        name: name.to_string(),
        logsources: vec![Logsource {
            category: None,
            product: Some("helios".to_string()),
            service: Some(name.to_string()),
        }],
        fields: BTreeMap::new(),
        columns: schema().fields().clone(),
        raw_column: "raw_data".to_string(),
        json: true,
    };
    let readable = BTreeMap::from([
        ("fuzz".to_string(), dataset("fuzz")),
        (OTHER.to_string(), dataset(OTHER)),
    ]);
    let sources = [Source {
        name: "fuzz/made".to_string(),
        text,
        ocsf: helios_ocsf::CURRENT.to_string(),
        definition: None,
    }];
    let (compiled, refused) = helios_derive::compile(&sources, &readable);
    assert!(refused.is_empty(), "{refused:?}");
    Engine::new(compiled)
}

/// Gives the engine some events: all one dataset's, but for a fusion,
/// where what does an odd thing is the other's account.
fn take(engine: &mut Engine, kind: &Kind, events: &[Event]) -> Vec<Made> {
    let bounds = TimeBounds::default();
    if !matches!(kind, Kind::Fusion { .. }) {
        return engine.take("fuzz", &batch(events), bounds);
    }
    let (one, other): (Vec<Event>, Vec<Event>) = events
        .iter()
        .cloned()
        .partition(|event| event.does % 2 == 0);
    let mut made = engine.take("fuzz", &batch(&one), bounds);
    made.extend(engine.take(OTHER, &batch(&other), bounds));
    made
}

/// Where the sequences of one user's events end and how long each took,
/// in seconds, by trying every way: the events in the order they are
/// taken, each sequence the first that can be finished and begun as late
/// as it can be, and nothing used twice.
fn sequences(events: &[&Event], steps: usize, within: i64) -> Vec<(i64, i64)> {
    fn began(events: &[&Event], before: usize, step: usize, end: i64, within: i64) -> Option<i64> {
        (0..before)
            .filter(|at| events[*at].does as usize % 4 == step)
            .filter_map(|at| match step {
                0 => Some(events[at].at as i64),
                _ => began(&events[..at], at, step - 1, end, within),
            })
            .filter(|began| end - began <= within)
            .max()
    }
    let mut found = Vec::new();
    let mut from = 0;
    for last in 0..events.len() {
        if events[last].does as usize % 4 != steps - 1 {
            continue;
        }
        let end = events[last].at as i64;
        let since = &events[from..last];
        if let Some(began) = began(since, since.len(), steps - 2, end, within) {
            found.push((end, end - began));
            from = last + 1;
        }
    }
    found
}

fn events(made: &[Made]) -> Vec<Value> {
    made.iter()
        .flat_map(|made| helios_derive::pack::as_json(&made.batch).expect("events are JSON"))
        .collect()
}

fn is_open(event: &Value) -> bool {
    event["helios"]["is_open"] == Value::Bool(true)
}

fn id(event: &Value) -> &str {
    event["metadata"]["uid"].as_str().expect("an id")
}

/// Everything told of, in an order that does not depend on when: by id,
/// and the open telling before the closed.
fn told(made: &[Made]) -> Vec<Value> {
    let mut all = events(made);
    all.sort_by_key(|event| (id(event).to_string(), !is_open(event)));
    all
}

fuzz_target!(|input: Input| {
    let bounds = TimeBounds::default();
    let all = &input.events[..input.events.len().min(48)];
    let within = (1 + input.within as i64 % 3_600) * SECOND;

    // In the order they happened, all at once.
    let mut sorted = all.to_vec();
    sorted.sort_by_key(|event| event.at);
    let mut whole = engine(&input);
    let mut made = take(&mut whole, &input.kind, &sorted);
    made.extend(whole.close(i64::MAX, bounds));
    let wanted = told(&made);

    // What holds of it by itself.
    let mut open: HashMap<&str, &Value> = HashMap::new();
    let mut closed: HashMap<&str, &Value> = HashMap::new();
    for event in &wanted {
        let before = match is_open(event) {
            true => open.insert(id(event), event),
            false => closed.insert(id(event), event),
        };
        assert!(before.is_none(), "one id told of twice the same way");
    }
    let span = matches!(input.kind, Kind::Bounded { .. } | Kind::Run { .. });
    for (id, event) in &closed {
        let revision = event["helios"]["revision"].as_i64().unwrap();
        match &input.kind {
            // Told of once, when it is all there.
            Kind::Appeared { .. } | Kind::Sequence { .. } | Kind::Fusion { .. } => {
                assert_eq!((revision, open.get(id)), (1, None));
                if !matches!(input.kind, Kind::Appeared { .. }) {
                    assert!(event["duration"].as_i64().unwrap() <= within / 1000);
                }
            }
            // A silence is told of when it begins, and a span when it does.
            _ => assert_eq!(revision, 1 + open.contains_key(id) as i64),
        }
        if span {
            assert!(open.contains_key(id), "a span closed that never opened");
            assert!(event["duration"].as_i64().unwrap() <= within / 1000);
            assert!(event["count"].as_i64().unwrap() >= open[id]["count"].as_i64().unwrap());
        }
    }
    let counts = whole.running()[0].counts().clone();
    // To a sequence, only what is one of its steps is anything.
    let is_step = |event: &Event| {
        input
            .kind
            .steps()
            .is_none_or(|steps| (event.does as usize % 4) < steps)
    };
    let taken = all
        .iter()
        .filter(|event| event.taken && is_step(event))
        .count() as u64;
    assert_eq!(counts.read, all.len() as u64);
    assert_eq!(counts.picked, taken);
    assert_eq!((counts.failed, counts.late, counts.missed), (0, 0, 0));
    assert_eq!(counts.made, wanted.len() as u64);
    if span {
        // At the end of time every span has ended, and every event taken is
        // in one or is counted as fitting none.
        assert_eq!(open.len(), closed.len());
        assert_eq!(whole.running()[0].held(), 0);
        let in_spans: u64 = closed.values().map(|e| e["count"].as_u64().unwrap()).sum();
        let left_out = counts.without_key + counts.unmatched + counts.outside + counts.over;
        assert_eq!(in_spans + left_out, counts.picked);
    }

    if let Kind::Fusion { both } = input.kind {
        assert!(open.is_empty());
        assert_eq!(whole.running()[0].held(), 0);
        if !both {
            // Every account taken is in one event.
            let fused: u64 = closed.values().map(|e| e["count"].as_u64().unwrap()).sum();
            assert_eq!(fused + counts.without_key + counts.over, counts.picked);
        }
    }
    if let Some(steps) = input.kind.steps() {
        assert!(open.is_empty());
        assert_eq!(whole.running()[0].held(), 0);
        // Found exactly where trying every way finds them, for each user.
        let mut found: Vec<(String, i64, i64)> = closed
            .values()
            .map(|event| {
                assert_eq!(event["count"].as_u64(), Some(steps as u64));
                let end = chrono::DateTime::parse_from_rfc3339(
                    event["end_time"].as_str().expect("an end"),
                )
                .expect("a time")
                .timestamp_micros();
                (
                    event["user"]["name"].as_str().expect("a user").to_string(),
                    (end - START) / SECOND,
                    event["duration"].as_i64().unwrap() / 1000,
                )
            })
            .collect();
        found.sort();
        let mut wanted = Vec::new();
        for user in 0..3 {
            // In the order they are taken: by when, and of one instant the
            // earlier step first.
            let mut theirs: Vec<&Event> = sorted
                .iter()
                .filter(|e| e.taken && is_step(e) && e.user.map(|u| u % 3) == Some(user))
                .collect();
            theirs.sort_by_key(|event| (event.at, event.does % 4));
            for (end, took) in sequences(&theirs, steps, within / SECOND) {
                wanted.push((format!("user-{user}"), end, took));
            }
        }
        wanted.sort();
        if counts.over == 0 {
            assert_eq!(found, wanted);
        }
    }

    // In another order, a few at a time, with a stop and a start between
    // two batches. Events of one instant keep the order they had: which of
    // two that begin a span at once is the first is the order they came in.
    let mut shuffled: Vec<(usize, Event)> = sorted.iter().cloned().enumerate().collect();
    if !shuffled.is_empty() {
        for (a, b) in input.swaps.iter().take(64) {
            let (a, b) = (*a as usize % shuffled.len(), *b as usize % shuffled.len());
            shuffled.swap(a, b);
        }
    }
    let mut by_instant: HashMap<u16, Vec<(usize, Event)>> = HashMap::new();
    for (was, event) in &shuffled {
        by_instant
            .entry(event.at)
            .or_default()
            .push((*was, event.clone()));
    }
    let mut next: HashMap<u16, usize> = HashMap::new();
    let shuffled: Vec<Event> = shuffled
        .iter()
        .map(|(_, event)| {
            let among = by_instant.get_mut(&event.at).expect("it was put there");
            if next.get(&event.at).is_none() {
                among.sort_by_key(|(was, _)| *was);
            }
            let at = next.entry(event.at).or_default();
            *at += 1;
            among[*at - 1].1.clone()
        })
        .collect();
    let mut again = engine(&input);
    let mut made = Vec::new();
    for (at, events) in shuffled.chunks(1 + input.cut as usize % 8).enumerate() {
        made.extend(take(&mut again, &input.kind, events));
        if at == input.stop_after as usize % 8 {
            let kept = serde_json::to_vec(&again.keep()).expect("what is held is JSON");
            again = engine(&input);
            again.restore(serde_json::from_slice(&kept).expect("and reads back"));
        }
    }
    made.extend(again.close(i64::MAX, bounds));
    assert_eq!(told(&made), wanted);
});
