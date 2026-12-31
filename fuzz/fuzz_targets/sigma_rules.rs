//! A Sigma rule is text someone else wrote, and it is run on records anyone
//! can send. Neither can make reading, compiling or running a rule panic. A
//! rule that is refused leaves nothing behind, the same rule twice asks its
//! questions once, what a rule says of an event does not depend on the
//! events beside it, and the tests of all the rules made together say what
//! each says made alone.
//!
//! The input is the rule's text, a zero byte, and what the events are made
//! from, so that a rule file is a seed as it stands.
#![no_main]

use std::collections::BTreeMap;
use std::sync::Arc;

use arbitrary::{Arbitrary, Unstructured};
use arrow::array::{
    ArrayRef, Int64Array, ListBuilder, RecordBatch, StringArray, StringBuilder, StructArray,
};
use arrow::datatypes::{DataType, Field, Fields, Schema};
use helios_detect::{Dataset, Logsource, Matcher};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Event {
    raw: Option<String>,
    status: Option<String>,
    count: Option<i64>,
    user: Option<Option<String>>,
    labels: Option<Vec<Option<String>>>,
}

#[derive(Arbitrary, Debug)]
struct Events {
    json: bool,
    events: Vec<Event>,
}

fn user_fields() -> Fields {
    Fields::from(vec![Field::new("name", DataType::Utf8, true)])
}

fn schema() -> Arc<Schema> {
    Arc::new(Schema::new(vec![
        Field::new("raw_data", DataType::Utf8, true),
        Field::new("status", DataType::Utf8, true),
        Field::new("count", DataType::Int64, true),
        Field::new("user", DataType::Struct(user_fields()), true),
        Field::new(
            "labels",
            DataType::List(Arc::new(Field::new("element", DataType::Utf8, true))),
            true,
        ),
    ]))
}

fn batch(events: &[Event]) -> RecordBatch {
    let raw: StringArray = events.iter().map(|e| e.raw.as_deref()).collect();
    let status: StringArray = events.iter().map(|e| e.status.as_deref()).collect();
    let count: Int64Array = events.iter().map(|e| e.count).collect();
    let names: StringArray = events
        .iter()
        .map(|e| e.user.as_ref().and_then(|name| name.as_deref()))
        .collect();
    let there: Vec<bool> = events.iter().map(|e| e.user.is_some()).collect();
    let user = StructArray::new(
        user_fields(),
        vec![Arc::new(names) as ArrayRef],
        Some(there.into()),
    );
    let mut labels = ListBuilder::new(StringBuilder::new()).with_field(Field::new(
        "element",
        DataType::Utf8,
        true,
    ));
    for event in events {
        match &event.labels {
            Some(all) => {
                all.iter()
                    .for_each(|label| labels.values().append_option(label.as_deref()));
                labels.append(true);
            }
            None => labels.append(false),
        }
    }
    RecordBatch::try_new(
        schema(),
        vec![
            Arc::new(raw),
            Arc::new(status),
            Arc::new(count),
            Arc::new(user),
            Arc::new(labels.finish()),
        ],
    )
    .expect("the columns are the schema's")
}

fuzz_target!(|data: &[u8]| {
    let (rule, rest) = match data.iter().position(|byte| *byte == 0) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, &[][..]),
    };
    let Ok(rule) = std::str::from_utf8(rule) else {
        return;
    };
    // As a pack reads a file: a rule, or a correlation of rules.
    let _ = helios_detect::sigma::read(rule, "fuzz.counted");
    let Ok(rules) = helios_detect::parse(rule) else {
        return;
    };
    let Ok(input) = Events::arbitrary(&mut Unstructured::new(rest)) else {
        return;
    };
    let dataset = Dataset {
        name: "fuzz".to_string(),
        logsources: vec![Logsource {
            category: None,
            product: Some("fuzz".to_string()),
            service: None,
        }],
        fields: BTreeMap::from([
            ("Status".to_string(), "status".to_string()),
            ("User".to_string(), "user.name".to_string()),
        ]),
        columns: schema().fields().clone(),
        raw_column: "raw_data".to_string(),
        json: input.json,
    };
    let mut matcher = Matcher::new(dataset);
    let mut kept = Vec::new();
    for rule in &rules {
        let before = (matcher.len(), matcher.tests());
        match matcher.add(rule) {
            Ok(at) => {
                // The same rule again asks nothing new.
                let tests = matcher.tests();
                let again = matcher.add(rule).expect("it was taken once");
                assert_eq!(matcher.tests(), tests);
                kept.push((at, again));
            }
            Err(_) => assert_eq!((matcher.len(), matcher.tests()), before),
        }
    }

    // A handful of events is enough to find what there is to find, and keeps
    // a rule with many tests from being slow for no reason.
    let events = &input.events[..input.events.len().min(8)];
    let whole = batch(events);
    let hits = matcher.matches(&whole);
    assert_eq!(hits.len(), matcher.len());
    // The tests made together say what they say made one at a time. The
    // slow way builds each record whole and cannot build one nested very
    // deeply, where the fast way passes over the parts no rule reads.
    let deep = events.iter().any(|event| {
        let raw = event.raw.as_deref().unwrap_or_default();
        raw.bytes()
            .filter(|byte| matches!(byte, b'[' | b'{'))
            .count()
            > 100
    });
    if !deep {
        assert_eq!(hits, matcher.matches_one_by_one(&whole));
    }
    for rows in &hits {
        assert!(rows.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(rows.iter().all(|row| (*row as usize) < events.len()));
    }
    for (at, again) in &kept {
        assert_eq!(hits[*at], hits[*again]);
    }
    // Each event alone gets the answer it got among the others.
    for row in 0..events.len() {
        let alone = matcher.matches(&whole.slice(row, 1));
        for (rule, rows) in hits.iter().enumerate() {
            assert_eq!(
                !alone[rule].is_empty(),
                rows.contains(&(row as u32)),
                "rule {rule}, event {row}"
            );
        }
    }
});
