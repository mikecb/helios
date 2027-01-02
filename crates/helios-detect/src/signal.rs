//! Signals: what a detection found (DESIGN 9).
//!
//! Every detection emits signals in one shape, whatever kind it is: which
//! detection, at which version, how severe it says it is, and the event it
//! found, whole. The event is carried in the signal and not pointed at,
//! because a signal outlives the events it rests on (DESIGN 8.3): retention
//! removes an hour of logs long before anyone is done with what was found
//! in it.
//!
//! A signal says which entities it concerns where its detection knows: a
//! baseline's are the ends of the edge it judged. A rule's signal does not
//! say yet, and its column is empty.

use std::sync::Arc;

use arrow::array::{
    Array, ArrayRef, Int32Array, ListBuilder, RecordBatch, StringArray, StringBuilder,
    TimestampMicrosecondArray, UInt32Array,
};
use arrow::compute::{cast, take, take_record_batch};
use arrow::datatypes::{DataType, Field, Fields, TimeUnit};
use sha2::{Digest, Sha256};

use crate::sigma::{Level, Rule};

/// The kind of detection a rule is. Graph patterns and models come later
/// (DESIGN 9.2, 9.3) and say their own.
pub const KIND_RULE: &str = "rule";
/// A counting baseline: what is new or rare by what the graph has seen
/// (DESIGN 9.3).
pub const KIND_BASELINE: &str = "baseline";
/// A graph pattern: a condition on the behaviour graph (DESIGN 9.2).
pub const KIND_PATTERN: &str = "pattern";
/// An indicator: something seen that is known to mark what is looked for
/// (DESIGN 9.4).
pub const KIND_INDICATOR: &str = "indicator";
/// A model: something that scores what was done against what is usual,
/// and says so where the score is beyond nearly all of that (DESIGN 9.3).
pub const KIND_MODEL: &str = "model";

/// How a table of Helios's writes the zone of its times, which are all UTC.
pub(crate) const UTC: &str = "+00:00";

/// A detection as its signals name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    /// Its name: the pack it is in and its file there, `sshd/root_login`.
    pub id: String,
    pub title: String,
    /// Which text of it this is: see [`version`].
    pub version: String,
    pub level: Level,
    /// The ATT&CK techniques it says it finds, `T1110.001`.
    pub techniques: Vec<String>,
}

impl Detection {
    pub fn of(id: String, source: &str, rule: &Rule) -> Self {
        Detection {
            id,
            title: rule.title.clone(),
            version: version(source),
            level: rule.level,
            techniques: rule.techniques(),
        }
    }
}

/// The version of a detection: a hash of its text, so that any change to
/// it at all is another version. Sixteen hexadecimal digits of SHA-256.
pub fn version(source: &str) -> String {
    let hash = Sha256::digest(source.as_bytes());
    hash[..8].iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A level as OCSF numbers and names severity, which is how events say it.
pub fn severity(level: Level) -> (i32, &'static str) {
    match level {
        Level::Informational => (1, "Informational"),
        Level::Low => (2, "Low"),
        Level::Medium => (3, "Medium"),
        Level::High => (4, "High"),
        Level::Critical => (5, "Critical"),
    }
}

/// What OCSF calls a severity it numbers.
pub fn severity_name(severity_id: i32) -> &'static str {
    match severity_id {
        1 => "Informational",
        2 => "Low",
        3 => "Medium",
        4 => "High",
        5 => "Critical",
        6 => "Fatal",
        _ => "Unknown",
    }
}

/// The columns of the table of signals.
pub fn fields() -> Fields {
    let text = |name: &str, nullable: bool| Field::new(name, DataType::Utf8, nullable);
    let time = |name: &str| {
        Field::new(
            name,
            DataType::Timestamp(TimeUnit::Microsecond, Some(UTC.into())),
            false,
        )
    };
    Fields::from(vec![
        // When what was found happened: the event's own time.
        time("time"),
        // When it was found, which for a replay is long after.
        time("detected_at"),
        text("detection", false),
        text("title", false),
        text("version", false),
        text("kind", false),
        Field::new("severity_id", DataType::Int32, false),
        text("severity", false),
        Field::new(
            "techniques",
            DataType::List(Arc::new(Field::new("element", DataType::Utf8, true))),
            true,
        ),
        text("dataset", false),
        // Who sent the event, as coverage names them.
        text("source", true),
        // The event, as JSON: every column of it that holds something.
        text("event", false),
        // The entities it concerns, each as kind:name, where the detection
        // says. Signals land on these (DESIGN 9.5).
        Field::new(
            "entities",
            DataType::List(Arc::new(Field::new("element", DataType::Utf8, true))),
            true,
        ),
    ])
}

pub(crate) fn list() -> ListBuilder<StringBuilder> {
    ListBuilder::new(StringBuilder::new()).with_field(Field::new("element", DataType::Utf8, true))
}

/// What a detection that is not a rule on an event found: a model's
/// finding, to be a row of the table of signals.
#[derive(Debug, Clone)]
pub struct Made<'a> {
    /// When what was found happened.
    pub time: i64,
    pub detection: &'a Detection,
    pub kind: &'a str,
    /// Where what it judged is kept.
    pub dataset: &'a str,
    /// What it judged and what it found of it, as JSON.
    pub event: String,
    /// The entities it concerns, each as kind:name.
    pub entities: Vec<String>,
}

/// Findings as rows of the table of signals, in the columns of [`fields`].
pub fn made(found: &[Made<'_>], detected_at: i64) -> Vec<ArrayRef> {
    let count = found.len();
    fn text<'a>(found: &'a [Made<'a>], of: impl Fn(&'a Made<'a>) -> &'a str) -> ArrayRef {
        Arc::new(StringArray::from_iter_values(found.iter().map(of)))
    }
    let utc = |values: Vec<i64>| -> ArrayRef {
        Arc::new(TimestampMicrosecondArray::from(values).with_timezone(UTC))
    };
    let (mut techniques, mut entities) = (list(), list());
    for one in found {
        for technique in &one.detection.techniques {
            techniques.values().append_value(technique);
        }
        techniques.append(true);
        for entity in &one.entities {
            entities.values().append_value(entity);
        }
        entities.append(true);
    }
    vec![
        utc(found.iter().map(|one| one.time).collect()),
        utc(vec![detected_at; count]),
        text(found, |one| &one.detection.id),
        text(found, |one| &one.detection.title),
        text(found, |one| &one.detection.version),
        text(found, |one| one.kind),
        Arc::new(Int32Array::from_iter_values(
            found.iter().map(|one| severity(one.detection.level).0),
        )),
        text(found, |one| severity(one.detection.level).1),
        Arc::new(techniques.finish()),
        text(found, |one| one.dataset),
        Arc::new(StringArray::new_null(count)),
        text(found, |one| &one.event),
        Arc::new(entities.finish()),
    ]
}

/// The signals of one batch of events: a row for each event each detection
/// fired on, in the columns of [`fields`], in that order. `None` if nothing
/// fired.
pub fn signals(
    events: &RecordBatch,
    dataset: &str,
    fired: &[(&Detection, &[u32])],
    detected_at: i64,
) -> Result<Option<Vec<ArrayRef>>, String> {
    let count: usize = fired.iter().map(|(_, rows)| rows.len()).sum();
    if count == 0 {
        return Ok(None);
    }
    let said = |e: arrow::error::ArrowError| e.to_string();

    // Each event that anything fired on, written out once.
    let mut rows: Vec<u32> = fired
        .iter()
        .flat_map(|(_, rows)| rows.iter().copied())
        .collect();
    rows.sort_unstable();
    rows.dedup();
    let picked = UInt32Array::from(rows.clone());
    let found = take_record_batch(events, &picked).map_err(said)?;
    let written = as_json(&found)?;
    let at = |row: u32| {
        rows.binary_search(&row)
            .expect("a row that fired was taken")
    };

    let times = events
        .column_by_name("time")
        .ok_or("events have no time column")?;
    let times = take(times.as_ref(), &picked, None).map_err(said)?;
    let times = cast(
        &times,
        &DataType::Timestamp(TimeUnit::Microsecond, Some(UTC.into())),
    )
    .map_err(said)?;
    let times = times
        .as_any()
        .downcast_ref::<TimestampMicrosecondArray>()
        .ok_or("the time of an event is not a time")?;
    let sources = sources(&found)?;

    let mut time = Vec::with_capacity(count);
    let mut detection = StringBuilder::new();
    let mut title = StringBuilder::new();
    let mut version = StringBuilder::new();
    let mut severity_id = Vec::with_capacity(count);
    let mut severity_name = StringBuilder::new();
    let mut techniques = list();
    let mut entities = list();
    let mut from = StringBuilder::new();
    let mut event = StringBuilder::new();
    for (one, its) in fired {
        let (id, name) = severity(one.level);
        for row in its.iter() {
            let at = at(*row);
            if times.is_null(at) {
                return Err("an event has no time".to_string());
            }
            time.push(times.value(at));
            detection.append_value(&one.id);
            title.append_value(&one.title);
            version.append_value(&one.version);
            severity_id.push(id);
            severity_name.append_value(name);
            for technique in &one.techniques {
                techniques.values().append_value(technique);
            }
            techniques.append(true);
            match &sources {
                Some(sources) if sources.is_valid(at) => from.append_value(sources.value(at)),
                _ => from.append_null(),
            }
            event.append_value(&written[at]);
            entities.append_null();
        }
    }
    let utc = |values: Vec<i64>| -> ArrayRef {
        Arc::new(TimestampMicrosecondArray::from(values).with_timezone(UTC))
    };
    Ok(Some(vec![
        utc(time),
        utc(vec![detected_at; count]),
        Arc::new(detection.finish()),
        Arc::new(title.finish()),
        Arc::new(version.finish()),
        Arc::new(StringArray::from(vec![KIND_RULE; count])),
        Arc::new(Int32Array::from(severity_id)),
        Arc::new(severity_name.finish()),
        Arc::new(techniques.finish()),
        Arc::new(StringArray::from(vec![dataset; count])),
        Arc::new(from.finish()),
        Arc::new(event.finish()),
        Arc::new(entities.finish()),
    ]))
}

/// Who sent each event: `metadata.log_source`, where events have it.
pub fn sources(events: &RecordBatch) -> Result<Option<StringArray>, String> {
    let Some(metadata) = events.column_by_name("metadata") else {
        return Ok(None);
    };
    let Some(metadata) = metadata
        .as_any()
        .downcast_ref::<arrow::array::StructArray>()
    else {
        return Ok(None);
    };
    let Some(sources) = metadata.column_by_name("log_source") else {
        return Ok(None);
    };
    let sources = cast(sources, &DataType::Utf8).map_err(|e| e.to_string())?;
    Ok(sources.as_any().downcast_ref::<StringArray>().cloned())
}

/// Each row as a JSON object of the columns that hold something.
pub(crate) fn as_json(events: &RecordBatch) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    {
        let mut writer = arrow::json::LineDelimitedWriter::new(&mut out);
        writer.write(events).map_err(|e| e.to_string())?;
        writer.finish().map_err(|e| e.to_string())?;
    }
    let text = String::from_utf8(out).map_err(|e| e.to_string())?;
    let lines: Vec<String> = text.lines().map(str::to_string).collect();
    if lines.len() != events.num_rows() {
        return Err(format!(
            "{} events were written as {} lines",
            events.num_rows(),
            lines.len()
        ));
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use arrow::array::{Int64Array, ListArray, StructArray};
    use arrow::datatypes::Schema;

    use super::*;

    fn events() -> RecordBatch {
        let text = |name: &str| Field::new(name, DataType::Utf8, true);
        let metadata = Fields::from(vec![text("log_source"), text("version")]);
        let schema = Schema::new(vec![
            Field::new(
                "time",
                DataType::Timestamp(TimeUnit::Microsecond, Some(UTC.into())),
                true,
            ),
            text("raw_data"),
            Field::new("metadata", DataType::Struct(metadata.clone()), true),
            Field::new("count", DataType::Int64, true),
        ]);
        let sources: ArrayRef =
            Arc::new(StringArray::from(vec![Some("web-1"), None, Some("web-3")]));
        let versions: ArrayRef = Arc::new(StringArray::from(vec!["1.9.0"; 3]));
        RecordBatch::try_new(
            Arc::new(schema),
            vec![
                Arc::new(TimestampMicrosecondArray::from(vec![10, 20, 30]).with_timezone(UTC)),
                Arc::new(StringArray::from(vec![
                    Some("first \"line\""),
                    Some("second"),
                    None,
                ])),
                Arc::new(StructArray::new(metadata, vec![sources, versions], None)),
                Arc::new(Int64Array::from(vec![Some(1), None, Some(3)])),
            ],
        )
        .unwrap()
    }

    fn detection(id: &str, level: Level, techniques: &[&str]) -> Detection {
        Detection {
            id: id.to_string(),
            title: format!("The {id}"),
            version: version(id),
            level,
            techniques: techniques.iter().map(|t| t.to_string()).collect(),
        }
    }

    fn strings(column: &ArrayRef) -> Vec<Option<String>> {
        let column = column.as_any().downcast_ref::<StringArray>().unwrap();
        column.iter().map(|v| v.map(str::to_string)).collect()
    }

    #[test]
    fn each_firing_is_a_signal_that_carries_its_event() {
        let events = events();
        let one = detection("p/one", Level::High, &["T1078", "T1110.001"]);
        let two = detection("p/two", Level::Informational, &[]);
        let fired: Vec<(&Detection, &[u32])> = vec![(&one, &[0, 2]), (&two, &[2])];
        let columns = signals(&events, "door", &fired, 99).unwrap().unwrap();
        let names: Vec<String> = fields().iter().map(|f| f.name().clone()).collect();
        assert_eq!(columns.len(), names.len());
        let column = |name: &str| &columns[names.iter().position(|n| n == name).unwrap()];
        // The columns are the types the table is made with.
        for (column, field) in columns.iter().zip(fields().iter()) {
            assert_eq!(column.data_type(), field.data_type(), "{}", field.name());
            assert_eq!(column.len(), 3);
            assert!(
                field.is_nullable() || column.null_count() == 0,
                "{}",
                field.name()
            );
        }

        let times = column("time")
            .as_any()
            .downcast_ref::<TimestampMicrosecondArray>()
            .unwrap();
        assert_eq!(times.values(), &[10, 30, 30]);
        let detected = column("detected_at")
            .as_any()
            .downcast_ref::<TimestampMicrosecondArray>()
            .unwrap();
        assert_eq!(detected.values(), &[99, 99, 99]);
        let text = |name: &str| -> Vec<String> {
            strings(column(name))
                .into_iter()
                .map(Option::unwrap)
                .collect()
        };
        assert_eq!(text("detection"), ["p/one", "p/one", "p/two"]);
        assert_eq!(text("title"), ["The p/one", "The p/one", "The p/two"]);
        assert_eq!(text("kind"), ["rule"; 3]);
        assert_eq!(text("severity"), ["High", "High", "Informational"]);
        assert_eq!(text("dataset"), ["door"; 3]);
        assert_eq!(text("version")[0], version("p/one"));
        assert_eq!(
            strings(column("source")),
            [
                Some("web-1".to_string()),
                Some("web-3".to_string()),
                Some("web-3".to_string())
            ]
        );
        let severity = column("severity_id")
            .as_any()
            .downcast_ref::<Int32Array>()
            .unwrap();
        assert_eq!(severity.values(), &[4, 4, 1]);
        let techniques = column("techniques")
            .as_any()
            .downcast_ref::<ListArray>()
            .unwrap();
        assert_eq!(
            strings(&techniques.value(0)),
            [Some("T1078".to_string()), Some("T1110.001".to_string())]
        );
        assert_eq!(techniques.value(2).len(), 0);

        // The event whole, with what it does not have left out.
        let written: Vec<serde_json::Value> = text("event")
            .iter()
            .map(|event| serde_json::from_str(event).unwrap())
            .collect();
        assert_eq!(written[0]["raw_data"], "first \"line\"");
        assert_eq!(written[0]["count"], 1);
        assert_eq!(written[0]["metadata"]["log_source"], "web-1");
        assert_eq!(written[1], written[2]);
        assert!(written[1].get("raw_data").is_none());
        assert_eq!(written[1]["metadata"]["version"], "1.9.0");
    }

    #[test]
    fn nothing_fired_is_no_signals_and_an_event_with_no_time_is_refused() {
        let events = events();
        let one = detection("p/one", Level::Low, &[]);
        assert!(signals(&events, "door", &[], 1).unwrap().is_none());
        assert!(
            signals(&events, "door", &[(&one, &[])], 1)
                .unwrap()
                .is_none()
        );

        let mut columns = events.columns().to_vec();
        columns[0] = Arc::new(
            TimestampMicrosecondArray::from(vec![Some(10), None, Some(30)]).with_timezone(UTC),
        );
        let untimed = RecordBatch::try_new(events.schema(), columns).unwrap();
        assert!(
            signals(&untimed, "door", &[(&one, &[0])], 1)
                .unwrap()
                .is_some()
        );
        let why = signals(&untimed, "door", &[(&one, &[1])], 1).unwrap_err();
        assert!(why.contains("no time"), "{why}");
    }

    #[test]
    fn a_version_is_the_text_and_nothing_else() {
        let text = "title: t\nlevel: low\n";
        assert_eq!(version(text), version(text));
        assert_eq!(version(text).len(), 16);
        assert_ne!(version(text), version("title: t\nlevel: low \n"));
        assert_eq!(severity(Level::Critical), (5, "Critical"));
    }
}
