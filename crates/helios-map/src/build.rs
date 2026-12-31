//! From the events a mapping wrote to the columns that hold them.
//!
//! One pass over each event does three things, so that they cannot disagree:
//! it checks every value against the type of its column, appends what fits,
//! and hands back whatever did not fit or had no column. The caller keeps
//! what comes back in `unmapped`.

use std::sync::Arc;

use arrow::array::{
    ArrayRef, BooleanBuilder, Float64Builder, Int32Builder, Int64Builder, ListArray, StringBuilder,
    StructArray, TimestampMicrosecondBuilder,
};
use arrow::buffer::{NullBuffer, OffsetBuffer};
use arrow::datatypes::{DataType, Field, Fields};
use vrl::value::{ObjectMap, Value};

use crate::columns::{Column, Columns, Kind, data_type};

/// Builds the columns of a batch of events.
pub struct Builder {
    fields: Fields,
    top: Vec<(String, Node)>,
    /// Where `time`, `metadata` and `unmapped` are in `top`. `time` is the
    /// caller's to give; the other two are filled last, since they hold what
    /// is only known once the rest has been.
    time: usize,
    metadata: usize,
    unmapped: usize,
    rows: usize,
}

/// One event, as it is handed to the builder.
pub struct Row {
    /// What the mapping wrote: the OCSF event.
    pub event: ObjectMap,
    /// What the mapping left of the record it was given.
    pub rest: ObjectMap,
    /// When the event happened, in microseconds since the epoch. Given apart
    /// from the event because it is not always the event's own claim (see
    /// [`helios_types::TimeBounds`]), and because not every instant an
    /// integer can name is one a calendar can.
    pub time: i64,
    /// What went wrong before the event reached here, in the order it did.
    /// These go in the event's `metadata.debug`, followed by a note of any
    /// value that is the wrong type for its column.
    pub notes: Vec<String>,
}

/// What became of one event.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Placed {
    /// Whether the mapping wrote anything the columns did not take: an
    /// attribute the table has no column for, or a value of the wrong type.
    /// It is kept in `unmapped`, under `_unplaced`.
    pub unplaced: bool,
    /// The paths whose values were the wrong type for their column.
    pub wrong_type: Vec<String>,
}

/// Where in `unmapped` the builder keeps what the mapping wrote and no column
/// took. A field of the record with this name gives way to it.
pub const UNPLACED: &str = "_unplaced";

impl Builder {
    /// `columns` must hold the base columns ([`Columns::base`]), as the
    /// columns of every table do.
    pub fn new(columns: &Columns) -> Self {
        let index = |name: &str, kind: Kind| {
            let found = columns.top.iter().position(|(n, _)| n == name);
            let found = found.expect("a table's columns include the base columns");
            assert_eq!(
                columns.top[name],
                Column {
                    kind,
                    is_array: false
                }
            );
            found
        };
        Self {
            fields: columns.fields(),
            time: index("time", Kind::Timestamp),
            metadata: columns
                .top
                .iter()
                .position(|(n, c)| n == "metadata" && matches!(c.kind, Kind::Object(_)))
                .expect("a table's columns include the base columns"),
            unmapped: index("unmapped", Kind::Json),
            top: columns
                .top
                .iter()
                .map(|(name, column)| (name.clone(), Node::new(column)))
                .collect(),
            rows: 0,
        }
    }

    pub fn fields(&self) -> &Fields {
        &self.fields
    }

    pub fn len(&self) -> usize {
        self.rows
    }

    pub fn is_empty(&self) -> bool {
        self.rows == 0
    }

    /// Appends one event as one row.
    ///
    /// `unmapped` is made here, since only here is it known what was left. It
    /// holds what the mapping left of the record, then whatever the mapping
    /// itself wrote to `unmapped`, then under [`UNPLACED`] what the mapping
    /// wrote elsewhere that no column took.
    pub fn append(&mut self, row: Row) -> Placed {
        let Row {
            mut event,
            rest,
            time,
            mut notes,
        } = row;
        let mut wrong_type = Vec::new();
        let mut unmapped = rest;
        match event.remove("unmapped") {
            Some(Value::Object(written)) => unmapped.extend(written),
            // Not an object, so not something to merge: it is kept as any
            // other misplaced value is.
            Some(other) if other != Value::Null => {
                event.insert("unmapped".into(), other);
                wrong_type.push("unmapped".to_string());
            }
            _ => {}
        }
        // The time is the caller's to give. What the mapping wrote there has
        // been read already and is not left over.
        event.remove("time");

        for (at, (name, node)) in self.top.iter_mut().enumerate() {
            if at == self.time || at == self.unmapped || at == self.metadata {
                continue;
            }
            match event.remove(name.as_str()) {
                Some(value) => {
                    let here = Path { name, up: None };
                    if let Some(left) = node.append(value, &here, &mut wrong_type).left {
                        event.insert(name.as_str().into(), left);
                    }
                }
                None => node.append_null(),
            }
        }

        // `metadata` after the rest, because it says how the rest went. A
        // value of the wrong type inside `metadata` itself is kept as any
        // other is, but comes too late to be named here.
        if !wrong_type.is_empty() {
            notes.push(format!("wrong type for {}", wrong_type.join(", ")));
        }
        let mut metadata = match event.remove("metadata") {
            Some(Value::Object(metadata)) => metadata,
            _ => ObjectMap::new(),
        };
        if !notes.is_empty() {
            let mut debug = match metadata.remove("debug") {
                Some(Value::Array(said)) => said,
                _ => Vec::new(),
            };
            debug.extend(notes.into_iter().map(Value::from));
            metadata.insert("debug".into(), Value::Array(debug));
        }
        let (name, node) = &mut self.top[self.metadata];
        let here = Path { name, up: None };
        if let Some(left) = node
            .append(Value::Object(metadata), &here, &mut wrong_type)
            .left
        {
            event.insert(name.as_str().into(), left);
        }

        let unplaced = !event.is_empty();
        if unplaced {
            unmapped.insert(UNPLACED.into(), Value::Object(event));
        }
        match &mut self.top[self.time].1 {
            Node::Timestamp(b) => b.append_value(time),
            _ => unreachable!("checked when the builder was made"),
        }
        match &mut self.top[self.unmapped].1 {
            Node::Json(b) if unmapped.is_empty() => b.append_null(),
            Node::Json(b) => b.append_value(json(&Value::Object(unmapped))),
            _ => unreachable!("checked when the builder was made"),
        }
        self.rows += 1;
        Placed {
            unplaced,
            wrong_type,
        }
    }

    /// The columns built so far, in the order of [`Builder::fields`], leaving
    /// the builder empty.
    pub fn finish(&mut self) -> Vec<ArrayRef> {
        self.rows = 0;
        self.top.iter_mut().map(|(_, node)| node.finish()).collect()
    }
}

/// Where the walk is, as the names from the event down to here. Built on the
/// stack and written out only when a value is refused.
struct Path<'a> {
    name: &'a str,
    up: Option<&'a Path<'a>>,
}

impl std::fmt::Display for Path<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(up) = self.up {
            write!(f, "{up}.")?;
        }
        f.write_str(self.name)
    }
}

/// What one value did at one column.
struct Outcome {
    /// Whether anything went into the column. An object nothing was taken
    /// from is recorded as absent, not as an empty object.
    placed: bool,
    left: Option<Value>,
}

impl Outcome {
    fn placed() -> Self {
        Self {
            placed: true,
            left: None,
        }
    }

    fn refused(value: Value) -> Self {
        Self {
            placed: false,
            left: Some(value),
        }
    }
}

enum Node {
    String(StringBuilder),
    Integer(Int32Builder),
    Long(Int64Builder),
    Float(Float64Builder),
    Boolean(BooleanBuilder),
    Timestamp(TimestampMicrosecondBuilder),
    Json(StringBuilder),
    Object {
        fields: Fields,
        children: Vec<(String, Node)>,
        present: Vec<bool>,
    },
    List {
        field: Arc<Field>,
        item: Box<Node>,
        offsets: Vec<i32>,
        present: Vec<bool>,
    },
}

impl Node {
    fn new(column: &Column) -> Node {
        if column.is_array {
            let one = Column {
                kind: column.kind.clone(),
                is_array: false,
            };
            return Node::List {
                field: Arc::new(Field::new("element", data_type(&one), true)),
                item: Box::new(Node::new(&one)),
                offsets: vec![0],
                present: Vec::new(),
            };
        }
        match &column.kind {
            Kind::String => Node::String(StringBuilder::new()),
            Kind::Integer => Node::Integer(Int32Builder::new()),
            Kind::Long => Node::Long(Int64Builder::new()),
            Kind::Float => Node::Float(Float64Builder::new()),
            Kind::Boolean => Node::Boolean(BooleanBuilder::new()),
            Kind::Timestamp => Node::Timestamp(TimestampMicrosecondBuilder::new()),
            Kind::Json => Node::Json(StringBuilder::new()),
            Kind::Object(children) => {
                let DataType::Struct(fields) = data_type(column) else {
                    unreachable!("an object is a struct")
                };
                Node::Object {
                    fields,
                    children: children
                        .iter()
                        .map(|(name, child)| (name.clone(), Node::new(child)))
                        .collect(),
                    present: Vec::new(),
                }
            }
        }
    }

    fn append_null(&mut self) {
        match self {
            Node::String(b) | Node::Json(b) => b.append_null(),
            Node::Integer(b) => b.append_null(),
            Node::Long(b) => b.append_null(),
            Node::Float(b) => b.append_null(),
            Node::Boolean(b) => b.append_null(),
            Node::Timestamp(b) => b.append_null(),
            Node::Object {
                children, present, ..
            } => {
                for (_, child) in children {
                    child.append_null();
                }
                present.push(false);
            }
            Node::List {
                offsets, present, ..
            } => {
                offsets.push(*offsets.last().expect("offsets start at zero"));
                present.push(false);
            }
        }
    }

    fn append(&mut self, value: Value, path: &Path<'_>, wrong: &mut Vec<String>) -> Outcome {
        if value == Value::Null {
            self.append_null();
            return Outcome {
                placed: false,
                left: None,
            };
        }
        // An object's column takes an object and a list's a list; said here
        // so that the arms below need not hand the value back themselves.
        let shape_fits = match (&*self, &value) {
            (Node::Object { .. }, value) => matches!(value, Value::Object(_)),
            (Node::List { .. }, value) => matches!(value, Value::Array(_)),
            _ => true,
        };
        if !shape_fits {
            return self.refuse(value, path, wrong);
        }
        match self {
            // Anything with one obvious way of writing it is taken as a
            // string: a source that sends a number where OCSF has text has
            // not made a mistake worth losing the column for.
            Node::String(b) => match value {
                Value::String(text) => {
                    b.append_value(&*text);
                    Outcome::placed()
                }
                Value::Bytes(bytes) => {
                    match std::str::from_utf8(&bytes) {
                        Ok(text) => b.append_value(text),
                        Err(_) => b.append_value(String::from_utf8_lossy(&bytes)),
                    }
                    Outcome::placed()
                }
                Value::Integer(n) => {
                    b.append_value(n.to_string());
                    Outcome::placed()
                }
                Value::Float(n) => {
                    b.append_value(n.to_string());
                    Outcome::placed()
                }
                Value::Boolean(v) => {
                    b.append_value(if v { "true" } else { "false" });
                    Outcome::placed()
                }
                Value::Timestamp(t) => {
                    b.append_value(t.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true));
                    Outcome::placed()
                }
                other => self.refuse(other, path, wrong),
            },
            // Numbers are not guessed at: text in a number's column is a
            // mapping that has not converted it, and is handed back.
            Node::Integer(b) => match value {
                Value::Integer(n) if i32::try_from(n).is_ok() => {
                    b.append_value(n as i32);
                    Outcome::placed()
                }
                other => self.refuse(other, path, wrong),
            },
            Node::Long(b) => match value {
                Value::Integer(n) => {
                    b.append_value(n);
                    Outcome::placed()
                }
                other => self.refuse(other, path, wrong),
            },
            Node::Float(b) => match value {
                Value::Float(n) => {
                    b.append_value(n.into_inner());
                    Outcome::placed()
                }
                Value::Integer(n) => {
                    b.append_value(n as f64);
                    Outcome::placed()
                }
                other => self.refuse(other, path, wrong),
            },
            Node::Boolean(b) => match value {
                Value::Boolean(v) => {
                    b.append_value(v);
                    Outcome::placed()
                }
                other => self.refuse(other, path, wrong),
            },
            // A time is a timestamp, or a whole number of milliseconds since
            // the epoch, which is how OCSF itself writes one.
            Node::Timestamp(b) => match value {
                Value::Timestamp(t) => {
                    b.append_value(t.timestamp_micros());
                    Outcome::placed()
                }
                Value::Integer(ms) if ms.checked_mul(1000).is_some() => {
                    b.append_value(ms * 1000);
                    Outcome::placed()
                }
                other => self.refuse(other, path, wrong),
            },
            Node::Json(b) => {
                b.append_value(json(&value));
                Outcome::placed()
            }
            Node::Object {
                children, present, ..
            } => {
                let Value::Object(mut object) = value else {
                    unreachable!("the shape was checked")
                };
                let mut any = false;
                for (name, child) in children {
                    match object.remove(name.as_str()) {
                        Some(value) => {
                            let here = Path {
                                name,
                                up: Some(path),
                            };
                            let outcome = child.append(value, &here, wrong);
                            any |= outcome.placed;
                            if let Some(left) = outcome.left {
                                object.insert(name.as_str().into(), left);
                            }
                        }
                        None => child.append_null(),
                    }
                }
                present.push(any);
                Outcome {
                    placed: any,
                    left: (!object.is_empty()).then_some(Value::Object(object)),
                }
            }
            Node::List {
                item,
                offsets,
                present,
                ..
            } => {
                let Value::Array(values) = value else {
                    unreachable!("the shape was checked")
                };
                let mut left = Vec::new();
                let mut any_left = false;
                for value in values {
                    let outcome = item.append(value, path, wrong);
                    any_left |= outcome.left.is_some();
                    // Kept in step with the list, so that what is left of the
                    // third element is still third.
                    left.push(outcome.left.unwrap_or(Value::Null));
                }
                let end = offsets.last().expect("offsets start at zero") + left.len() as i32;
                offsets.push(end);
                present.push(true);
                Outcome {
                    placed: true,
                    left: any_left.then_some(Value::Array(left)),
                }
            }
        }
    }

    /// Hands a value back as the wrong type for this column.
    fn refuse(&mut self, value: Value, path: &Path<'_>, wrong: &mut Vec<String>) -> Outcome {
        let path = path.to_string();
        // Each element of a list is tried, and one path is named once.
        if wrong.last() != Some(&path) {
            wrong.push(path);
        }
        self.append_null();
        Outcome::refused(value)
    }

    fn finish(&mut self) -> ArrayRef {
        match self {
            Node::String(b) | Node::Json(b) => Arc::new(b.finish()),
            Node::Integer(b) => Arc::new(b.finish()),
            Node::Long(b) => Arc::new(b.finish()),
            Node::Float(b) => Arc::new(b.finish()),
            Node::Boolean(b) => Arc::new(b.finish()),
            Node::Timestamp(b) => Arc::new(b.finish().with_timezone("+00:00")),
            Node::Object {
                fields,
                children,
                present,
            } => {
                let arrays = children
                    .iter_mut()
                    .map(|(_, child)| child.finish())
                    .collect();
                let nulls = NullBuffer::from(std::mem::take(present));
                Arc::new(StructArray::new(fields.clone(), arrays, Some(nulls)))
            }
            Node::List {
                field,
                item,
                offsets,
                present,
            } => {
                let values = item.finish();
                let offsets = OffsetBuffer::new(std::mem::replace(offsets, vec![0]).into());
                let nulls = NullBuffer::from(std::mem::take(present));
                Arc::new(ListArray::new(field.clone(), offsets, values, Some(nulls)))
            }
        }
    }
}

/// A value as JSON text. Bytes that are not UTF-8 are replaced, and a
/// timestamp is written as RFC 3339, as VRL writes both.
pub(crate) fn json(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "null".to_string())
}

#[cfg(test)]
mod tests {
    use arrow::array::{Array, RecordBatch};
    use arrow::datatypes::Schema;
    use helios_ocsf::{CURRENT, schema};

    use super::*;

    fn object(text: &str) -> ObjectMap {
        match serde_json::from_str::<Value>(text).unwrap() {
            Value::Object(map) => map,
            other => panic!("not an object: {other}"),
        }
    }

    fn row(event: &str) -> Row {
        Row {
            event: object(event),
            rest: ObjectMap::new(),
            time: 0,
            notes: Vec::new(),
        }
    }

    /// The base columns and these.
    fn columns(paths: &[&str]) -> Columns {
        let s = schema(CURRENT).unwrap();
        let mut columns = Columns::base(s);
        for path in paths {
            let names: Vec<&str> = path.split('.').collect();
            columns.add(s, &names).unwrap();
        }
        columns
    }

    /// The rows of what was built, as JSON, the way they would be read back,
    /// with `unmapped` read as the JSON it holds.
    fn rows(builder: &mut Builder) -> Vec<serde_json::Value> {
        // The builder holds whatever it is given. That an event always has a
        // class is the mapper's promise, tested with the mapper.
        let nullable: Vec<Field> = builder
            .fields()
            .iter()
            .map(|f| f.as_ref().clone().with_nullable(true))
            .collect();
        let schema = Arc::new(Schema::new(nullable));
        let batch = RecordBatch::try_new(schema, builder.finish()).unwrap();
        let mut out = Vec::new();
        let mut writer = arrow::json::LineDelimitedWriter::new(&mut out);
        writer.write(&batch).unwrap();
        writer.finish().unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| {
                let mut row: serde_json::Value = serde_json::from_str(line).unwrap();
                if let Some(text) = row.get("unmapped").and_then(|u| u.as_str()) {
                    row["unmapped"] = serde_json::from_str(text).unwrap();
                }
                row
            })
            .collect()
    }

    const EPOCH: &str = "1970-01-01T00:00:00Z";

    #[test]
    fn what_fits_is_placed_and_the_rest_is_kept_in_unmapped() {
        let mut b = Builder::new(&columns(&[
            "user.name",
            "user.uid",
            "src_endpoint.ip",
            "src_endpoint.port",
            "status_id",
        ]));
        let placed = b.append(Row {
            event: object(
                r#"{"class_uid": 3002, "status_id": 1,
                    "user": {"name": "jo", "uid": 1000, "shoe_size": 9},
                    "src_endpoint": {"ip": "10.0.0.5", "port": 22},
                    "dst_endpoint": {"hostname": "web-1"},
                    "colour": "blue"}"#,
            ),
            rest: object(r#"{"pid": 812, "app": "sshd"}"#),
            time: 1_767_150_000_123_456,
            notes: Vec::new(),
        });
        assert_eq!(
            placed,
            Placed {
                unplaced: true,
                wrong_type: vec![]
            }
        );
        // Everything fitted.
        assert_eq!(b.append(row(r#"{"class_uid": 1}"#)), Placed::default());
        // Nothing in the event at all.
        assert_eq!(b.append(row("{}")), Placed::default());
        assert_eq!(b.len(), 3);

        assert_eq!(
            rows(&mut b),
            [
                serde_json::json!({
                    "time": "2025-12-31T03:00:00.123456Z",
                    "class_uid": 3002, "status_id": 1,
                    // A number where OCSF has text is written as text.
                    "user": {"name": "jo", "uid": "1000"},
                    "src_endpoint": {"ip": "10.0.0.5", "port": 22},
                    "unmapped": {
                        "pid": 812, "app": "sshd",
                        "_unplaced": {
                            "user": {"shoe_size": 9},
                            "dst_endpoint": {"hostname": "web-1"},
                            "colour": "blue"
                        }
                    }
                }),
                serde_json::json!({"time": EPOCH, "class_uid": 1}),
                serde_json::json!({"time": EPOCH}),
            ]
        );
        assert!(b.is_empty());
    }

    #[test]
    fn a_value_of_the_wrong_type_is_kept_and_named() {
        let mut b = Builder::new(&columns(&[
            "src_endpoint.port",
            "src_endpoint.ip",
            "user.name",
            "duration",
            "is_alert",
            "count",
        ]));
        let placed = b.append(row(r#"{"src_endpoint": {"port": "22", "ip": "10.0.0.5"},
                "user": "jo",
                "duration": 5000000000,
                "is_alert": "yes",
                "count": 4294967296}"#));
        assert!(placed.unplaced);
        assert_eq!(
            placed.wrong_type,
            ["count", "is_alert", "src_endpoint.port", "user"]
        );
        assert_eq!(
            rows(&mut b),
            [serde_json::json!({
                "time": EPOCH,
                // The row says of itself what did not fit.
                "metadata": {"debug": ["wrong type for count, is_alert, src_endpoint.port, user"]},
                "src_endpoint": {"ip": "10.0.0.5"},
                // `duration` is 64 bits and holds it; `count` is 32 and does not.
                "duration": 5000000000u64,
                "unmapped": {"_unplaced": {
                    "src_endpoint": {"port": "22"},
                    "user": "jo",
                    "is_alert": "yes",
                    "count": 4294967296u64
                }}
            })]
        );
    }

    #[test]
    fn an_object_nothing_was_taken_from_is_absent() {
        let mut b = Builder::new(&columns(&["user.name"]));
        assert!(b.append(row(r#"{"user": {"shoe_size": 9}}"#)).unplaced);
        assert!(!b.append(row(r#"{"user": {"name": null}}"#)).unplaced);
        assert!(!b.append(row(r#"{"user": null}"#)).unplaced);
        let user = b.fields().iter().position(|f| f.name() == "user").unwrap();
        let arrays = b.finish();
        assert_eq!(arrays[user].null_count(), 3);
    }

    #[test]
    fn what_the_mapping_writes_to_unmapped_joins_what_it_left() {
        let mut b = Builder::new(&columns(&[]));
        b.append(Row {
            event: object(r#"{"unmapped": {"note": "written", "pid": "from the mapping"}}"#),
            rest: object(r#"{"pid": 812, "tty": "pts/0"}"#),
            time: 0,
            notes: Vec::new(),
        });
        // Not an object, so there is nothing to join.
        let placed = b.append(row(r#"{"unmapped": "text"}"#));
        assert_eq!(
            placed,
            Placed {
                unplaced: true,
                wrong_type: vec!["unmapped".into()]
            }
        );
        // The mapping's own time is not something left over.
        assert_eq!(
            b.append(row(r#"{"time": 5, "unmapped": null}"#)),
            Placed::default()
        );
        assert_eq!(
            rows(&mut b),
            [
                serde_json::json!({"time": EPOCH, "unmapped": {
                    "note": "written", "pid": "from the mapping", "tty": "pts/0"
                }}),
                serde_json::json!({
                    "time": EPOCH,
                    "metadata": {"debug": ["wrong type for unmapped"]},
                    "unmapped": {"_unplaced": {"unmapped": "text"}}
                }),
                serde_json::json!({"time": EPOCH}),
            ]
        );
    }

    #[test]
    fn times_json_and_lists() {
        let mut b = Builder::new(&columns(&[
            "start_time",
            "end_time",
            "api.request.data",
            "observables.name",
            "observables.type_id",
            "user.groups.name",
        ]));
        let mut event = object(
            r#"{"end_time": 1767150000123,
                "api": {"request": {"data": {"a": [1, {"b": null}], "c": "d"}}},
                "observables": [
                    {"name": "user.name", "type_id": 4, "value": "jo"},
                    null,
                    {"name": "src_endpoint.ip", "type_id": "two"}
                ],
                "user": {"groups": [{"name": "wheel"}, {"name": "adm"}]}}"#,
        );
        let at = chrono::DateTime::parse_from_rfc3339("2026-12-31T03:00:00.5Z").unwrap();
        event.insert("start_time".into(), Value::Timestamp(at.into()));
        let placed = b.append(Row {
            event,
            rest: ObjectMap::new(),
            time: 0,
            notes: Vec::new(),
        });
        assert_eq!(placed.wrong_type, ["observables.type_id"]);
        // A list where one value belongs, and one value where a list does.
        let placed = b.append(row(r#"{"end_time": [1], "observables": {"name": "x"}}"#));
        assert_eq!(placed.wrong_type, ["end_time", "observables"]);
        b.append(row(r#"{"observables": []}"#));

        let rows = rows(&mut b);
        assert_eq!(
            rows[0],
            serde_json::json!({
                "time": EPOCH,
                "metadata": {"debug": ["wrong type for observables.type_id"]},
                // Milliseconds, as OCSF writes a time, and a timestamp.
                "end_time": "2025-12-31T03:00:00.123Z",
                "start_time": "2026-12-31T03:00:00.500Z",
                "api": {"request": {"data": "{\"a\":[1,{\"b\":null}],\"c\":\"d\"}"}},
                "observables": [
                    {"name": "user.name", "type_id": 4},
                    null,
                    {"name": "src_endpoint.ip"}
                ],
                "user": {"groups": [{"name": "wheel"}, {"name": "adm"}]},
                // What is left of a list keeps each element's place.
                "unmapped": {"_unplaced": {
                    "observables": [{"value": "jo"}, null, {"type_id": "two"}]
                }}
            })
        );
        assert_eq!(
            rows[1],
            serde_json::json!({"time": EPOCH, "metadata": {"debug": ["wrong type for end_time, observables"]}, "unmapped": {"_unplaced": {
                "end_time": [1], "observables": {"name": "x"}
            }}})
        );
        assert_eq!(
            rows[2],
            serde_json::json!({"time": EPOCH, "observables": []})
        );
    }
}
