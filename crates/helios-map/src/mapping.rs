//! A mapping: a VRL program that turns one parsed record into one OCSF event.
//!
//! The program starts with an event that holds only `.record`, the fields the
//! parser found, and writes OCSF attributes beside it:
//!
//! ```text
//! .class_uid = 3002
//! .user.name = del(.record.user)
//! .src_endpoint.ip = del(.record.ip)
//! ```
//!
//! Whatever is still in `.record` when the program ends was not placed, and
//! is kept in `unmapped`. So a mapping takes what it understands with `del`
//! and need say nothing about the rest. Beside the event, read-only, are
//! `%raw` (the record as received), `%dataset`, `%source`, `%format`,
//! `%received_at` and `%time` (the record's own time, where the parser found
//! one).
//!
//! Helios fills in what follows from the rest: the category and the names
//! that go with `class_uid`, `type_uid`, the OCSF version, `raw_data`, and
//! `time` where the program set none.

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use helios_ocsf::{Class, Schema, Storage};
use helios_parse::Parsed;
use helios_types::{Record, TIME_OUT_OF_RANGE, TimeBounds};
use vrl::compiler::runtime::{Runtime, Terminate};
use vrl::compiler::state::ExternalEnv;
use vrl::compiler::{CompileConfig, Program, TargetValue, TimeZone, compile_with_external};
use vrl::diagnostic::Formatter;
use vrl::value::kind::Collection;
use vrl::value::{Kind, ObjectMap, Secrets, Value};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

use crate::build::{Builder, Placed, Row};
use crate::columns::{Columns, NoColumn};

/// Functions a mapping may not call, each for one of four reasons. The
/// records a mapping runs on are written by whoever is being watched, and each
/// of these was either tried against such a record and found wanting, or
/// cannot be right at all.
const NOT_ALLOWED: [&str; 22] = [
    // The same record must always become the same event, or a replay
    // (DESIGN 9.6) proves nothing. So nothing that reads a clock or rolls
    // dice. The three parsers are here because they take the year from today
    // for a date that has none.
    "now",
    "random_bool",
    "random_bytes",
    "random_float",
    "random_int",
    "uuid_v4",
    "uuid_v7",
    "parse_syslog",
    "parse_linux_authorization",
    "parse_klog",
    // Grok matches by backtracking, which a chosen input can hold for
    // minutes. `parse_regex` runs in time proportional to its input.
    "parse_grok",
    "parse_groks",
    // A few bytes that become gigabytes. Decompression belongs where a
    // record is received, with a limit.
    "decode_gzip",
    "decode_lz4",
    "decode_snappy",
    "decode_zlib",
    "decode_zstd",
    // These go as deep into the stack as their input is nested, and a stack
    // that overflows cannot be caught: the process ends, and meets the same
    // record when it replays its log. `parse_json`, `parse_yaml` and
    // `parse_cbor` stop at a depth and are allowed. `set` is here for a path
    // that is data; a path that is written out is an assignment.
    "parse_ruby_hash",
    "parse_xml",
    "set",
    "unflatten",
    // A mapping writes events, not the server's log.
    "log",
];

/// Where in `unmapped` a record that is not text is kept exactly, in base64.
/// `raw_data` is text, and holds such a record with the bad bytes replaced.
pub const RAW_BASE64: &str = "_raw_base64";

/// How many steps a program may take on one record. A mapping has no loop
/// that is not over its record, so this is reached only by a record made to
/// reach it; the `sshd` mapping takes about a hundred. This bound is the same
/// on every machine, so a record that meets it meets it again on replay.
const STEP_LIMIT: u32 = 50_000;

/// How long a program may take on one record. Steps do not measure time: a
/// step can cost as much as the value it handles is large, so a loop that
/// copies what it has built so far on each turn (`list = push(list, x)`) is
/// quadratic in the record, and 50,000 steps of it can be minutes. This is
/// the backstop for that, set far above what any step-bounded program should
/// take so that a busy machine does not trip it.
const TIME_LIMIT: Duration = Duration::from_secs(1);

/// How often the clock is read, in steps.
const TIME_CHECK_EVERY: u32 = 64;

/// How long a mapping's text may be. The `sshd` mapping is 4 KB.
const MAX_SOURCE_BYTES: usize = 256 * 1024;

/// How deep a path may go and still be given a column.
const MAX_DEPTH: usize = 12;

/// How deeply what a program leaves may be nested. The parsers stop at 128,
/// so a record cannot exceed this by itself. A program can, by nesting what
/// it builds in a loop, and what it leaves is then set aside before anything
/// walks it.
const MAX_NESTING: usize = 160;

/// The stack a thread that maps should have. Helios never recurses deeper
/// than [`MAX_NESTING`] into an event, but VRL copies and frees a program's
/// own variables by recursion, and a program can nest one as deep as it has
/// steps to spend.
pub const STACK_BYTES: usize = 256 << 20;

/// A compiled mapping.
pub struct Mapping {
    program: Program,
    schema: &'static Schema,
    columns: Columns,
    warnings: Vec<String>,
}

impl std::fmt::Debug for Mapping {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mapping")
            .field("ocsf", &self.schema.version)
            .field("columns", &self.columns.paths())
            .finish()
    }
}

impl Mapping {
    /// The mapping for a dataset that has a table and no mapping any more:
    /// every record is a Base Event, with what the parser found in `unmapped`.
    pub fn base_events(ocsf_version: &str) -> Result<Mapping, String> {
        Mapping::compile(".class_uid = 0", ocsf_version)
    }

    /// Compiles a mapping against one version of OCSF. The error is the
    /// compiler's own account, with the lines at fault.
    ///
    /// Compile here only text that someone has approved. VRL's compiler was
    /// not written for hostile programs: a chain of a few hundred operators
    /// takes it seconds, and deep nesting overflows its stack. Text nobody has
    /// read yet is compiled and tested in a process of its own, which is what
    /// `helios pack test` is (DESIGN 5.2).
    pub fn compile(source: &str, ocsf_version: &str) -> Result<Mapping, String> {
        Mapping::compile_with(source, ocsf_version, &[])
    }

    /// As [`Mapping::compile`], with columns the author declares beside the
    /// ones the program is seen to assign. They are for the one thing the
    /// compiler cannot see into: a list the program builds from a list in
    /// the record, whose objects are made as it runs.
    pub fn compile_with(
        source: &str,
        ocsf_version: &str,
        declared: &[String],
    ) -> Result<Mapping, String> {
        let schema = helios_ocsf::schema(ocsf_version)
            .ok_or_else(|| format!("OCSF {ocsf_version} is not a version Helios holds"))?;
        if source.len() > MAX_SOURCE_BYTES {
            return Err(format!(
                "the mapping is {} bytes, and the most a mapping may be is {MAX_SOURCE_BYTES}",
                source.len()
            ));
        }

        let mut functions = vrl::stdlib::all();
        functions.retain(|f| !NOT_ALLOWED.contains(&f.identifier()));

        // The event: `.record` and whatever the program adds.
        let event = Kind::object(Collection::from_parts(
            BTreeMap::from([("record".into(), Kind::object(Collection::json()))]),
            Kind::any(),
        ));
        let string = Kind::bytes;
        let beside = Kind::object(Collection::from_parts(
            BTreeMap::from([
                ("raw".into(), string()),
                ("dataset".into(), string()),
                ("source".into(), string()),
                ("format".into(), string()),
                ("received_at".into(), Kind::timestamp().or_null()),
                ("time".into(), Kind::timestamp().or_null()),
            ]),
            Kind::undefined(),
        ));
        let external = ExternalEnv::new_with_kind(event, beside);
        let compiled =
            compile_with_external(source, &functions, &external, CompileConfig::default())
                .map_err(|errors| Formatter::new(source, errors).to_string())?;

        // The compiler knows the shape of what the program leaves behind: every
        // path it can assign to. Those that OCSF has are the columns.
        let mut warnings = Vec::new();
        if !compiled.warnings.is_empty() {
            warnings.push(Formatter::new(source, compiled.warnings).to_string());
        }
        let info = compiled.program.final_type_info();
        let mut paths = Vec::new();
        assigned(
            info.state.external.target_kind(),
            &mut Vec::new(),
            &mut paths,
        );
        let mut columns = Columns::base(schema);
        for path in paths {
            if matches!(path[0].as_str(), "record" | "unmapped") {
                continue;
            }
            // An attribute that holds any JSON is a column whole, however far
            // into it the program writes.
            let json_at = (1..=path.len()).find(
                |&n| matches!(schema.resolve(&path[..n]), Some(a) if a.storage == Storage::Json),
            );
            let path = &path[..json_at.unwrap_or(path.len())];
            let dotted = format!(".{}", path.join("."));
            if path.len() > MAX_DEPTH {
                warnings.push(format!("{dotted} is too deep to be given a column"));
                continue;
            }
            match columns.add(schema, path) {
                Ok(()) => {}
                Err(NoColumn::NotInSchema) => warnings.push(format!(
                    "{dotted} is not an attribute in OCSF {}; what is written there is kept in unmapped",
                    schema.version
                )),
                // Unless the author has said which.
                Err(NoColumn::ObjectWithoutAttributes)
                    if declared
                        .iter()
                        .any(|d| d.strip_prefix(&dotted[1..]).is_some_and(|rest| rest.starts_with('.'))) => {}
                Err(NoColumn::ObjectWithoutAttributes) => warnings.push(format!(
                    "{dotted} is given an object whose attributes are not known until it runs, so none of them has a column; assign them by name, or for a list built from the record's, name them under `columns` in pack.toml"
                )),
            }
        }
        for column in declared {
            let path: Vec<&str> = column.split('.').collect();
            columns.add(schema, &path).map_err(|e| match e {
                NoColumn::NotInSchema => format!(
                    "{column} is declared as a column and is not an attribute in OCSF {}",
                    schema.version
                ),
                NoColumn::ObjectWithoutAttributes => format!(
                    "{column} is declared as a column and is an object: name the attributes in it"
                ),
            })?;
        }
        warnings.sort();
        warnings.dedup();

        Ok(Mapping {
            program: compiled.program,
            schema,
            columns,
            warnings,
        })
    }

    /// The columns this mapping fills: the base columns, and each OCSF
    /// attribute the program assigns.
    pub fn columns(&self) -> &Columns {
        &self.columns
    }

    /// What the author should know and the compiler did not refuse: paths
    /// that are not OCSF, and the compiler's own warnings.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub fn schema(&self) -> &'static Schema {
        self.schema
    }
}

/// Every path the program may have assigned, from the type of the event after
/// it has run. A list adds no step: `.observables[0].name` and
/// `.observables[1].name` are both the path `observables.name`.
fn assigned(kind: &Kind, at: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    if at.len() > MAX_DEPTH + 1 {
        out.push(at.clone());
        return;
    }
    let mut deeper = false;
    if let Some(object) = kind.as_object() {
        for (field, kind) in object.known() {
            deeper = true;
            at.push(field.to_string());
            assigned(kind, at, out);
            at.pop();
        }
    }
    if let Some(array) = kind.as_array() {
        let unknown = array.unknown_kind();
        for element in array.known().values().chain(std::iter::once(&unknown)) {
            if element.as_object().is_some_and(|o| !o.known().is_empty()) {
                deeper = true;
                assigned(element, at, out);
            }
        }
    }
    if !deeper && !at.is_empty() {
        out.push(at.clone());
    }
}

/// What a mapper says of one record.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Mapped {
    /// When the event happened: the row's `time`.
    pub time: i64,
    /// Whether the record went through the mapping and came out in a class.
    /// Where it did not, the event is a Base Event that holds the record and
    /// `error` says why.
    pub mapped: bool,
    /// Whether the mapping wrote something the table's columns did not take.
    pub unplaced: bool,
    /// What went wrong, if anything did: in parsing, in the mapping, or in
    /// what the mapping wrote. The record is kept whatever this says.
    pub error: Option<String>,
}

/// Runs one mapping over records and builds the columns of their events. One
/// to a thread, since it holds the program's working state, and where the
/// records come from outside, a thread with a stack of [`STACK_BYTES`].
pub struct Mapper<'m> {
    mapping: &'m Mapping,
    runtime: Runtime,
    builder: Builder,
    bounds: TimeBounds,
    zone: TimeZone,
}

impl<'m> Mapper<'m> {
    /// `columns` are the table's, which hold the mapping's and may hold more
    /// from mappings before it.
    pub fn new(mapping: &'m Mapping, columns: &Columns, bounds: TimeBounds) -> Self {
        Self {
            mapping,
            runtime: Runtime::default(),
            builder: Builder::new(columns),
            bounds,
            // VRL's default is the zone of the machine it runs on, which would
            // make a time written without one mean different things on
            // different machines.
            zone: TimeZone::parse("UTC").expect("UTC is a zone"),
        }
    }

    /// Maps one record and appends its event as a row.
    pub fn map(&mut self, record: &Record, parsed: &Parsed) -> Mapped {
        // What Helios says of an event it derived is not a mapping's to say.
        self.map_with(record, parsed, |event, _| {
            event.remove(helios_ocsf::EXTENSION);
        })
    }

    /// As [`Mapper::map`], with the event handed to `finish` once the
    /// program has run and before it is made a row: the event the program
    /// left, and what it left of the record. For what makes events of its
    /// own and has things to say of them that no program may.
    pub fn map_with(
        &mut self,
        record: &Record,
        parsed: &Parsed,
        finish: impl FnOnce(&mut ObjectMap, &mut ObjectMap),
    ) -> Mapped {
        let mut notes: Vec<String> = parsed.error.iter().cloned().collect();

        let (mut event, mut rest, mapped) = match self.run(record, parsed) {
            Ok(mut event) => {
                let rest = match event.remove("record") {
                    Some(Value::Object(rest)) => rest,
                    _ => ObjectMap::new(),
                };
                (event, rest, true)
            }
            // The record is kept as it was parsed, in no class, with the reason.
            Err(why) => {
                notes.push(format!("mapping: {why}"));
                (ObjectMap::new(), fields(parsed), false)
            }
        };

        finish(&mut event, &mut rest);
        let class = self.classify(record, &mut event, &mut notes);
        let mapped = mapped && class.uid != 0;

        let claimed = match event.get("time") {
            Some(Value::Timestamp(t)) => Some(t.timestamp_micros()),
            Some(Value::Integer(ms)) => match ms.checked_mul(1000) {
                Some(micros) => Some(micros),
                None => {
                    notes.push("time is too large to be milliseconds".to_string());
                    None
                }
            },
            Some(Value::Null) | None => parsed.time,
            Some(_) => {
                notes.push("time is neither a timestamp nor milliseconds".to_string());
                parsed.time
            }
        };
        let (time, set_aside) = self.bounds.event_time(claimed, record.received_at);
        if set_aside {
            notes.push(TIME_OUT_OF_RANGE.to_string());
        }

        // The record itself, in OCSF's own attribute for it. That is text, so
        // bytes that are not text are replaced there and kept exactly here.
        event.insert("raw_data".into(), Value::Bytes(record.body.clone()));
        if std::str::from_utf8(&record.body).is_err() {
            rest.insert(RAW_BASE64.into(), BASE64.encode(&record.body).into());
        }

        let Placed {
            unplaced,
            wrong_type,
        } = self.builder.append(Row {
            event,
            rest,
            time,
            notes: notes.clone(),
        });
        if !wrong_type.is_empty() {
            notes.push(format!("wrong type for {}", wrong_type.join(", ")));
        }
        Mapped {
            time,
            mapped,
            unplaced,
            error: (!notes.is_empty()).then(|| notes.join("; ")),
        }
    }

    pub fn len(&self) -> usize {
        self.builder.len()
    }

    pub fn is_empty(&self) -> bool {
        self.builder.is_empty()
    }

    pub fn fields(&self) -> &arrow::datatypes::Fields {
        self.builder.fields()
    }

    /// The columns of the events mapped since the last call, in the order of
    /// [`Mapper::fields`].
    pub fn finish(&mut self) -> Vec<arrow::array::ArrayRef> {
        self.builder.finish()
    }

    /// Runs the program. `Ok` is the event it left, `.record` and all.
    fn run(&mut self, record: &Record, parsed: &Parsed) -> Result<ObjectMap, String> {
        let mut event = ObjectMap::new();
        event.insert("record".into(), Value::Object(fields(parsed)));
        let timestamp = |micros: i64| {
            chrono::DateTime::from_timestamp_micros(micros).map_or(Value::Null, Value::Timestamp)
        };
        let mut beside = ObjectMap::new();
        beside.insert("raw".into(), Value::Bytes(record.body.clone()));
        beside.insert("dataset".into(), record.dataset.as_str().into());
        beside.insert("source".into(), record.source.as_str().into());
        beside.insert("format".into(), record.format.as_str().into());
        beside.insert("received_at".into(), timestamp(record.received_at));
        beside.insert("time".into(), parsed.time.map_or(Value::Null, timestamp));

        let mut target = TargetValue {
            value: Value::Object(event),
            metadata: Value::Object(beside),
            secrets: Secrets::default(),
        };
        let mut steps = 0u32;
        let mut out_of_time = false;
        let started = Instant::now();
        let mut within_limit = || {
            steps += 1;
            if steps > STEP_LIMIT {
                return ControlFlow::Break(());
            }
            if steps.is_multiple_of(TIME_CHECK_EVERY) && started.elapsed() > TIME_LIMIT {
                out_of_time = true;
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        };
        // The program and its functions are another project's code, run on
        // what an adversary wrote. If any of it panics on a record, that is a
        // record whose mapping failed, and not the end of the process, which
        // would meet the same record again when it replayed its log.
        let runtime = &mut self.runtime;
        let program = &self.mapping.program;
        let zone = &self.zone;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            runtime.resolve_with_control(&mut target, program, zone, &mut within_limit)
        }));
        // Nothing of a run outlives it: the runtime holds only the program's
        // variables, and they are cleared whether it ended or was cut short.
        self.runtime.clear();
        // What the program left and what it returned may be nested deeper than
        // a stack is, so neither is walked or dropped by recursion until it is
        // known not to be.
        let left = std::mem::replace(&mut target.value, Value::Null);
        let outcome = match result {
            Err(_) => Err("the program panicked".to_string()),
            Ok(Err(Terminate::Interrupted)) if out_of_time => {
                Err("the program took too long".to_string())
            }
            Ok(Err(Terminate::Interrupted)) => Err("the program took too many steps".to_string()),
            Ok(Err(Terminate::Abort(why))) => Err(format!("aborted: {why}")),
            Ok(Err(Terminate::Error(why))) => Err(why.to_string()),
            Ok(Ok(returned)) => {
                dismantle(returned);
                if nested_deeper_than(&left, MAX_NESTING) {
                    Err("the program left an event nested too deeply".to_string())
                } else {
                    Ok(())
                }
            }
        };
        match (outcome, left) {
            (Ok(()), Value::Object(event)) => Ok(event),
            (Ok(()), _) => {
                Err("the program replaced the event with something that is not an object".into())
            }
            (Err(why), left) => {
                dismantle(left);
                Err(why)
            }
        }
    }

    /// Sees that the event says what kind of event it is, in the way OCSF
    /// says it, and fills in what follows from that.
    fn classify(
        &self,
        record: &Record,
        event: &mut ObjectMap,
        notes: &mut Vec<String>,
    ) -> &'static Class {
        let schema = self.mapping.schema;
        let base = schema.class(0).expect("OCSF has a base event");
        let class = match event.get("class_uid") {
            Some(Value::Integer(uid)) => schema.class(*uid).unwrap_or_else(|| {
                notes.push(format!(
                    "class_uid {uid} is not a class in OCSF {}",
                    schema.version
                ));
                base
            }),
            Some(_) => {
                notes.push("class_uid is not a number".to_string());
                base
            }
            // A mapping that failed has said why already.
            None => {
                if notes.iter().all(|n| !n.starts_with("mapping: ")) {
                    notes.push("the mapping gave no class_uid".to_string());
                }
                base
            }
        };
        let activity = match event.get("activity_id") {
            Some(Value::Integer(id)) if (0..=99).contains(id) => *id,
            None => 0,
            Some(_) => {
                notes.push("activity_id is not a number from 0 to 99".to_string());
                0
            }
        };
        let activities = class.attributes.get("activity_id").map(|a| &a.values);
        let activity_name = activities.and_then(|names| names.get(&activity));
        if activity_name.is_none() {
            notes.push(format!(
                "activity_id {activity} is not one of {}'s",
                class.caption
            ));
        }
        let type_uid = class.uid * 100 + activity;
        let severity = match event.get("severity_id") {
            Some(Value::Integer(id)) if i32::try_from(*id).is_ok() => *id,
            None => 0,
            Some(_) => {
                notes.push("severity_id is not a number".to_string());
                0
            }
        };

        let mut set = |name: &str, value: Value| {
            event.insert(name.into(), value);
        };
        set("class_uid", class.uid.into());
        set("class_name", class.caption.as_str().into());
        set("category_uid", class.category_uid.into());
        set("category_name", class.category.as_str().into());
        set("activity_id", activity.into());
        set("type_uid", type_uid.into());
        set("severity_id", severity.into());

        // The names that go with the numbers, unless the mapping gave its own,
        // as it must for an activity or severity of 99, "Other".
        let mut default = |name: &str, value: Option<String>| {
            let given = matches!(event.get(name), Some(v) if *v != Value::Null);
            if let (false, Some(value)) = (given, value) {
                event.insert(name.into(), value.into());
            }
        };
        default("activity_name", activity_name.cloned());
        default(
            "type_name",
            activity_name.map(|activity| format!("{}: {activity}", class.caption)),
        );
        default(
            "severity",
            class
                .attributes
                .get("severity_id")
                .and_then(|a| a.values.get(&severity))
                .cloned(),
        );

        // What Helios knows of the record and the record does not say. These
        // are Helios's to give, whatever the mapping wrote there.
        let mut metadata = match event.remove("metadata") {
            Some(Value::Object(metadata)) => metadata,
            Some(Value::Null) | None => ObjectMap::new(),
            Some(_) => {
                notes.push("metadata is not an object".to_string());
                ObjectMap::new()
            }
        };
        metadata.insert("version".into(), schema.version.as_str().into());
        metadata.insert("log_source".into(), record.source.as_str().into());
        metadata.insert("log_format".into(), record.format.as_str().into());
        metadata.insert(
            "logged_time".into(),
            chrono::DateTime::from_timestamp_micros(record.received_at)
                .map_or(Value::Null, Value::Timestamp),
        );
        event.insert("metadata".into(), Value::Object(metadata));
        class
    }
}

/// The fields the parser found, as the program is given them.
fn fields(parsed: &Parsed) -> ObjectMap {
    match &parsed.fields {
        Some(fields) => fields
            .iter()
            .map(|(name, value)| (name.as_str().into(), from_json(value)))
            .collect(),
        None => ObjectMap::new(),
    }
}

/// A JSON value as VRL holds one. The parsers stop at a depth, so this may
/// recurse.
pub fn from_json(value: &serde_json::Value) -> Value {
    use serde_json::Value as Json;
    match value {
        Json::Null => Value::Null,
        Json::Bool(b) => Value::Boolean(*b),
        Json::Number(n) => match (n.as_i64(), n.as_f64()) {
            (Some(i), _) => Value::Integer(i),
            // A whole number too large for 64 bits signed, or a fraction. JSON
            // has no NaN, so there is always a float to give.
            (None, Some(f)) => Value::from_f64_or_zero(f),
            (None, None) => Value::Null,
        },
        Json::String(s) => Value::from(s.as_str()),
        Json::Array(elements) => Value::Array(elements.iter().map(from_json).collect()),
        Json::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(name, value)| (name.as_str().into(), from_json(value)))
                .collect(),
        ),
    }
}

/// Whether a value is nested more than `limit` deep, found without recursion.
fn nested_deeper_than(value: &Value, limit: usize) -> bool {
    let mut work = vec![(value, 0usize)];
    while let Some((value, depth)) = work.pop() {
        if depth > limit {
            return true;
        }
        match value {
            Value::Object(fields) => work.extend(fields.values().map(|v| (v, depth + 1))),
            Value::Array(elements) => work.extend(elements.iter().map(|v| (v, depth + 1))),
            _ => {}
        }
    }
    false
}

/// Frees a value however deeply it is nested. Dropping one frees its children
/// by recursion, which a value nested deeper than the stack would overflow.
fn dismantle(value: Value) {
    let mut work = vec![value];
    while let Some(value) = work.pop() {
        match value {
            Value::Object(fields) => work.extend(fields.into_values()),
            Value::Array(elements) => work.extend(elements),
            _ => {}
        }
    }
}
