//! Deriving again: a derivation run over what is stored, and held against
//! the events it made when they arrived (DESIGN 6.3, 9.6).
//!
//! The events a derivation reads are taken from their tables in the order
//! Helios received them and given to the derivation as it is now, or as a
//! text says it would be, starting with nothing held. What that makes is
//! set beside what the derivation's own table holds for the same time, by
//! each event's id, which is the same whatever the text: the same, changed,
//! made now and not then, made then and not now. Nothing is written: a
//! replay is a question, and the table is as it was.
//!
//! Reading starts before the time asked about and ends after it, by as
//! long as the derivation may hold anything, so that an event that began
//! in the time asked about is made of everything it was made of. Only
//! events that began in that time are counted and compared.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use arrow::array::{Array, RecordBatch, StructArray, TimestampMicrosecondArray};
use arrow::compute::cast;
use arrow::datatypes::{DataType, Schema, SchemaRef, TimeUnit};
use datafusion::physical_plan::SendableRecordBatchStream;
use futures::StreamExt;
use helios_derive::define::Takes;
use helios_derive::{Definition, Derivation, Engine, Kind, Readable};
use helios_map::Columns;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::api::Api;
use crate::replay::NotReplayed;

/// How long one replay may take.
pub const TIMEOUT: Duration = Duration::from_secs(600);
/// The most events compared, of those stored and of those made again.
const MOST_EVENTS: usize = 200_000;
/// How many events made again are kept whole, to be shown.
const MOST_KEPT_WHOLE: usize = 2_000;
/// How many of each kind of difference are given back whole.
const SAMPLES: usize = 3;
/// How many places two tellings of an event differ in are named.
const MOST_PLACES: usize = 12;
/// The most of the clock that is taken at once. Windows close as the
/// clock passes them, so this is how finely an event is judged to have
/// come in time or too late.
const STEP: i64 = 1_000_000;
/// The longest before the time asked about that reading starts.
pub(crate) const LONGEST_LEAD: i64 = 35 * MICROS_A_DAY;

pub(crate) const MICROS_A_DAY: i64 = 86_400_000_000;

/// What is not held against an event when two tellings of it are compared:
/// when Helios said it, and which text of the derivation said it.
const NOT_COMPARED: [&[&str]; 3] = [
    &["metadata", "logged_time"],
    &["metadata", "processed_time"],
    &["metadata", "product", "feature", "version"],
];

/// What deriving again found.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub derivation: String,
    pub title: String,
    pub kind: String,
    /// The dataset its events are kept as.
    pub dataset: String,
    /// The text that was run: the pack's, or one given in its place.
    pub version: String,
    /// Whether the text run is the one the pack has.
    pub as_the_pack_has_it: bool,
    /// Whether events were taken as they happened, as history is taken
    /// in, and not as they were received.
    pub as_it_happened: bool,
    /// The texts the stored events were made by, and how many by each.
    pub stored_versions: BTreeMap<String, u64>,
    /// The events compared are those that began from this, to before that.
    pub from: String,
    pub to: String,
    /// What was read to make them: from this, to before that.
    pub read_from: String,
    pub read_to: String,
    pub reads: Vec<Read>,
    /// The events it makes of that, that began in the time asked about.
    pub made: u64,
    /// The events its table holds that began in that time.
    pub stored: u64,
    pub same: u64,
    /// In both, and not alike.
    pub changed: u64,
    /// Made now, and not in the table.
    pub only_now: u64,
    /// In the table, and not made now.
    pub only_stored: u64,
    /// Each day that had any, by UTC.
    pub days: Vec<Day>,
    pub samples: Samples,
    /// What became of the events it read: those left out, and why.
    pub counts: helios_derive::Counts,
    /// What a reader should know before trusting the comparison.
    pub notes: Vec<String>,
    pub seconds: f64,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct Read {
    pub dataset: String,
    pub events: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Day {
    pub day: String,
    pub made: u64,
    pub stored: u64,
    pub same: u64,
    pub changed: u64,
    pub only_now: u64,
    pub only_stored: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Samples {
    pub changed: Vec<Changed>,
    pub only_now: Vec<Value>,
    pub only_stored: Vec<Value>,
}

/// An event in both, and not alike.
#[derive(Debug, Clone, Serialize)]
pub struct Changed {
    pub uid: String,
    /// Where the two differ, as paths into the event.
    pub differs_in: Vec<String>,
    pub stored: Value,
    pub now: Value,
}

/// One telling of an event, as much as comparing needs.
struct One {
    revision: i64,
    /// Whether that telling is of something still open.
    open: bool,
    /// When it began: what the table keeps as its time.
    time: i64,
    /// A hash of it without what is not compared.
    hash: [u8; 16],
    /// It whole, where that was kept.
    whole: Option<Value>,
}

/// The newest telling of each event, by its id.
#[derive(Default)]
struct Events {
    by_uid: HashMap<String, One>,
    whole: usize,
    over: bool,
}

impl Events {
    /// Takes up a batch of events: each row the newest telling of its
    /// event unless a newer one is held. `keep` says whether to keep one
    /// whole.
    fn take(&mut self, batch: &RecordBatch, keep: bool) -> Result<()> {
        let mut lines = Vec::new();
        crate::api::write_jsonl(&mut lines, batch)?;
        for line in lines.split(|byte| *byte == b'\n') {
            if line.is_empty() {
                continue;
            }
            let event: Value = serde_json::from_slice(line)?;
            let Some(uid) = event["metadata"]["uid"].as_str().map(str::to_string) else {
                continue;
            };
            let Some(time) = event["time"].as_str().and_then(micros) else {
                continue;
            };
            let revision = event[helios_ocsf::EXTENSION]["revision"]
                .as_i64()
                .unwrap_or(0);
            if self
                .by_uid
                .get(&uid)
                .is_some_and(|held| held.revision > revision)
            {
                continue;
            }
            if !self.by_uid.contains_key(&uid) && self.by_uid.len() >= MOST_EVENTS {
                self.over = true;
                continue;
            }
            let hash = hash(&event);
            let open = event[helios_ocsf::EXTENSION]["is_open"] == Value::Bool(true);
            let was_whole = self.by_uid.get(&uid).is_some_and(|one| one.whole.is_some());
            let whole = (keep && (was_whole || self.whole < MOST_KEPT_WHOLE)).then_some(event);
            if whole.is_some() && !was_whole {
                self.whole += 1;
            }
            self.by_uid.insert(
                uid,
                One {
                    revision,
                    open,
                    time,
                    hash,
                    whole,
                },
            );
        }
        Ok(())
    }
}

fn micros(text: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|time| time.timestamp_micros())
        .or_else(|| {
            // A time with no zone is UTC, as Arrow writes one.
            chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S%.f")
                .ok()
                .map(|time| time.and_utc().timestamp_micros())
        })
}

pub(crate) fn rfc3339(micros: i64) -> String {
    chrono::DateTime::from_timestamp_micros(micros)
        .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true))
        .unwrap_or_else(|| micros.to_string())
}

/// An event as it is compared: without what is not compared, without
/// what is null or empty, and with every object's names in order, so that
/// the same event is the same text.
fn compared(event: &Value) -> Value {
    fn without(value: &mut Value, path: &[&str]) {
        match path {
            [] => {}
            [last] => {
                if let Some(object) = value.as_object_mut() {
                    object.remove(*last);
                }
            }
            [first, rest @ ..] => {
                if let Some(inner) = value.get_mut(*first) {
                    without(inner, rest);
                }
            }
        }
    }
    fn in_order(value: Value) -> Option<Value> {
        match value {
            Value::Null => None,
            Value::Object(object) => {
                let mut fields: Vec<(String, Value)> = object
                    .into_iter()
                    .filter_map(|(name, value)| Some((name, in_order(value)?)))
                    .collect();
                fields.sort_by(|a, b| a.0.cmp(&b.0));
                (!fields.is_empty()).then(|| Value::Object(fields.into_iter().collect()))
            }
            Value::Array(values) => Some(Value::Array(
                values
                    .into_iter()
                    .map(|value| in_order(value).unwrap_or(Value::Null))
                    .collect(),
            )),
            other => Some(other),
        }
    }
    let mut event = event.clone();
    for path in NOT_COMPARED {
        without(&mut event, path);
    }
    in_order(event).unwrap_or(Value::Null)
}

fn hash(event: &Value) -> [u8; 16] {
    let text = serde_json::to_vec(&compared(event)).expect("an event is JSON");
    let mut out = [0u8; 16];
    out.copy_from_slice(&Sha256::digest(&text)[..16]);
    out
}

/// Where two events differ, as paths.
fn places(a: &Value, b: &Value, path: &str, out: &mut Vec<String>) {
    if a == b || out.len() >= MOST_PLACES {
        return;
    }
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => {
            let mut names: Vec<&String> = a.keys().chain(b.keys()).collect();
            names.sort();
            names.dedup();
            for name in names {
                let inner = if path.is_empty() {
                    name.clone()
                } else {
                    format!("{path}.{name}")
                };
                places(
                    a.get(name).unwrap_or(&Value::Null),
                    b.get(name).unwrap_or(&Value::Null),
                    &inner,
                    out,
                );
            }
        }
        _ => out.push(path.to_string()),
    }
}

/// When Helios received each row of a batch of events.
fn logged(batch: &RecordBatch) -> Result<Vec<i64>> {
    let metadata = batch
        .column_by_name("metadata")
        .and_then(|column| column.as_any().downcast_ref::<StructArray>())
        .context("events have no metadata")?;
    let times = metadata
        .column_by_name("logged_time")
        .context("events do not say when they were received")?;
    let times = cast(times, &DataType::Timestamp(TimeUnit::Microsecond, None))?;
    let times = times
        .as_any()
        .downcast_ref::<TimestampMicrosecondArray>()
        .context("the time an event was received is not a time")?;
    Ok((0..times.len())
        .map(|row| {
            if times.is_valid(row) {
                times.value(row)
            } else {
                i64::MIN
            }
        })
        .collect())
}

/// A batch of events with each said to have been received when it says
/// it happened: history, taken as it happened (DESIGN 6.7).
fn as_it_happened(batch: RecordBatch) -> Result<RecordBatch> {
    let schema = batch.schema();
    let at = schema
        .index_of("metadata")
        .context("events have no metadata")?;
    let metadata = batch
        .column(at)
        .as_any()
        .downcast_ref::<StructArray>()
        .context("events have no metadata")?;
    let time = batch
        .column_by_name("time")
        .context("events have no time")?;
    let (fields, mut columns, nulls) = metadata.clone().into_parts();
    let logged = fields
        .iter()
        .position(|field| field.name() == "logged_time")
        .context("events do not say when they were received")?;
    columns[logged] = cast(time, fields[logged].data_type())?;
    let metadata = StructArray::try_new(fields, columns, nulls)?;
    let mut all = batch.columns().to_vec();
    all[at] = Arc::new(metadata);
    Ok(RecordBatch::try_new(schema, all)?)
}

/// One dataset's events, in the order they were received.
pub(crate) struct Feed {
    pub(crate) dataset: String,
    stream: SendableRecordBatchStream,
    /// Whether each event is taken as received when it happened, whenever
    /// it was in truth received.
    happened: bool,
    /// The batch being taken from, when each of its rows was received,
    /// and the row to take next.
    at: Option<(RecordBatch, Vec<i64>, usize)>,
    pub(crate) events: u64,
}

impl Feed {
    /// A feed of what a query gives, which must give it in the order of
    /// the clock it is taken by: when each was received, or, for history
    /// taken as it happened, when each happened.
    pub(crate) fn of(dataset: &str, stream: SendableRecordBatchStream, happened: bool) -> Feed {
        Feed {
            dataset: dataset.to_string(),
            stream,
            happened,
            at: None,
            events: 0,
        }
    }

    /// Has a row ready if there is one left. False at the end.
    async fn fill(&mut self) -> Result<bool> {
        loop {
            if let Some((_, times, next)) = &self.at
                && *next < times.len()
            {
                return Ok(true);
            }
            match self.stream.next().await {
                None => {
                    self.at = None;
                    return Ok(false);
                }
                Some(batch) => {
                    let batch = match self.happened {
                        true => as_it_happened(batch?)?,
                        false => batch?,
                    };
                    let times = logged(&batch)?;
                    self.at = Some((batch, times, 0));
                }
            }
        }
    }

    fn next_time(&self) -> i64 {
        match &self.at {
            Some((_, times, next)) => times[*next],
            None => i64::MAX,
        }
    }

    /// Takes the rows received no later than `until` and within one step
    /// of the first of them, and says when the first and the last of them
    /// were.
    fn take(&mut self, until: i64) -> (RecordBatch, i64, i64) {
        let (batch, times, next) = self.at.as_mut().expect("a feed with a row ready");
        let from = *next;
        let until = until.min(times[from].saturating_add(STEP));
        let mut to = from + 1;
        while to < times.len() && times[to] <= until {
            to += 1;
        }
        *next = to;
        self.events += (to - from) as u64;
        (batch.slice(from, to - from), times[from], times[to - 1])
    }
}

/// The events of one dataset that a derivation reads, from `span.0` to
/// before `span.1`. A derived event is counted when it was told of, and
/// is one event however often it was: the telling its reader takes. Any
/// other is given in the order it was received, or, where `happened`, in
/// the order it happened and as if it had been received then.
pub(crate) async fn feed(
    api: &Api,
    tables: &HashMap<String, String>,
    (dataset, takes): (&str, Takes),
    (read_from, read_to): (i64, i64),
    memory: &helios_query::Limits,
    happened: bool,
) -> Result<Feed> {
    let table = tables
        .get(dataset)
        .with_context(|| format!("no table holds {dataset}"))?;
    let is_derived = api.core.derivations.table(dataset).is_some();
    let sql = if is_derived {
        let telling = match takes {
            Takes::Final => "helios.is_open = false",
            Takes::First => "(helios.is_open = true OR helios.revision <= 1)",
        };
        format!(
            "SELECT * FROM \"{table}\" WHERE metadata.logged_time >= \
             to_timestamp_micros({read_from}) AND metadata.logged_time < \
             to_timestamp_micros({read_to}) AND {telling} ORDER BY metadata.logged_time"
        )
    } else {
        let order = match happened {
            true => "time",
            false => "metadata.logged_time",
        };
        format!(
            "SELECT * FROM \"{table}\" WHERE time >= to_timestamp_micros({read_from}) \
             AND time < to_timestamp_micros({read_to}) ORDER BY {order}"
        )
    };
    let stream = helios_query::query(&api.core.store, &api.core.every_event, &sql, memory).await?;
    Ok(Feed::of(dataset, stream, happened && !is_derived))
}

/// Gives what the feeds hold to an engine in the order of their clock,
/// closing windows as the clock passes them and once more at `end`, and
/// hands on what is made. `read` counts the events given.
pub(crate) async fn run_through(
    feeds: &mut [Feed],
    mut engine: Engine,
    bounds: helios_types::TimeBounds,
    end: i64,
    read: &mut u64,
    mut made: impl FnMut(Vec<helios_derive::Made>) -> Result<()>,
) -> Result<Engine> {
    loop {
        let mut first: Option<usize> = None;
        for at in 0..feeds.len() {
            if feeds[at].fill().await?
                && first.is_none_or(|first| feeds[at].next_time() < feeds[first].next_time())
            {
                first = Some(at);
            }
        }
        let Some(first) = first else {
            break;
        };
        // As far as the next of any other, so that what was received
        // first is taken first.
        let until = feeds
            .iter()
            .enumerate()
            .filter(|(at, _)| *at != first)
            .map(|(_, feed)| feed.next_time())
            .min()
            .unwrap_or(i64::MAX);
        let (batch, first_at, last_at) = feeds[first].take(until);
        *read += batch.num_rows() as u64;
        let dataset = feeds[first].dataset.clone();
        let (back, told) = tokio::task::spawn_blocking(move || {
            // What the clock had closed before these came is closed
            // first, as it was when they arrived.
            let mut told = Vec::new();
            if first_at != i64::MIN {
                told.extend(engine.close(first_at.saturating_sub(1), bounds));
            }
            told.extend(engine.take(&dataset, &batch, bounds));
            if last_at != i64::MIN {
                told.extend(engine.close(last_at, bounds));
            }
            (engine, told)
        })
        .await?;
        engine = back;
        made(told)?;
    }
    // And what the clock has closed since, as it would have.
    let (engine, told) = tokio::task::spawn_blocking(move || {
        let told = engine.close(end, bounds);
        (engine, told)
    })
    .await?;
    made(told)?;
    Ok(engine)
}

/// The derivation compiled alone, against every dataset there is but its
/// own.
pub(crate) fn compiled(
    api: &Api,
    name: &str,
    text: &str,
    definition: Definition,
    ocsf: &str,
) -> Result<(Derivation, HashMap<String, String>), String> {
    let routes = api.core.routes.read().unwrap().clone();
    let mut readable: BTreeMap<String, Readable> = BTreeMap::new();
    let mut tables: HashMap<String, String> = HashMap::new();
    for target in &routes.targets {
        tables.insert(target.dataset.clone(), target.table.clone());
        let described = target.sigma.clone();
        readable.insert(
            target.dataset.clone(),
            Readable {
                described,
                level: 0,
            },
        );
    }
    for (table, made) in api.core.derivations.readable() {
        if made.described.name == definition.dataset {
            continue;
        }
        tables.insert(made.described.name.clone(), table);
        readable.insert(made.described.name.clone(), made);
    }
    if readable.contains_key(&definition.dataset) {
        return Err(format!(
            "{} is a dataset with a mapping, and not one to make",
            definition.dataset
        ));
    }
    let derivation = Derivation::compile(name, text, definition, ocsf, &readable)?;
    Ok((derivation, tables))
}

/// Runs a derivation over what is stored and sets what it makes beside
/// what its table holds, for the events that began from `from` to before
/// `to`. `text` is run in place of the pack's where it is given.
pub(crate) async fn rederive(
    api: &Api,
    who: &crate::people::Who,
    kept: &crate::derive::KeptDerivation,
    text: Option<&str>,
    happened: bool,
    from: i64,
    to: i64,
) -> Result<Report, NotReplayed> {
    if from >= to {
        return Err(NotReplayed::Cannot(
            "the time to replay from must be before the time to replay to".to_string(),
        ));
    }
    let name = kept.derivation.name(&kept.pack);
    let source = text.unwrap_or(&kept.derivation.source);
    let definition = match (text, &kept.derivation.of_rule) {
        (None, Some(of_rule)) => of_rule.clone(),
        _ => Definition::read(source).map_err(NotReplayed::Cannot)?,
    };
    // It reads what it is made from and what it made, and each is a
    // dataset of its own.
    let mut reads = definition.reads.all();
    reads.push(definition.dataset.as_str());
    if let Some(known) = who.kept_from(reads) {
        return Err(NotReplayed::Refused(crate::api::kept_from(who, known)));
    }
    if matches!(definition.kind, Kind::Interaction | Kind::Binding) {
        return Err(NotReplayed::Cannot(format!(
            "{name} makes rows of the table of {}, and not events; only what makes events is \
             derived again",
            definition.table().unwrap_or("edges")
        )));
    }
    let pack_makes = match &kept.derivation.of_rule {
        Some(of_rule) => Some(of_rule.dataset.clone()),
        None => Definition::read(&kept.derivation.source)
            .ok()
            .map(|pack| pack.dataset),
    };
    if pack_makes
        .as_ref()
        .is_some_and(|makes| *makes != definition.dataset)
    {
        return Err(NotReplayed::Cannot(format!(
            "the text makes {}, and {name} makes {}: a text run in place of a derivation makes \
             the dataset it does, so that the two can be compared",
            definition.dataset,
            pack_makes.unwrap_or_default()
        )));
    }
    let (derivation, tables) = compiled(api, &name, source, definition, &kept.ocsf)
        .map_err(|why| NotReplayed::Cannot(format!("it cannot run here: {why}")))?;
    let derivation = Arc::new(derivation);
    let definition = derivation.definition.clone();
    let now = helios_types::now_micros();

    // How long before and after: as long as it may hold anything, and for
    // what learns, as long as it learns.
    let held = match definition.kind {
        Kind::StateChange => definition.within.0.max(definition.learn().0),
        _ => definition.within.0,
    };
    let lead = held.saturating_add(definition.wait().0).min(LONGEST_LEAD);
    let tail = definition
        .within
        .0
        .saturating_add(definition.wait().0)
        .min(LONGEST_LEAD);
    let read_from = from.saturating_sub(lead);
    let read_to = to.saturating_add(tail).min(now.max(to));

    let Ok(_permit) = api.running.clone().try_acquire_owned() else {
        return Err(NotReplayed::Busy);
    };
    let started = Instant::now();
    let memory = helios_query::Limits {
        memory_bytes: Some(api.limits.memory_bytes),
    };
    let own: Option<(String, SchemaRef)> = api.core.derivations.table(&definition.dataset);
    // The columns an event made now is written in: the table's, and any
    // the text run fills that the table has not.
    let shape: Option<SchemaRef> = own.as_ref().map(|(_, schema)| {
        let mut columns = derivation.columns().clone();
        if let Some(ocsf) = helios_ocsf::schema(&kept.ocsf) {
            columns.merge(&Columns::from_fields(ocsf, schema.fields()));
        }
        Arc::new(Schema::new(columns.fields()))
    });
    let mut stored = Events::default();
    let mut made = Events::default();
    let mut read: Vec<Read> = Vec::new();
    let mut counts = helios_derive::Counts::default();
    let mut read_so_far = 0u64;

    let run = async {
        // What the table holds, for the time asked about.
        if let Some((table, _)) = &own {
            let sql = format!(
                "SELECT * FROM \"{table}\" WHERE time >= to_timestamp_micros({from}) \
                 AND time < to_timestamp_micros({to})"
            );
            let mut stream =
                helios_query::query(&api.core.store, &api.core.every_event, &sql, &memory).await?;
            while let Some(batch) = stream.next().await {
                stored.take(&batch?, false)?;
            }
        }

        // What it reads, each dataset in the order it was received.
        let mut feeds: Vec<Feed> = Vec::new();
        for dataset in definition.reads.all() {
            let span = (read_from, read_to);
            feeds.push(
                feed(
                    api,
                    &tables,
                    (dataset, definition.takes),
                    span,
                    &memory,
                    happened,
                )
                .await?,
            );
        }

        let engine = Engine::new(vec![derivation.clone()]);
        let engine = run_through(
            &mut feeds,
            engine,
            api.core.time_bounds,
            now,
            &mut read_so_far,
            |told| take_made(&mut made, told, &shape, from, to),
        )
        .await?;
        if let Some(running) = engine.running().first() {
            counts = running.counts().clone();
        }
        read.extend(feeds.iter().map(|feed| Read {
            dataset: feed.dataset.clone(),
            events: feed.events,
        }));
        anyhow::Ok(())
    };
    match tokio::time::timeout(TIMEOUT, run).await {
        Err(_) => {
            return Err(NotReplayed::OutOfTime(format!(
                "it had read {read_so_far} events after {} seconds and was stopped; ask for less \
                 time at once",
                TIMEOUT.as_secs()
            )));
        }
        Ok(Err(e)) => return Err(NotReplayed::Failed(e)),
        Ok(Ok(())) => {}
    }
    if stored.over || made.over {
        return Err(NotReplayed::Cannot(format!(
            "more than {MOST_EVENTS} events began in that time, which is the most that are \
             compared; ask for less time at once"
        )));
    }

    // Each event, by what became of it.
    let mut days: BTreeMap<i64, Day> = BTreeMap::new();
    fn day(days: &mut BTreeMap<i64, Day>, time: i64) -> &mut Day {
        days.entry(time.div_euclid(MICROS_A_DAY)).or_default()
    }
    let (mut same, mut changed, mut only_now, mut only_stored) = (0u64, 0u64, 0u64, 0u64);
    let mut samples = Samples::default();
    let mut wanted: Vec<(String, Option<Value>)> = Vec::new();
    let mut gone: Vec<String> = Vec::new();
    for (uid, now) in &made.by_uid {
        day(&mut days, now.time).made += 1;
        match stored.by_uid.get(uid) {
            Some(was) if was.hash == now.hash => {
                same += 1;
                day(&mut days, now.time).same += 1;
            }
            Some(_) => {
                changed += 1;
                day(&mut days, now.time).changed += 1;
                if wanted.len() < SAMPLES && now.whole.is_some() {
                    wanted.push((uid.clone(), now.whole.clone()));
                }
            }
            None => {
                only_now += 1;
                day(&mut days, now.time).only_now += 1;
                if samples.only_now.len() < SAMPLES
                    && let Some(whole) = &now.whole
                {
                    samples.only_now.push(whole.clone());
                }
            }
        }
    }
    for (uid, was) in &stored.by_uid {
        day(&mut days, was.time).stored += 1;
        if !made.by_uid.contains_key(uid) {
            only_stored += 1;
            day(&mut days, was.time).only_stored += 1;
            if gone.len() < SAMPLES {
                gone.push(uid.clone());
            }
        }
    }
    // The stored side of what is shown, read back by id.
    let mut stored_versions: BTreeMap<String, u64> = BTreeMap::new();
    if let Some((table, _)) = &own {
        let sql = format!(
            "SELECT metadata.product.feature.version AS version, \
             count(DISTINCT metadata.uid) AS events FROM \"{table}\" WHERE time >= \
             to_timestamp_micros({from}) AND time < to_timestamp_micros({to}) GROUP BY 1"
        );
        for row in rows(api, &sql, &memory)
            .await
            .map_err(NotReplayed::Failed)?
        {
            let version = row["version"].as_str().unwrap_or("unknown").to_string();
            stored_versions.insert(version, row["events"].as_u64().unwrap_or(0));
        }
        let ids: Vec<&String> = wanted.iter().map(|(uid, _)| uid).chain(&gone).collect();
        if !ids.is_empty() {
            let list: Vec<String> = ids
                .iter()
                .filter(|uid| uid.bytes().all(|byte| byte.is_ascii_hexdigit()))
                .map(|uid| format!("'{uid}'"))
                .collect();
            let sql = format!(
                "SELECT * FROM \"{table}\" WHERE time >= to_timestamp_micros({from}) AND time < \
                 to_timestamp_micros({to}) AND metadata.uid IN ({})",
                list.join(", ")
            );
            let mut newest: HashMap<String, (i64, Value)> = HashMap::new();
            for row in rows(api, &sql, &memory)
                .await
                .map_err(NotReplayed::Failed)?
            {
                let Some(uid) = row["metadata"]["uid"].as_str().map(str::to_string) else {
                    continue;
                };
                let revision = row[helios_ocsf::EXTENSION]["revision"]
                    .as_i64()
                    .unwrap_or(0);
                if newest.get(&uid).is_none_or(|(held, _)| *held <= revision) {
                    newest.insert(uid, (revision, row));
                }
            }
            for (uid, now) in wanted {
                let (Some((_, was)), Some(now)) = (newest.remove(&uid), now) else {
                    continue;
                };
                let mut differs_in = Vec::new();
                places(&compared(&was), &compared(&now), "", &mut differs_in);
                samples.changed.push(Changed {
                    uid,
                    differs_in,
                    stored: was,
                    now,
                });
            }
            for uid in gone {
                if let Some((_, was)) = newest.remove(&uid) {
                    samples.only_stored.push(was);
                }
            }
        }
    }

    let mut notes = Vec::new();
    if own.is_none() {
        notes.push(format!(
            "no table holds {}: nothing it made is stored, and everything it makes is new",
            definition.dataset
        ));
    }
    if definition.kind == Kind::StateChange {
        notes.push(format!(
            "it began with nothing at {}, where the one that is running has held what it \
             learnt for as long as it has run: what is new or usual to it may differ for that \
             alone",
            rfc3339(read_from)
        ));
    }
    let open = made.by_uid.values().filter(|one| one.open).count();
    if open > 0 {
        notes.push(format!(
            "{open} of the events it makes are still open at {}, and will be told of again: one \
             told of while open says as much as there was when it was told of, which is as the \
             events happened to arrive together, and may differ from the stored for that alone",
            rfc3339(read_to)
        ));
    }
    if happened {
        notes.push(
            "events were taken in the order they happened, each as if it had been received \
             then, as history is taken in: what was made as they arrived was made of those \
             that came in time, and may differ for that alone"
                .to_string(),
        );
    } else if counts.missed > 0 || counts.late > 0 {
        notes.push(
            "events are taken in the order they were received, as they were when they arrived; \
             which were too late for their window is judged the same way, and is counted below"
                .to_string(),
        );
    }
    let version = derivation.version.clone();
    Ok(Report {
        derivation: name,
        title: definition.title.clone(),
        kind: definition.kind.as_str().to_string(),
        dataset: definition.dataset.clone(),
        as_the_pack_has_it: version == helios_derive::derivation::version(&kept.derivation.source),
        as_it_happened: happened,
        version,
        stored_versions,
        from: rfc3339(from),
        to: rfc3339(to),
        read_from: rfc3339(read_from),
        read_to: rfc3339(read_to),
        reads: read,
        made: made.by_uid.len() as u64,
        stored: stored.by_uid.len() as u64,
        same,
        changed,
        only_now,
        only_stored,
        days: days
            .into_iter()
            .map(|(at, mut day)| {
                day.day = rfc3339(at * MICROS_A_DAY)[..10].to_string();
                day
            })
            .collect(),
        samples,
        counts,
        notes,
        seconds: started.elapsed().as_secs_f64(),
    })
}

/// Takes up what the derivation made: the events that began in the time
/// asked about, in the columns their table has, so that one made now is
/// written as one stored is.
fn take_made(
    made: &mut Events,
    told: Vec<helios_derive::Made>,
    shape: &Option<SchemaRef>,
    from: i64,
    to: i64,
) -> Result<()> {
    for told in told {
        let batch = match shape {
            Some(schema) => {
                helios_store::conform(told.batch.schema().fields(), told.batch.columns(), schema)?
            }
            None => told.batch,
        };
        let times = batch
            .column_by_name("time")
            .context("events have no time column")?;
        let times = cast(times, &DataType::Timestamp(TimeUnit::Microsecond, None))?;
        let times = times
            .as_any()
            .downcast_ref::<TimestampMicrosecondArray>()
            .ok_or_else(|| anyhow!("the time of an event is not a time"))?;
        let within: arrow::array::BooleanArray = (0..batch.num_rows())
            .map(|row| Some(times.is_valid(row) && (from..to).contains(&times.value(row))))
            .collect();
        let batch = arrow::compute::filter_record_batch(&batch, &within)?;
        if batch.num_rows() > 0 {
            made.take(&batch, true)?;
        }
    }
    Ok(())
}

/// The rows a query gives, each as JSON.
async fn rows(api: &Api, sql: &str, memory: &helios_query::Limits) -> Result<Vec<Value>> {
    let mut stream =
        helios_query::query(&api.core.store, &api.core.every_event, sql, memory).await?;
    let mut lines = Vec::new();
    while let Some(batch) = stream.next().await {
        crate::api::write_jsonl(&mut lines, &batch?)?;
    }
    lines
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| Ok(serde_json::from_slice(line)?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn what_is_not_compared_is_left_out_and_the_rest_is_found() {
        let stored = json!({
            "time": "2026-12-30T10:00:00Z",
            "count": 3,
            "metadata": {
                "uid": "ab",
                "logged_time": "2026-12-30T10:00:09Z",
                "product": {"feature": {"name": "sshd/quick", "version": "one"}},
            },
            "helios": {"revision": 1, "key": {"user": "root"}},
        });
        let mut now = stored.clone();
        now["metadata"]["logged_time"] = json!("2027-01-01T00:00:00Z");
        now["metadata"]["product"]["feature"]["version"] = json!("two");
        assert_eq!(hash(&stored), hash(&now));

        now["count"] = json!(4);
        now["helios"]["key"]["user"] = json!("admin");
        now["severity_id"] = json!(2);
        assert_ne!(hash(&stored), hash(&now));
        let mut differs = Vec::new();
        places(&compared(&stored), &compared(&now), "", &mut differs);
        assert_eq!(differs, ["count", "helios.key.user", "severity_id"]);
    }

    #[test]
    fn an_event_taken_as_it_happened_says_it_was_received_then() {
        use arrow::array::{ArrayRef, StringArray};
        use arrow::datatypes::{Field, Fields};
        let time = DataType::Timestamp(TimeUnit::Microsecond, Some("UTC".into()));
        let inner = Fields::from(vec![
            Field::new("logged_time", time.clone(), true),
            Field::new("uid", DataType::Utf8, true),
        ]);
        let at = |micros: Vec<i64>| -> ArrayRef {
            Arc::new(TimestampMicrosecondArray::from(micros).with_timezone("UTC"))
        };
        let metadata = StructArray::try_new(
            inner.clone(),
            vec![
                at(vec![9_000_000_000, 9_000_000_001]),
                Arc::new(StringArray::from(vec!["a", "b"])),
            ],
            None,
        )
        .unwrap();
        let schema = Arc::new(Schema::new(vec![
            Field::new("time", time, false),
            Field::new("metadata", DataType::Struct(inner), false),
        ]));
        let batch = RecordBatch::try_new(schema, vec![at(vec![5, 70_000_000]), Arc::new(metadata)])
            .unwrap();
        // Both came a long time after they happened.
        assert_eq!(logged(&batch).unwrap(), [9_000_000_000, 9_000_000_001]);
        let happened = as_it_happened(batch.clone()).unwrap();
        assert_eq!(logged(&happened).unwrap(), [5, 70_000_000]);
        // And nothing else of them is changed.
        assert_eq!(happened.schema(), batch.schema());
        assert_eq!(happened.column(0), batch.column(0));
        let metadata = happened.column(1).as_any().downcast_ref::<StructArray>();
        assert_eq!(
            metadata.unwrap().column(1),
            batch
                .column(1)
                .as_any()
                .downcast_ref::<StructArray>()
                .unwrap()
                .column(1)
        );
    }

    #[test]
    fn a_time_is_read_with_a_zone_and_without() {
        assert_eq!(micros("1970-01-01T00:00:01Z"), Some(1_000_000));
        assert_eq!(micros("1970-01-01T00:00:01.5"), Some(1_500_000));
        assert_eq!(micros("yesterday"), None);
    }
}
