//! Taking history in: a derivation run over what is stored as it
//! happened, and what it makes written (DESIGN 6.7).
//!
//! A derivation makes its events of records as they arrive, and one that
//! arrives long after it happened is too late for its window: it is kept
//! and counted, and nothing is made of it. So a month of old logs sent
//! today is a month of events with no edges, no counts and no sequences.
//! This is the door for them. The events a derivation reads are taken from
//! their tables in the order they happened, each as if it had been
//! received when it happened, and given to the derivation as the pack now
//! has it, starting with nothing held. What that makes, and the table does
//! not already hold, is written.
//!
//! It is the same run as deriving again (`rederive`), by another clock and
//! with another end: that one sets what is made beside what is stored and
//! writes nothing, and this one writes what is not stored and changes
//! nothing that is. An event is known by its id, which is the same
//! however and whenever it is made, so asking twice writes once.
//!
//! Nothing is said of what is written. No rule, baseline or pattern is
//! asked about it, nothing is published in the feeds, and nothing that
//! reads the dataset is given it: history taken in is there to be read,
//! and what reads it is loaded after it.

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{Context, Result, anyhow};
use arrow::array::{Array, BooleanArray, RecordBatch, StringArray, StructArray};
use arrow::array::{ArrayRef, TimestampMicrosecondArray};
use arrow::compute::cast;
use arrow::datatypes::{DataType, SchemaRef, TimeUnit};
use futures::StreamExt;
use helios_derive::define::Takes;
use helios_derive::{Definition, Derivation, Engine, Kind};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::api::Api;
use crate::rederive::{LONGEST_LEAD, Read, TIMEOUT, compiled, feed, rfc3339, run_through};
use crate::replay::NotReplayed;

/// The most rows written at one asking.
const MOST_ROWS: usize = 500_000;
/// The most events of the table that are held to be known by, at one
/// asking.
const MOST_HELD: usize = 2_000_000;
/// How many askings are remembered.
const MOST_KEPT: usize = 1_000;
const FILE: &str = "history.json";

/// One asking at a time: two at once could each write what the other does.
static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// What is asked.
pub(crate) struct Asked<'a> {
    /// Who asks, as they are recorded.
    pub by: &'a str,
    pub note: &'a str,
    /// Whether to write. Where not, what would be written is only said.
    pub write: bool,
    pub from: i64,
    pub to: i64,
}

/// What taking history in came to.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Loaded {
    pub derivation: String,
    pub title: String,
    pub kind: String,
    /// What it makes: its dataset, or the table of edges.
    pub dataset: String,
    /// The text that was run: the pack's.
    pub version: String,
    /// The events made are those that began from this, to before that.
    pub from: String,
    pub to: String,
    /// What was read to make them: from this, to before that.
    pub read_from: String,
    pub read_to: String,
    pub reads: Vec<Read>,
    /// The bindings that ran beside it, so that a name means in what is
    /// made what it meant when it was used.
    pub names_by: Vec<String>,
    /// The events it makes of that, that began in the time asked about.
    pub made: u64,
    /// Of those, the ones the table already held. They are left as they
    /// are.
    pub held: u64,
    /// Of those, the ones the table did not hold.
    pub new: u64,
    /// The rows those are: an event told of more than once is a row each
    /// time.
    pub rows: u64,
    /// Whether the rows were written. Where not, this is what would be.
    pub written: bool,
    pub by: String,
    pub note: String,
    /// When it was asked.
    pub at: String,
    /// What became of the events it read: those left out, and why.
    pub counts: Value,
    /// What a reader should know before trusting what was written.
    pub notes: Vec<String>,
    pub seconds: f64,
}

/// What history has been taken in, as the file in the data directory says.
pub struct History {
    path: PathBuf,
    loaded: Mutex<Vec<Loaded>>,
}

impl History {
    /// Reads what was taken in before. A file that cannot be read is an
    /// error: it is the only account of which rows were not made as their
    /// events arrived.
    pub fn open(dir: &Path) -> Result<History> {
        let path = dir.join(FILE);
        let loaded = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("reading {}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        Ok(History {
            path,
            loaded: Mutex::new(loaded),
        })
    }

    /// Every asking that wrote anything, the oldest first.
    pub fn list(&self) -> Vec<Loaded> {
        self.loaded.lock().unwrap().clone()
    }

    fn keep(&self, one: &Loaded) -> Result<()> {
        let mut loaded = self.loaded.lock().unwrap();
        loaded.push(one.clone());
        let over = loaded.len().saturating_sub(MOST_KEPT);
        loaded.drain(..over);
        let mut text = serde_json::to_vec_pretty(&*loaded)?;
        text.push(b'\n');
        let coming = self.path.with_extension("json.coming");
        std::fs::write(&coming, &text).with_context(|| format!("writing {}", coming.display()))?;
        std::fs::File::open(&coming)?.sync_all()?;
        std::fs::rename(&coming, &self.path)
            .with_context(|| format!("writing {}", self.path.display()))?;
        Ok(())
    }
}

/// The rows made that are to be written, and the events they are of.
#[derive(Default)]
struct Made {
    rows: Vec<RecordBatch>,
    count: usize,
    new: HashSet<String>,
    /// Those made that the table already held.
    held: HashSet<String>,
    over: bool,
}

/// A column of a batch as microseconds.
fn micros(column: &ArrayRef) -> Result<TimestampMicrosecondArray> {
    let times = cast(column, &DataType::Timestamp(TimeUnit::Microsecond, None))?;
    times
        .as_any()
        .downcast_ref::<TimestampMicrosecondArray>()
        .cloned()
        .ok_or_else(|| anyhow!("a time is not a time"))
}

/// A column of a batch as text.
fn texts(column: &ArrayRef) -> Result<StringArray> {
    let texts = cast(column, &DataType::Utf8)?;
    texts
        .as_any()
        .downcast_ref::<StringArray>()
        .cloned()
        .ok_or_else(|| anyhow!("an id is not text"))
}

/// The id of each row of a batch of what a derivation makes: a row of the
/// table of edges says it at `uid`, and an event in its metadata.
fn ids(batch: &RecordBatch) -> Result<StringArray> {
    if let Some(uid) = batch.column_by_name("uid") {
        return texts(uid);
    }
    let metadata = batch
        .column_by_name("metadata")
        .and_then(|column| column.as_any().downcast_ref::<StructArray>())
        .context("what was made has no metadata")?;
    texts(
        metadata
            .column_by_name("uid")
            .context("what was made has no id")?,
    )
}

impl Made {
    /// Takes up what the derivation made: the rows of events that began
    /// in the time asked about and that the table does not hold, in the
    /// table's columns.
    fn take(
        &mut self,
        told: Vec<helios_derive::Made>,
        dataset: &str,
        schema: &SchemaRef,
        known: &HashSet<String>,
        (from, to): (i64, i64),
    ) -> Result<()> {
        for told in told {
            // What a binding that ran beside it made is not its own.
            if told.dataset != dataset {
                continue;
            }
            let batch = told.batch;
            let times = micros(
                batch
                    .column_by_name("time")
                    .context("what was made has no time")?,
            )?;
            let ids = ids(&batch)?;
            let mut wanted = Vec::with_capacity(batch.num_rows());
            for row in 0..batch.num_rows() {
                let began = times.is_valid(row) && (from..to).contains(&times.value(row));
                if !began || !ids.is_valid(row) {
                    wanted.push(false);
                    continue;
                }
                let id = ids.value(row);
                if known.contains(id) {
                    if !self.held.contains(id) {
                        self.held.insert(id.to_string());
                    }
                    wanted.push(false);
                    continue;
                }
                if !self.new.contains(id) {
                    self.new.insert(id.to_string());
                }
                wanted.push(true);
            }
            let wanted = BooleanArray::from(wanted);
            let batch = arrow::compute::filter_record_batch(&batch, &wanted)?;
            if batch.num_rows() == 0 {
                continue;
            }
            self.count += batch.num_rows();
            if self.count > MOST_ROWS {
                self.over = true;
                self.rows.clear();
                continue;
            }
            self.rows.push(helios_store::conform(
                batch.schema().fields(),
                batch.columns(),
                schema,
            )?);
        }
        Ok(())
    }
}

/// The ids of what the table holds of a derivation, from `from` to before
/// `to`. `None` where there are more than are held at once.
async fn known(
    api: &Api,
    (table, name, is_edges): (&str, &str, bool),
    (from, to): (i64, i64),
    memory: &helios_query::Limits,
) -> Result<Option<HashSet<String>>> {
    let within =
        format!("time >= to_timestamp_micros({from}) AND time < to_timestamp_micros({to})");
    let sql = match is_edges {
        true => format!(
            "SELECT uid FROM \"{table}\" WHERE derivation = '{}' AND {within}",
            name.replace('\'', "''")
        ),
        false => format!("SELECT DISTINCT metadata.uid AS uid FROM \"{table}\" WHERE {within}"),
    };
    let mut stream =
        helios_query::query(&api.core.store, &api.core.every_event, &sql, memory).await?;
    let mut known = HashSet::new();
    while let Some(batch) = stream.next().await {
        let batch = batch?;
        let ids = texts(batch.column(0))?;
        for row in 0..ids.len() {
            if ids.is_valid(row) {
                known.insert(ids.value(row).to_string());
            }
        }
        if known.len() > MOST_HELD {
            return Ok(None);
        }
    }
    Ok(Some(known))
}

/// Runs a derivation over what is stored as it happened and writes what
/// it makes that its table does not hold, for the events that began from
/// `from` to before `to`.
pub(crate) async fn backfill(
    api: &Api,
    who: &crate::people::Who,
    kept: &crate::derive::KeptDerivation,
    asked: &Asked<'_>,
) -> Result<Loaded, NotReplayed> {
    let (from, to) = (asked.from, asked.to);
    if from >= to {
        return Err(NotReplayed::Cannot(
            "the time to take history in from must be before the time to take it in to".to_string(),
        ));
    }
    let name = kept.derivation.name(&kept.pack);
    let source = &kept.derivation.source;
    let definition = match &kept.derivation.of_rule {
        Some(of_rule) => of_rule.clone(),
        None => Definition::read(source).map_err(NotReplayed::Cannot)?,
    };
    if definition.kind == Kind::Binding {
        return Err(NotReplayed::Cannot(format!(
            "{name} says what a name means, and what names meant is learnt as it is said: history \
             is not taken into it. What makes events or edges of the same time has it run beside \
             it, so that a name in them means what it did"
        )));
    }
    // It reads what it is made from and what it made. An interaction's
    // rows are the graph's.
    let is_edges = definition.kind == Kind::Interaction;
    let mut reads = definition.reads.all();
    reads.push(match is_edges {
        true => helios_query::GRAPH,
        false => definition.dataset.as_str(),
    });
    if let Some(known) = who.kept_from(reads) {
        return Err(NotReplayed::Refused(crate::api::kept_from(who, known)));
    }
    let Some((table, schema)) = api.core.derivations.table(&definition.dataset) else {
        return Err(NotReplayed::Cannot(format!(
            "{name} is not running, and no table is kept for what it makes: see why in the list \
             of derivations"
        )));
    };
    let (derivation, tables) = compiled(api, &name, source, definition, &kept.ocsf)
        .map_err(|why| NotReplayed::Cannot(format!("it cannot run here: {why}")))?;
    let derivation = Arc::new(derivation);
    let definition = derivation.definition.clone();
    // What says what names mean runs beside it, over the same time.
    let bindings: Vec<Arc<Derivation>> = api.core.derivations.bindings();
    let now = helios_types::now_micros();

    // How long before and after: as long as anything may be held, and for
    // what learns, as long as it learns.
    let held = match definition.kind {
        Kind::StateChange => definition.within.0.max(definition.learn().0),
        _ => definition.within.0,
    };
    let lead = held.saturating_add(definition.wait().0).min(LONGEST_LEAD);
    // A name means what it was last said to for as long as its binding
    // lasts, so what says so is read from that long before.
    let lead_of = |one: &Derivation| match one.definition.kind {
        Kind::Binding => one
            .definition
            .within
            .0
            .saturating_add(one.definition.wait().0)
            .min(LONGEST_LEAD),
        _ => lead,
    };
    let tail = definition
        .within
        .0
        .saturating_add(definition.wait().0)
        .min(LONGEST_LEAD);
    // History is what the running derivation is done with: everything
    // received in time for it has been taken, and its windows are closed.
    let taken = match api.core.roles.ingest {
        true => api
            .core
            .taken_through
            .load(std::sync::atomic::Ordering::Relaxed),
        false => now,
    };
    let done = now
        .min(taken)
        .saturating_sub(api.core.slack())
        .saturating_sub(tail);
    if to > done {
        return Err(NotReplayed::Cannot(format!(
            "what began after {} may still be made as its events arrive, and is not history yet: \
             take it in to that time or before",
            rfc3339(done)
        )));
    }
    let read_to = to.saturating_add(tail);
    // Every dataset read, once, and from how long before: by it, and by
    // what names things.
    let mut wanted: Vec<(&str, Takes, i64)> = Vec::new();
    for one in bindings.iter().chain([&derivation]) {
        for dataset in one.definition.reads.all() {
            match wanted.iter_mut().find(|(held, _, _)| *held == dataset) {
                Some((_, _, before)) => *before = (*before).max(lead_of(one)),
                None => wanted.push((dataset, one.definition.takes, lead_of(one))),
            }
        }
    }
    let read_from =
        from.saturating_sub(wanted.iter().map(|(_, _, lead)| *lead).fold(lead, i64::max));

    let Ok(_permit) = api.running.clone().try_acquire_owned() else {
        return Err(NotReplayed::Busy);
    };
    let _one = ONE.lock().await;
    let started = Instant::now();
    let memory = helios_query::Limits {
        memory_bytes: Some(api.limits.memory_bytes),
    };
    let mut made = Made::default();
    let mut read: Vec<Read> = Vec::new();
    let mut counts = helios_derive::Counts::default();
    let mut read_so_far = 0u64;
    let mut too_many_held = false;

    let run = async {
        // The table is asked what it holds once it holds all there is.
        api.core.flush().await?;
        let span = (from.saturating_sub(lead), read_to);
        let Some(known) = known(api, (&table, &name, is_edges), span, &memory).await? else {
            too_many_held = true;
            return anyhow::Ok(());
        };
        let mut feeds = Vec::new();
        for (dataset, takes, lead) in &wanted {
            let span = (from.saturating_sub(*lead), read_to);
            feeds.push(feed(api, &tables, (dataset, *takes), span, &memory, true).await?);
        }
        let mut all: Vec<Arc<Derivation>> = bindings.clone();
        all.push(derivation.clone());
        all.sort_by_key(|one| one.level);
        let engine = Engine::new(all);
        let dataset = definition.dataset.clone();
        let engine = run_through(
            &mut feeds,
            engine,
            api.core.time_bounds,
            now,
            &mut read_so_far,
            |told| made.take(told, &dataset, &schema, &known, (from, to)),
        )
        .await?;
        if let Some(running) = engine
            .running()
            .iter()
            .find(|running| running.derivation.name == name)
        {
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
                "it had read {read_so_far} events after {} seconds and was stopped, with nothing \
                 written; ask for less time at once",
                TIMEOUT.as_secs()
            )));
        }
        Ok(Err(e)) => return Err(NotReplayed::Failed(e)),
        Ok(Ok(())) => {}
    }
    if too_many_held {
        return Err(NotReplayed::Cannot(format!(
            "the table holds more than {MOST_HELD} events of that time, which is the most that \
             are held to know what is new; ask for less time at once"
        )));
    }
    if made.over {
        return Err(NotReplayed::Cannot(format!(
            "it makes {} rows the table does not hold, and the most written at once is \
             {MOST_ROWS}; nothing was written. Ask for less time at once",
            made.count
        )));
    }

    let rows = made.count as u64;
    let written = asked.write && rows > 0;
    if written {
        let batches: Vec<(String, RecordBatch)> = made
            .rows
            .iter()
            .map(|batch| (table.clone(), batch.clone()))
            .collect();
        {
            // As every row is kept: with no segment half made.
            let _held = api.core.gate.lock().await;
            api.core
                .store
                .append(None, batches)
                .map_err(NotReplayed::Failed)?;
            // The graph is what the table of edges says. It takes them
            // and is asked nothing about them.
            if is_edges {
                for batch in &made.rows {
                    api.core.graph.take(batch);
                }
            }
        }
        api.core.flush().await.map_err(NotReplayed::Failed)?;
    }

    let mut notes = Vec::new();
    let names_by: BTreeSet<String> = bindings.iter().map(|one| one.name.clone()).collect();
    if definition.kind == Kind::StateChange {
        notes.push(format!(
            "it began with nothing at {}, where one that had been running would have held what \
             it learnt before: what is new or usual to it may differ for that alone",
            rfc3339(read_from)
        ));
    }
    if !made.held.is_empty() {
        notes.push(format!(
            "{} of the events it makes were in the table already and are left as they are, \
             whether or not they would be the same now",
            made.held.len()
        ));
    }
    if counts.missed > 0 || counts.late > 0 {
        notes.push(
            "events it reads that are themselves derived are taken when they were told of, and \
             those told of too late for their window are left out, and counted below"
                .to_string(),
        );
    }
    if written {
        notes.push(
            "nothing is said of what was written: no rule, baseline or pattern was asked about \
             it, it is not in the feeds, and what reads this dataset has not been given it"
                .to_string(),
        );
    }
    let loaded = Loaded {
        derivation: name,
        title: definition.title.clone(),
        kind: definition.kind.as_str().to_string(),
        dataset: definition.dataset.clone(),
        version: derivation.version.clone(),
        from: rfc3339(from),
        to: rfc3339(to),
        read_from: rfc3339(read_from),
        read_to: rfc3339(read_to),
        reads: read,
        names_by: names_by.into_iter().collect(),
        made: (made.new.len() + made.held.len()) as u64,
        held: made.held.len() as u64,
        new: made.new.len() as u64,
        rows,
        written,
        by: asked.by.to_string(),
        note: asked.note.to_string(),
        at: rfc3339(now),
        counts: serde_json::to_value(&counts).unwrap_or(Value::Null),
        notes,
        seconds: started.elapsed().as_secs_f64(),
    };
    if written && let Err(e) = api.core.history.keep(&loaded) {
        // The rows are kept. That they were is said here and not there.
        tracing::error!(
            derivation = loaded.derivation,
            "history was taken in, and that it was could not be recorded: {e:#}"
        );
    }
    Ok(loaded)
}

/// Every asking that wrote anything, for somebody who may read what it
/// wrote: the oldest first.
pub(crate) fn listed(api: &Api, who: &crate::people::Who) -> Vec<Loaded> {
    api.core
        .history
        .list()
        .into_iter()
        .filter(|one| {
            let wrote = match one.dataset == helios_graph::EDGES {
                true => helios_query::GRAPH,
                false => one.dataset.as_str(),
            };
            who.may_read(wrote)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use helios_graph::{Entity, Outcome, Predicate, Row};

    fn edge(uid: &str, time: i64) -> Row {
        Row {
            time,
            within: 60_000_000,
            subject: Entity::parse("user:ana").unwrap(),
            predicate: Predicate::AuthenticatedTo,
            object: Entity::parse("host:web-1").unwrap(),
            outcome: Outcome::Succeeded,
            count: 1,
            first: time + 1,
            last: time + 2,
            derivation: "sshd/user_to_host".to_string(),
            version: "0011223344556677".to_string(),
            reads: "[\"sshd\"]".to_string(),
            uid: uid.to_string(),
            subject_was: None,
            object_was: None,
        }
    }

    fn told(dataset: &str, rows: &[Row]) -> helios_derive::Made {
        helios_derive::Made {
            dataset: dataset.to_string(),
            batch: helios_graph::batch(rows).unwrap(),
        }
    }

    #[test]
    fn what_began_in_the_time_and_is_not_held_is_kept_and_the_rest_counted() {
        let schema: SchemaRef = Arc::new(arrow::datatypes::Schema::new(helios_graph::fields()));
        let known: HashSet<String> = HashSet::from(["held".to_string()]);
        let mut made = Made::default();
        let rows = [
            edge("before", 99),
            edge("held", 100),
            edge("new", 150),
            edge("after", 200),
        ];
        made.take(
            vec![
                told(helios_graph::EDGES, &rows),
                // Told of again, it is the same event and another row.
                told(helios_graph::EDGES, &rows[2..3]),
                // What ran beside it is not its own.
                told(helios_graph::BINDINGS, &[edge("theirs", 150)]),
            ],
            helios_graph::EDGES,
            &schema,
            &known,
            (100, 200),
        )
        .unwrap();
        assert_eq!(made.new, HashSet::from(["new".to_string()]));
        assert_eq!(made.held, HashSet::from(["held".to_string()]));
        assert_eq!(made.count, 2);
        assert!(!made.over);
        let (read, not_edges) = helios_graph::rows(&made.rows[0]).unwrap();
        assert_eq!((read.len(), not_edges), (1, 0));
        assert_eq!(read[0].uid, "new");
    }

    #[test]
    fn what_was_taken_in_is_kept_in_a_file_and_read_again() {
        let dir = tempfile::tempdir().unwrap();
        let history = History::open(dir.path()).unwrap();
        assert!(history.list().is_empty());
        let one = |rows: u64| Loaded {
            derivation: "sshd/user_to_host".to_string(),
            title: String::new(),
            kind: "interaction".to_string(),
            dataset: helios_graph::EDGES.to_string(),
            version: "0011223344556677".to_string(),
            from: "2026-12-01T00:00:00Z".to_string(),
            to: "2026-12-02T00:00:00Z".to_string(),
            read_from: "2026-11-30T23:58:30Z".to_string(),
            read_to: "2026-12-02T00:01:30Z".to_string(),
            reads: vec![Read {
                dataset: "sshd".to_string(),
                events: rows,
            }],
            names_by: Vec::new(),
            made: rows,
            held: 0,
            new: rows,
            rows,
            written: true,
            by: "ada".to_string(),
            note: String::new(),
            at: "2027-01-02T00:00:00Z".to_string(),
            counts: Value::Null,
            notes: Vec::new(),
            seconds: 0.5,
        };
        for rows in 0..(MOST_KEPT as u64 + 2) {
            history.keep(&one(rows)).unwrap();
        }
        // The oldest give way, and the file says what is held.
        let again = History::open(dir.path()).unwrap().list();
        assert_eq!(again.len(), MOST_KEPT);
        assert_eq!(again[0].rows, 2);
        assert_eq!(again.last().unwrap().rows, MOST_KEPT as u64 + 1);
        // A file that cannot be read is said, and not begun again over.
        std::fs::write(dir.path().join(FILE), "not json").unwrap();
        assert!(History::open(dir.path()).is_err());
    }
}
