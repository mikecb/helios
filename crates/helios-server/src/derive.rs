//! Derivations as the server runs them (DESIGN 6.4).
//!
//! Each derivation of the packs that compiles against the tables there are
//! is run over every batch of events as it is made, and what it makes is
//! kept in a table of its own, written and read as any dataset's is.
//!
//! What a derivation holds between events is kept in a file beside the
//! tables, written after each flush with the log segment it has taken
//! everything through. The log is only dropped as far as that, so a start
//! takes up what was held and is given every segment since. A window that
//! closed between a flush and the stop is closed again at the next start
//! and its event written again, with the id and the revision it had.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use arrow::array::RecordBatch;
use arrow::datatypes::{Fields, SchemaRef};
use helios_derive::{Counts, Engine, Refused, Snapshot, Source};
use helios_map::Columns;
use helios_store::{RESERVED, Store, conform};
use helios_types::TimeBounds;
use serde::Serialize;

use crate::route::{OCSF_PROPERTY, Routes, table_name};

/// The table property that names the derivation a table's events are made
/// by. A table that has it takes no records.
pub const DERIVATION_PROPERTY: &str = "helios.derivation";

const FILE: &str = "derivations.json";

/// A derivation as a pack keeps it.
#[derive(Debug, Clone)]
pub struct KeptDerivation {
    pub pack: String,
    pub ocsf: String,
    pub derivation: helios_derive::PackDerivation,
}

/// One derivation, as the API lists it.
#[derive(Debug, Clone, Serialize)]
pub struct Listed {
    pub name: String,
    pub pack: String,
    pub title: String,
    pub description: String,
    pub kind: String,
    /// The dataset its events are kept as, and the table that is.
    pub dataset: String,
    pub table: String,
    pub reads: Vec<String>,
    /// What its events are about.
    pub key: BTreeMap<String, String>,
    pub within: String,
    pub wait: String,
    pub level: u32,
    pub version: String,
    /// Whether it is running. Where it is not, `why` says.
    pub running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// How many groups it holds now, and the most it may.
    pub held: usize,
    pub most: usize,
    /// What has become of the events it read, since start.
    pub counts: Counts,
}

struct Inner {
    engine: Engine,
    /// For each dataset made: its table, and the table's columns.
    tables: HashMap<String, (String, SchemaRef)>,
    refused: Vec<Refused>,
    kept: Vec<KeptDerivation>,
    /// What was kept at the last stop, until it is taken up.
    waiting: Option<Snapshot>,
}

pub struct Derivations {
    path: PathBuf,
    /// This node's part of the groups, and whether it leads (DESIGN 15).
    sharing: Mutex<(helios_types::Share, bool)>,
    router: std::sync::RwLock<std::sync::Arc<helios_derive::Router>>,
    inner: Mutex<Inner>,
    /// The segment the file last written says everything is taken through.
    saved_through: Mutex<Option<u64>>,
}

impl Derivations {
    /// Reads what was kept at the last stop. A file that cannot be read is
    /// an error, and not a reason to begin with nothing: the log has been
    /// dropped as far as it says.
    pub fn open(dir: &Path) -> Result<Derivations> {
        let path = dir.join(FILE);
        let waiting: Option<Snapshot> = match std::fs::read(&path) {
            Ok(bytes) => Some(
                serde_json::from_slice(&bytes)
                    .with_context(|| format!("reading {}", path.display()))?,
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        Ok(Derivations {
            path,
            sharing: Mutex::new((helios_types::Share::WHOLE, true)),
            router: Default::default(),
            saved_through: Mutex::new(waiting.as_ref().and_then(|kept| kept.through)),
            inner: Mutex::new(Inner {
                engine: Engine::default(),
                tables: HashMap::new(),
                refused: Vec::new(),
                kept: Vec::new(),
                waiting,
            }),
        })
    }

    /// Says which part of the groups is this node's, and whether it leads
    /// the nodes that share them. Before the derivations are taken up.
    pub fn sharing(&self, share: helios_types::Share, leads: bool) {
        *self.sharing.lock().unwrap() = (share, leads);
    }

    /// Takes up the derivations of the packs: compiles each against the
    /// tables there are, makes or widens its table, and carries on from
    /// what the same derivation held before. Only for when no table has
    /// rows waiting to be written.
    ///
    /// Which of them cannot run is not said here, but by
    /// `say_which_cannot_run`, once the tables are those Helios will run
    /// with: at a start whose log holds records, the derivations are
    /// taken up for the replay before the packs' new tables can be made,
    /// and again after.
    pub async fn take_up(
        &self,
        store: &Store,
        kept: &[KeptDerivation],
        routes: &Routes,
    ) -> Result<()> {
        let mapped: BTreeMap<String, helios_detect::Dataset> = routes
            .targets
            .iter()
            .map(|target| (target.dataset.clone(), target.sigma.clone()))
            .collect();
        let sources: Vec<Source> = kept
            .iter()
            .map(|kept| kept.derivation.source(&kept.pack, &kept.ocsf))
            .collect();
        let (compiled, mut refused) = helios_derive::compile(&sources, &mapped);

        let mut tables = HashMap::new();
        let mut running = Vec::new();
        for derivation in compiled {
            // An interaction's rows go to the table of edges, and a
            // binding's to the table of bindings, which are there already
            // and are no derivation's own.
            if let Some(kept) = derivation.definition.table() {
                if let Some(schema) = store.schema(kept) {
                    tables.insert(kept.to_string(), (kept.to_string(), schema));
                    running.push(derivation);
                } else {
                    refused.push(Refused {
                        name: derivation.name.clone(),
                        why: format!("the table {kept} is not there"),
                    });
                }
                continue;
            }
            let dataset = derivation.definition.dataset.clone();
            let table = table_name(&dataset);
            let made = async {
                if RESERVED.contains(&table.as_str()) {
                    anyhow::bail!("{dataset} is a name Helios keeps");
                }
                let existing = store.tables().into_iter().find(|t| t.name == table);
                if let Some(existing) = &existing
                    && existing.properties.get(DERIVATION_PROPERTY) != Some(&derivation.name)
                {
                    anyhow::bail!(
                        "the table {table} is there already, and is not this derivation's"
                    );
                }
                let ocsf = sources
                    .iter()
                    .find(|source| source.name == derivation.name)
                    .map(|source| source.ocsf.clone())
                    .unwrap_or_else(|| helios_ocsf::CURRENT.to_string());
                // The table keeps the columns it had: an older telling of
                // the derivation may have filled ones this does not.
                let mut columns = derivation.columns().clone();
                if let (Some(existing), Some(schema)) = (&existing, helios_ocsf::schema(&ocsf)) {
                    columns.merge(&Columns::from_fields(schema, existing.schema.fields()));
                }
                let fields: Fields = columns.fields();
                let properties = HashMap::from([
                    (OCSF_PROPERTY.to_string(), ocsf),
                    (DERIVATION_PROPERTY.to_string(), derivation.name.clone()),
                ]);
                store
                    .ensure_table(&table, &dataset, &fields, properties)
                    .await
            }
            .await;
            match made {
                Ok(schema) => {
                    tables.insert(dataset, (table, schema));
                    running.push(derivation);
                }
                Err(e) => refused.push(Refused {
                    name: derivation.name.clone(),
                    why: format!("{e:#}"),
                }),
            }
        }

        let mut engine = Engine::new(running);
        let (share, leads) = *self.sharing.lock().unwrap();
        engine.sharing(share, leads);
        *self.router.write().unwrap() = std::sync::Arc::new(engine.router());
        let mut inner = self.inner.lock().unwrap();
        match inner.waiting.take() {
            Some(snapshot) => engine.restore(snapshot),
            None => engine.carry_on_from(std::mem::take(&mut inner.engine)),
        }
        inner.engine = engine;
        inner.tables = tables;
        inner.refused = refused;
        inner.kept = kept.to_vec();
        Ok(())
    }

    /// Says in the log which derivations cannot run, and why, and what
    /// those that run warn of: as they were last taken up.
    pub fn say_which_cannot_run(&self) {
        let inner = self.inner.lock().unwrap();
        for refused in &inner.refused {
            tracing::error!(
                derivation = refused.name,
                "a derivation cannot run: {}",
                refused.why
            );
        }
        for running in inner.engine.running() {
            for warning in &running.derivation.warnings {
                tracing::warn!(derivation = running.derivation.name, "{warning}");
            }
        }
    }

    /// Whether anything is running.
    pub fn is_empty(&self) -> bool {
        self.inner.lock().unwrap().engine.is_empty()
    }

    /// Whether any derivation reads this dataset.
    pub fn reads(&self, dataset: &str) -> bool {
        self.inner.lock().unwrap().engine.reads(dataset)
    }

    /// Says of each signal of a dataset's events which entities it
    /// concerns (DESIGN 9.5): what the event holds in the columns the
    /// dataset's interactions and bindings name entities by, or, where no
    /// pack names any, in the columns OCSF usually holds them in. A name
    /// that meant something when the event happened is what it meant.
    /// Signals that say already, and those that name none, are left.
    pub fn name_entities(&self, dataset: &str, signals: RecordBatch) -> RecordBatch {
        let inner = self.inner.lock().unwrap();
        let mut columns = inner.engine.entity_columns(dataset);
        if columns.is_empty() {
            columns = USUAL_ENTITIES
                .iter()
                .map(|(kind, column)| (*kind, column.to_string()))
                .collect();
        }
        match named(&signals, &columns, inner.engine.bindings()) {
            Ok(named) => named,
            Err(why) => {
                tracing::error!(dataset, "the entities of signals could not be said: {why}");
                signals
            }
        }
    }

    /// The last log segment whose events have been taken.
    pub fn through(&self) -> Option<u64> {
        self.inner.lock().unwrap().engine.through
    }

    /// Takes the events of one log segment, closes the windows that are
    /// over by `clock`, and records that the segment is taken. All at once,
    /// so that what is held is never part of a segment. Returns what was
    /// made, each batch with its table and in its table's columns.
    ///
    /// `elsewhere` are derived events other nodes made and kept, which
    /// reach whatever here reads their datasets.
    pub fn segment(
        &self,
        seq: u64,
        events: &[(&str, &[RecordBatch])],
        elsewhere: &[(String, Vec<RecordBatch>)],
        clock: Option<i64>,
        bounds: TimeBounds,
    ) -> Vec<Told> {
        let mut inner = self.inner.lock().unwrap();
        let inner = &mut *inner;
        let mut made = Vec::new();
        for (dataset, batches) in events {
            for batch in *batches {
                made.extend(inner.engine.take(dataset, batch, bounds));
            }
        }
        for (dataset, batches) in elsewhere {
            for batch in batches {
                made.extend(inner.engine.take_made(dataset, batch, bounds));
            }
        }
        if let Some(clock) = clock {
            made.extend(inner.engine.close(clock, bounds));
        }
        inner.engine.through = inner.engine.through.max(Some(seq));
        conformed(&inner.tables, made)
    }

    /// Closes the windows that are over by `now`.
    pub fn close(&self, now: i64, bounds: TimeBounds) -> Vec<Told> {
        let mut inner = self.inner.lock().unwrap();
        let inner = &mut *inner;
        let made = inner.engine.close(now, bounds);
        conformed(&inner.tables, made)
    }

    /// What a name meant at a time, with what it resolves to once every
    /// name on the way is followed, and what else it has lately meant.
    pub fn meant(&self, name: &helios_graph::Entity, at: i64) -> serde_json::Value {
        let inner = self.inner.lock().unwrap();
        let bindings = inner.engine.bindings();
        let time = |micros: i64| {
            chrono::DateTime::from_timestamp_micros(micros)
                .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::Micros, true))
        };
        let history: Vec<serde_json::Value> = bindings
            .history(name)
            .into_iter()
            .map(|meaning| {
                serde_json::json!({
                    "means": meaning.to.to_string(),
                    "since": time(meaning.since),
                    "until": time(meaning.until),
                    "said_by": meaning.by,
                })
            })
            .collect();
        serde_json::json!({
            "name": name.to_string(),
            "at": time(at),
            "means": bindings.meant(name, at).map(|meaning| meaning.to.to_string()),
            "resolves_to": bindings.resolve(name, at).map(|entity| entity.to_string()),
            "history": history,
        })
    }

    /// How many names mean something, and what became of what bindings
    /// said.
    pub fn bound(&self) -> serde_json::Value {
        let inner = self.inner.lock().unwrap();
        let bindings = inner.engine.bindings();
        serde_json::json!({
            "names": bindings.len(),
            "most_names": helios_graph::MOST_BOUND,
            "renewed": bindings.counts.renewed,
            "late": bindings.counts.late,
            "names_not_held": bindings.counts.over,
            "endings_not_theirs": bindings.counts.not_theirs,
        })
    }

    /// Says that Helios has only now begun to listen again, once the log
    /// has been given: what was not heard while it was stopped is not
    /// taken for what was not sent.
    pub fn resume(&self, now: i64) {
        self.inner.lock().unwrap().engine.resume(now);
    }

    /// The datasets whose events are published in the `events` feed: for
    /// each, the derivation that makes it.
    pub fn published(&self) -> HashMap<String, crate::feeds::Publisher> {
        let inner = self.inner.lock().unwrap();
        inner
            .engine
            .running()
            .iter()
            .filter(|running| running.derivation.definition.publish)
            .map(|running| {
                let derivation = &running.derivation;
                (
                    derivation.definition.dataset.clone(),
                    crate::feeds::Publisher {
                        name: derivation.name.clone(),
                        title: derivation.definition.title.clone(),
                        dataset: derivation.definition.dataset.clone(),
                    },
                )
            })
            .collect()
    }

    /// What the published rates were since this was last asked, as lines
    /// of the `series` feed.
    pub fn series(&self) -> Vec<crate::feeds::Line> {
        let mut inner = self.inner.lock().unwrap();
        inner
            .engine
            .points()
            .into_iter()
            .map(|(derivation, point)| {
                let names = derivation.definition.key.keys();
                crate::feeds::rate_line(&derivation.name, names, &point)
            })
            .collect()
    }

    /// The datasets the derivations make, for rules to be written on. Each
    /// is described with its table's columns, which are those the
    /// derivation fills and any an older telling of it did.
    pub fn places(&self) -> Vec<Place> {
        let inner = self.inner.lock().unwrap();
        let mut places: Vec<Place> = inner
            .engine
            .running()
            .iter()
            // Edges and bindings are not events, and no rule is written
            // on them.
            .filter(|running| running.derivation.definition.table().is_none())
            .filter_map(|running| {
                let mut described = running.derivation.readable().described;
                let (table, schema) = inner.tables.get(&described.name)?;
                described.columns = schema.fields().clone();
                Some(Place {
                    dataset: described.name.clone(),
                    table: table.clone(),
                    described,
                })
            })
            .collect();
        places.sort_by(|a, b| a.dataset.cmp(&b.dataset));
        places
    }

    /// A derivation a pack keeps, by the name it is known by: whether or
    /// not it is running.
    pub fn kept(&self, name: &str) -> Option<KeptDerivation> {
        let inner = self.inner.lock().unwrap();
        inner
            .kept
            .iter()
            .find(|kept| kept.derivation.name(&kept.pack) == name)
            .cloned()
    }

    /// Every dataset a running derivation makes as events, as another
    /// derivation would read it: with its table, and how deep it is.
    pub fn readable(&self) -> Vec<(String, helios_derive::Readable)> {
        let inner = self.inner.lock().unwrap();
        inner
            .engine
            .running()
            .iter()
            .filter(|running| running.derivation.definition.table().is_none())
            .filter_map(|running| {
                let mut readable = running.derivation.readable();
                let (table, schema) = inner.tables.get(&readable.described.name)?;
                readable.described.columns = schema.fields().clone();
                Some((table.clone(), readable))
            })
            .collect()
    }

    /// What says which of the nodes that share the deciding want an
    /// event, as the derivations are now.
    pub fn router(&self) -> std::sync::Arc<helios_derive::Router> {
        self.router.read().unwrap().clone()
    }

    /// The table a dataset made by a running derivation is kept in, and
    /// its columns.
    pub fn table(&self, dataset: &str) -> Option<(String, SchemaRef)> {
        self.inner.lock().unwrap().tables.get(dataset).cloned()
    }

    /// What is held now, to be written once the tables hold what it rests
    /// on.
    pub fn keep(&self) -> Snapshot {
        self.inner.lock().unwrap().engine.keep()
    }

    /// Writes what was held, in place of what was written before.
    pub fn save(&self, snapshot: &Snapshot) -> Result<()> {
        let mut text = serde_json::to_vec(snapshot)?;
        text.push(b'\n');
        let coming = self.path.with_extension("json.coming");
        std::fs::write(&coming, &text).with_context(|| format!("writing {}", coming.display()))?;
        std::fs::File::open(&coming)?.sync_all()?;
        std::fs::rename(&coming, &self.path)
            .with_context(|| format!("writing {}", self.path.display()))?;
        *self.saved_through.lock().unwrap() = snapshot.through;
        Ok(())
    }

    /// The segment the file last written says everything is taken through.
    pub fn saved_through(&self) -> Option<u64> {
        *self.saved_through.lock().unwrap()
    }

    /// Every derivation the packs have, running or not.
    pub fn list(&self) -> Vec<Listed> {
        let inner = self.inner.lock().unwrap();
        let mut listed = Vec::new();
        for kept in &inner.kept {
            let name = kept.derivation.name(&kept.pack);
            let running = inner
                .engine
                .running()
                .iter()
                .find(|running| running.derivation.name == name);
            let why = inner
                .refused
                .iter()
                .find(|refused| refused.name == name)
                .map(|refused| refused.why.clone());
            let version = helios_derive::derivation::version(&kept.derivation.source);
            let one = match (
                running,
                helios_derive::Definition::read(&kept.derivation.source),
            ) {
                (Some(running), _) => Some((
                    running.derivation.definition.clone(),
                    running.derivation.level,
                    running.held(),
                    running.counts().clone(),
                )),
                (None, Ok(definition)) => Some((definition, 0, 0, Counts::default())),
                (None, Err(_)) => None,
            };
            listed.push(match one {
                Some((definition, level, held, counts)) => Listed {
                    name,
                    pack: kept.pack.clone(),
                    title: definition.title.clone(),
                    description: definition.description.trim().to_string(),
                    kind: definition.kind.as_str().to_string(),
                    table: table_name(&definition.dataset),
                    dataset: definition.dataset.clone(),
                    reads: definition
                        .reads
                        .all()
                        .iter()
                        .map(|r| r.to_string())
                        .collect(),
                    key: definition.key.clone(),
                    within: definition.within.to_string(),
                    wait: definition.wait().to_string(),
                    level,
                    version,
                    running: running.is_some(),
                    why,
                    held,
                    most: definition.most(),
                    counts,
                },
                // It could not be read at all.
                None => Listed {
                    name,
                    pack: kept.pack.clone(),
                    title: String::new(),
                    description: String::new(),
                    kind: String::new(),
                    dataset: String::new(),
                    table: String::new(),
                    reads: Vec::new(),
                    key: BTreeMap::new(),
                    within: String::new(),
                    wait: String::new(),
                    level: 0,
                    version,
                    running: false,
                    why,
                    held: 0,
                    most: 0,
                    counts: Counts::default(),
                },
            });
        }
        listed.sort_by(|a, b| a.name.cmp(&b.name));
        listed
    }
}

/// Each batch in the columns of the table it is for. One that cannot be
/// put so is left out and said: what it was made from is still kept.
/// Events a derivation made, in their table's columns.
pub struct Told {
    pub dataset: String,
    pub table: String,
    pub batch: RecordBatch,
}

/// A dataset a derivation makes, as rules are compiled against it.
#[derive(Clone)]
pub struct Place {
    pub dataset: String,
    pub table: String,
    pub described: helios_detect::Dataset,
}

fn conformed(
    tables: &HashMap<String, (String, SchemaRef)>,
    made: Vec<helios_derive::Made>,
) -> Vec<Told> {
    let mut out = Vec::new();
    for made in made {
        let Some((table, schema)) = tables.get(&made.dataset) else {
            continue;
        };
        match conform(made.batch.schema().fields(), made.batch.columns(), schema) {
            Ok(batch) => out.push(Told {
                dataset: made.dataset,
                table: table.clone(),
                batch,
            }),
            Err(e) => tracing::error!(
                dataset = made.dataset,
                "derived events could not be put in their table's columns: {e:#}"
            ),
        }
    }
    out
}

/// Where OCSF events usually say who and what they are about, for a
/// dataset whose pack names no entities.
const USUAL_ENTITIES: [(helios_graph::Kind, &str); 5] = [
    (helios_graph::Kind::Address, "src_endpoint.ip"),
    (helios_graph::Kind::Host, "device.hostname"),
    (helios_graph::Kind::User, "user.name"),
    (helios_graph::Kind::User, "actor.user.name"),
    (helios_graph::Kind::Interface, "src_endpoint.mac"),
];
/// The most entities one signal is said to concern.
const MOST_ENTITIES: usize = 16;

/// What is at a dotted path of an event written as JSON, as text.
fn at_path(event: &serde_json::Value, path: &str) -> Option<String> {
    let mut at = event;
    for piece in path.split('.') {
        at = at.get(piece)?;
    }
    match at {
        serde_json::Value::String(text) => Some(text.clone()),
        serde_json::Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

/// Signals with their `entities` filled from their events.
fn named(
    signals: &RecordBatch,
    columns: &[(helios_graph::Kind, String)],
    bindings: &helios_graph::Bindings,
) -> Result<RecordBatch, String> {
    use arrow::array::{Array, ListArray, ListBuilder, StringArray, StringBuilder};
    use arrow::array::{ArrayRef, TimestampMicrosecondArray};
    let column = |name: &str| {
        signals
            .schema()
            .index_of(name)
            .map_err(|_| format!("signals have no column {name}"))
    };
    let (events, times, entities) = (column("event")?, column("time")?, column("entities")?);
    let said = signals
        .column(entities)
        .as_any()
        .downcast_ref::<ListArray>()
        .ok_or("the entities of a signal are not a list")?;
    let events = signals
        .column(events)
        .as_any()
        .downcast_ref::<StringArray>()
        .ok_or("the event of a signal is not text")?;
    let times = signals
        .column(times)
        .as_any()
        .downcast_ref::<TimestampMicrosecondArray>()
        .ok_or("the time of a signal is not a time")?;
    let field = match signals.schema().field(entities).data_type() {
        arrow::datatypes::DataType::List(field) => field.clone(),
        _ => return Err("the entities of a signal are not a list".to_string()),
    };
    let mut out = ListBuilder::new(StringBuilder::new()).with_field(field);
    for row in 0..signals.num_rows() {
        if said.is_valid(row) {
            // It says already: kept as it is.
            let held = said.value(row);
            let held = held
                .as_any()
                .downcast_ref::<StringArray>()
                .ok_or("an entity of a signal is not text")?;
            for entity in held.iter().flatten() {
                out.values().append_value(entity);
            }
            out.append(true);
            continue;
        }
        let event: serde_json::Value =
            serde_json::from_str(events.value(row)).map_err(|e| e.to_string())?;
        let mut found: Vec<String> = Vec::new();
        for (kind, path) in columns {
            let Some(entity) =
                at_path(&event, path).and_then(|value| helios_graph::Entity::new(*kind, &value))
            else {
                continue;
            };
            let entity = match bindings.resolve(&entity, times.value(row)) {
                Some(meant) => meant.to_string(),
                None => entity.to_string(),
            };
            if !found.contains(&entity) && found.len() < MOST_ENTITIES {
                found.push(entity);
            }
        }
        if found.is_empty() {
            out.append_null();
            continue;
        }
        for entity in &found {
            out.values().append_value(entity);
        }
        out.append(true);
    }
    let mut all: Vec<ArrayRef> = signals.columns().to_vec();
    all[entities] = Arc::new(out.finish());
    RecordBatch::try_new(signals.schema(), all).map_err(|e| e.to_string())
}
