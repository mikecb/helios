//! Models as detections (DESIGN 9.3): the models the packs hold, each
//! tried over what is stored before it is turned on, and asked by the
//! clock once it is.
//!
//! A model is asked by the node that leads. Each asking reads the events
//! of its dataset from as far back as the model says, fits the model on
//! the first three quarters of that, draws its line through the last, and
//! judges what was done since it was last asked. Nothing is kept from one
//! asking to the next but who it said something of and when. Somebody it
//! said something of is not said again until a day has gone by with
//! nothing found of them: what is done every few hours is one signal, not
//! one each time. And whoever it said something of, within what it reads, is
//! left out of what is usual: an attack that goes on would otherwise
//! become what is usual, and whoever joined it later would not be seen.
//!
//! Beside every model its baseline is run on the same events. Only what
//! the model says is a signal. What the baseline says is counted and shown
//! wherever the model's is, so that whoever turns a model on has seen what
//! it adds to the simplest thing that could be done instead.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use arrow::array::RecordBatch;
use arrow::datatypes::SchemaRef;
use futures::StreamExt;
use helios_detect::sigma::Level;
use helios_detect::signal::{self, Detection};
use helios_model::read::{Calls, Reader};
use helios_model::{Apart, Asked, Definition, Found, Judged, Kind, PackModel};
use helios_store::SIGNALS;
use helios_types::now_micros;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::watch;

use crate::process::Core;

/// The most events one asking reads. A model that would read more says so
/// and says nothing else: half of what entities did is not their order.
pub const MOST_READ: usize = 5_000_000;
/// How many of what a trial found are given back, to be looked at, and
/// how many are named.
const EXAMPLES: usize = 20;
const NAMED: usize = 1_000;
/// How long nothing must be found of somebody before what is found of
/// them is said again: this, or two askings where that is longer.
pub const QUIET: i64 = 86_400_000_000;
/// How far back a trial judges, where it is not said.
pub const TRIED_BACK: i64 = 7 * 86_400_000_000;

/// A model some pack has.
#[derive(Clone)]
pub struct KeptModel {
    pub pack: String,
    pub model: PackModel,
    pub definition: Definition,
}

/// What someone decided about a model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Decided {
    /// The version turned on, or nothing where it was turned off.
    pub enabled: Option<String>,
    pub by: String,
    pub note: String,
    /// Microseconds since 1970.
    pub at: i64,
}

/// A trial that was run: what was judged, and how much each said.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tried {
    pub version: String,
    /// What was judged is what was done from here on.
    pub since: i64,
    pub at: i64,
    pub by: String,
    /// How many periods of an entity's were judged, and how many entities
    /// the model said something of, its baseline did, and both did.
    pub judged: u64,
    pub model: u64,
    pub baseline: u64,
    pub both: u64,
}

/// What a model came to when it was last asked.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ran {
    pub version: String,
    pub at: i64,
    pub judged: u64,
    pub found: u64,
    pub baseline_found: u64,
    /// Who it found something of at this asking.
    pub standing: BTreeSet<String>,
    /// Who it found something of within what it reads, and when last:
    /// left out of what is usual, and not said again until a day has gone
    /// by with nothing found. And the same for its baseline.
    #[serde(default)]
    pub apart: BTreeMap<String, i64>,
    #[serde(default)]
    pub baseline_apart: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Saved {
    #[serde(default)]
    decided: BTreeMap<String, Decided>,
    #[serde(default)]
    tried: BTreeMap<String, Tried>,
    #[serde(default)]
    ran: BTreeMap<String, Ran>,
}

/// Why a decision was not taken.
#[derive(Debug)]
pub enum Refused {
    /// No pack has it.
    Unknown,
    /// It cannot be done as things are, and why.
    Cannot(String),
    Failed(anyhow::Error),
}

/// A model of a pack, as a detection.
pub struct One {
    pub definition: Definition,
    pub detection: Detection,
    cases: usize,
    /// The last thing that went wrong with it, for saying so.
    last_failure: Mutex<Option<String>>,
}

#[derive(Default)]
struct State {
    known: Vec<Arc<One>>,
    saved: Saved,
}

pub struct Models {
    path: PathBuf,
    /// What the embedder is called: a model that weighs texts is another
    /// model by another embedder.
    embedder: String,
    state: Mutex<State>,
}

fn level(severity: &str) -> Level {
    match severity {
        "informational" => Level::Informational,
        "low" => Level::Low,
        "medium" => Level::Medium,
        "high" => Level::High,
        _ => Level::Critical,
    }
}

fn rfc3339(micros: i64) -> Option<String> {
    chrono::DateTime::from_timestamp_micros(micros)
        .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Micros, true))
}

/// A text as SQL writes one.
fn literal(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

impl Models {
    /// What was decided before: a file of JSON, or nothing.
    pub fn open(dir: &Path, embedder: String) -> Result<Models> {
        let path = dir.join("models.json");
        let saved = match std::fs::read(&path) {
            Ok(kept) => serde_json::from_slice(&kept).with_context(|| {
                format!("{} is not what Helios keeps of models", path.display())
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Saved::default(),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        Ok(Models {
            path,
            embedder,
            state: Mutex::new(State {
                known: Vec::new(),
                saved,
            }),
        })
    }

    /// Goes by these models from now on.
    pub fn take_up(&self, kept: Vec<KeptModel>) {
        let known = kept
            .into_iter()
            .map(|kept| {
                let id = kept.model.name(&kept.pack);
                let text = match kept.definition.kind {
                    Kind::Sequence | Kind::Link => format!("{id}\n{}", kept.model.source),
                    Kind::Embedding => {
                        format!("{id}\n{}\n{}", kept.model.source, self.embedder)
                    }
                };
                let detection = Detection {
                    version: signal::version(&text),
                    title: kept.definition.title.clone(),
                    level: level(&kept.definition.severity),
                    techniques: kept.definition.techniques.clone(),
                    id,
                };
                Arc::new(One {
                    definition: kept.definition,
                    detection,
                    cases: kept.model.cases.len(),
                    last_failure: Mutex::new(None),
                })
            })
            .collect();
        self.state.lock().unwrap().known = known;
    }

    fn save(&self, saved: &Saved) -> Result<()> {
        let text = serde_json::to_vec_pretty(saved)?;
        let partial = self.path.with_extension("json.partial");
        std::fs::write(&partial, text).with_context(|| format!("writing {}", partial.display()))?;
        std::fs::rename(&partial, &self.path)
            .with_context(|| format!("writing {}", self.path.display()))
    }

    fn is_enabled(state: &State, one: &One) -> bool {
        state
            .saved
            .decided
            .get(&one.detection.id)
            .and_then(|decided| decided.enabled.as_ref())
            == Some(&one.detection.version)
    }

    fn listed(state: &State, one: &One) -> Value {
        let id = &one.detection.id;
        let decided = state.saved.decided.get(id);
        let enabled = decided.and_then(|decided| decided.enabled.as_ref());
        let tried = state.saved.tried.get(id);
        let of = &one.definition;
        json!({
            "id": id,
            "title": one.detection.title,
            "description": of.description,
            "kind": of.kind.as_str(),
            "against": example_against(one),
            "version": one.detection.version,
            "level": one.detection.level.as_str(),
            "techniques": one.detection.techniques,
            "reads": of.reads,
            "edge": edge(one),
            "entity": of.entity.kind,
            "over": of.over.to_string(),
            "every": of.every.to_string(),
            "beyond": of.beyond,
            "enabled": enabled == Some(&one.detection.version),
            // Turned on as another text than it now is: it does not run.
            "changed_since_enabled": enabled.is_some_and(|version| *version != one.detection.version),
            "decided": decided,
            "tried": tried,
            "tried_as_it_is": tried.is_some_and(|tried| tried.version == one.detection.version),
            "cases": one.cases,
            "ran": state.saved.ran.get(id).map(|ran| json!({
                "version": ran.version,
                "at": rfc3339(ran.at),
                "judged": ran.judged,
                "found": ran.found,
                "baseline_found": ran.baseline_found,
                "standing": ran.standing.len(),
                "apart": ran.apart.len(),
            })),
            "last_failure": *one.last_failure.lock().unwrap(),
        })
    }

    /// Every model the packs hold, and whether it runs.
    pub fn list(&self) -> Vec<Value> {
        let state = self.state.lock().unwrap();
        state
            .known
            .iter()
            .map(|one| Self::listed(&state, one))
            .collect()
    }

    /// How many there are and are on.
    pub fn stats(&self) -> Value {
        let state = self.state.lock().unwrap();
        let on = state
            .known
            .iter()
            .filter(|one| Self::is_enabled(&state, one))
            .count();
        json!({ "models": state.known.len(), "on": on })
    }

    /// A model as it now is.
    pub fn one(&self, id: &str) -> Option<Arc<One>> {
        let state = self.state.lock().unwrap();
        state
            .known
            .iter()
            .find(|one| one.detection.id == id)
            .cloned()
    }

    /// Turns a model on, at the version it now is, or off. It is on disk
    /// before this returns.
    pub fn decide(
        &self,
        id: &str,
        enable: bool,
        by: &str,
        note: &str,
        now: i64,
    ) -> std::result::Result<Value, Refused> {
        let mut state = self.state.lock().unwrap();
        let Some(one) = state
            .known
            .iter()
            .find(|one| one.detection.id == id)
            .cloned()
        else {
            return Err(Refused::Unknown);
        };
        let tried = state
            .saved
            .tried
            .get(id)
            .is_some_and(|tried| tried.version == one.detection.version);
        // What it would have said, and what its baseline would, is looked
        // at before it is let say anything (DESIGN 9.3).
        if enable && !tried {
            return Err(Refused::Cannot(format!(
                "{id} has not been tried as it now is. `helios model try {id}` shows what it \
                 and its baseline would each have said of what is stored, and it can be turned \
                 on after"
            )));
        }
        let mut next = state.saved.clone();
        next.decided.insert(
            id.to_string(),
            Decided {
                enabled: enable.then(|| one.detection.version.clone()),
                by: by.to_string(),
                note: note.to_string(),
                at: now,
            },
        );
        self.save(&next).map_err(Refused::Failed)?;
        state.saved = next;
        Ok(Self::listed(&state, &one))
    }

    /// Keeps what a trial came to.
    pub fn tried(&self, id: &str, tried: Tried) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        let mut next = state.saved.clone();
        next.tried.insert(id.to_string(), tried);
        self.save(&next)?;
        state.saved = next;
        Ok(())
    }

    /// The models that are on and due: not asked yet as they now are, or
    /// last asked as long ago as they say.
    pub fn due(&self, now: i64) -> Vec<Arc<One>> {
        let state = self.state.lock().unwrap();
        state
            .known
            .iter()
            .filter(|one| Self::is_enabled(&state, one))
            .filter(|one| {
                state.saved.ran.get(&one.detection.id).is_none_or(|ran| {
                    ran.version != one.detection.version || ran.at + one.definition.every.0 <= now
                })
            })
            .cloned()
            .collect()
    }

    /// Whether a model is on, as it now is.
    pub fn is_on(&self, one: &One) -> bool {
        Self::is_enabled(&self.state.lock().unwrap(), one)
    }

    /// What a model came to when it was last asked, as it now is:
    /// nothing, where it was another text then.
    pub fn last(&self, one: &One) -> Option<Ran> {
        let state = self.state.lock().unwrap();
        state
            .saved
            .ran
            .get(&one.detection.id)
            .filter(|ran| ran.version == one.detection.version)
            .cloned()
    }

    /// Keeps what an asking came to.
    pub fn ran(&self, id: &str, ran: Ran) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        let mut next = state.saved.clone();
        next.ran.insert(id.to_string(), ran);
        self.save(&next)?;
        state.saved = next;
        Ok(())
    }
}

/// The edges a model of the graph weighs: what is done, and to what.
fn edge(one: &One) -> Option<Value> {
    let of = one.definition.of_edge.as_ref()?;
    Some(json!({
        "derivation": of.derivation,
        "predicate": of.predicate,
        "object": of.object,
        "outcome": one.definition.outcome,
    }))
}

/// What a model that weighs texts weighs them against.
fn example_against(one: &One) -> Option<&'static str> {
    match one.definition.kind {
        Kind::Sequence | Kind::Link => None,
        Kind::Embedding if !one.definition.like.is_empty() => Some("like"),
        Kind::Embedding => Some(one.definition.against.as_str()),
    }
}

/// What a model says of an entity, as what a signal says.
pub fn event(one: &One, judged: &Judged, found: &Found, now: i64) -> Value {
    json!({
        "about": found.entity,
        "asked_at": rfc3339(now),
        "model": one.definition.kind.as_str(),
        // What a text was weighed against, where it is texts that are
        // weighed: what the entity used before, what anybody did, or what
        // the model is to find likenesses of.
        "against": example_against(one),
        // What is done to what, where it is the graph's edges that are
        // weighed: then each thing in `run` is an object the entity had
        // not done it to, `followed_this` of `of` is how many of those
        // like the entity had, and `nearest` is the one of them most
        // like it.
        "edge": edge(one),
        "over": one.definition.over.to_string(),
        // The mean surprise of its worst run, in bits a thing done, the
        // line it is beyond, and how much of what was usual was under it.
        "score": found.score,
        "line": judged.line,
        "under": found.under,
        "usual_periods": judged.usual,
        "periods": found.periods,
        "baseline": {
            "says": found.baseline,
            "score": found.alone,
            "line": judged.baseline_line,
        },
        "run": found.run.iter().map(|did| json!({
            "at": rfc3339(did.at),
            "did": did.did,
            "bits": did.bits,
            "alone": did.alone,
            "followed_this": did.seen,
            "of": did.of,
            "nearest": did.nearest,
        })).collect::<Vec<_>>(),
    })
}

/// What a model found, as rows of the table of signals at the time it was
/// asked. `None` where it found nothing.
fn said_signals(
    one: &One,
    judged: &Judged,
    found: &[&Found],
    schema: &SchemaRef,
    now: i64,
) -> Option<RecordBatch> {
    if found.is_empty() {
        return None;
    }
    let made: Vec<signal::Made<'_>> = found
        .iter()
        .map(|found| signal::Made {
            time: now,
            detection: &one.detection,
            kind: signal::KIND_MODEL,
            dataset: &one.definition.reads,
            event: event(one, judged, found, now).to_string(),
            entities: vec![found.entity.clone()],
        })
        .collect();
    match helios_store::conform(&signal::fields(), &signal::made(&made, now), schema) {
        Ok(signals) => Some(signals),
        Err(e) => {
            tracing::error!("what a model found could not be made signals: {e:#}");
            None
        }
    }
}

impl Core {
    /// Asks a model of what is stored: fitted on what was done from as far
    /// back as it reads, and judging what was done since `since`. Makes no
    /// signal and keeps nothing.
    pub async fn ask_model(
        self: &Arc<Self>,
        one: &Arc<One>,
        since: i64,
        now: i64,
        apart: Apart,
    ) -> Result<Judged> {
        let asked = self.judge_model(one, since, now, apart).await;
        *one.last_failure.lock().unwrap() = asked.as_ref().err().map(|e| format!("{e:#}"));
        asked
    }

    async fn judge_model(
        self: &Arc<Self>,
        one: &Arc<One>,
        since: i64,
        now: i64,
        apart: Apart,
    ) -> Result<Judged> {
        let of = &one.definition;
        if of.kind == Kind::Link {
            return self.judge_edges(one, since, now, apart).await;
        }
        let routes = self.routes.read().unwrap().clone();
        let Some(target) = routes
            .for_dataset(&of.reads)
            .map(|at| routes.targets[at].clone())
        else {
            bail!("it reads {}, and there is no such dataset here", of.reads);
        };
        let reader = Reader::new(&one.detection.id, of, &target.sigma)
            .map_err(|why| anyhow::anyhow!(why))?;
        let asked = Asked {
            from: since - of.over.0,
            since,
        };
        let sql = format!(
            "SELECT {} FROM {} WHERE time >= to_timestamp_micros({}) AND time < \
             to_timestamp_micros({now}) LIMIT {}",
            reader
                .columns()
                .iter()
                .map(|name| quoted(name))
                .collect::<Vec<_>>()
                .join(", "),
            quoted(&target.table),
            asked.from,
            MOST_READ + 1,
        );
        let limits = helios_query::Limits {
            memory_bytes: Some(self.model_memory_bytes),
        };
        let mut stream = helios_query::query(&self.store, &self.every_event, &sql, &limits).await?;
        let mut calls = Calls::default();
        let mut read = 0;
        while let Some(events) = stream.next().await {
            let events = events?;
            read += events.num_rows();
            if read > MOST_READ {
                bail!(
                    "{} has more than {MOST_READ} events over {}, which is the most a model \
                     reads: it says nothing until it reads over less",
                    of.reads,
                    of.over
                );
            }
            reader.read(&events, &mut calls);
        }
        let sequences = tokio::task::spawn_blocking(move || reader.sequences(calls))
            .await
            .context("putting what a model read in order")?;
        let vectors = match of.kind {
            Kind::Sequence | Kind::Link => None,
            Kind::Embedding => {
                if sequences.symbols.len() > crate::embedder::MOST_TEXTS {
                    bail!(
                        "{} is {} different texts in {} over {}, and {} is the most a model \
                         weighs: it is for what a source has thousands of, and says nothing \
                         of a column that is different in every event",
                        of.value.as_deref().unwrap_or_default(),
                        sequences.symbols.len(),
                        of.reads,
                        of.over,
                        crate::embedder::MOST_TEXTS,
                    );
                }
                self.embedder.vectors(of, &sequences).await?
            }
        };
        let one = one.clone();
        tokio::task::spawn_blocking(move || {
            helios_model::ask(&one.definition, &sequences, vectors.as_ref(), asked, &apart)
        })
        .await
        .context("asking a model")
    }

    /// Asks a model of the graph's edges: reads the rows its derivation
    /// made from as far back as it reads, each a stretch of an edge.
    async fn judge_edges(
        self: &Arc<Self>,
        one: &Arc<One>,
        since: i64,
        now: i64,
        apart: Apart,
    ) -> Result<Judged> {
        let of = &one.definition;
        let Some(edge) = &of.of_edge else {
            bail!("it was not read with its pack, and does not know its edges");
        };
        let asked = Asked {
            from: since - of.over.0,
            since,
        };
        let outcome = match &of.outcome {
            Some(outcome) => format!(" AND outcome = {}", literal(outcome)),
            None => String::new(),
        };
        // A stretch is read by when its first event was. It began no
        // later than that, and no more than the longest a stretch is
        // before it.
        let sql = format!(
            "SELECT * FROM {} WHERE derivation = {}{outcome} AND first_time >= \
             to_timestamp_micros({}) AND first_time < to_timestamp_micros({now}) AND time < \
             to_timestamp_micros({now}) LIMIT {}",
            quoted(helios_graph::EDGES),
            literal(&edge.derivation),
            asked.from,
            MOST_READ + 1,
        );
        let limits = helios_query::Limits {
            memory_bytes: Some(self.model_memory_bytes),
        };
        let mut stream = helios_query::query(&self.store, &self.every_event, &sql, &limits).await?;
        let mut calls = Calls::default();
        let mut read = 0;
        while let Some(rows) = stream.next().await {
            let rows = rows?;
            read += rows.num_rows();
            if read > MOST_READ {
                bail!(
                    "{} made more than {MOST_READ} rows of edges over {}, which is the most a \
                     model reads: it says nothing until it reads over less",
                    edge.derivation,
                    of.over
                );
            }
            helios_model::read::edges(of, &rows, &mut calls).map_err(|why| anyhow::anyhow!(why))?;
        }
        let one = one.clone();
        tokio::task::spawn_blocking(move || {
            let sequences = calls.sequences(None);
            helios_model::ask(&one.definition, &sequences, None, asked, &apart)
        })
        .await
        .context("asking a model")
    }

    /// Tries a model: asks it of what was done over the last `back`, as if
    /// it were first asked then and not since, and keeps the fact of it.
    /// Nobody is left out of what is usual: a trial knows of nothing said
    /// before.
    pub async fn try_model(self: &Arc<Self>, one: &Arc<One>, back: i64, by: &str) -> Result<Value> {
        let now = now_micros();
        let since = now - back;
        let judged = self.ask_model(one, since, now, Apart::default()).await?;
        let model = judged.by_model().count() as u64;
        let baseline = judged.by_baseline().count() as u64;
        let both = judged
            .found
            .iter()
            .filter(|found| found.model && found.baseline)
            .count() as u64;
        self.models.tried(
            &one.detection.id,
            Tried {
                version: one.detection.version.clone(),
                since,
                at: now,
                by: by.to_string(),
                judged: judged.judged,
                model,
                baseline,
                both,
            },
        )?;
        let example = |found: &Found| event(one, &judged, found, now);
        Ok(json!({
            "model": one.detection.id,
            "version": one.detection.version,
            "kind": one.definition.kind.as_str(),
            "against": example_against(one),
            "edge": edge(one),
            "entity": one.definition.entity.kind,
            "embedder": match one.definition.kind {
                Kind::Sequence | Kind::Link => None,
                Kind::Embedding => Some(self.embedder.name()),
            },
            "from": rfc3339(since - one.definition.over.0),
            "fitted_until": rfc3339(judged.fitted_until),
            "since": rfc3339(since),
            "fitted_on": judged.fitted_on,
            "symbols": judged.symbols,
            "usual_periods": judged.usual,
            "least": one.definition.least,
            "beyond": one.definition.beyond,
            "line": judged.line,
            "baseline_line": judged.baseline_line,
            "judged": judged.judged,
            // Periods of an entity's each said something of, and entities.
            "said": judged.said,
            "baseline_said": judged.baseline_said,
            "entities": { "model": model, "baseline": baseline, "both": both },
            // Everybody either said something of, the model's first.
            "said_of": judged.found.iter().take(NAMED).map(|found| json!({
                "about": found.entity,
                "model": found.model,
                "baseline": found.baseline,
                "score": found.score,
            })).collect::<Vec<_>>(),
            "examples": judged.by_model().take(EXAMPLES).map(example).collect::<Vec<_>>(),
            "only_baseline": judged
                .found
                .iter()
                .filter(|found| !found.model)
                .take(EXAMPLES)
                .map(example)
                .collect::<Vec<_>>(),
        }))
    }

    /// Asks a model as the clock would: what it says of somebody it has
    /// found nothing of for a day is a signal, and who it said something
    /// of is kept for the next time.
    pub async fn run_model(self: &Arc<Self>, one: Arc<One>, now: i64) -> Result<Value> {
        let every = one.definition.every.0;
        let last = self.models.last(&one);
        let since = match &last {
            // Asked late, what was done since the last asking is judged:
            // but no further back than a day of askings, or what it was
            // fitted on would be nearly none of what it read.
            Some(ran) => ran.at.max(now - every.max(86_400_000_000)),
            None => now - every,
        };
        let (mut said, mut baseline_said) = match last {
            Some(ran) => (ran.apart, ran.baseline_apart),
            None => Default::default(),
        };
        // Who was said of longer ago than it reads back is usual again.
        let quiet = QUIET.max(2 * every);
        let from = (since - one.definition.over.0).min(now - quiet);
        said.retain(|_, at| *at >= from);
        baseline_said.retain(|_, at| *at >= from);
        let apart = Apart {
            model: said.keys().cloned().collect(),
            baseline: baseline_said.keys().cloned().collect(),
        };
        let judged = self.ask_model(&one, since, now, apart).await?;
        let new: Vec<&Found> = judged
            .by_model()
            .filter(|found| {
                said.get(&found.entity)
                    .is_none_or(|last| now - last > quiet)
            })
            .collect();
        let mut signals = 0;
        if !new.is_empty() {
            let schema = self
                .store
                .schema(SIGNALS)
                .context("the table of signals is always there, and is not")?;
            // As every signal is taken: one at a time.
            let _held = self.gate.lock().await;
            if let Some(batch) = said_signals(&one, &judged, &new, &schema, now) {
                signals = batch.num_rows() as u64;
                self.store
                    .append(None, vec![(SIGNALS.to_string(), batch.clone())])?;
                self.alert(&[batch]).await;
                self.stats.signals.fetch_add(signals, Ordering::Relaxed);
            }
        }
        // After the signals: stopped between the two, it says them again.
        let standing: BTreeSet<String> = judged
            .by_model()
            .map(|found| found.entity.clone())
            .collect();
        let found = standing.len() as u64;
        let baseline_found = judged.by_baseline().count() as u64;
        said.extend(standing.iter().map(|entity| (entity.clone(), now)));
        baseline_said.extend(
            judged
                .by_baseline()
                .map(|found| (found.entity.clone(), now)),
        );
        self.models.ran(
            &one.detection.id,
            Ran {
                version: one.detection.version.clone(),
                at: now,
                judged: judged.judged,
                found,
                baseline_found,
                standing,
                apart: said,
                baseline_apart: baseline_said,
            },
        )?;
        tracing::info!(
            model = one.detection.id,
            judged = judged.judged,
            found,
            baseline_found,
            new = signals,
            "a model was asked"
        );
        Ok(json!({
            "model": one.detection.id,
            "version": one.detection.version,
            "since": rfc3339(since),
            "judged": judged.judged,
            "usual_periods": judged.usual,
            "line": judged.line,
            "found": found,
            "baseline_found": baseline_found,
            "new": signals,
        }))
    }

    /// Asks the models that are due, now and then, until told to stop.
    pub async fn run_models_periodically(
        self: Arc<Self>,
        every: Duration,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = stop.changed() => return,
            }
            let now = now_micros();
            for one in self.models.due(now) {
                let id = one.detection.id.clone();
                if let Err(e) = self.run_model(one, now).await {
                    tracing::error!(model = id, "a model could not be asked: {e:#}");
                }
            }
        }
    }
}
