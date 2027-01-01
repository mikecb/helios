//! Detections: the rules the packs hold, which of them are on, and the
//! signals they make of events as they arrive (DESIGN 9).
//!
//! A rule is a detection by being in a pack: `sshd/root_login_accepted` is
//! the file `rules/root_login_accepted.yml` of the pack `sshd`. It does
//! nothing until someone turns it on. Turning it on is a decision, kept
//! with who made it, and it is a decision about one text of the rule: a
//! rule that has changed since is off until it is turned on again, because
//! what was looked at and agreed to is not what would now run (DESIGN 9.6).
//!
//! The rules that are on are compiled together, one matcher for each
//! dataset, and run on each batch of events as it is made, before it is
//! queryable. What they find goes into the table `signals` with the events
//! of the same log segment, so that a signal is there whenever its event
//! is.
//!
//! What is decided is a file of its own beside the data, written whole on
//! each change, like the descriptions of sources.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use anyhow::{Context, Result};
use arrow::array::{
    ArrayRef, BooleanArray, ListBuilder, RecordBatch, StringArray, StringBuilder,
    TimestampMicrosecondArray, UInt64Array,
};
use arrow::datatypes::{DataType, Field, Schema, SchemaRef, TimeUnit};
use helios_detect::{Detection, Matcher, signal};
use helios_store::conform;
use serde::{Deserialize, Serialize};

use crate::route::{KeptAttack, KeptRule, Routes};

/// What someone decided about a detection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Decided {
    /// The version turned on, or nothing where it was turned off.
    pub enabled: Option<String>,
    pub by: String,
    pub note: String,
    /// Microseconds since 1970.
    pub at: i64,
}

/// A replay that was run: what was looked at and how much was found.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Replayed {
    /// The version of the detection that was replayed.
    pub version: String,
    /// The event times it covered, in microseconds since 1970.
    pub from: i64,
    pub to: i64,
    pub events: u64,
    pub signals: u64,
    pub by: String,
    pub at: i64,
}

/// How many replays of one detection are remembered.
const REPLAYS_KEPT: usize = 10;

#[derive(Default, Serialize, Deserialize)]
struct Kept {
    detections: BTreeMap<String, Decided>,
    /// The newest replays of each detection, the newest last.
    #[serde(default)]
    replays: BTreeMap<String, Vec<Replayed>>,
}

/// A rule of a pack, and where it could run.
struct Known {
    detection: Arc<Detection>,
    pack: String,
    rule: helios_detect::Rule,
    /// The rule as its file has it, and how many cases test it.
    source: String,
    cases: usize,
    /// The datasets here it runs on.
    runs_on: Vec<String>,
    /// The datasets here it is for and cannot run on, and why.
    cannot: Vec<(String, String)>,
    signals: Arc<AtomicU64>,
}

/// A planted attack of a pack, and what there is that would see it.
struct Planted {
    id: String,
    pack: String,
    attack: helios_detect::PackAttack,
    /// Every detection there is that fires on any of its records, on or
    /// off, of any pack.
    caught_by: Vec<String>,
}

/// A planted attack as it is listed.
#[derive(Debug, Clone, Serialize)]
pub struct ListedAttack {
    pub id: String,
    pub pack: String,
    pub title: String,
    pub description: String,
    pub techniques: Vec<String>,
    pub datasets: Vec<String>,
    pub records: usize,
    /// Why no rule on one event can catch it, where its pack says none can.
    pub out_of_reach: Option<String>,
    /// The detections that are on and fire on it. Empty is a gap.
    pub caught_by: Vec<String>,
    /// Those that would and are not on.
    pub would_be_caught_by: Vec<String>,
}

/// What one rule makes of one planted attack.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OfPlanted {
    pub attack: String,
    pub title: String,
    pub records: usize,
    /// How many of its records the rule fires on. None of them is the
    /// attack missed.
    pub fired: usize,
}

/// The detections that are on for one dataset, compiled together.
pub struct Set {
    dataset: String,
    matcher: Matcher,
    /// By the number the matcher gave each.
    detections: Vec<(Arc<Detection>, Arc<AtomicU64>)>,
}

impl Set {
    /// The signals of a batch of this dataset's events, as rows of the
    /// table of signals. `None` where nothing fired.
    pub fn signals(
        &self,
        events: &RecordBatch,
        schema: &SchemaRef,
        now: i64,
    ) -> Result<Option<RecordBatch>> {
        let hits = self.matcher.matches(events);
        let fired: Vec<(&Detection, &[u32])> = self
            .detections
            .iter()
            .zip(&hits)
            .filter(|(_, rows)| !rows.is_empty())
            .map(|((detection, _), rows)| (detection.as_ref(), rows.as_slice()))
            .collect();
        let made = signal::signals(events, &self.dataset, &fired, now)
            .map_err(|why| anyhow::anyhow!(why))?;
        let Some(columns) = made else {
            return Ok(None);
        };
        let batch = conform(&signal::fields(), &columns, schema)?;
        for ((_, count), rows) in self.detections.iter().zip(&hits) {
            count.fetch_add(rows.len() as u64, Ordering::Relaxed);
        }
        Ok(Some(batch))
    }
}

/// What runs now: for each dataset with a detection on, its set.
#[derive(Default)]
pub struct Running {
    sets: HashMap<String, Arc<Set>>,
}

impl Running {
    pub fn set(&self, dataset: &str) -> Option<&Arc<Set>> {
        self.sets.get(dataset)
    }

    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }
}

/// A detection as it is listed.
#[derive(Debug, Clone, Serialize)]
pub struct Listed {
    pub id: String,
    pub pack: String,
    pub title: String,
    pub severity: &'static str,
    pub techniques: Vec<String>,
    pub version: String,
    /// Whether it runs: turned on, at the version it now is.
    pub enabled: bool,
    /// The last decision about it, if there was one. Where that turned on
    /// another version than it now is, it does not run.
    pub decided: Option<Decided>,
    /// The newest replay of it as it now is, if there was one.
    pub replayed: Option<Replayed>,
    pub runs_on: Vec<String>,
    pub cannot_run_on: Vec<CannotRun>,
    /// Signals since Helios started.
    pub signals: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CannotRun {
    pub dataset: String,
    pub why: String,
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

/// What is decided and what the packs hold, changed together.
#[derive(Default)]
struct State {
    decided: BTreeMap<String, Decided>,
    replays: BTreeMap<String, Vec<Replayed>>,
    known: Vec<Known>,
    planted: Vec<Planted>,
    /// The datasets there are to run on, as rules are compiled for them.
    places: Vec<(String, helios_detect::Dataset)>,
}

pub struct Detections {
    path: PathBuf,
    state: Mutex<State>,
    /// Made anew from the state, while it is held, whenever it changes.
    running: RwLock<Arc<Running>>,
    /// Signals since start by detection, kept across changes of the rules.
    counts: Mutex<HashMap<String, Arc<AtomicU64>>>,
}

impl Detections {
    /// Reads `<dir>/detections.json`. A file that is there and cannot be
    /// read is an error: it holds what people decided, and starting without
    /// it would turn every detection off and say nothing.
    pub fn open(dir: &Path) -> Result<Self> {
        let path = dir.join("detections.json");
        let kept: Kept = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("reading {}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Kept::default(),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        Ok(Self {
            path,
            state: Mutex::new(State {
                decided: kept.detections,
                replays: kept.replays,
                known: Vec::new(),
                planted: Vec::new(),
                places: Vec::new(),
            }),
            running: RwLock::default(),
            counts: Mutex::default(),
        })
    }

    /// What runs now.
    pub fn running(&self) -> Arc<Running> {
        self.running.read().unwrap().clone()
    }

    /// Goes by these rules, attacks and datasets from now on.
    pub fn take_up(
        &self,
        rules: &[KeptRule],
        attacks: &[KeptAttack],
        routes: &Routes,
        derived: &[crate::derive::Place],
    ) {
        let places = places(routes, derived);
        let mut counts = self.counts.lock().unwrap();
        let mut known = Vec::new();
        for kept in rules {
            let stem = Path::new(&kept.rule.file)
                .file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
                .unwrap_or_else(|| kept.rule.file.clone());
            let id = format!("{}/{stem}", kept.pack);
            let detection = Detection::of(id.clone(), &kept.rule.source, &kept.rule.rule);
            let (mut runs_on, mut cannot) = (Vec::new(), Vec::new());
            for (dataset, described) in &places {
                if !helios_detect::is_for(&kept.rule.rule, described) {
                    continue;
                }
                match Matcher::new(described.clone()).add(&kept.rule.rule) {
                    Ok(_) => runs_on.push(dataset.clone()),
                    Err(why) => cannot.push((dataset.clone(), why)),
                }
            }
            known.push(Known {
                detection: Arc::new(detection),
                pack: kept.pack.clone(),
                rule: kept.rule.rule.clone(),
                source: kept.rule.source.clone(),
                cases: kept.rule.cases.len(),
                runs_on,
                cannot,
                signals: counts.entry(id).or_default().clone(),
            });
        }
        drop(counts);
        // Every attack against every rule there is, once, here: a pack
        // holds tens of each, and an attack a handful of records.
        let mut planted: Vec<Planted> = attacks
            .iter()
            .map(|kept| Planted {
                id: format!("{}/{}", kept.pack, kept.attack.name),
                pack: kept.pack.clone(),
                caught_by: known
                    .iter()
                    .filter(|one| kept.attack.fired(&one.rule).is_some_and(|fired| fired > 0))
                    .map(|one| one.detection.id.clone())
                    .collect(),
                attack: kept.attack.clone(),
            })
            .collect();
        planted.sort_by(|a, b| a.id.cmp(&b.id));
        let mut state = self.state.lock().unwrap();
        state.planted = planted;
        for one in &known {
            if let Some(Decided {
                enabled: Some(version),
                ..
            }) = state.decided.get(&one.detection.id)
                && *version != one.detection.version
            {
                tracing::warn!(
                    detection = one.detection.id,
                    "this detection has changed since it was turned on, and does not run until it is turned on again"
                );
            }
        }
        let running = compile(&known, &state.decided, &places);
        state.known = known;
        state.places = places;
        *self.running.write().unwrap() = Arc::new(running);
    }

    /// Every detection the packs hold, by name.
    pub fn list(&self) -> Vec<Listed> {
        let state = self.state.lock().unwrap();
        let mut all: Vec<Listed> = state
            .known
            .iter()
            .map(|one| {
                let decided = state.decided.get(&one.detection.id).cloned();
                Listed {
                    id: one.detection.id.clone(),
                    pack: one.pack.clone(),
                    title: one.detection.title.clone(),
                    severity: signal::severity(one.detection.level).1,
                    techniques: one.detection.techniques.clone(),
                    version: one.detection.version.clone(),
                    enabled: is_on(&decided, &one.detection),
                    decided,
                    replayed: replayed(&state.replays, &one.detection).cloned(),
                    runs_on: one.runs_on.clone(),
                    cannot_run_on: one
                        .cannot
                        .iter()
                        .map(|(dataset, why)| CannotRun {
                            dataset: dataset.clone(),
                            why: why.clone(),
                        })
                        .collect(),
                    signals: one.signals.load(Ordering::Relaxed),
                }
            })
            .collect();
        all.sort_by(|a, b| a.id.cmp(&b.id));
        all
    }

    /// Every planted attack the packs hold, and which detections see it.
    pub fn attacks(&self) -> Vec<ListedAttack> {
        let state = self.state.lock().unwrap();
        let on: Vec<&str> = state
            .known
            .iter()
            .filter(|one| {
                is_on(
                    &state.decided.get(&one.detection.id).cloned(),
                    &one.detection,
                )
            })
            .map(|one| &one.detection.id[..])
            .collect();
        state
            .planted
            .iter()
            .map(|one| {
                let (caught_by, would_be_caught_by) = one
                    .caught_by
                    .iter()
                    .cloned()
                    .partition(|id| on.contains(&&id[..]));
                ListedAttack {
                    id: one.id.clone(),
                    pack: one.pack.clone(),
                    title: one.attack.attack.title.clone(),
                    description: one.attack.attack.description.clone(),
                    techniques: one.attack.attack.techniques.clone(),
                    datasets: one
                        .attack
                        .events
                        .iter()
                        .filter(|part| !part.derived)
                        .map(|part| part.dataset.clone())
                        .collect(),
                    records: one.attack.records(),
                    out_of_reach: one.attack.attack.out_of_reach.clone(),
                    caught_by,
                    would_be_caught_by,
                }
            })
            .collect()
    }

    /// The records a planted attack left, as its pack has them.
    pub fn attack_records(&self, id: &str) -> Option<Vec<serde_json::Value>> {
        let state = self.state.lock().unwrap();
        let one = state.planted.iter().find(|one| one.id == id)?;
        Some(
            one.attack
                .attack
                .records
                .iter()
                .map(|left| left.record.clone())
                .collect(),
        )
    }

    /// What a rule makes of each planted attack that has records of a
    /// dataset the rule is for.
    pub fn planted(&self, rule: &helios_detect::Rule) -> Vec<OfPlanted> {
        let state = self.state.lock().unwrap();
        state
            .planted
            .iter()
            .filter_map(|one| {
                Some(OfPlanted {
                    attack: one.id.clone(),
                    title: one.attack.attack.title.clone(),
                    records: one.attack.records(),
                    fired: one.attack.fired(rule)?,
                })
            })
            .collect()
    }

    /// Turns a detection on, at the version it now is, or off. It is on
    /// disk before this returns, and runs or stops with the next events.
    pub fn decide(
        &self,
        id: &str,
        enable: bool,
        by: &str,
        note: &str,
        now: i64,
    ) -> std::result::Result<Listed, Refused> {
        {
            let mut state = self.state.lock().unwrap();
            let Some(one) = state.known.iter().find(|one| one.detection.id == id) else {
                return Err(Refused::Unknown);
            };
            // A rule that is on and can never fire is worse than one that
            // is off: it looks like cover.
            if enable && one.runs_on.is_empty() {
                let why = if one.cannot.is_empty() {
                    "no dataset here is the kind of log it is for".to_string()
                } else {
                    one.cannot
                        .iter()
                        .map(|(dataset, why)| format!("{dataset}: {why}"))
                        .collect::<Vec<_>>()
                        .join("; ")
                };
                return Err(Refused::Cannot(format!("{id} cannot run here: {why}")));
            }
            // What it would have found is looked at before it is let find
            // anything (DESIGN 9.6).
            if enable && replayed(&state.replays, &one.detection).is_none() {
                return Err(Refused::Cannot(format!(
                    "{id} has not been replayed as it now is. `helios replay {id}` shows what \
                     it would have found in what is stored, and it can be turned on after"
                )));
            }
            let mut next = state.decided.clone();
            next.insert(
                id.to_string(),
                Decided {
                    enabled: enable.then(|| one.detection.version.clone()),
                    by: by.to_string(),
                    note: note.to_string(),
                    at: now,
                },
            );
            self.save(&next, &state.replays).map_err(Refused::Failed)?;
            state.decided = next;
            let running = compile(&state.known, &state.decided, &state.places);
            *self.running.write().unwrap() = Arc::new(running);
        }
        self.list()
            .into_iter()
            .find(|one| one.id == id)
            .ok_or(Refused::Unknown)
    }

    /// The detections that are on, each at the version it was turned on.
    pub fn on(&self) -> BTreeMap<String, String> {
        let state = self.state.lock().unwrap();
        state
            .decided
            .iter()
            .filter_map(|(id, decided)| Some((id.clone(), decided.enabled.clone()?)))
            .collect()
    }

    /// Goes by what was decided at another node, and by nothing decided
    /// here: for a node that decides a share of what is taken and is not
    /// the one people turn detections on at (DESIGN 15). Nothing of it is
    /// kept here; it is said again whenever this node starts. A detection
    /// that is on there at another version than this node's pack has it
    /// does not run here, and that is said.
    pub fn decided_elsewhere(&self, on: &BTreeMap<String, String>) {
        let mut state = self.state.lock().unwrap();
        state.decided = on
            .iter()
            .map(|(id, version)| {
                let decided = Decided {
                    enabled: Some(version.clone()),
                    by: "the node that keeps the store".to_string(),
                    note: String::new(),
                    at: 0,
                };
                (id.clone(), decided)
            })
            .collect();
        for (id, version) in on {
            match state.known.iter().find(|one| one.detection.id == *id) {
                Some(one) if one.detection.version == *version => {}
                Some(_) => tracing::warn!(
                    detection = id,
                    "this detection is on at the node that keeps the store as another version                      than this node's packs have it, and does not run here: the packs differ"
                ),
                None => tracing::warn!(
                    detection = id,
                    "this detection is on at the node that keeps the store and this node's                      packs do not have it: the packs differ"
                ),
            }
        }
        let running = compile(&state.known, &state.decided, &state.places);
        *self.running.write().unwrap() = Arc::new(running);
    }

    /// A detection as it now is, with its rule, to be replayed.
    pub fn rule(&self, id: &str) -> Option<(Arc<Detection>, helios_detect::Rule)> {
        let state = self.state.lock().unwrap();
        let one = state.known.iter().find(|one| one.detection.id == id)?;
        Some((one.detection.clone(), one.rule.clone()))
    }

    /// Whether what a detection finds is a condition and not something an
    /// actor did (DESIGN 13.3): a rule that says so, or the baseline that
    /// finds an hour that is not usual. One that is not known is not.
    pub fn condition(&self, id: &str) -> bool {
        if id == helios_graph::baseline::UNUSUAL_HOUR {
            return true;
        }
        let state = self.state.lock().unwrap();
        state
            .known
            .iter()
            .find(|one| one.detection.id == id)
            .is_some_and(|one| one.rule.is_condition())
    }

    /// A detection's rule as its file has it, and how many cases test it.
    pub fn text(&self, id: &str) -> Option<(String, usize)> {
        let state = self.state.lock().unwrap();
        let one = state.known.iter().find(|one| one.detection.id == id)?;
        Some((one.source.clone(), one.cases))
    }

    /// Keeps the fact of a replay. It is on disk before this returns.
    pub fn replayed(&self, id: &str, replay: Replayed) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        let mut next = state.replays.clone();
        let of = next.entry(id.to_string()).or_default();
        of.push(replay);
        if of.len() > REPLAYS_KEPT {
            of.drain(..of.len() - REPLAYS_KEPT);
        }
        self.save(&state.decided, &next)?;
        state.replays = next;
        Ok(())
    }

    fn save(
        &self,
        decided: &BTreeMap<String, Decided>,
        replays: &BTreeMap<String, Vec<Replayed>>,
    ) -> Result<()> {
        let kept = Kept {
            detections: decided.clone(),
            replays: replays.clone(),
        };
        let mut text = serde_json::to_vec_pretty(&kept)?;
        text.push(b'\n');
        let coming = self.path.with_extension("json.coming");
        std::fs::write(&coming, &text).with_context(|| format!("writing {}", coming.display()))?;
        std::fs::File::open(&coming)?.sync_all()?;
        std::fs::rename(&coming, &self.path)
            .with_context(|| format!("writing {}", self.path.display()))?;
        Ok(())
    }
}

/// The newest replay of a detection at the version it now is.
fn replayed<'a>(
    replays: &'a BTreeMap<String, Vec<Replayed>>,
    detection: &Detection,
) -> Option<&'a Replayed> {
    replays
        .get(&detection.id)?
        .iter()
        .rev()
        .find(|replay| replay.version == detection.version)
}

fn is_on(decided: &Option<Decided>, detection: &Detection) -> bool {
    matches!(decided, Some(Decided { enabled: Some(version), .. }) if *version == detection.version)
}

/// The detections that are on, compiled for each dataset they run on.
/// Every dataset a rule may run on, as rules are compiled against it:
/// those with a mapping, and those a derivation makes.
fn places(
    routes: &Routes,
    derived: &[crate::derive::Place],
) -> Vec<(String, helios_detect::Dataset)> {
    let mapped = routes
        .targets
        .iter()
        .map(|target| (target.dataset.clone(), target.sigma.clone()));
    let made = derived
        .iter()
        .map(|place| (place.dataset.clone(), place.described.clone()));
    mapped.chain(made).collect()
}

fn compile(
    known: &[Known],
    decided: &BTreeMap<String, Decided>,
    places: &[(String, helios_detect::Dataset)],
) -> Running {
    let mut sets = HashMap::new();
    for (dataset, described) in places {
        let mut matcher = Matcher::new(described.clone());
        let mut detections = Vec::new();
        for one in known {
            if !is_on(&decided.get(&one.detection.id).cloned(), &one.detection)
                || !one.runs_on.contains(dataset)
            {
                continue;
            }
            // It compiled alone for this dataset. Together with the others
            // it may still pass what one dataset's rules may come to.
            match matcher.add(&one.rule) {
                Ok(_) => detections.push((one.detection.clone(), one.signals.clone())),
                Err(why) => tracing::error!(
                    detection = one.detection.id,
                    dataset = dataset,
                    "this detection is on and cannot run with the others: {why}"
                ),
            }
        }
        if !detections.is_empty() {
            sets.insert(
                dataset.clone(),
                Arc::new(Set {
                    dataset: dataset.clone(),
                    matcher,
                    detections,
                }),
            );
        }
    }
    Running { sets }
}

/// The columns of the table `attacks`.
pub fn attacks_schema() -> SchemaRef {
    let text = |name: &str, nullable: bool| Field::new(name, DataType::Utf8, nullable);
    let list = |name: &str| {
        Field::new(
            name,
            DataType::List(Arc::new(Field::new("item", DataType::Utf8, true))),
            false,
        )
    };
    Arc::new(Schema::new(vec![
        text("attack", false),
        text("pack", false),
        text("title", false),
        text("description", false),
        list("techniques"),
        list("datasets"),
        Field::new("records", DataType::UInt64, false),
        text("out_of_reach", true),
        list("caught_by"),
        list("would_be_caught_by"),
    ]))
}

/// The planted attacks as rows of the table `attacks`.
pub fn attacks_table(all: &[ListedAttack]) -> Result<RecordBatch> {
    let strings = |get: &dyn Fn(&ListedAttack) -> Option<String>| -> ArrayRef {
        Arc::new(all.iter().map(get).collect::<StringArray>())
    };
    let lists = |get: &dyn Fn(&ListedAttack) -> &Vec<String>| -> ArrayRef {
        let mut builder = ListBuilder::new(StringBuilder::new());
        for one in all {
            for value in get(one) {
                builder.values().append_value(value);
            }
            builder.append(true);
        }
        Arc::new(builder.finish())
    };
    let columns: Vec<ArrayRef> = vec![
        strings(&|one| Some(one.id.clone())),
        strings(&|one| Some(one.pack.clone())),
        strings(&|one| Some(one.title.clone())),
        strings(&|one| Some(one.description.clone())),
        lists(&|one| &one.techniques),
        lists(&|one| &one.datasets),
        Arc::new(
            all.iter()
                .map(|one| one.records as u64)
                .collect::<UInt64Array>(),
        ),
        strings(&|one| one.out_of_reach.clone()),
        lists(&|one| &one.caught_by),
        lists(&|one| &one.would_be_caught_by),
    ];
    Ok(RecordBatch::try_new(attacks_schema(), columns)?)
}

/// The columns of the table `detections`.
pub fn schema() -> SchemaRef {
    let text = |name: &str, nullable: bool| Field::new(name, DataType::Utf8, nullable);
    let list = |name: &str| {
        Field::new(
            name,
            DataType::List(Arc::new(Field::new("item", DataType::Utf8, true))),
            false,
        )
    };
    Arc::new(Schema::new(vec![
        text("detection", false),
        text("pack", false),
        text("title", false),
        text("severity", false),
        list("techniques"),
        text("version", false),
        Field::new("enabled", DataType::Boolean, false),
        text("decided_by", true),
        Field::new(
            "decided_at",
            DataType::Timestamp(TimeUnit::Microsecond, Some("UTC".into())),
            true,
        ),
        text("note", true),
        list("runs_on"),
        Field::new("signals", DataType::UInt64, false),
        // The newest replay of it as it now is.
        Field::new(
            "replayed_at",
            DataType::Timestamp(TimeUnit::Microsecond, Some("UTC".into())),
            true,
        ),
        Field::new("replay_events", DataType::UInt64, true),
        Field::new("replay_signals", DataType::UInt64, true),
    ]))
}

/// The detections as rows of the table `detections`.
pub fn table(all: &[Listed]) -> Result<RecordBatch> {
    let strings = |get: &dyn Fn(&Listed) -> Option<String>| -> ArrayRef {
        Arc::new(all.iter().map(get).collect::<StringArray>())
    };
    let lists = |get: &dyn Fn(&Listed) -> &Vec<String>| -> ArrayRef {
        let mut builder = ListBuilder::new(StringBuilder::new());
        for one in all {
            for value in get(one) {
                builder.values().append_value(value);
            }
            builder.append(true);
        }
        Arc::new(builder.finish())
    };
    let decided =
        |get: &dyn Fn(&Decided) -> String| strings(&|one: &Listed| one.decided.as_ref().map(get));
    let columns: Vec<ArrayRef> = vec![
        strings(&|one| Some(one.id.clone())),
        strings(&|one| Some(one.pack.clone())),
        strings(&|one| Some(one.title.clone())),
        strings(&|one| Some(one.severity.to_string())),
        lists(&|one| &one.techniques),
        strings(&|one| Some(one.version.clone())),
        Arc::new(
            all.iter()
                .map(|one| Some(one.enabled))
                .collect::<BooleanArray>(),
        ),
        decided(&|decided| decided.by.clone()),
        Arc::new(
            all.iter()
                .map(|one| one.decided.as_ref().map(|decided| decided.at))
                .collect::<TimestampMicrosecondArray>()
                .with_timezone("UTC"),
        ),
        decided(&|decided| decided.note.clone()),
        lists(&|one| &one.runs_on),
        Arc::new(all.iter().map(|one| one.signals).collect::<UInt64Array>()),
        Arc::new(
            all.iter()
                .map(|one| one.replayed.as_ref().map(|replay| replay.at))
                .collect::<TimestampMicrosecondArray>()
                .with_timezone("UTC"),
        ),
        Arc::new(
            all.iter()
                .map(|one| one.replayed.as_ref().map(|replay| replay.events))
                .collect::<UInt64Array>(),
        ),
        Arc::new(
            all.iter()
                .map(|one| one.replayed.as_ref().map(|replay| replay.signals))
                .collect::<UInt64Array>(),
        ),
    ];
    Ok(RecordBatch::try_new(schema(), columns)?)
}
