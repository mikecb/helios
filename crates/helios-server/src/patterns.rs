//! Graph patterns as the server runs them (DESIGN 9.2): the patterns the
//! packs hold, which of them are on, and the signals they make of edges as
//! they are told of.
//!
//! A pattern is a detection by being in a pack, as a rule is:
//! `sshd/let_in_after_refusals` is the file
//! `patterns/let_in_after_refusals.rego` of the pack `sshd`. It does
//! nothing until a person turns it on, and that is a decision about one
//! text of it: changed, it is off until it is turned on again. Before it
//! is turned on it is tried over the edges that are stored, so that what
//! it would have found is looked at first (DESIGN 9.6).
//!
//! A pattern is asked of an edge when the edge is told of, over the graph
//! as it is then. What it finds goes into the table `signals` with the
//! edge, in one commit.
//!
//! A pattern **on a schedule** (DESIGN 9.7) is asked by the clock and not
//! of an edge: about each ring that stands, or each entity of a kind,
//! over months of what the graph holds. It is tried and turned on as any
//! pattern is. What it finds is a signal the first time it is found and
//! not again while it goes on being found: what stood at the last asking
//! is kept, and only what is new is said.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use anyhow::{Context, Result};
use arrow::array::RecordBatch;
use arrow::datatypes::SchemaRef;
use helios_detect::{Detection, Level, signal};
use helios_graph::pattern::{About, Kept, Pattern, Ring, Said};
use helios_graph::{Entity, Estate, Graph, Row};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// How many of what a trial found are given back, to be looked at.
const EXAMPLES: usize = 20;
/// The most edges one trial judges. Past it the trial says it stopped.
pub const MOST_TRIED: u64 = 200_000;

/// What someone decided about a pattern.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Decided {
    /// The version turned on, or nothing where it was turned off.
    pub enabled: Option<String>,
    pub by: String,
    pub note: String,
    /// Microseconds since 1970.
    pub at: i64,
}

/// A trial that was run: what was looked at and how much was found.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tried {
    pub version: String,
    /// The times of the edges it covered, in microseconds since 1970.
    pub from: i64,
    pub to: i64,
    /// The edges the pattern selects, each asked about.
    pub edges: u64,
    /// The edges it found something in, and the edges it found nothing in
    /// where not every answer was whole.
    pub found: u64,
    pub unknown: u64,
    pub failed: u64,
    pub by: String,
    pub at: i64,
}

/// What a pattern on a schedule came to when it was last asked.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ran {
    pub version: String,
    pub at: i64,
    /// How many rings or entities it was asked about, how many things it
    /// found, and how many it failed on.
    pub asked: u64,
    pub found: u64,
    pub failed: u64,
    /// What it found, each as the entities it named. Found again at the
    /// next asking, it is not said again.
    pub standing: BTreeSet<String>,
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

/// What asking a pattern on a schedule came to.
#[derive(Debug, Default)]
pub struct Asking {
    pub asked: u64,
    pub failed: u64,
    pub failure: Option<String>,
    /// There were more entities than are asked about at one time.
    pub more: bool,
    pub said: Vec<Said>,
}

/// What names a finding from one asking to the next: the entities it is
/// of, and not its reason, whose numbers change day by day.
pub fn standing_as(said: &Said) -> String {
    said.entities.join(" ")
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

#[derive(Default)]
struct Counts {
    judged: AtomicU64,
    found: AtomicU64,
    unknown: AtomicU64,
    failed: AtomicU64,
}

/// A pattern of a pack, as a detection.
pub struct One {
    pub pattern: Pattern,
    pub detection: Detection,
    cases: usize,
    counts: Counts,
    /// The last thing that went wrong with it, for saying so.
    last_failure: Mutex<Option<String>>,
}

#[derive(Default)]
struct State {
    known: Vec<Arc<One>>,
    saved: Saved,
}

pub struct Patterns {
    path: PathBuf,
    /// What the deployment says of itself, for every pattern's
    /// `data.deployment`.
    deployment: Value,
    state: Mutex<State>,
    /// The ones that are on, as they now are.
    running: RwLock<Arc<Vec<Arc<One>>>>,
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

fn running(state: &State) -> Vec<Arc<One>> {
    state
        .known
        .iter()
        .filter(|one| {
            state
                .saved
                .decided
                .get(&one.detection.id)
                .and_then(|decided| decided.enabled.as_ref())
                == Some(&one.detection.version)
        })
        .cloned()
        .collect()
}

/// What a pattern found of an edge, as what a signal says of it.
fn event(row: &Row, found: &helios_graph::pattern::Found, unknown: &[String]) -> Value {
    json!({
        "subject": row.subject.to_string(),
        "predicate": row.predicate.as_str(),
        "object": row.object.to_string(),
        "outcome": row.outcome.as_str(),
        "count": row.count,
        "first": rfc3339(row.first),
        "last": rfc3339(row.last),
        "said_by": row.derivation,
        "subject_was": row.subject_was.as_ref().map(Entity::to_string),
        "object_was": row.object_was.as_ref().map(Entity::to_string),
        "found": found.said,
        // What was not whole when it was found: a finding that rests on
        // something being absent is weaker for it.
        "not_whole": unknown,
    })
}

impl Patterns {
    /// What was decided before, and what the deployment says of itself:
    /// a file of JSON, or nothing.
    pub fn open(dir: &Path, deployment: Option<&Path>) -> Result<Patterns> {
        let path = dir.join("patterns.json");
        let saved = match std::fs::read(&path) {
            Ok(kept) => serde_json::from_slice(&kept).with_context(|| {
                format!("{} is not what Helios keeps of patterns", path.display())
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Saved::default(),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let deployment = match deployment {
            None => json!({}),
            Some(file) => {
                let text =
                    std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
                let said: Value = serde_json::from_slice(&text)
                    .with_context(|| format!("{} is not JSON", file.display()))?;
                anyhow::ensure!(
                    said.is_object(),
                    "{} is not a JSON object: patterns read it as data.deployment",
                    file.display()
                );
                said
            }
        };
        Ok(Patterns {
            path,
            deployment,
            state: Mutex::new(State {
                known: Vec::new(),
                saved,
            }),
            running: RwLock::default(),
        })
    }

    /// Goes by these patterns from now on.
    pub fn take_up(&self, kept: Vec<Kept>) -> Result<()> {
        let mut known = Vec::new();
        for Kept { pattern, cases } in kept {
            let id = pattern.id();
            let detection = Detection {
                version: signal::version(&format!("{id}\n{}", pattern.source)),
                title: pattern.title.clone(),
                level: level(&pattern.severity),
                techniques: pattern.techniques.clone(),
                id: id.clone(),
            };
            let pattern = pattern
                .with_deployment(&self.deployment)
                .map_err(|why| anyhow::anyhow!("the pattern {id}: {why}"))?;
            known.push(Arc::new(One {
                pattern,
                detection,
                cases: cases.len(),
                counts: Counts::default(),
                last_failure: Mutex::new(None),
            }));
        }
        let mut state = self.state.lock().unwrap();
        state.known = known;
        *self.running.write().unwrap() = Arc::new(running(&state));
        Ok(())
    }

    /// The patterns that are on.
    pub fn running(&self) -> Arc<Vec<Arc<One>>> {
        self.running.read().unwrap().clone()
    }

    fn save(&self, saved: &Saved) -> Result<()> {
        let text = serde_json::to_vec_pretty(saved)?;
        let partial = self.path.with_extension("json.partial");
        std::fs::write(&partial, text).with_context(|| format!("writing {}", partial.display()))?;
        std::fs::rename(&partial, &self.path)
            .with_context(|| format!("writing {}", self.path.display()))
    }

    fn listed(state: &State, one: &One) -> Value {
        let id = &one.detection.id;
        let decided = state.saved.decided.get(id);
        let enabled = decided.and_then(|decided| decided.enabled.as_ref());
        let tried = state.saved.tried.get(id);
        let words = |of: Vec<&str>| of.join(", ");
        let select = &one.pattern.select;
        const DAY: i64 = 86_400_000_000;
        let schedule = one.pattern.schedule.map(|schedule| {
            json!({
                "about": schedule.about.as_str(),
                "over_days": schedule.over / DAY,
                "every_hours": schedule.every / (DAY / 24),
                "ran": state.saved.ran.get(id).map(|ran| json!({
                    "version": ran.version,
                    "at": rfc3339(ran.at),
                    "asked": ran.asked,
                    "found": ran.found,
                    "failed": ran.failed,
                    "standing": ran.standing.len(),
                })),
            })
        });
        json!({
            "id": id,
            "title": one.detection.title,
            "description": one.pattern.description,
            "version": one.detection.version,
            "level": one.detection.level.as_str(),
            "techniques": one.detection.techniques,
            "enabled": enabled == Some(&one.detection.version),
            // Turned on as another text than it now is: it does not run.
            "changed_since_enabled": enabled.is_some_and(|version| *version != one.detection.version),
            "decided": decided,
            "tried": tried,
            "tried_as_it_is": tried.is_some_and(|tried| tried.version == one.detection.version),
            "cases": one.cases,
            // Asked by the clock and not of each edge, where this is said.
            "schedule": schedule,
            "selects": {
                "predicate": words(select.predicates.iter().map(|p| p.as_str()).collect()),
                "subject": words(select.subjects.iter().map(|k| k.as_str()).collect()),
                "object": words(select.objects.iter().map(|k| k.as_str()).collect()),
                "outcome": words(select.outcomes.iter().map(|o| o.as_str()).collect()),
            },
            "asks": one.pattern.needs.iter().map(|(called, _)| called).collect::<Vec<_>>(),
            "judged": one.counts.judged.load(Ordering::Relaxed),
            "found": one.counts.found.load(Ordering::Relaxed),
            "unknown": one.counts.unknown.load(Ordering::Relaxed),
            "failed": one.counts.failed.load(Ordering::Relaxed),
            "last_failure": *one.last_failure.lock().unwrap(),
        })
    }

    /// Every pattern the packs hold, and whether it runs.
    pub fn list(&self) -> Vec<Value> {
        let state = self.state.lock().unwrap();
        state
            .known
            .iter()
            .map(|one| Self::listed(&state, one))
            .collect()
    }

    /// How many there are and are on, and what they have made of the
    /// edges since start.
    pub fn stats(&self) -> Value {
        let state = self.state.lock().unwrap();
        let sum = |of: fn(&Counts) -> &AtomicU64| -> u64 {
            state
                .known
                .iter()
                .map(|one| of(&one.counts).load(Ordering::Relaxed))
                .sum()
        };
        json!({
            "patterns": state.known.len(),
            "on": self.running().len(),
            "judged": sum(|counts| &counts.judged),
            "found": sum(|counts| &counts.found),
            "unknown": sum(|counts| &counts.unknown),
            "failed": sum(|counts| &counts.failed),
        })
    }

    /// A pattern as it now is.
    pub fn one(&self, id: &str) -> Option<Arc<One>> {
        let state = self.state.lock().unwrap();
        state
            .known
            .iter()
            .find(|one| one.detection.id == id)
            .cloned()
    }

    /// Turns a pattern on, at the version it now is, or off. It is on disk
    /// before this returns, and runs or stops with the next edges.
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
        // What it would have found is looked at before it is let find
        // anything (DESIGN 9.6).
        if enable && !tried {
            return Err(Refused::Cannot(format!(
                "{id} has not been tried as it now is. `helios pattern try {id}` shows what it \
                 would have found in the edges that are stored, and it can be turned on after"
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
        *self.running.write().unwrap() = Arc::new(running(&state));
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

    /// The patterns on a schedule that are on and due: not asked yet as
    /// they now are, or last asked as long ago as they say.
    pub fn due(&self, now: i64) -> Vec<Arc<One>> {
        let state = self.state.lock().unwrap();
        running(&state)
            .into_iter()
            .filter(|one| {
                let Some(schedule) = one.pattern.schedule else {
                    return false;
                };
                state.saved.ran.get(&one.detection.id).is_none_or(|ran| {
                    ran.version != one.detection.version || ran.at + schedule.every <= now
                })
            })
            .collect()
    }

    /// Whether a pattern is on, as it now is.
    pub fn is_on(&self, one: &One) -> bool {
        self.running()
            .iter()
            .any(|on| on.detection.id == one.detection.id)
    }

    /// What a pattern on a schedule found at its last asking, as it now
    /// is: nothing, where it was another text then.
    pub fn standing(&self, one: &One) -> BTreeSet<String> {
        let state = self.state.lock().unwrap();
        state
            .saved
            .ran
            .get(&one.detection.id)
            .filter(|ran| ran.version == one.detection.version)
            .map(|ran| ran.standing.clone())
            .unwrap_or_default()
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

    /// What the patterns that are on find of rows of the table of edges,
    /// as rows of the table of signals. The graph holds the rows already:
    /// a pattern asks about what led to an edge, and an edge told of with
    /// it in the same minute is part of that. `None` where they find
    /// nothing.
    pub fn judge(
        &self,
        batch: &RecordBatch,
        graph: &Graph,
        estate: Option<&Estate>,
        schema: &SchemaRef,
        now: i64,
    ) -> Option<RecordBatch> {
        let running = self.running();
        if running.is_empty() {
            return None;
        }
        let (rows, _) = helios_graph::rows(batch).ok()?;
        let mut found: Vec<(Arc<One>, usize, String, Vec<String>)> = Vec::new();
        for (at, row) in rows.iter().enumerate() {
            for one in running.iter().filter(|one| one.pattern.selects(row)) {
                let (verdict, _) = one.ask(graph, row, estate);
                let Some(verdict) = verdict else { continue };
                for finding in &verdict.found {
                    found.push((
                        one.clone(),
                        at,
                        event(row, finding, &verdict.unknown).to_string(),
                        finding.entities.iter().map(Entity::to_string).collect(),
                    ));
                }
            }
        }
        if found.is_empty() {
            return None;
        }
        let made: Vec<signal::Made<'_>> = found
            .iter()
            .map(|(one, at, event, entities)| signal::Made {
                time: rows[*at].first,
                detection: &one.detection,
                kind: signal::KIND_PATTERN,
                dataset: helios_graph::EDGES,
                event: event.clone(),
                entities: entities.clone(),
            })
            .collect();
        match helios_store::conform(&signal::fields(), &signal::made(&made, now), schema) {
            Ok(signals) => Some(signals),
            Err(e) => {
                tracing::error!("what the patterns found could not be made signals: {e:#}");
                None
            }
        }
    }
}

/// What a pattern on a schedule found, as rows of the table of signals,
/// at the time it was asked. `None` where it found nothing.
pub fn said_signals(
    one: &One,
    said: &[&Said],
    schema: &SchemaRef,
    now: i64,
) -> Option<RecordBatch> {
    if said.is_empty() {
        return None;
    }
    let schedule = one.pattern.schedule?;
    let events: Vec<String> = said
        .iter()
        .map(|said| {
            json!({
                "about": said.entities.first(),
                "asked_at": rfc3339(now),
                "over_days": schedule.over / 86_400_000_000,
                "found": said.said,
            })
            .to_string()
        })
        .collect();
    let made: Vec<signal::Made<'_>> = said
        .iter()
        .zip(&events)
        .map(|(said, event)| signal::Made {
            time: now,
            detection: &one.detection,
            kind: signal::KIND_PATTERN,
            dataset: helios_graph::EDGES,
            event: event.clone(),
            entities: said.entities.clone(),
        })
        .collect();
    match helios_store::conform(&signal::fields(), &signal::made(&made, now), schema) {
        Ok(signals) => Some(signals),
        Err(e) => {
            tracing::error!("what a pattern on a schedule found could not be made signals: {e:#}");
            None
        }
    }
}

impl One {
    /// Asks a pattern on a schedule about every ring given, or about every
    /// entity of its kind that did anything in the time it looks back
    /// over: a few at a time, so that the graph is never held for long.
    /// `of` says which rings an entity is in. Counted against the pattern
    /// where `counted`: a trial is not a running.
    pub fn ask_all(
        &self,
        graph: &crate::graph::Edges,
        rings: &[Ring],
        of: &dyn Fn(&str) -> Vec<String>,
        now: i64,
        counted: bool,
    ) -> Asking {
        let mut asking = Asking::default();
        let Some(schedule) = self.pattern.schedule else {
            return asking;
        };
        let take = |about: String, input: Value, asking: &mut Asking| {
            asking.asked += 1;
            match self.pattern.judge_about(&about, &input) {
                Ok(said) => asking.said.extend(said),
                Err(why) => {
                    asking.failed += 1;
                    asking.failure.get_or_insert(why);
                }
            }
        };
        match schedule.about {
            About::Ring => {
                for rings in rings.chunks(16) {
                    graph.with(|graph| {
                        for ring in rings {
                            let input = self.pattern.input_of_ring(graph, ring, now);
                            take(ring.name.clone(), input, &mut asking);
                        }
                    });
                }
            }
            About::Kind(_) => {
                let (entities, more) = graph.with(|graph| self.pattern.about_entities(graph, now));
                asking.more = more;
                for entities in entities.chunks(64) {
                    graph.with(|graph| {
                        for entity in entities {
                            let name = entity.to_string();
                            let input =
                                self.pattern.input_of_entity(graph, entity, &of(&name), now);
                            take(name, input, &mut asking);
                        }
                    });
                }
            }
        }
        if counted {
            self.counts
                .judged
                .fetch_add(asking.asked, Ordering::Relaxed);
            self.counts
                .found
                .fetch_add(asking.said.len() as u64, Ordering::Relaxed);
            self.counts
                .failed
                .fetch_add(asking.failed, Ordering::Relaxed);
            if let Some(why) = &asking.failure {
                let mut last = self.last_failure.lock().unwrap();
                if last.as_deref() != Some(why.as_str()) {
                    tracing::warn!(
                        pattern = self.detection.id,
                        "a pattern on a schedule failed: {why}"
                    );
                    *last = Some(why.clone());
                }
            }
        }
        asking
    }

    /// Asks the pattern about one edge, and counts what came of it. The
    /// input it was given comes back too, for a trial to show.
    fn ask(
        &self,
        graph: &Graph,
        row: &Row,
        estate: Option<&Estate>,
    ) -> (Option<helios_graph::pattern::Verdict>, Value) {
        let (input, unknown) = self.pattern.input(graph, row, estate);
        self.counts.judged.fetch_add(1, Ordering::Relaxed);
        match self.pattern.judge(row, &input, unknown) {
            Ok(verdict) => {
                if !verdict.found.is_empty() {
                    self.counts.found.fetch_add(1, Ordering::Relaxed);
                } else if !verdict.unknown.is_empty() {
                    self.counts.unknown.fetch_add(1, Ordering::Relaxed);
                }
                (Some(verdict), input)
            }
            Err(why) => {
                self.counts.failed.fetch_add(1, Ordering::Relaxed);
                let mut last = self.last_failure.lock().unwrap();
                // Said once for each way of failing, and counted always.
                if last.as_deref() != Some(why.as_str()) {
                    tracing::warn!(
                        pattern = self.detection.id,
                        "a pattern failed on an edge: {why}"
                    );
                    *last = Some(why);
                }
                (None, input)
            }
        }
    }

    /// Tries the pattern over rows of the table of edges, against the
    /// graph as it now is, and adds what it found to `so_far`. Nothing is
    /// counted against the pattern: a trial is not a running.
    pub fn try_on(&self, rows: &[Row], graph: &Graph, estate: Option<&Estate>, so_far: &mut Trial) {
        for row in rows.iter().filter(|row| self.pattern.selects(row)) {
            if so_far.edges >= MOST_TRIED {
                so_far.stopped = true;
                return;
            }
            so_far.edges += 1;
            let (input, unknown) = self.pattern.input(graph, row, estate);
            match self.pattern.judge(row, &input, unknown) {
                Ok(verdict) if !verdict.found.is_empty() => {
                    so_far.found += 1;
                    if so_far.examples.len() < EXAMPLES {
                        so_far.examples.push(json!({
                            "edge": input["edge"],
                            "at": rfc3339(row.first),
                            "found": verdict.found.iter().map(|f| &f.said).collect::<Vec<_>>(),
                            "not_whole": verdict.unknown,
                        }));
                    }
                }
                Ok(verdict) if !verdict.unknown.is_empty() => {
                    so_far.unknown += 1;
                    for why in verdict.unknown {
                        *so_far.why_unknown.entry(why).or_default() += 1;
                    }
                }
                Ok(_) => {}
                Err(why) => {
                    so_far.failed += 1;
                    so_far.failure.get_or_insert(why);
                }
            }
        }
    }
}

/// What a trial has come to so far.
#[derive(Debug, Default)]
pub struct Trial {
    pub edges: u64,
    pub found: u64,
    pub unknown: u64,
    pub failed: u64,
    /// It judged as many edges as a trial may, and there were more.
    pub stopped: bool,
    pub examples: Vec<Value>,
    pub why_unknown: BTreeMap<String, u64>,
    pub failure: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use helios_graph::{Outcome, Predicate};

    const PATTERN: &str = r#"# METADATA
# title: Let in after being refused elsewhere
# custom:
#   helios:
#     select: {predicate: authenticated_to, subject: address, outcome: succeeded}
#     needs:
#       refused: {ask: neighbours, of: subject, direction: out, outcome: [failed, denied], within: 1h}
#     severity: high
#     techniques: [T1110]
package helios.patterns.sshd.let_in

signal contains found if {
	count(input.answers.refused.neighbours) >= 2
	found := {"reason": "let in after being refused at two hosts or more"}
}

signal contains found if {
	input.edge.object in data.deployment.decoys
	found := {"reason": "a decoy was logged in to"}
}
"#;

    const T: i64 = 1_800_000_000_000_000;
    const MINUTE: i64 = 60_000_000;

    fn row(object: &str, outcome: Outcome, minute: i64) -> Row {
        Row {
            time: T + minute * MINUTE,
            within: MINUTE,
            subject: Entity::parse("address:203.0.113.9").unwrap(),
            predicate: Predicate::AuthenticatedTo,
            object: Entity::parse(object).unwrap(),
            outcome,
            count: 1,
            first: T + minute * MINUTE,
            last: T + minute * MINUTE,
            derivation: "sshd/address_to_host".to_string(),
            version: "v".to_string(),
            reads: "[]".to_string(),
            uid: format!("{object}{minute}"),
            subject_was: None,
            object_was: None,
        }
    }

    fn kept() -> Vec<Kept> {
        vec![Kept {
            pattern: Pattern::read("sshd", "let_in", PATTERN).unwrap(),
            cases: Vec::new(),
        }]
    }

    #[test]
    fn a_pattern_is_tried_then_turned_on_and_finds_what_it_says() {
        let dir = tempfile::tempdir().unwrap();
        let said = dir.path().join("deployment.json");
        std::fs::write(&said, r#"{"decoys": ["host:files-old"]}"#).unwrap();
        let patterns = Patterns::open(dir.path(), Some(&said)).unwrap();
        patterns.take_up(kept()).unwrap();
        let id = "sshd/let_in";
        let listed = patterns.list();
        assert_eq!(listed[0]["id"], id);
        assert_eq!(listed[0]["enabled"], false);
        assert_eq!(listed[0]["level"], "high");
        assert_eq!(listed[0]["selects"]["subject"], "address");
        assert_eq!(listed[0]["asks"], json!(["refused"]));
        assert!(patterns.running().is_empty());

        let mut graph = Graph::default();
        let rows = [
            row("host:a", Outcome::Failed, 0),
            row("host:b", Outcome::Denied, 1),
            row("host:web", Outcome::Succeeded, 2),
            row("host:files-old", Outcome::Succeeded, 3),
        ];
        for row in &rows {
            graph.add(row);
        }
        let batch = helios_graph::batch(&rows).unwrap();
        let schema: SchemaRef = Arc::new(arrow::datatypes::Schema::new(signal::fields()));
        // Off, it finds nothing; and it is not turned on untried.
        assert!(patterns.judge(&batch, &graph, None, &schema, T).is_none());
        let Err(Refused::Cannot(why)) = patterns.decide(id, true, "ana", "", T) else {
            panic!("turned on untried");
        };
        assert!(why.contains("has not been tried as it now is"), "{why}");
        assert!(matches!(
            patterns.decide("sshd/other", true, "ana", "", T),
            Err(Refused::Unknown)
        ));

        let one = patterns.one(id).unwrap();
        let mut trial = Trial::default();
        one.try_on(&rows, &graph, None, &mut trial);
        assert_eq!(
            (trial.edges, trial.found, trial.unknown, trial.failed),
            (2, 2, 0, 0)
        );
        assert_eq!(trial.examples.len(), 2);
        assert_eq!(trial.examples[0]["edge"]["object"], "host:web");
        // A trial is not a running.
        assert_eq!(patterns.stats()["judged"], 0);
        patterns
            .tried(
                id,
                Tried {
                    version: one.detection.version.clone(),
                    from: T,
                    to: T + 10 * MINUTE,
                    edges: trial.edges,
                    found: trial.found,
                    unknown: trial.unknown,
                    failed: trial.failed,
                    by: "ana".to_string(),
                    at: T,
                },
            )
            .unwrap();
        let on = patterns.decide(id, true, "ana", "looked at", T).unwrap();
        assert_eq!(on["enabled"], true);
        assert_eq!(on["tried"]["found"], 2);

        let signals = patterns.judge(&batch, &graph, None, &schema, T).unwrap();
        // The login to the web host once; the one to the decoy twice, as
        // a decoy and as let in after refusals.
        assert_eq!(signals.num_rows(), 3);
        let stats = patterns.stats();
        assert_eq!(stats["on"], 1);
        assert_eq!(stats["judged"], 2);
        assert_eq!(stats["found"], 2);

        // It is on after a restart, and off once its text has changed.
        let again = Patterns::open(dir.path(), Some(&said)).unwrap();
        again.take_up(kept()).unwrap();
        assert_eq!(again.running().len(), 1);
        again
            .take_up(vec![Kept {
                pattern: Pattern::read("sshd", "let_in", &PATTERN.replace(">= 2", ">= 3")).unwrap(),
                cases: Vec::new(),
            }])
            .unwrap();
        assert!(again.running().is_empty());
        let listed = again.list();
        assert_eq!(listed[0]["changed_since_enabled"], true);
        assert_eq!(listed[0]["tried_as_it_is"], false);
        // And turned off, by a person.
        let off = patterns.decide(id, false, "ana", "noisy", T).unwrap();
        assert_eq!(off["enabled"], false);
        assert!(patterns.running().is_empty());
    }

    const SLOW: &str = r#"# METADATA
# title: An address was refused often
# custom:
#   helios:
#     about: address
#     over: 30d
#     every: 1d
#     severity: medium
package helios.patterns.sshd.refused_often

signal contains found if {
	input.profile.refused >= 2
	found := {"reason": sprintf("%s was refused %v times", [input.entity, input.profile.refused])}
}
"#;

    #[test]
    fn a_pattern_on_a_schedule_is_due_when_on_and_says_once_what_goes_on_being_so() {
        const DAY: i64 = 24 * 60 * MINUTE;
        let dir = tempfile::tempdir().unwrap();
        let slow = || {
            vec![Kept {
                pattern: Pattern::read("sshd", "refused_often", SLOW).unwrap(),
                cases: Vec::new(),
            }]
        };
        let patterns = Patterns::open(dir.path(), None).unwrap();
        patterns.take_up(slow()).unwrap();
        let id = "sshd/refused_often";
        let listed = patterns.list();
        assert_eq!(listed[0]["schedule"]["about"], "address");
        assert_eq!(listed[0]["schedule"]["over_days"], 30);
        assert_eq!(listed[0]["schedule"]["every_hours"], 24);
        assert_eq!(listed[0]["schedule"]["ran"], Value::Null);
        // Off, it is not due.
        assert!(patterns.due(T).is_empty());
        let one = patterns.one(id).unwrap();
        assert!(!patterns.is_on(&one));

        let edges = crate::graph::Edges::new(Default::default());
        let rows = [
            row("host:a", Outcome::Failed, 0),
            row("host:b", Outcome::Failed, 1),
        ];
        edges.take(&helios_graph::batch(&rows).unwrap());
        let now = T + 10 * MINUTE;
        // A trial counts nothing against it.
        let asking = one.ask_all(&edges, &[], &|_| Vec::new(), now, false);
        assert_eq!((asking.asked, asking.failed), (1, 0), "{asking:?}");
        assert_eq!(asking.said.len(), 1);
        assert_eq!(asking.said[0].entities, ["address:203.0.113.9"]);
        assert_eq!(patterns.list()[0]["judged"], 0);
        let tried = Tried {
            version: one.detection.version.clone(),
            from: now - 30 * DAY,
            to: now,
            edges: asking.asked,
            found: 1,
            unknown: 0,
            failed: 0,
            by: "ana".to_string(),
            at: now,
        };
        patterns.tried(id, tried).unwrap();
        patterns.decide(id, true, "ana", "", now).unwrap();
        assert!(patterns.is_on(&one));
        // On and never asked, it is due; asked, it is not for a day.
        assert_eq!(patterns.due(now).len(), 1);
        assert!(patterns.standing(&one).is_empty());
        let asking = one.ask_all(&edges, &[], &|_| Vec::new(), now, true);
        let schema: SchemaRef = Arc::new(arrow::datatypes::Schema::new(signal::fields()));
        let said: Vec<&Said> = asking.said.iter().collect();
        let signals = said_signals(&one, &said, &schema, now).unwrap();
        assert_eq!(signals.num_rows(), 1);
        assert!(said_signals(&one, &[], &schema, now).is_none());
        let ran = Ran {
            version: one.detection.version.clone(),
            at: now,
            asked: asking.asked,
            found: 1,
            failed: 0,
            standing: asking.said.iter().map(standing_as).collect(),
        };
        patterns.ran(id, ran).unwrap();
        assert!(patterns.due(now + DAY - 1).is_empty());
        assert_eq!(patterns.due(now + DAY).len(), 1);
        let stood = patterns.standing(&one);
        assert!(stood.contains("address:203.0.113.9"), "{stood:?}");
        let listed = patterns.list();
        assert_eq!(listed[0]["schedule"]["ran"]["standing"], 1);
        assert_eq!(listed[0]["judged"], 1);
        assert_eq!(listed[0]["found"], 1);

        // All of it is kept: opened again, it is on, not due, and knows
        // what stood.
        let patterns = Patterns::open(dir.path(), None).unwrap();
        patterns.take_up(slow()).unwrap();
        let one = patterns.one(id).unwrap();
        assert!(patterns.is_on(&one));
        assert!(patterns.due(now + 1).is_empty());
        assert_eq!(patterns.standing(&one).len(), 1);

        // As another text it is another pattern: off, and what the old
        // one found is not what this one has said.
        let changed = vec![Kept {
            pattern: Pattern::read("sshd", "refused_often", &SLOW.replace(">= 2", ">= 1")).unwrap(),
            cases: Vec::new(),
        }];
        patterns.take_up(changed).unwrap();
        let one = patterns.one(id).unwrap();
        assert!(!patterns.is_on(&one));
        assert!(patterns.due(now + 2 * DAY).is_empty());
        assert!(patterns.standing(&one).is_empty());
    }

    #[test]
    fn what_the_deployment_says_is_a_json_object() {
        let dir = tempfile::tempdir().unwrap();
        let said = dir.path().join("deployment.json");
        std::fs::write(&said, "[1]").unwrap();
        let why = Patterns::open(dir.path(), Some(&said)).err().unwrap();
        assert!(
            format!("{why:#}").contains("is not a JSON object"),
            "{why:#}"
        );
    }
}
