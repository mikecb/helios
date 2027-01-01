//! Running derivations: events in, derived events out, level by level.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use arrow::array::RecordBatch;
use helios_types::TimeBounds;
use serde::{Deserialize, Serialize};

use crate::aggregate::{Counts, Kept, State, Telling};
use crate::define::Takes;
use crate::derivation::{Derivation, Readable};

/// A derivation and where it stands.
pub struct Running {
    pub derivation: Arc<Derivation>,
    state: State,
}

impl Running {
    pub fn counts(&self) -> &Counts {
        &self.state.counts
    }

    /// How many groups it holds now.
    pub fn held(&self) -> usize {
        self.state.held()
    }
}

/// Events a derivation made, as a batch with its own columns.
#[derive(Debug, Clone)]
pub struct Made {
    pub dataset: String,
    pub batch: RecordBatch,
}

/// What is waiting to be read: a dataset's events, and for derived ones
/// which telling of them they are.
type Queue = VecDeque<(String, RecordBatch, Option<Told>)>;

/// Which telling of an event one is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Told {
    /// The first, of something still open.
    Open,
    /// The first and the last: of something told of once, when it is over.
    Whole,
    /// The last, of something told of before.
    Ended,
}

impl Told {
    fn of(telling: &Telling) -> Told {
        match (telling.open, telling.group.told) {
            (true, _) => Told::Open,
            (false, 0 | 1) => Told::Whole,
            (false, _) => Told::Ended,
        }
    }

    fn is_for(self, takes: Takes) -> bool {
        match takes {
            Takes::Final => self != Told::Open,
            Takes::First => self != Told::Ended,
        }
    }
}

/// A derivation that cannot run, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Refused {
    pub name: String,
    pub why: String,
}

/// One derivation's text, and what it is compiled for.
#[derive(Debug, Clone)]
pub struct Source {
    pub name: String,
    /// Its text. What it is a version of is this.
    pub text: String,
    pub ocsf: String,
    /// What it says, where that was not read from its text: a Sigma
    /// correlation is read as a derivation, and its text is Sigma's.
    pub definition: Option<crate::define::Definition>,
}

/// The state of every derivation, as it is kept across a restart.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Snapshot {
    /// The last log segment whose events are in it.
    pub through: Option<u64>,
    pub derivations: BTreeMap<String, KeptDerivation>,
    /// What each name means, as the bindings have said.
    #[serde(default)]
    pub bindings: helios_graph::Bindings,
    /// The share of the groups these are, where it is not all of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeptDerivation {
    pub version: String,
    pub state: Kept,
}

/// How many events a batch must have for its derivations to take it on
/// several threads: under this, starting them costs more than it saves.
const WORTH_THREADS: usize = 2048;

/// The derivations that read each dataset, with nothing of what they
/// hold: what says which nodes want an event ([`Engine::router`]).
#[derive(Default)]
pub struct Router {
    readers: HashMap<String, Vec<Arc<Derivation>>>,
    digest: u64,
}

impl Router {
    /// What says which derivations these are: each one's name and the
    /// version of its text. A mark is good only to a node that runs the
    /// same.
    pub fn digest(&self) -> u64 {
        self.digest
    }

    /// See [`Engine::wanted_by`].
    pub fn wanted_by(
        &self,
        dataset: &str,
        batch: &RecordBatch,
        parts: u32,
        leader: Option<helios_types::Share>,
    ) -> Vec<i64> {
        let mut wanted = vec![0u64; batch.num_rows()];
        for derivation in self.readers.get(dataset).into_iter().flatten() {
            // A rate that is published is one node's whole: the leading
            // node's, or anybody's where it is not known which that is.
            let to = match derivation.definition.is_rate() && derivation.definition.publish {
                true => Some(leader.map_or(helios_types::Share::every(), |one| one.its_bit())),
                false => None,
            };
            derivation.wanted_by(dataset, batch, parts, to, &mut wanted);
        }
        wanted
            .into_iter()
            .map(|wanted| helios_types::Share::mark(parts, self.digest, wanted))
            .collect()
    }
}

pub struct Engine {
    /// In the order they are run: by level, then by name.
    running: Vec<Running>,
    readers: HashMap<String, Vec<usize>>,
    /// The last log segment whose events have been taken.
    pub through: Option<u64>,
    /// What each name means, as the bindings have said: every binding
    /// says into the one, and every interaction asks it.
    bindings: helios_graph::Bindings,
    /// This node's part of the groups, where several nodes share them.
    share: helios_types::Share,
    /// Whether this is the node that says what all the nodes agree on
    /// alike: the rows of the table of bindings, which every node works
    /// out, and the published rates, which only this one does.
    leads: bool,
    /// From how many events a batch is taken on several threads.
    worth_threads: usize,
}

/// Compiles derivations against the datasets there are to read, each one
/// once everything it reads is there. Returns those that compile, in the
/// order they are to run, and those that do not, with the reason.
///
/// A derivation may read what another makes, so the levels are found here:
/// one that reads only events as mapped is level 1, and one that reads a
/// level is the level above it. Derivations that read each other in a
/// circle never have everything they read, and are refused for it.
pub fn compile(
    sources: &[Source],
    mapped: &BTreeMap<String, helios_detect::Dataset>,
) -> (Vec<Arc<Derivation>>, Vec<Refused>) {
    let mut readable: BTreeMap<String, Readable> = mapped
        .iter()
        .map(|(name, described)| {
            let readable = Readable {
                described: described.clone(),
                level: 0,
            };
            (name.clone(), readable)
        })
        .collect();
    let mut compiled: Vec<Arc<Derivation>> = Vec::new();
    let mut refused: Vec<Refused> = Vec::new();
    let mut makes: BTreeMap<String, String> = BTreeMap::new();
    let mut waiting: Vec<(&Source, crate::define::Definition)> = Vec::new();
    let refuse = |refused: &mut Vec<Refused>, name: &str, why: String| {
        refused.push(Refused {
            name: name.to_string(),
            why,
        })
    };
    for source in sources {
        let defined = match &source.definition {
            Some(definition) => Ok(definition.clone()),
            None => crate::define::Definition::read(&source.text),
        };
        match defined {
            Err(why) => refuse(&mut refused, &source.name, why),
            Ok(definition) if mapped.contains_key(&definition.dataset) => refuse(
                &mut refused,
                &source.name,
                format!(
                    "{} is a dataset with a mapping, and not one to make",
                    definition.dataset
                ),
            ),
            // Every interaction fills the one table of edges, and every
            // binding the one of bindings.
            Ok(definition) if definition.table().is_some() => waiting.push((source, definition)),
            Ok(definition) => match makes.get(&definition.dataset) {
                Some(other) => refuse(
                    &mut refused,
                    &source.name,
                    format!("{} is what {other} makes", definition.dataset),
                ),
                None => {
                    makes.insert(definition.dataset.clone(), source.name.clone());
                    waiting.push((source, definition));
                }
            },
        }
    }
    loop {
        let before = waiting.len();
        let mut still = Vec::new();
        for (source, definition) in waiting {
            if !definition
                .reads
                .all()
                .iter()
                .all(|read| readable.contains_key(*read))
            {
                still.push((source, definition));
                continue;
            }
            let compiled_one = Derivation::compile(
                &source.name,
                &source.text,
                definition.clone(),
                &source.ocsf,
                &readable,
            );
            match compiled_one {
                Ok(derivation) => {
                    // Edges and bindings are not events, and nothing here
                    // reads them.
                    if definition.table().is_none() {
                        readable.insert(definition.dataset.clone(), derivation.readable());
                    }
                    compiled.push(Arc::new(derivation));
                }
                Err(why) => refuse(&mut refused, &source.name, why),
            }
        }
        waiting = still;
        if waiting.is_empty() || waiting.len() == before {
            break;
        }
    }
    for (source, definition) in waiting {
        let lacks: Vec<&str> = definition
            .reads
            .all()
            .into_iter()
            .filter(|read| !readable.contains_key(*read))
            .collect();
        let why = match lacks.iter().find(|read| makes.contains_key(**read)) {
            Some(read) => format!(
                "it reads {read}, which {} makes, and that cannot be made: either it was \
                 refused, or the two read each other",
                makes[*read]
            ),
            None => format!(
                "it reads {}, and there is no such dataset",
                lacks.join(" and ")
            ),
        };
        refuse(&mut refused, &source.name, why);
    }
    compiled.sort_by(|a, b| (a.level, &a.name).cmp(&(b.level, &b.name)));
    refused.sort_by(|a, b| a.name.cmp(&b.name));
    (compiled, refused)
}

impl Default for Engine {
    fn default() -> Self {
        Engine::new(Vec::new())
    }
}

impl Engine {
    /// `derivations` in the order [`compile`] gives them.
    pub fn new(derivations: Vec<Arc<Derivation>>) -> Engine {
        let mut readers: HashMap<String, Vec<usize>> = HashMap::new();
        for (at, derivation) in derivations.iter().enumerate() {
            for read in derivation.definition.reads.all() {
                readers.entry(read.to_string()).or_default().push(at);
            }
        }
        Engine {
            running: derivations
                .into_iter()
                .map(|derivation| Running {
                    derivation,
                    state: State::default(),
                })
                .collect(),
            readers,
            through: None,
            bindings: helios_graph::Bindings::default(),
            share: helios_types::Share::WHOLE,
            leads: true,
            worth_threads: WORTH_THREADS,
        }
    }

    /// From how many events a batch is taken on several threads. What is
    /// made is the same whatever this is.
    pub fn threads_from(&mut self, rows: usize) {
        self.worth_threads = rows;
    }

    /// Makes this the engine of a node that shares the deciding (DESIGN
    /// 15): of each derivation's groups it holds its share's, and the rest
    /// are other nodes'. Two things are not shared out. What names mean is
    /// learned whole by every node, since any of them may have to ask; the
    /// node that leads writes it down. And a rate that is published is the
    /// leading node's whole, since its points are published where they are
    /// worked out. Before anything is taken or restored.
    pub fn sharing(&mut self, share: helios_types::Share, leads: bool) {
        self.share = share;
        self.leads = leads;
    }

    pub fn share(&self) -> helios_types::Share {
        self.share
    }

    /// Whether a derivation is run here at all, and over which of its
    /// groups: `None` is all of them.
    fn part(&self, at: usize) -> Option<Option<helios_types::Share>> {
        let definition = &self.running[at].derivation.definition;
        if self.share.is_whole() || definition.binds.is_some() {
            return Some(None);
        }
        if definition.is_rate() && definition.publish {
            return self.leads.then_some(None);
        }
        Some(Some(self.share))
    }

    /// What each name means, as the bindings have said.
    pub fn bindings(&self) -> &helios_graph::Bindings {
        &self.bindings
    }

    pub fn running(&self) -> &[Running] {
        &self.running
    }

    pub fn is_empty(&self) -> bool {
        self.running.is_empty()
    }

    /// Whether any derivation reads this dataset.
    pub fn reads(&self, dataset: &str) -> bool {
        self.readers.contains_key(dataset)
    }

    /// The columns of a dataset's events that name entities, and the kind
    /// each names: what the interactions and bindings that read the
    /// dataset say. For a dataset a derivation makes, those of the datasets
    /// the derivation reads as well, since what it makes is made of them.
    pub fn entity_columns(&self, dataset: &str) -> Vec<(helios_graph::Kind, String)> {
        use crate::define::{MEANS, NAME, OBJECT, SUBJECT};
        let mut datasets = vec![dataset];
        for running in &self.running {
            let definition = &running.derivation.definition;
            if definition.table().is_none() && definition.dataset == dataset {
                datasets.extend(definition.reads.all());
            }
        }
        let mut columns = Vec::new();
        for running in &self.running {
            let definition = &running.derivation.definition;
            if !definition
                .reads
                .all()
                .iter()
                .any(|read| datasets.contains(read))
            {
                continue;
            }
            let ends = match (&definition.edge, &definition.binds) {
                (Some(edge), _) => [(edge.subject, SUBJECT), (edge.object, OBJECT)],
                (_, Some(binds)) => [(binds.name, NAME), (binds.means, MEANS)],
                _ => continue,
            };
            for (kind, part) in ends {
                if let Some(column) = definition.key.get(part)
                    && !columns.contains(&(kind, column.clone()))
                {
                    columns.push((kind, column.clone()));
                }
            }
        }
        columns
    }

    /// Takes a batch of one dataset's events. Returns the events that are
    /// made of it, and of those.
    pub fn take(&mut self, dataset: &str, batch: &RecordBatch, bounds: TimeBounds) -> Vec<Made> {
        let mut made = Vec::new();
        let mut queue = VecDeque::from([(dataset.to_string(), batch.clone(), None)]);
        self.run(&mut queue, bounds, &mut made);
        made
    }

    /// What the node that takes a batch of events as mapped writes on
    /// each, where the deciding is shared in so many parts: which of them
    /// will want the event, for the others not to read it
    /// (`helios_types::Share::mark`). It is said of what reads the
    /// dataset itself; what reads derived events is told by the tables
    /// they are kept in. `leader` is the share of the node that leads,
    /// where that is known.
    pub fn wanted_by(
        &self,
        dataset: &str,
        batch: &RecordBatch,
        parts: u32,
        leader: Option<helios_types::Share>,
    ) -> Vec<i64> {
        self.router().wanted_by(dataset, batch, parts, leader)
    }

    /// What says which nodes want an event, apart from anything held: to
    /// be asked from many threads at once, while the engine is at work.
    pub fn router(&self) -> Router {
        let readers = self
            .readers
            .iter()
            .map(|(dataset, at)| {
                let reading = at
                    .iter()
                    .map(|at| self.running[*at].derivation.clone())
                    .collect();
                (dataset.clone(), reading)
            })
            .collect();
        let mut running: Vec<(&str, &str)> = self
            .running
            .iter()
            .map(|one| {
                (
                    one.derivation.name.as_str(),
                    one.derivation.version.as_str(),
                )
            })
            .collect();
        running.sort_unstable();
        let digest =
            helios_types::Share::hash(running.iter().flat_map(|(name, version)| [*name, *version]));
        Router { readers, digest }
    }

    /// Takes a batch of derived events that another node made and kept,
    /// for whatever here reads their dataset (DESIGN 15). Each row says
    /// which telling of its event it is, and is taken as that telling
    /// would have been had it been made here.
    pub fn take_made(
        &mut self,
        dataset: &str,
        batch: &RecordBatch,
        bounds: TimeBounds,
    ) -> Vec<Made> {
        let mut made = Vec::new();
        if !self.readers.contains_key(dataset) {
            return made;
        }
        let rows: Vec<u32> = (0..batch.num_rows() as u32).collect();
        let path = |name: &str| vec![helios_ocsf::EXTENSION.to_string(), name.to_string()];
        let open = crate::read::texts(batch, &path("is_open"), &rows);
        let revision = crate::read::texts(batch, &path("revision"), &rows);
        let mut parts: [(Told, Vec<u32>); 3] = [
            (Told::Open, Vec::new()),
            (Told::Whole, Vec::new()),
            (Told::Ended, Vec::new()),
        ];
        for row in rows {
            let at = row as usize;
            let told = revision[at]
                .as_deref()
                .and_then(|told| told.parse::<i64>().ok())
                .unwrap_or(0);
            let which = match (open[at].as_deref() == Some("true"), told) {
                (true, _) => 0,
                (false, 0 | 1) => 1,
                (false, _) => 2,
            };
            parts[which].1.push(row);
        }
        let mut queue = Queue::new();
        for (told, rows) in parts {
            if rows.is_empty() {
                continue;
            }
            let rows = arrow::array::UInt32Array::from(rows);
            if let Ok(part) = arrow::compute::take_record_batch(batch, &rows) {
                queue.push_back((dataset.to_string(), part, Some(told)));
            }
        }
        self.run(&mut queue, bounds, &mut made);
        made
    }

    /// Closes every window that is over at `now`, by the clock records are
    /// received by. Returns the events that makes.
    pub fn close(&mut self, now: i64, bounds: TimeBounds) -> Vec<Made> {
        let mut made = Vec::new();
        let mut queue = Queue::new();
        self.bindings.forget(now);
        for at in 0..self.running.len() {
            // What a lower level has just closed reaches this one first.
            self.run(&mut queue, bounds, &mut made);
            let running = &mut self.running[at];
            let tellings = running.derivation.close(&mut running.state, now);
            self.tell(at, &tellings, bounds, &mut made, &mut queue);
        }
        self.run(&mut queue, bounds, &mut made);
        made
    }

    /// Says that Helios has only now begun to listen again (see
    /// [`crate::rate::Rates::resume`]).
    pub fn resume(&mut self, now: i64) {
        for running in &mut self.running {
            let definition = &running.derivation.definition;
            if definition.is_rate() {
                running.state.rates.resume(definition, now);
            }
        }
    }

    /// What the published rates were, since this was last asked: each with
    /// the derivation it is of. For the `series` feed.
    pub fn points(&mut self) -> Vec<(Arc<Derivation>, crate::rate::Point)> {
        let mut points = Vec::new();
        for running in &mut self.running {
            for point in running.state.rates.points() {
                points.push((running.derivation.clone(), point));
            }
        }
        points
    }

    fn run(&mut self, queue: &mut Queue, bounds: TimeBounds, made: &mut Vec<Made>) {
        while let Some((dataset, batch, told)) = queue.pop_front() {
            let Some(readers) = self.readers.get(&dataset).cloned() else {
                continue;
            };
            // Which of them take this batch, and as what part.
            let taking: Vec<(usize, Option<helios_types::Share>)> = readers
                .into_iter()
                .filter_map(|at| {
                    let share = self.part(at)?;
                    // A derived event is one event however often it is
                    // told of, and is taken once: as it ends, or as it is
                    // first told of, whichever its reader asks for.
                    let takes = self.running[at].derivation.definition.takes;
                    (!told.is_some_and(|told| !told.is_for(takes))).then_some((at, share))
                })
                .collect();
            // Each takes it into what it alone holds, so they may all at
            // once; what comes of it is said in their order, one by one.
            for (at, tellings) in self.take_all(&taking, &dataset, &batch) {
                self.bind(at, made);
                self.tell(at, &tellings, bounds, made, queue);
            }
        }
    }

    /// Has each of some derivations take a batch, on as many threads as
    /// there are cores where the batch is big enough to be worth it.
    /// What each made of it comes back in the order they were named in.
    fn take_all(
        &mut self,
        taking: &[(usize, Option<helios_types::Share>)],
        dataset: &str,
        batch: &RecordBatch,
    ) -> Vec<(usize, Vec<Telling>)> {
        let worth_threads = self.worth_threads;
        let mut jobs: Vec<(usize, &mut Running, Option<helios_types::Share>)> = self
            .running
            .iter_mut()
            .enumerate()
            .filter_map(|(at, running)| {
                let (_, share) = taking.iter().find(|(wanted, _)| *wanted == at)?;
                Some((at, running, *share))
            })
            .collect();
        let one = |(at, running, share): (usize, &mut Running, Option<helios_types::Share>)| {
            let tellings = running
                .derivation
                .take_share(&mut running.state, dataset, batch, share);
            (at, tellings)
        };
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let threads = cores.min(jobs.len());
        let mut done: Vec<(usize, Vec<Telling>)> =
            if threads < 2 || batch.num_rows() < worth_threads {
                jobs.into_iter().map(one).collect()
            } else {
                let next = std::sync::Mutex::new(jobs.drain(..));
                let done = std::sync::Mutex::new(Vec::with_capacity(taking.len()));
                std::thread::scope(|scope| {
                    for _ in 0..threads {
                        scope.spawn(|| {
                            loop {
                                let Some(job) = next.lock().unwrap().next() else {
                                    break;
                                };
                                let made = one(job);
                                done.lock().unwrap().push(made);
                            }
                        });
                    }
                });
                done.into_inner().unwrap()
            };
        // In the order they were named in, whichever finished first.
        done.sort_by_key(|(at, _)| taking.iter().position(|(wanted, _)| wanted == at));
        done
    }

    /// Takes up what a binding's events said: each is a change of what a
    /// name means, or none, and the changes are rows of the table.
    fn bind(&mut self, at: usize, made: &mut Vec<Made>) {
        let running = &mut self.running[at];
        if running.state.said.is_empty() {
            return;
        }
        let (name, version) = (&running.derivation.name, &running.derivation.version);
        let mut changes = Vec::new();
        for said in std::mem::take(&mut running.state.said) {
            changes.extend(match (&said.means, said.ends) {
                (means, true) => {
                    self.bindings
                        .unbind(&said.name, means.as_ref(), said.time, name, version)
                }
                (None, false) => None,
                (Some(means), false) => self.bindings.bind(
                    &said.name,
                    means,
                    said.time,
                    said.lasting,
                    name,
                    version,
                    helios_graph::MOST_BOUND,
                ),
            });
        }
        // Every node that shares the deciding has learned the same, and
        // one of them writes it down.
        if changes.is_empty() || !self.leads {
            return;
        }
        match helios_graph::bindings::batch(&changes) {
            Ok(batch) => {
                running.state.counts.made += changes.len() as u64;
                made.push(Made {
                    dataset: helios_graph::BINDINGS.to_string(),
                    batch,
                });
            }
            Err(_) => running.state.counts.failed += changes.len() as u64,
        }
    }

    /// Writes what one derivation has to tell. What is told of as closed
    /// goes on to whatever reads it; what is still open does not, so that
    /// nothing above counts one event twice.
    fn tell(
        &mut self,
        at: usize,
        tellings: &[Telling],
        bounds: TimeBounds,
        made: &mut Vec<Made>,
        queue: &mut Queue,
    ) {
        let running = &mut self.running[at];
        let dataset = &running.derivation.definition.dataset;
        let of = |told: Told| -> Vec<Telling> {
            tellings
                .iter()
                .filter(|telling| Told::of(telling) == told)
                .cloned()
                .collect()
        };
        for told in [Told::Open, Told::Whole, Told::Ended] {
            let tellings = of(told);
            match running.derivation.tell(
                &tellings,
                bounds,
                &mut running.state.counts,
                &self.bindings,
            ) {
                Ok(None) => {}
                Ok(Some(batch)) => {
                    if self.readers.contains_key(dataset) {
                        queue.push_back((dataset.clone(), batch.clone(), Some(told)));
                    }
                    made.push(Made {
                        dataset: dataset.clone(),
                        batch,
                    });
                }
                Err(_) => running.state.counts.failed += tellings.len() as u64,
            }
        }
    }

    /// Everything held, to be kept.
    pub fn keep(&self) -> Snapshot {
        Snapshot {
            through: self.through,
            share: (!self.share.is_whole()).then(|| self.share.to_string()),
            bindings: self.bindings.clone(),
            derivations: self.keep_each(),
        }
    }

    /// What each derivation holds, copied. Nothing else is taken while
    /// this is done, so it is done on as many threads as there are cores
    /// where there is enough held to be worth it.
    fn keep_each(&self) -> BTreeMap<String, KeptDerivation> {
        let one = |running: &Running| {
            let kept = KeptDerivation {
                version: running.derivation.version.clone(),
                state: running.state.keep(),
            };
            (running.derivation.name.clone(), kept)
        };
        let held: usize = self.running.iter().map(Running::held).sum();
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let threads = cores.min(self.running.len());
        if threads < 2 || held < self.worth_threads {
            return self.running.iter().map(one).collect();
        }
        let next = std::sync::Mutex::new(self.running.iter());
        let done = std::sync::Mutex::new(BTreeMap::new());
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| {
                    loop {
                        let Some(running) = next.lock().unwrap().next() else {
                            break;
                        };
                        let (name, kept) = one(running);
                        done.lock().unwrap().insert(name, kept);
                    }
                });
            }
        });
        done.into_inner().unwrap()
    }

    /// Takes up what was kept. A derivation whose text has changed since
    /// begins again with nothing: what it held was counted another way.
    ///
    /// Nor is anything taken up that was held as another share of the
    /// groups than this node now has: some of it is no longer this node's,
    /// and what has become this node's is not in it. What names mean is
    /// kept, being whole at every node.
    pub fn restore(&mut self, mut snapshot: Snapshot) {
        self.through = snapshot.through;
        self.bindings = std::mem::take(&mut snapshot.bindings);
        let held_as = snapshot.share.take();
        let now = (!self.share.is_whole()).then(|| self.share.to_string());
        if held_as != now {
            return;
        }
        for running in &mut self.running {
            if let Some(kept) = snapshot.derivations.remove(&running.derivation.name)
                && kept.version == running.derivation.version
            {
                running
                    .state
                    .restore(&running.derivation.definition, kept.state);
            }
        }
    }

    /// Takes the counts and the groups of the engine this one replaces,
    /// for each derivation whose text is the same.
    pub fn carry_on_from(&mut self, mut before: Engine) {
        self.through = before.through;
        self.bindings = std::mem::take(&mut before.bindings);
        for running in &mut self.running {
            if let Some(at) = before
                .running
                .iter()
                .position(|was| was.derivation.name == running.derivation.name)
            {
                let was = before.running.swap_remove(at);
                if was.derivation.version == running.derivation.version {
                    running.state = was.state;
                }
            }
        }
    }
}
