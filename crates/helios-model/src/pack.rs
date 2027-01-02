//! Models in a pack, and their cases.
//!
//! ```text
//! ai-api/
//!   models/order_of_requests.yml    the model
//!   models/order_of_requests.json   its cases
//! ```
//!
//! A model says something only against what is usual, and what is usual is
//! weeks of events: too many to write down as records. So a case is of one
//! of two kinds.
//!
//! One gives records and what the model is to read them as: who did what,
//! each thing called what the model calls it. It tests the mapping and the
//! model's reading of it together.
//!
//! ```json
//! { "name": "what two requests are called",
//!   "records": [ { "record": { "type": "request", "...": "..." } } ],
//!   "reads": [ { "entity": "user:acct_ana", "did": ["messages.create large-2 first"] } ] }
//! ```
//!
//! The other gives what is usual and what is then done, in what the model
//! calls things, and who the model and its baseline are each to say
//! something of. What is usual is said once and done over and over: so
//! many entities, each doing the things given once every so often, for as
//! far back as the model reads.
//!
//! ```json
//! { "name": "things everybody does, in an order nobody does them",
//!   "usual": [ { "entities": 40, "did": ["list", "ask", "ask", "count"] } ],
//!   "then":  [ { "entity": "user:mallory", "did": ["count", "list", "count", "list", "count"] } ],
//!   "says": ["user:mallory"],
//!   "baseline_says": [] }
//! ```

use std::collections::BTreeSet;
use std::path::Path;

use helios_derive::Span;
use helios_derive::pack::CaseRecord;
use helios_map::Pack;
use serde::Deserialize;

use crate::define::{Definition, Kind, OfEdge};
use crate::judge::{Apart, Asked};
use crate::read::{Calls, Reader};

/// The directory of a pack its models are in.
pub const DIR: &str = "models";

/// When a case's entities stop doing what is usual and what is then done
/// begins: the end of 2025, as good a time as any and the same each run.
const SINCE: i64 = 1_767_225_600_000_000;
const SECOND: i64 = 1_000_000;

fn one() -> usize {
    1
}

/// What an entity is to have been read as doing.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reads {
    pub entity: String,
    pub did: Vec<String>,
}

/// Something usual: entities that do the same things over and over.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usually {
    /// How many entities do it, each of its own name.
    #[serde(default = "one")]
    pub entities: usize,
    /// Or the one entity that does, by name: one that `then` may name too,
    /// so that what it then does follows what it did.
    #[serde(default)]
    pub entity: Option<String>,
    /// Or what the many are called, each with its number after: two
    /// things usual of the same name are done by the same entities, so
    /// that some can be said to do one thing and lately another.
    #[serde(default)]
    pub named: Option<String>,
    /// What each does, in order, each time.
    pub did: Vec<String>,
    /// How often each does it. As often as the model is asked, where this
    /// is left out.
    #[serde(default)]
    pub each: Option<Span>,
    /// How long between one thing and the next. A second, where this is
    /// left out.
    #[serde(default)]
    pub apart: Option<Span>,
    /// Only for so long before what is then done, and not for as far back
    /// as the model reads: something that became usual lately.
    #[serde(default)]
    pub for_last: Option<Span>,
}

/// What an entity then does, once, after everything usual.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Then {
    pub entity: String,
    pub did: Vec<String>,
    #[serde(default)]
    pub apart: Option<Span>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub name: String,
    /// Records, and what they are to be read as.
    #[serde(default)]
    pub records: Vec<CaseRecord>,
    #[serde(default)]
    pub reads: Option<Vec<Reads>>,
    /// What is usual, what is then done, and who each is to say
    /// something of.
    #[serde(default)]
    pub usual: Vec<Usually>,
    #[serde(default)]
    pub then: Vec<Then>,
    #[serde(default)]
    pub says: Option<Vec<String>>,
    #[serde(default)]
    pub baseline_says: Option<Vec<String>>,
}

/// A model as a pack keeps it.
#[derive(Debug, Clone)]
pub struct PackModel {
    /// The file's name, `order_of_requests.yml`.
    pub file: String,
    pub source: String,
    pub cases: Vec<Case>,
}

impl PackModel {
    /// The name it is known by: its pack's, and its file's without the
    /// ending.
    pub fn name(&self, pack: &str) -> String {
        let stem = Path::new(&self.file)
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or(&self.file);
        format!("{pack}/{stem}")
    }
}

/// What became of one model's cases.
#[derive(Debug)]
pub struct ModelResult {
    pub file: String,
    pub title: String,
    pub cases: usize,
    /// What is wrong, one line each.
    pub failures: Vec<String>,
}

impl ModelResult {
    pub fn passed(&self) -> bool {
        self.failures.is_empty()
    }
}

/// Reads the models of a pack: every `.yml` and `.yaml` file of its
/// `models` directory, in the order of their names, each with the cases
/// beside it.
pub fn load(pack: &Pack) -> Result<Vec<PackModel>, String> {
    let dir = pack.dir.join(DIR);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("reading {}: {e}", dir.display())),
    };
    let mut files = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|e| format!("reading {}: {e}", dir.display()))?
            .path();
        let is_one = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e == "yml" || e == "yaml");
        if is_one && path.is_file() {
            files.push(path);
        }
    }
    files.sort();
    let mut models = Vec::new();
    for path in files {
        let file = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| format!("{}: the file's name is not text", path.display()))?
            .to_string();
        let source = std::fs::read_to_string(&path)
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        let cases_path = path.with_extension("json");
        let cases = match std::fs::read_to_string(&cases_path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|e| format!("in {}: {e}", cases_path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(format!("reading {}: {e}", cases_path.display())),
        };
        models.push(PackModel {
            file,
            source,
            cases,
        });
    }
    Ok(models)
}

/// A model of a pack, read, with what reads its events: or why not. A
/// link model reads no events, and comes back knowing which edges it
/// weighs.
pub fn compile(pack: &Pack, kept: &PackModel) -> Result<(Definition, Option<Reader>), String> {
    let mut definition = Definition::read(&kept.source)?;
    let Some(dataset) = pack.datasets.iter().find(|d| d.name == definition.reads) else {
        return Err(format!(
            "it reads {}, and the pack has no such dataset",
            definition.reads
        ));
    };
    if definition.kind == Kind::Link {
        let (entity, of_edge) = edges_of(pack, &definition)?;
        definition.entity.kind = entity;
        definition.of_edge = Some(of_edge);
        return Ok((definition, None));
    }
    let described = helios_detect::pack::dataset(dataset);
    let reader = Reader::new(&kept.name(&pack.name), &definition, &described)?;
    Ok((definition, Some(reader)))
}

/// The derivation of the pack a link model names: the kind of entity its
/// edges are from, and what they are.
fn edges_of(pack: &Pack, definition: &Definition) -> Result<(String, OfEdge), String> {
    let named = definition.edge.as_deref().unwrap_or_default();
    let derivations = helios_derive::pack::load(pack)?;
    let stem = |file: &str| {
        Path::new(file)
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or(file)
            .to_string()
    };
    let Some(kept) = derivations.iter().find(|kept| stem(&kept.file) == named) else {
        return Err(format!(
            "its edge is {named}, and the pack has no derivation of that name"
        ));
    };
    let derivation = match &kept.of_rule {
        Some(definition) => definition.clone(),
        None => helios_derive::Definition::read(&kept.source)
            .map_err(|why| format!("its edge is {named}, which cannot be read: {why}"))?,
    };
    let Some(edge) = &derivation.edge else {
        return Err(format!(
            "its edge is {named}, which is a derivation that makes no edges: one of kind \
             interaction does"
        ));
    };
    // Whoever may read the model's dataset may read all its edges are
    // made of.
    if derivation.reads.all() != [definition.reads.as_str()] {
        return Err(format!(
            "its edge is {named}, which reads {}, and the model says it reads {}",
            derivation.reads.all().join(" and "),
            definition.reads
        ));
    }
    Ok((
        edge.subject.as_str().to_string(),
        OfEdge {
            derivation: kept.name(&pack.name),
            predicate: edge.predicate.as_str().to_string(),
            object: edge.object.as_str().to_string(),
        },
    ))
}

/// Runs every model of a pack over its own cases.
pub fn test(pack: &Pack, models: &[PackModel]) -> Vec<ModelResult> {
    models
        .iter()
        .map(|kept| {
            let mut result = ModelResult {
                file: kept.file.clone(),
                title: String::new(),
                cases: kept.cases.len(),
                failures: Vec::new(),
            };
            let (definition, reader) = match compile(pack, kept) {
                Ok(compiled) => compiled,
                Err(why) => {
                    result.failures.push(why);
                    return result;
                }
            };
            result.title = definition.title.clone();
            for case in &kept.cases {
                let failures = match (&case.reads, case.then.is_empty()) {
                    (Some(reads), true) => read_as(pack, &definition, reader.as_ref(), case, reads),
                    (None, false) => judged_as(&definition, case),
                    _ => vec![
                        "a case gives records and what they are read as, or what is usual and \
                         what is then done: one of the two"
                            .to_string(),
                    ],
                };
                for failure in failures {
                    result.failures.push(format!("{:?}: {failure}", case.name));
                }
            }
            // A model that cannot say anything, and one that cannot keep
            // quiet, both pass cases that only ask one of them.
            let says = |somebody: bool| {
                kept.cases
                    .iter()
                    .filter_map(|case| case.says.as_ref())
                    .any(|says| says.is_empty() != somebody)
            };
            if !says(true) {
                result
                    .failures
                    .push("no case has it say something of somebody".to_string());
            }
            if !says(false) {
                result
                    .failures
                    .push("no case has it say nothing of anybody".to_string());
            }
            result
        })
        .collect()
}

/// What is wrong with how a case's records were read.
fn read_as(
    pack: &Pack,
    definition: &Definition,
    reader: Option<&Reader>,
    case: &Case,
    wanted: &[Reads],
) -> Vec<String> {
    if !case.usual.is_empty() || case.says.is_some() || case.baseline_says.is_some() {
        return vec!["a case of records says nothing of what is usual or who is found".to_string()];
    }
    let read = match reader {
        Some(reader) => {
            let events = match helios_derive::pack::events(pack, &case.records) {
                Ok(events) => events,
                Err(why) => return vec![why],
            };
            let mut calls = Calls::default();
            for (dataset, events) in &events {
                if dataset.name == definition.reads {
                    reader.read(events, &mut calls);
                }
            }
            reader.sequences(calls)
        }
        // A link model reads what the pack's derivations make of the
        // records: the edges, as the graph would be told of them.
        None => match edges_made(pack, definition, case) {
            Ok(calls) => calls.sequences(None),
            Err(why) => return vec![why],
        },
    };
    let mut failures = Vec::new();
    let mut found = BTreeSet::new();
    for sequence in &read.each {
        let entity = read.entities.name(sequence.entity);
        found.insert(entity);
        let did: Vec<&str> = sequence
            .symbols
            .iter()
            .map(|symbol| read.symbols.name(*symbol))
            .collect();
        match wanted.iter().find(|wanted| wanted.entity == entity) {
            None => failures.push(format!(
                "{entity} was read, doing {did:?}, and is not in reads"
            )),
            Some(wanted) if wanted.did != did => failures.push(format!(
                "{entity} was read as doing {did:?}, and not {:?}",
                wanted.did
            )),
            Some(_) => {}
        }
    }
    for wanted in wanted {
        if !found.contains(wanted.entity.as_str()) {
            failures.push(format!("{} was not read as doing anything", wanted.entity));
        }
    }
    failures
}

/// The edges a pack's derivations make of a case's records, as a link
/// model reads them.
fn edges_made(pack: &Pack, definition: &Definition, case: &Case) -> Result<Calls, String> {
    let derivations = helios_derive::pack::load(pack)?;
    let sources = helios_derive::pack::sources(pack, &derivations);
    let (compiled, refused) = helios_derive::compile(&sources, &helios_derive::pack::mapped(pack));
    if let Some(refused) = refused.first() {
        return Err(format!(
            "the derivation {} cannot be: {}",
            refused.name, refused.why
        ));
    }
    let made = helios_derive::pack::run(pack, &compiled, &case.records, None)?;
    let mut calls = Calls::default();
    for made in made
        .iter()
        .filter(|made| made.dataset == helios_graph::EDGES)
    {
        crate::read::edges(definition, &made.batch, &mut calls)?;
    }
    Ok(calls)
}

/// What is wrong with what a case's model and baseline said.
fn judged_as(definition: &Definition, case: &Case) -> Vec<String> {
    let (Some(says), Some(baseline_says)) = (&case.says, &case.baseline_says) else {
        return vec![
            "a case of what is usual says who the model is to find and who its baseline is: \
             says and baseline_says, either of which may be nobody"
                .to_string(),
        ];
    };
    if !case.records.is_empty() {
        return vec!["a case of what is usual has no records".to_string()];
    }
    let asked = Asked {
        from: SINCE - definition.over.0,
        since: SINCE,
    };
    let mut calls = Calls::default();
    for (number, usual) in case.usual.iter().enumerate() {
        let each = usual
            .each
            .map_or(definition.every.0, |each| each.0)
            .max(SECOND);
        let apart = usual.apart.map_or(SECOND, |apart| apart.0);
        let entities = if usual.entity.is_some() {
            1
        } else {
            usual.entities
        };
        for entity in 0..entities {
            let name = match (&usual.entity, &usual.named) {
                (Some(name), _) => name.clone(),
                (None, Some(named)) => definition.entity_named(&format!("{named}-{}", entity + 1)),
                (None, None) => {
                    definition.entity_named(&format!("usual-{}-{}", number + 1, entity + 1))
                }
            };
            // Not all at the same instant: each a little after the last.
            let begins = match usual.for_last {
                Some(last) => (asked.since - last.0).max(asked.from),
                None => asked.from,
            };
            let mut at = begins + (entity as i64 * 37 * SECOND) % each;
            while at < asked.since {
                for (step, did) in usual.did.iter().enumerate() {
                    let time = at + step as i64 * apart;
                    if time < asked.since {
                        calls.push(&name, time, did);
                    }
                }
                at += each;
            }
        }
    }
    for then in &case.then {
        let apart = then.apart.map_or(SECOND, |apart| apart.0);
        for (step, did) in then.did.iter().enumerate() {
            calls.push(
                &then.entity,
                asked.since + (60 + step as i64) * SECOND.max(apart),
                did,
            );
        }
    }
    // An embedding model is run by the embedder that is here, whatever a
    // server would ask it by: a case is to come out the same everywhere.
    let judged = crate::ask(
        definition,
        &calls.sequences(None),
        None,
        asked,
        &Apart::default(),
    );
    let mut failures = Vec::new();
    if judged.line.is_none() && !(says.is_empty() && baseline_says.is_empty()) {
        failures.push(format!(
            "what is usual came to {} periods for its line to be drawn through, and the model \
             wants {}: it says nothing of anybody",
            judged.usual, definition.least
        ));
    }
    let compare = |who: &str, wanted: &[String], found: Vec<&str>| {
        let wanted: BTreeSet<&str> = wanted.iter().map(String::as_str).collect();
        let found: BTreeSet<&str> = found.into_iter().collect();
        (wanted != found).then(|| {
            format!(
                "{who} says something of {:?}, and was to of {:?}",
                found.iter().collect::<Vec<_>>(),
                wanted.iter().collect::<Vec<_>>()
            )
        })
    };
    let by_model = judged
        .by_model()
        .map(|found| found.entity.as_str())
        .collect();
    let by_baseline = judged
        .by_baseline()
        .map(|found| found.entity.as_str())
        .collect();
    failures.extend(compare("the model", says, by_model));
    failures.extend(compare("its baseline", baseline_says, by_baseline));
    failures
}
