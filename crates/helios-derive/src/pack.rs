//! Derivations in a pack, and their cases.
//!
//! ```text
//! sshd/
//!   derivations/guessing.yml    the derivation
//!   derivations/guessing.json   its cases: records, and the events they make
//! ```
//!
//! A case is records as they would arrive and what the derivation is to
//! make of them once every window has closed. For an interaction that is
//! rows of the table of edges, by that table's columns: `subject`,
//! `object`, `outcome`, `count`. The records are read and
//! mapped as the pack maps, so a case tests the mapping and the derivation
//! together.

use std::collections::BTreeMap;
use std::path::Path;

use arrow::array::RecordBatch;
use helios_map::{Pack, Sample};
use helios_types::TimeBounds;
use serde::Deserialize;
use serde_json::Value as Json;

use crate::define::Definition;
use crate::engine::{Engine, Source, compile};

/// The directory of a pack its derivations are in.
pub const DIR: &str = "derivations";

/// One record of a case.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseRecord {
    /// The dataset it is a record of, where the pack has several.
    #[serde(default)]
    pub dataset: Option<String>,
    /// The record: text as it is, anything else as JSON.
    pub record: Json,
    /// How it is read, if not as its dataset says.
    #[serde(default)]
    pub format: Option<String>,
    /// When it was received, where that is not when it says it happened.
    #[serde(default)]
    pub received_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub title: String,
    pub records: Vec<CaseRecord>,
    /// When the case ends, where that is not the end of time: what is
    /// still open then stays so. `2025-12-31T05:00:00Z`.
    #[serde(default)]
    pub until: Option<String>,
    /// The events there are to be once everything that will close has, in
    /// any order: for each, the columns it must have and their values, a
    /// column by its path. Nothing, where the records are to make no event.
    pub emits: Vec<BTreeMap<String, Json>>,
    /// The events told of as open that nothing closed, likewise. Not
    /// looked at where it is left out.
    #[serde(default)]
    pub open: Option<Vec<BTreeMap<String, Json>>>,
}

/// A derivation as a pack keeps it.
#[derive(Debug, Clone)]
pub struct PackDerivation {
    /// The file's name, `guessing.yml`.
    pub file: String,
    pub source: String,
    pub cases: Vec<Case>,
    /// What it says, where that is not read from its text: so for a Sigma
    /// correlation among the pack's rules, which is tested by its rule's
    /// cases and not by cases of its own.
    pub of_rule: Option<Definition>,
}

impl PackDerivation {
    /// It, as something to compile.
    pub fn source(&self, pack: &str, ocsf: &str) -> Source {
        Source {
            name: self.name(pack),
            text: self.source.clone(),
            ocsf: ocsf.to_string(),
            definition: self.of_rule.clone(),
        }
    }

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

/// What became of one derivation's cases.
#[derive(Debug)]
pub struct DerivationResult {
    pub file: String,
    pub title: String,
    pub cases: usize,
    /// What its author should know and nothing refused.
    pub warnings: Vec<String>,
    /// What is wrong, one line each.
    pub failures: Vec<String>,
}

impl DerivationResult {
    pub fn passed(&self) -> bool {
        self.failures.is_empty()
    }
}

/// Reads the derivations of a pack: every `.yml` and `.yaml` file of its
/// `derivations` directory, in the order of their names, each with the
/// cases beside it.
pub fn load(pack: &Pack) -> Result<Vec<PackDerivation>, String> {
    let mut all = load_dir(pack)?;
    all.extend(of_correlations(pack)?);
    Ok(all)
}

/// The Sigma correlations among a pack's rules, each as the derivation
/// that makes its count an event.
fn of_correlations(pack: &Pack) -> Result<Vec<PackDerivation>, String> {
    let datasets = mapped(pack);
    let mut all = Vec::new();
    for kept in helios_detect::pack::load(pack)? {
        let Some(counted) = &kept.counted else {
            continue;
        };
        let here = |why: String| format!("the correlation {}: {why}", kept.file);
        let reads: Vec<String> = datasets
            .iter()
            .filter(|(_, described)| {
                counted
                    .rules
                    .iter()
                    .any(|(_, _, rule)| helios_detect::is_for(rule, described))
            })
            .map(|(name, _)| name.clone())
            .collect();
        if reads.is_empty() {
            return Err(here(
                "the rules it counts are for none of this pack's datasets".to_string(),
            ));
        }
        let definition = Definition::of_correlation(counted, &reads).map_err(here)?;
        // Its text is the correlation's and its rules': it is another
        // derivation when any of them changes.
        let mut source = kept.source.clone();
        for (_, text, _) in &counted.rules {
            source.push_str("\n---\n");
            source.push_str(text);
        }
        all.push(PackDerivation {
            file: kept.file.clone(),
            source,
            cases: Vec::new(),
            of_rule: Some(definition),
        });
    }
    Ok(all)
}

fn load_dir(pack: &Pack) -> Result<Vec<PackDerivation>, String> {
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
    let mut derivations = Vec::new();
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
        derivations.push(PackDerivation {
            file,
            source,
            cases,
            of_rule: None,
        });
    }
    Ok(derivations)
}

/// The derivations of a pack as texts to compile.
pub fn sources(pack: &Pack, derivations: &[PackDerivation]) -> Vec<Source> {
    derivations
        .iter()
        .map(|kept| kept.source(&pack.name, &pack.ocsf))
        .collect()
}

/// The datasets of a pack as derivations are compiled against them.
pub fn mapped(pack: &Pack) -> BTreeMap<String, helios_detect::Dataset> {
    pack.datasets
        .iter()
        .map(|dataset| (dataset.name.clone(), helios_detect::pack::dataset(dataset)))
        .collect()
}

/// Runs every derivation of a pack over its own cases. One that reads a
/// dataset of another pack cannot be run here, and says so.
pub fn test(pack: &Pack, derivations: &[PackDerivation]) -> Vec<DerivationResult> {
    let sources = sources(pack, derivations);
    let (compiled, refused) = compile(&sources, &mapped(pack));
    derivations
        .iter()
        .zip(&sources)
        // A correlation is tried by its rule's cases.
        .filter(|(kept, _)| kept.of_rule.is_none())
        .map(|(kept, source)| {
            let mut result = DerivationResult {
                file: kept.file.clone(),
                title: String::new(),
                cases: kept.cases.len(),
                warnings: Vec::new(),
                failures: Vec::new(),
            };
            if let Some(refused) = refused.iter().find(|r| r.name == source.name) {
                result.failures.push(refused.why.clone());
                return result;
            }
            let Some(derivation) = compiled.iter().find(|d| d.name == source.name) else {
                result.failures.push("it was not compiled".to_string());
                return result;
            };
            result.title = derivation.definition.title.clone();
            result.warnings = derivation.warnings.clone();
            for case in &kept.cases {
                let made = match run(pack, &compiled, &case.records, case.until.as_deref()) {
                    Ok(made) => made,
                    Err(why) => {
                        result.failures.push(format!("{:?}: {why}", case.title));
                        continue;
                    }
                };
                let events = match closed(&made, &derivation.definition.dataset) {
                    // Every interaction's rows are in the one table of
                    // edges, and every binding's in the one of bindings:
                    // a case is of its own.
                    Ok(mut events) => {
                        if derivation.definition.table().is_some() {
                            events.retain(|row| {
                                at(row, "derivation") == Some(Json::from(derivation.name.as_str()))
                            });
                        }
                        events
                    }
                    Err(why) => {
                        result.failures.push(format!("{:?}: {why}", case.title));
                        continue;
                    }
                };
                for failure in compare(&events, &case.emits, "emits") {
                    result.failures.push(format!("{:?}: {failure}", case.title));
                }
                if let Some(wanted) = &case.open {
                    let found = left_open(&made, &derivation.definition.dataset)
                        .map(|open| compare(&open, wanted, "open"))
                        .unwrap_or_else(|why| vec![why]);
                    for failure in found {
                        result.failures.push(format!("{:?}: {failure}", case.title));
                    }
                }
            }
            result
        })
        .collect()
}

/// Runs records through a pack's mappings and derivations until `until`,
/// or until everything that will close has. Returns everything made.
pub fn run(
    pack: &Pack,
    compiled: &[std::sync::Arc<crate::derivation::Derivation>],
    records: &[CaseRecord],
    until: Option<&str>,
) -> Result<Vec<crate::engine::Made>, String> {
    let until = match until {
        None => i64::MAX,
        Some(text) => chrono::DateTime::parse_from_rfc3339(text)
            .map(|at| at.timestamp_micros())
            .map_err(|e| format!("until is {text:?}, which is not a time: {e}"))?,
    };
    let bounds = TimeBounds::default();
    let mut engine = Engine::new(compiled.to_vec());
    let mut made = Vec::new();
    for (dataset, events) in events(pack, records)? {
        made.extend(engine.take(&dataset.name, &events, bounds));
    }
    made.extend(engine.close(until, bounds));
    Ok(made)
}

/// Runs a long history through a pack's mappings and derivations as it
/// would have gone had it arrived as it happened: records in the order
/// of their times, so many at a time, and what is over closed as time
/// goes by, so that no more is held at once than would have been.
/// Returns everything made.
pub fn run_as_it_happened(
    pack: &Pack,
    compiled: &[std::sync::Arc<crate::derivation::Derivation>],
    records: &[(i64, CaseRecord)],
    at_a_time: usize,
) -> Result<Vec<crate::engine::Made>, String> {
    let bounds = TimeBounds::default();
    let mut engine = Engine::new(compiled.to_vec());
    let mut made = Vec::new();
    for some in records.chunks(at_a_time.max(1)) {
        let these: Vec<CaseRecord> = some.iter().map(|(_, record)| record.clone()).collect();
        for (dataset, events) in events(pack, &these)? {
            made.extend(engine.take(&dataset.name, &events, bounds));
        }
        if let Some((last, _)) = some.last() {
            made.extend(engine.close(*last, bounds));
        }
    }
    made.extend(engine.close(i64::MAX, bounds));
    Ok(made)
}

/// A case's records as the events the pack's mappings make of them, those
/// of each dataset together and the datasets in the order they first come.
pub fn events<'a>(
    pack: &'a Pack,
    records: &[CaseRecord],
) -> Result<Vec<(&'a helios_map::Dataset, RecordBatch)>, String> {
    let mut by_dataset: Vec<(&helios_map::Dataset, Vec<helios_types::Record>)> = Vec::new();
    for (at, left) in records.iter().enumerate() {
        let here = |why: String| format!("record {}: {why}", at + 1);
        let dataset = match &left.dataset {
            Some(name) => pack
                .datasets
                .iter()
                .find(|d| &d.name == name)
                .ok_or_else(|| here(format!("the pack has no dataset {name}")))?,
            None if pack.datasets.len() == 1 => &pack.datasets[0],
            None => return Err(here("the pack has several datasets: say which".to_string())),
        };
        let sample = Sample {
            name: format!("record {}", at + 1),
            record: left.record.clone(),
            format: left.format.clone(),
            received_at: left.received_at.clone(),
            source: None,
            event: Json::Null,
        };
        let mut record = dataset
            .record(&sample)
            .map_err(|e| here(format!("{e:#}")))?;
        // Taken as received when it says it happened, unless the case says
        // otherwise: a case is about what the records are, not about when
        // it is run.
        if left.received_at.is_none()
            && let Some(time) =
                helios_parse::parse(record.format, &record.body, record.received_at).time
        {
            record.received_at = time;
        }
        match by_dataset.iter_mut().find(|(d, _)| d.name == dataset.name) {
            Some((_, records)) => records.push(record),
            None => by_dataset.push((dataset, vec![record])),
        }
    }
    by_dataset
        .into_iter()
        .map(|(dataset, records)| {
            let events = dataset.events(&records).map_err(|e| format!("{e:#}"))?;
            Ok((dataset, events))
        })
        .collect()
}

/// The events of one dataset told of as open and never closed, as JSON.
pub fn left_open(made: &[crate::engine::Made], dataset: &str) -> Result<Vec<Json>, String> {
    let uid = |event: &Json| at(event, "metadata.uid");
    let closed: Vec<Option<Json>> = closed(made, dataset)?.iter().map(uid).collect();
    let mut open = Vec::new();
    for made in made.iter().filter(|made| made.dataset == dataset) {
        for event in as_json(&made.batch)? {
            let is_open = at(&event, &format!("{}.is_open", helios_ocsf::EXTENSION));
            if is_open == Some(Json::Bool(true)) && !closed.contains(&uid(&event)) {
                open.push(event);
            }
        }
    }
    Ok(open)
}

/// The events of one dataset among those made, each as it stands once its
/// window has closed, as JSON.
pub fn closed(made: &[crate::engine::Made], dataset: &str) -> Result<Vec<Json>, String> {
    let mut events = Vec::new();
    for made in made.iter().filter(|made| made.dataset == dataset) {
        for event in as_json(&made.batch)? {
            let open = at(&event, &format!("{}.is_open", helios_ocsf::EXTENSION));
            if open != Some(Json::Bool(true)) {
                events.push(event);
            }
        }
    }
    Ok(events)
}

/// Each row as a JSON object of the columns that hold something.
pub fn as_json(batch: &RecordBatch) -> Result<Vec<Json>, String> {
    let mut out = Vec::new();
    {
        let mut writer = arrow::json::LineDelimitedWriter::new(&mut out);
        writer.write(batch).map_err(|e| e.to_string())?;
        writer.finish().map_err(|e| e.to_string())?;
    }
    out.split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).map_err(|e| e.to_string()))
        .collect()
}

/// The value at a dotted path of an event. A column that holds JSON as
/// text is read as the JSON it holds.
pub fn at(event: &Json, path: &str) -> Option<Json> {
    let mut here = event.clone();
    for piece in path.split('.') {
        if let Json::String(text) = &here {
            here = serde_json::from_str(text).ok()?;
        }
        here = here.get(piece)?.clone();
    }
    Some(here)
}

/// Where the events made differ from the events a case says there are to
/// be. Each wanted event is matched with one made event that has every
/// value it names.
/// Whether an event has the value a case says. A column that holds JSON as
/// text is read as what it holds where the case gives something other than
/// text.
fn same(has: Option<&Json>, want: &Json) -> bool {
    match (has, want) {
        (Some(has), want) if has == want => true,
        // A case that says null says the column is empty.
        (None, Json::Null) => true,
        (Some(Json::String(text)), want) if !want.is_string() => {
            serde_json::from_str::<Json>(text).is_ok_and(|held| &held == want)
        }
        _ => false,
    }
}

fn compare(made: &[Json], wanted: &[BTreeMap<String, Json>], list: &str) -> Vec<String> {
    let mut failures = Vec::new();
    let mut taken = vec![false; made.len()];
    for (number, want) in wanted.iter().enumerate() {
        let fits = |event: &Json| {
            want.iter()
                .all(|(path, value)| same(at(event, path).as_ref(), value))
        };
        match (0..made.len()).find(|&i| !taken[i] && fits(&made[i])) {
            Some(i) => taken[i] = true,
            None => {
                // The nearest thing to it, to say what is different.
                let nearest = (0..made.len()).filter(|&i| !taken[i]).max_by_key(|&i| {
                    want.iter()
                        .filter(|(path, value)| same(at(&made[i], path).as_ref(), value))
                        .count()
                });
                let why = match nearest {
                    None => "nothing was made for it".to_string(),
                    Some(i) => want
                        .iter()
                        .filter_map(|(path, value)| {
                            let has = at(&made[i], path);
                            (!same(has.as_ref(), value)).then(|| {
                                format!(
                                    "{path} is {}, not {value}",
                                    has.map_or("not there".to_string(), |v| v.to_string())
                                )
                            })
                        })
                        .collect::<Vec<_>>()
                        .join("; "),
                };
                failures.push(format!(
                    "event {} of {list} was not made: {why}",
                    number + 1
                ));
            }
        }
    }
    let extra = taken.iter().filter(|taken| !**taken).count();
    if extra > 0 {
        failures.push(format!(
            "{} such events were made, and {list} has {}",
            made.len(),
            wanted.len()
        ));
    }
    failures
}
