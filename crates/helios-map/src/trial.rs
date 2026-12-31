//! Trying a pack out before it is used (DESIGN 12.2).
//!
//! An agent that says its mapping works has said nothing. This says it: what
//! each of the pack's samples becomes, what the mapping makes of records the
//! dataset has lately sent, and, where the dataset has a mapping already,
//! what the new one would add to those records' events, alter in them and
//! drop from them.
//!
//! The last is what decides who may apply the pack (DESIGN 12.3): a mapping
//! that only adds sight is one thing, and one that changes or takes away
//! what is already seen is another.

use std::collections::BTreeMap;

use anyhow::Result;
use helios_types::{Format, Record, TimeBounds};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::mapping::{Mapped, Mapper};
use crate::pack::{Dataset, Pack, events_as_json};

/// What trying a pack found.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Trial {
    pub pack: String,
    pub datasets: Vec<Tried>,
    /// How each of the pack's rules does on its own cases with these
    /// mappings. Filled in by what runs the trial: this crate knows nothing
    /// of rules.
    #[serde(default)]
    pub rules: Vec<TriedRule>,
    /// What the pack's rules made of its planted attacks, with these
    /// mappings. Filled in as `rules` is.
    #[serde(default)]
    pub attacks: Vec<TriedAttack>,
    /// How each of the pack's derivations does on its own cases with these
    /// mappings. Filled in as `rules` is.
    #[serde(default)]
    pub derivations: Vec<TriedDerivation>,
}

/// What became of one of a pack's derivations.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TriedDerivation {
    /// The derivation's file, without its ending.
    pub name: String,
    pub title: String,
    pub cases: usize,
    /// What is wrong with it. Empty where it compiles and every case makes
    /// the events it says.
    pub failures: Vec<String>,
}

/// What became of one of a pack's planted attacks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TriedAttack {
    /// The attack's file, without its ending.
    pub name: String,
    /// The pack's rules that fire on any of its records.
    pub caught_by: Vec<String>,
    /// What is wrong: a rule it says must catch it that does not.
    pub failures: Vec<String>,
}

/// What became of one of a pack's rules.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TriedRule {
    /// The rule's file, without its ending: the name its detection goes by.
    pub name: String,
    pub title: String,
    /// The datasets of the pack it runs on.
    pub runs_on: Vec<String>,
    pub cases: usize,
    /// What is wrong with it. Empty where it compiles and every case does
    /// as it says.
    pub failures: Vec<String>,
}

/// What trying one dataset's mapping found.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Tried {
    pub dataset: String,
    /// The columns the mapping fills.
    pub columns: Vec<String>,
    pub warnings: Vec<String>,
    /// Each sample and the event it becomes.
    pub samples: Vec<TriedSample>,
    /// What the mapping makes of the recent records that are this dataset's.
    pub recent: Effect,
    /// How that differs from what the mapping there is makes of them, and of
    /// its own samples. None where the dataset has no mapping.
    pub change: Option<Change>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TriedSample {
    pub name: String,
    /// Whether it came out in a class, and not as a Base Event.
    pub mapped: bool,
    pub error: Option<String>,
    pub event: Json,
}

/// What a mapping made of some records.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Effect {
    pub records: u64,
    /// Those that came out in a class.
    pub events: u64,
    /// Those the mapping could not make an event of, kept as Base Events.
    pub base_events: u64,
    /// Events with something noted as having gone wrong.
    pub with_notes: u64,
    /// Events with values that had no column.
    pub unplaced: u64,
    /// How many came out in each class, by `class_uid`.
    pub classes: BTreeMap<String, u64>,
    /// What went wrong, and how often: the commonest few.
    pub notes: BTreeMap<String, u64>,
}

/// How a mapping's events differ from those of the mapping there is, over
/// the same records. A column counts once for each record it differs in.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Change {
    pub records: u64,
    /// Records whose events are the same in every column.
    pub same: u64,
    /// Records the mapping there is could not make an event of, and this
    /// one can. Everything in such an event is new, and none of it is
    /// counted below.
    pub newly_events: u64,
    /// Records the mapping there is makes an event of, and this one cannot.
    pub no_longer_events: u64,
    /// Columns filled that were empty.
    pub added: BTreeMap<String, u64>,
    /// Columns that hold something else.
    pub altered: BTreeMap<String, u64>,
    /// Columns that were filled and are empty.
    pub dropped: BTreeMap<String, u64>,
    /// A few of the differences, to read.
    pub examples: Vec<Example>,
    /// What the mapping there is makes of the same records.
    pub before: Effect,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Example {
    pub record: String,
    pub column: String,
    pub was: Option<Json>,
    pub now: Option<Json>,
}

impl Change {
    /// Whether the new mapping takes nothing away: no column altered or
    /// emptied, no event lost, and no more going wrong than before.
    pub fn only_adds(&self, now: &Effect) -> bool {
        self.altered.is_empty()
            && self.dropped.is_empty()
            && self.no_longer_events == 0
            && now.with_notes <= self.before.with_notes
            && now.unplaced <= self.before.unplaced
    }
}

/// How many differences are kept to be read.
const EXAMPLES: usize = 8;
/// How many kinds of note are kept.
const NOTES: usize = 8;
/// How much of a record or a note is kept.
const SHOWN: usize = 300;

/// Tries a pack: its samples, and `recent`, records lately received. A
/// record is a dataset's if it arrived in it, or is a syslog message from
/// one of the programs the dataset claims. `against` is the pack there is
/// for the same datasets, if there is one.
pub fn try_pack(pack: &Pack, against: Option<&Pack>, recent: &[Record]) -> Result<Trial> {
    let mut datasets = Vec::new();
    for dataset in &pack.datasets {
        let samples: Vec<Record> = dataset
            .samples
            .iter()
            .map(|sample| dataset.record(sample))
            .collect::<Result<_>>()?;
        let (said, events) = run(dataset, &samples)?;
        let tried_samples = dataset
            .samples
            .iter()
            .zip(said.iter().zip(events))
            .map(|(sample, (said, event))| TriedSample {
                name: sample.name.clone(),
                mapped: said.mapped,
                error: said.error.clone(),
                event,
            })
            .collect();

        let mine: Vec<Record> = recent
            .iter()
            .filter(|record| belongs(dataset, record))
            .cloned()
            .collect();
        let (said, events) = run(dataset, &mine)?;
        let effect = effect_of(&said, &events);

        let was = against.and_then(|pack| pack.datasets.iter().find(|d| d.name == dataset.name));
        let change = match was {
            None => None,
            Some(was) => {
                // The records there are, and the samples the mapping there
                // is was accepted on: what it was promised to do.
                let mut compared = mine.clone();
                for sample in &was.samples {
                    compared.push(was.record(sample)?);
                }
                let (said_before, before) = run(was, &compared)?;
                let (said_now, now) = run(dataset, &compared)?;
                let mut change = Change {
                    before: effect_of(&said_before[..mine.len()], &before[..mine.len()]),
                    ..Change::default()
                };
                for (i, record) in compared.iter().enumerate() {
                    compare(
                        record,
                        (&said_before[i], &before[i]),
                        (&said_now[i], &now[i]),
                        &mut change,
                    );
                }
                Some(change)
            }
        };
        datasets.push(Tried {
            dataset: dataset.name.clone(),
            columns: dataset.mapping.columns().paths(),
            warnings: dataset.mapping.warnings().to_vec(),
            samples: tried_samples,
            recent: effect,
            change,
        });
    }
    Ok(Trial {
        pack: pack.name.clone(),
        datasets,
        rules: Vec::new(),
        attacks: Vec::new(),
        derivations: Vec::new(),
    })
}

fn belongs(dataset: &Dataset, record: &Record) -> bool {
    if record.dataset == dataset.name {
        return true;
    }
    if record.format != Format::Syslog || dataset.syslog_app.is_empty() {
        return false;
    }
    let parsed = helios_parse::parse(record.format, &record.body, record.received_at);
    parsed
        .fields
        .as_ref()
        .and_then(|fields| fields.get("app"))
        .and_then(|app| app.as_str())
        .is_some_and(|app| dataset.syslog_app.iter().any(|claimed| claimed == app))
}

/// Maps records as they would be mapped on arriving, and reads back what
/// would be stored.
fn run(dataset: &Dataset, records: &[Record]) -> Result<(Vec<Mapped>, Vec<Json>)> {
    let mut mapper = Mapper::new(
        &dataset.mapping,
        dataset.mapping.columns(),
        TimeBounds::default(),
    );
    let mut said = Vec::with_capacity(records.len());
    for record in records {
        // A record is read as its dataset says, where it says.
        let format = dataset.format.unwrap_or(record.format);
        let parsed = helios_parse::parse(format, &record.body, record.received_at);
        let record = Record {
            format,
            ..record.clone()
        };
        said.push(mapper.map(&record, &parsed));
    }
    Ok((said, events_as_json(&mut mapper)?))
}

fn shorten(text: &str) -> String {
    match text.char_indices().nth(SHOWN) {
        Some((at, _)) => format!("{}…", &text[..at]),
        None => text.to_string(),
    }
}

fn effect_of(said: &[Mapped], events: &[Json]) -> Effect {
    let mut effect = Effect {
        records: said.len() as u64,
        ..Effect::default()
    };
    let mut notes: BTreeMap<String, u64> = BTreeMap::new();
    for (said, event) in said.iter().zip(events) {
        if said.mapped {
            effect.events += 1;
        } else {
            effect.base_events += 1;
        }
        if said.unplaced {
            effect.unplaced += 1;
        }
        if let Some(error) = &said.error {
            effect.with_notes += 1;
            *notes.entry(shorten(error)).or_default() += 1;
        }
        let class = event.get("class_uid").and_then(Json::as_i64).unwrap_or(0);
        *effect.classes.entry(class.to_string()).or_default() += 1;
    }
    let mut commonest: Vec<(String, u64)> = notes.into_iter().collect();
    commonest.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    commonest.truncate(NOTES);
    effect.notes = commonest.into_iter().collect();
    effect
}

/// An event as its columns: each path to a value that is not an object, and
/// the value. A list is one value. `unmapped` is left out: it is where
/// what has no column waits, and a value leaving it for a column is the
/// column being added. So is what went wrong, which is counted by itself.
fn flatten(event: &Json) -> BTreeMap<String, &Json> {
    fn walk<'a>(prefix: &str, value: &'a Json, out: &mut BTreeMap<String, &'a Json>) {
        match value {
            Json::Object(object) => {
                for (name, value) in object {
                    let path = if prefix.is_empty() {
                        name.clone()
                    } else {
                        format!("{prefix}.{name}")
                    };
                    if path == "unmapped" || path == "metadata.debug" {
                        continue;
                    }
                    walk(&path, value, out);
                }
            }
            Json::Null => {}
            other => {
                out.insert(prefix.to_string(), other);
            }
        }
    }
    let mut out = BTreeMap::new();
    walk("", event, &mut out);
    out
}

fn compare(record: &Record, was: (&Mapped, &Json), now: (&Mapped, &Json), change: &mut Change) {
    change.records += 1;
    match (was.0.mapped, now.0.mapped) {
        (false, true) => {
            change.newly_events += 1;
            return;
        }
        (true, false) => change.no_longer_events += 1,
        _ => {}
    }
    let (before, after) = (flatten(was.1), flatten(now.1));
    let mut differs = false;
    let mut example = |column: &str, was: Option<&Json>, now: Option<&Json>| {
        if change.examples.len() < EXAMPLES
            && !change.examples.iter().any(|shown| shown.column == column)
        {
            change.examples.push(Example {
                record: shorten(&String::from_utf8_lossy(&record.body)),
                column: column.to_string(),
                was: was.cloned(),
                now: now.cloned(),
            });
        }
    };
    for (column, value) in &before {
        match after.get(column) {
            None => {
                differs = true;
                *change.dropped.entry(column.clone()).or_default() += 1;
                example(column, Some(value), None);
            }
            Some(now) if now != value => {
                differs = true;
                *change.altered.entry(column.clone()).or_default() += 1;
                example(column, Some(value), Some(now));
            }
            Some(_) => {}
        }
    }
    for (column, value) in &after {
        if !before.contains_key(column) {
            differs = true;
            *change.added.entry(column.clone()).or_default() += 1;
            example(column, None, Some(value));
        }
    }
    if !differs {
        change.same += 1;
    }
}
