//! Planted attacks: known-bad activity, kept to judge detections by.
//!
//! ```text
//! sshd/
//!   attacks/root_password_guessed.json   what was done, as the records it left
//! ```
//!
//! A rule's cases say what the rule does. A planted attack says what somebody
//! did, and asks of every rule whether it would have been seen. It is kept as
//! the records it left, as they would arrive: each is read and mapped as it
//! would be, so an attack tests the mapping and the rules together, and goes
//! on testing them when either changes.
//!
//! An attack is caught by a rule that fires on any of its records. One that
//! nothing catches is a gap someone has written down, which is worth more
//! than one nobody has. Some cannot be caught by a rule on one event at all,
//! and say so (`out_of_reach`): they wait for what can.

use std::path::Path;

use arrow::record_batch::RecordBatch;
use helios_map::{Pack, Sample};
use serde::Deserialize;
use serde_json::Value as Json;

use crate::compile::{Dataset, Matcher, is_for};
use crate::pack::PackRule;
use crate::sigma::Rule;

/// The directory of a pack its attacks are in.
pub const DIR: &str = "attacks";

/// Something that was done, as the records it left.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attack {
    /// What was done, in a line.
    pub title: String,
    /// How, and why it matters.
    #[serde(default)]
    pub description: String,
    /// The ATT&CK techniques it is an instance of, as `T1110.001`.
    #[serde(default)]
    pub techniques: Vec<String>,
    /// The rules of this pack that must catch it, by their files' names
    /// without the ending. A pack whose rule here no longer fires has
    /// failed its own test.
    #[serde(default)]
    pub caught_by: Vec<String>,
    /// Why no rule on one event can catch it, where none can.
    #[serde(default)]
    pub out_of_reach: Option<String>,
    pub records: Vec<Left>,
}

/// One record an attack left.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Left {
    /// The dataset it is a record of, where the pack has several.
    #[serde(default)]
    pub dataset: Option<String>,
    /// The record: text as it is, anything else as JSON.
    pub record: Json,
    /// How it is read, if not as its dataset says.
    #[serde(default)]
    pub format: Option<String>,
}

/// The records of an attack that are one dataset's, as its events.
#[derive(Debug, Clone)]
pub struct InDataset {
    pub dataset: String,
    /// The dataset as rules are compiled against it, with its mapping's
    /// columns.
    pub described: Dataset,
    pub events: RecordBatch,
    /// Whether these are events derived from the records, and not the
    /// records as mapped.
    pub derived: bool,
}

/// An attack of a pack, mapped as the pack maps.
#[derive(Debug, Clone)]
pub struct PackAttack {
    /// Its file's name, without the ending.
    pub name: String,
    pub attack: Attack,
    pub events: Vec<InDataset>,
}

impl PackAttack {
    pub fn records(&self) -> usize {
        self.attack.records.len()
    }

    /// How many of its records a rule fires on. `None` where the rule is
    /// for none of the datasets it has records of, or cannot run on them.
    pub fn fired(&self, rule: &Rule) -> Option<usize> {
        let mut fired = None;
        for part in &self.events {
            if !is_for(rule, &part.described) {
                continue;
            }
            let mut matcher = Matcher::new(part.described.clone());
            if matcher.add(rule).is_err() {
                continue;
            }
            *fired.get_or_insert(0) += matcher.matches(&part.events)[0].len();
        }
        fired
    }
}

/// What a pack's rules make of one of its attacks.
#[derive(Debug)]
pub struct AttackResult {
    pub name: String,
    pub title: String,
    pub records: usize,
    pub out_of_reach: Option<String>,
    /// The rules that fire on it, and on how many of its records.
    pub caught_by: Vec<(String, usize)>,
    /// What is wrong, if anything: a rule it says must catch it that does
    /// not. One line each.
    pub failures: Vec<String>,
}

impl AttackResult {
    pub fn passed(&self) -> bool {
        self.failures.is_empty()
    }
}

/// Reads the attacks of a pack: every `.json` file of its `attacks`
/// directory, in the order of their names, each mapped as the pack maps.
pub fn load(pack: &Pack) -> Result<Vec<PackAttack>, String> {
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
        if path.extension().and_then(|e| e.to_str()) == Some("json") && path.is_file() {
            files.push(path);
        }
    }
    files.sort();
    files.iter().map(|path| load_one(pack, path)).collect()
}

fn load_one(pack: &Pack, path: &Path) -> Result<PackAttack, String> {
    let name = path
        .file_stem()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("{}: the file's name is not text", path.display()))?
        .to_string();
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let attack: Attack =
        serde_json::from_str(&text).map_err(|e| format!("in {}: {e}", path.display()))?;
    of(pack, name, attack).map_err(|why| format!("{}: {why}", path.display()))
}

/// An attack, mapped as a pack maps.
pub fn of(pack: &Pack, name: String, attack: Attack) -> Result<PackAttack, String> {
    if attack.records.is_empty() {
        return Err("an attack is the records it left, and this has none".to_string());
    }
    let mut events = Vec::new();
    for mapped in &pack.datasets {
        let mut records = Vec::new();
        for (at, left) in attack.records.iter().enumerate() {
            let its = match &left.dataset {
                Some(named) => named == &mapped.name,
                None => pack.datasets.len() == 1,
            };
            if !its {
                continue;
            }
            let sample = Sample {
                name: format!("record {}", at + 1),
                record: left.record.clone(),
                format: left.format.clone(),
                received_at: None,
                source: None,
                event: Json::Null,
            };
            records.push(mapped.record(&sample).map_err(|why| format!("{why:#}"))?);
        }
        if records.is_empty() {
            continue;
        }
        events.push(InDataset {
            dataset: mapped.name.clone(),
            described: crate::pack::dataset(mapped),
            events: mapped.events(&records).map_err(|why| format!("{why:#}"))?,
            derived: false,
        });
    }
    let placed: usize = events
        .iter()
        .filter(|part| !part.derived)
        .map(|part| part.events.num_rows())
        .sum();
    if placed != attack.records.len() {
        return Err(match pack.datasets.len() {
            1 => format!(
                "a record is of a dataset this pack has no mapping for; it has {}",
                pack.datasets[0].name
            ),
            _ => "the pack has several datasets, so each record says which it is of, by one \
                  of their names"
                .to_string(),
        });
    }
    Ok(PackAttack {
        name,
        attack,
        events,
    })
}

/// Runs every rule of a pack over every attack of it.
pub fn test(rules: &[PackRule], attacks: &[PackAttack]) -> Vec<AttackResult> {
    attacks
        .iter()
        .map(|kept| {
            let caught_by: Vec<(String, usize)> = rules
                .iter()
                .filter_map(|rule| match kept.fired(&rule.rule) {
                    Some(fired) if fired > 0 => Some((rule.name(), fired)),
                    _ => None,
                })
                .collect();
            let mut failures = Vec::new();
            for must in &kept.attack.caught_by {
                if !rules.iter().any(|rule| &rule.name() == must) {
                    failures.push(format!(
                        "it is to be caught by {must}, and the pack has no rule of that name"
                    ));
                } else if !caught_by.iter().any(|(rule, _)| rule == must) {
                    failures.push(format!(
                        "it is to be caught by {must}, which fires on none of its records"
                    ));
                }
            }
            AttackResult {
                name: kept.name.clone(),
                title: kept.attack.title.clone(),
                records: kept.records(),
                out_of_reach: kept.attack.out_of_reach.clone(),
                caught_by,
                failures,
            }
        })
        .collect()
}
