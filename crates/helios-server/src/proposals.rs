//! Proposals: a definition an agent wrote, what trying it found, and what a
//! person decided (DESIGN 12.2, 12.3).
//!
//! An agent returns proposals, never changes. A proposal here is a pack for
//! one dataset: its mapping, and sample records. Helios tries it, in a
//! process of its own with limits on its memory and time, because the
//! mapping is a program nobody has read; and what the trial found is what
//! the person deciding is shown. What the agent says of its own mapping is
//! kept as its rationale and is no part of the evidence.
//!
//! What a proposal may do without a person is drawn by its effect on sight.
//! One that only adds (a mapping where there was none, or one that fills
//! more and alters nothing in the records lately received and in the
//! samples the mapping there is was accepted on) is of the tier `adds`.
//! One that alters or empties a column, or loses an event, is `changes`
//! and waits for a person whatever Helios is told. Helios works the tier
//! out from the trial; nothing the agent sends can set it.
//!
//! A proposal is a directory under `<data-dir>/proposals/`:
//!
//! ```text
//! p000007/
//!   proposal.json   what was asked, the trial, the decision
//!   pack/           the pack as proposed, its samples with their events
//!   against/        the pack there was for the dataset when it was tried
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use helios_map::{Sample, Trial};
use helios_types::{Format, Record, valid_dataset};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::api::{Api, NotRun, run_sql};
use crate::route;
use crate::tools::{Failed, failed};

/// What the process that tries a pack prints: what it found, or why the
/// pack cannot be used at all.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrialOutcome {
    Trial(Box<Trial>),
    Refused(String),
}

/// A record lately received, as it is handed to the trial.
#[derive(Serialize, Deserialize)]
struct Recent {
    dataset: String,
    source: String,
    format: String,
    received_at: i64,
    raw: String,
}

/// Reads the records a trial is given: JSON Lines.
pub fn read_records(path: &Path) -> Result<Vec<Record>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut records = Vec::new();
    for line in text.lines().filter(|line| !line.is_empty()) {
        let recent: Recent = serde_json::from_str(line).context("a record to try")?;
        let Some(format) = Format::from_name(&recent.format) else {
            continue;
        };
        records.push(Record {
            dataset: recent.dataset,
            source: recent.source,
            received_at: recent.received_at,
            format,
            body: recent.raw.into_bytes().into(),
        });
    }
    Ok(records)
}

/// Where proposals are kept and how they are tried.
#[derive(Debug, Clone)]
pub struct Settings {
    /// `<data-dir>/proposals`.
    pub dir: PathBuf,
    /// The directory of packs an accepted proposal is written to.
    pub packs: Option<PathBuf>,
    /// The program that tries a pack: Helios itself, run as
    /// `<program> pack try <dir> ...`. Without one nothing can be proposed.
    pub trier: Option<PathBuf>,
    /// How long a trial may take by the clock.
    pub trial_timeout: Duration,
    /// Whether a proposal that only adds sight is applied without waiting
    /// for a person (DESIGN 12.3).
    pub apply_what_only_adds: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Tried, and waiting for a person.
    Waiting,
    /// Helios would not put it before a person, and says why.
    Refused,
    Accepted,
    Rejected,
    /// The same proposer proposed again for the same dataset.
    Replaced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// It takes nothing away from what is seen.
    Adds,
    /// It alters or takes away something that is seen.
    Changes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proposal {
    pub id: String,
    /// What is proposed: `mapping`, or `source`, a description of a source.
    pub kind: String,
    /// The dataset it is a mapping for, or the one the source is heard in.
    pub dataset: String,
    /// The pack it would be, by name and version. Empty for a source.
    pub pack: String,
    pub version: String,
    /// Who proposed it, as they named themselves.
    pub by: String,
    /// Why, in the proposer's words. Not evidence.
    pub untrusted_rationale: String,
    pub state: State,
    pub tier: Option<Tier>,
    /// Why it was refused, or what its tier rests on.
    pub why: String,
    pub proposed_at: String,
    pub decided_at: Option<String>,
    /// Who decided, as they named themselves; `helios` where it was applied
    /// without waiting.
    pub decided_by: Option<String>,
    pub note: Option<String>,
    /// `now` once records are going by it.
    pub applied: Option<String>,
    /// What trying it found.
    pub trial: Option<Trial>,
    /// For a source: what is said of it, and what Helios had measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Described>,
    /// For a detection: the rule it is, and what it would have found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detection: Option<ProposedDetection>,
}

/// A detection as a proposal holds it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposedDetection {
    /// The detection it would be: its pack and its rule's name.
    pub id: String,
    pub name: String,
    /// The rule's title, in its author's words.
    pub untrusted_title: String,
    pub severity: String,
    pub techniques: Vec<String>,
    /// Which text of the rule: what a replay and a decision are of.
    pub version: String,
    /// Whether the pack has a rule of this name, which this would replace.
    pub replaces: bool,
    pub cases: usize,
    /// The event times the replay covered, in microseconds since 1970, and
    /// when it was run.
    pub replay_from: i64,
    pub replay_to: i64,
    pub replayed_at: i64,
    pub replay_events: u64,
    pub replay_signals: u64,
    /// What the replay found, as Helios ran it. The proposer did not write
    /// this.
    pub replay: Json,
}

/// What an agent sends to propose a detection.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskedDetection {
    /// The dataset whose pack the rule goes in.
    pub dataset: String,
    /// The rule's name in its pack: its file, without the ending.
    pub name: String,
    /// The rule, as Sigma.
    pub rule: String,
    pub cases: Vec<AskedCase>,
    pub rationale: String,
}

/// A record a proposed rule must fire on, or must not.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskedCase {
    pub name: String,
    pub record: Json,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    pub fires: bool,
}

/// A source as a proposal describes it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Described {
    /// The name the source sends under.
    pub untrusted_source: String,
    /// What it is, in the proposer's words.
    pub untrusted_what: String,
    pub format: Option<String>,
    pub belongs_in: Option<String>,
    pub expected_per_day: Option<u64>,
    /// What Helios had heard of it when this was proposed. The proposer's
    /// figure is beside it, not in place of it.
    pub heard: Heard,
    /// Whether it had a description already, which this would replace.
    pub replaces: bool,
}

/// What coverage knew of a source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Heard {
    pub state: String,
    pub first_heard: String,
    pub last_heard: String,
    pub records: u64,
    pub records_last_day: u64,
    pub usual_per_day: Option<u64>,
}

/// What an agent sends to describe a source.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskedSource {
    pub dataset: String,
    pub source: String,
    pub what: String,
    pub rationale: String,
    pub format: Option<String>,
    pub belongs_in: Option<String>,
    pub expected_per_day: Option<u64>,
}

/// What an agent sends to propose a mapping.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asked {
    pub dataset: String,
    #[serde(default)]
    pub description: String,
    pub rationale: String,
    pub format: Option<String>,
    pub mapping: String,
    pub samples: Vec<AskedSample>,
    #[serde(default)]
    pub columns: Vec<String>,
    #[serde(default)]
    pub personal: Vec<String>,
    #[serde(default)]
    pub index: Vec<String>,
    #[serde(default)]
    pub syslog_app: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskedSample {
    pub name: String,
    pub record: Json,
    pub format: Option<String>,
    pub received_at: Option<String>,
    pub source: Option<String>,
}

#[derive(Serialize)]
struct Manifest<'a> {
    name: &'a str,
    version: &'a str,
    description: &'a str,
    ocsf: &'a str,
    dataset: [ManifestDataset<'a>; 1],
}

#[derive(Serialize)]
struct ManifestDataset<'a> {
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    format: Option<&'a str>,
    mapping: &'a str,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    columns: &'a [String],
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    personal: &'a [String],
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    index: &'a [String],
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    syslog_app: &'a [String],
    /// What the pack there is says of the dataset for rules: the kinds of
    /// log it is, and the columns its fields are. A mapping proposed does
    /// not say, so what was said stands.
    #[serde(skip_serializing_if = "Option::is_none")]
    sigma: Option<toml::Value>,
}

/// The directory of a pack that holds its rules.
const RULES_DIR: &str = "rules";
/// Where a pack keeps its planted attacks.
const ATTACKS_DIR: &str = helios_detect::attack::DIR;

/// The mapping's file in a proposed pack.
const MAPPING_FILE: &str = "mapping.vrl";
const MOST_MAPPING_BYTES: usize = 64 << 10;
const MOST_SAMPLES: usize = 50;
const MOST_SAMPLE_BYTES: usize = 64 << 10;
const MOST_RATIONALE_BYTES: usize = 4 << 10;
const MOST_RULE_BYTES: usize = 16 << 10;
const MOST_CASES: usize = 50;
/// How far back a proposed detection is replayed.
const REPLAY_MICROS: i64 = 7 * 86_400_000_000;
/// The most signals in one day of its replay that a detection may have made
/// and still be turned on without a person having looked.
const MOST_UNSEEN_A_DAY: u64 = 1000;
/// How many of a dataset's newest records a mapping is tried on.
const RECENT: usize = 1000;
/// How far back those may reach.
const RECENT_MICROS: i64 = 86_400_000_000;
/// How many proposals may wait at once. An agent that proposes without end
/// fills a queue a person must read.
const MOST_WAITING: usize = 200;

pub struct Proposals {
    settings: Settings,
    next: std::sync::Mutex<u64>,
    /// One trial at a time, and no decision while one runs.
    one: tokio::sync::Mutex<()>,
}

fn at(micros: i64) -> String {
    chrono::DateTime::from_timestamp_micros(micros)
        .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default()
}

fn now() -> String {
    at(helios_types::now_micros())
}

fn write_atomically(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

fn copy_dir(from: &Path, to: &Path) -> Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from).with_context(|| format!("reading {}", from.display()))? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else if entry.file_type()?.is_file() {
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// Every file under a directory, by its path within it, and what it holds.
fn files_of(dir: &Path) -> Result<BTreeMap<PathBuf, Vec<u8>>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) -> Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                walk(root, &entry.path(), out)?;
            } else {
                let path = entry.path();
                let within = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
                out.insert(within, std::fs::read(&path)?);
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    if dir.is_dir() {
        walk(dir, dir, &mut out)?;
    }
    Ok(out)
}

fn internal(e: anyhow::Error) -> Failed {
    tracing::error!(error = %format!("{e:#}"), "a proposal could not be handled");
    failed(
        "failed",
        "Helios could not handle the proposal; its log says why",
    )
}

impl Proposals {
    pub fn open(settings: Settings) -> Result<Self> {
        std::fs::create_dir_all(&settings.dir)
            .with_context(|| format!("creating {}", settings.dir.display()))?;
        let mut last = 0;
        for entry in std::fs::read_dir(&settings.dir)? {
            let name = entry?.file_name();
            if let Some(n) = name
                .to_str()
                .and_then(|name| name.strip_prefix('p'))
                .and_then(|n| n.parse::<u64>().ok())
            {
                last = last.max(n);
            }
        }
        Ok(Self {
            settings,
            next: std::sync::Mutex::new(last + 1),
            one: tokio::sync::Mutex::new(()),
        })
    }

    fn dir_of(&self, id: &str) -> Option<PathBuf> {
        let well_formed = id.len() >= 2
            && id.len() <= 20
            && id.starts_with('p')
            && id[1..].bytes().all(|b| b.is_ascii_digit());
        well_formed.then(|| self.settings.dir.join(id))
    }

    fn save(&self, proposal: &Proposal) -> Result<()> {
        let dir = self.settings.dir.join(&proposal.id);
        let mut text = serde_json::to_vec_pretty(proposal)?;
        text.push(b'\n');
        write_atomically(&dir.join("proposal.json"), &text)
    }

    /// One proposal, if there is one of that id.
    pub fn get(&self, id: &str) -> Result<Option<Proposal>> {
        let Some(dir) = self.dir_of(id) else {
            return Ok(None);
        };
        match std::fs::read(dir.join("proposal.json")) {
            Ok(bytes) => Ok(Some(
                serde_json::from_slice(&bytes).with_context(|| format!("the proposal {id}"))?,
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Every proposal, the newest first.
    pub fn list(&self) -> Result<Vec<Proposal>> {
        let mut ids = Vec::new();
        for entry in std::fs::read_dir(&self.settings.dir)? {
            if let Some(name) = entry?.file_name().to_str() {
                ids.push(name.to_string());
            }
        }
        ids.sort();
        ids.reverse();
        let mut all = Vec::new();
        for id in ids {
            if let Some(proposal) = self.get(&id)? {
                all.push(proposal);
            }
        }
        Ok(all)
    }

    /// The pack a proposal holds, as text: its manifest, its mapping and its
    /// samples with the events the trial found they become.
    pub fn pack_text(&self, proposal: &Proposal) -> Result<Json> {
        let dir = self.settings.dir.join(&proposal.id).join("pack");
        let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap_or_default();
        if let Some(detection) = &proposal.detection {
            let cases = read(&format!("{RULES_DIR}/{}.json", detection.name));
            return Ok(serde_json::json!({
                "rule": read(&format!("{RULES_DIR}/{}.yml", detection.name)),
                "cases": serde_json::from_str::<Json>(&cases).unwrap_or(Json::Null),
            }));
        }
        if proposal.kind != "mapping" {
            return Ok(Json::Null);
        }
        let samples = read(&format!("samples/{}.json", proposal.dataset));
        Ok(serde_json::json!({
            "pack.toml": read("pack.toml"),
            MAPPING_FILE: read(MAPPING_FILE),
            "samples": serde_json::from_str::<Json>(&samples).unwrap_or(Json::Null),
        }))
    }

    /// Takes a proposed mapping, tries it, and keeps what was found. The
    /// proposal comes back whatever became of it: one that was refused says
    /// why, which is what its author needs in order to propose again.
    pub(crate) async fn propose(
        &self,
        api: &Api,
        by: &str,
        asked: Asked,
    ) -> Result<Proposal, Failed> {
        let invalid = |message: String| failed("invalid_arguments", message);
        let Some(trier) = self.settings.trier.clone() else {
            return Err(failed(
                "unavailable",
                "this Helios has no program to try a pack with, so nothing can be proposed",
            ));
        };
        if !valid_dataset(&asked.dataset) {
            return Err(invalid(
                "a dataset's name is 1 to 64 of a-z 0-9 _ . -".into(),
            ));
        }
        if asked.mapping.is_empty() || asked.mapping.len() > MOST_MAPPING_BYTES {
            return Err(invalid(format!(
                "a mapping is 1 to {MOST_MAPPING_BYTES} bytes"
            )));
        }
        if asked.samples.is_empty() || asked.samples.len() > MOST_SAMPLES {
            return Err(invalid(format!(
                "a proposal has 1 to {MOST_SAMPLES} samples: the records it was drawn from"
            )));
        }
        if asked.rationale.len() > MOST_RATIONALE_BYTES || asked.description.len() > 500 {
            return Err(invalid(
                "the rationale or the description is too long".into(),
            ));
        }
        for sample in &asked.samples {
            let bytes = serde_json::to_vec(&sample.record).map_or(0, |v| v.len());
            if bytes > MOST_SAMPLE_BYTES || sample.name.len() > 200 {
                return Err(invalid(format!(
                    "the sample {:?} is too large",
                    sample.name
                )));
            }
        }
        let table = route::table_name(&asked.dataset);
        if helios_store::RESERVED.contains(&table.as_str()) {
            return Err(invalid(format!("{} is a name Helios keeps", asked.dataset)));
        }
        if let Some(clash) = clash(api, &asked.dataset, &asked.syslog_app) {
            return Err(invalid(clash));
        }

        let _one = self.one.lock().await;
        let all = self.list().map_err(internal)?;
        let waiting = all.iter().filter(|p| p.state == State::Waiting).count();
        if waiting >= MOST_WAITING {
            return Err(failed(
                "too_many_waiting",
                format!(
                    "{waiting} proposals are waiting for a person; no more are taken until some are decided"
                ),
            ));
        }

        // The pack there is for this dataset, if there is one.
        let there = match &self.settings.packs {
            Some(packs) => {
                let (packs, dataset) = (packs.clone(), asked.dataset.clone());
                tokio::task::spawn_blocking(move || route::pack_of(&packs, &dataset))
                    .await
                    .map_err(|e| internal(e.into()))?
                    .map_err(internal)?
            }
            None => None,
        };
        if let Some((dir, datasets)) = &there
            && *datasets > 1
        {
            return Err(failed(
                "unsupported",
                format!(
                    "the pack {} defines {datasets} datasets; a proposal replaces a whole pack, \
                     so this one is changed by hand",
                    dir.file_name().unwrap_or_default().to_string_lossy()
                ),
            ));
        }

        let id = {
            let mut next = self.next.lock().unwrap();
            let id = format!("p{:06}", *next);
            *next += 1;
            id
        };
        let dir = self.settings.dir.join(&id);
        let recent = recent_records(api, &asked).await?;

        let (name, version) = {
            let asked = asked.clone();
            let (dir, there) = (dir.clone(), there.clone());
            tokio::task::spawn_blocking(move || write_pack(&dir, &asked, there.as_ref(), &recent))
                .await
                .map_err(|e| internal(e.into()))?
                .map_err(internal)?
        };

        let outcome = self.try_out(&trier, &dir, there.is_some()).await;
        let mut proposal = Proposal {
            id: id.clone(),
            kind: "mapping".to_string(),
            dataset: asked.dataset.clone(),
            pack: name,
            version,
            by: by.to_string(),
            untrusted_rationale: asked.rationale.clone(),
            state: State::Refused,
            tier: None,
            why: String::new(),
            proposed_at: now(),
            decided_at: None,
            decided_by: None,
            note: None,
            applied: None,
            trial: None,
            source: None,
            detection: None,
        };
        match outcome {
            Err(why) => proposal.why = why,
            Ok(trial) => {
                let tried = trial.datasets.first();
                let in_a_class = tried.map_or(0, |t| t.samples.iter().filter(|s| s.mapped).count());
                if in_a_class == 0 {
                    proposal.why = "none of its samples becomes an event in a class: every one \
                        is a Base Event, which is what a dataset has with no mapping at all"
                        .to_string();
                } else {
                    let tried = tried.expect("counted above");
                    // A rule that did as its cases say with the mapping there
                    // is, and would not with this one, is sight taken away.
                    let broken: Vec<String> = trial
                        .rules
                        .iter()
                        .filter(|rule| !rule.failures.is_empty())
                        .map(|rule| format!("{} ({})", rule.name, rule.failures.join("; ")))
                        .collect();
                    // And so is a derivation that no longer makes the events
                    // its cases say.
                    let derived: Vec<String> = trial
                        .derivations
                        .iter()
                        .filter(|one| !one.failures.is_empty())
                        .map(|one| format!("{} ({})", one.name, one.failures.join("; ")))
                        .collect();
                    let (tier, why) = match &tried.change {
                        _ if !broken.is_empty() => (
                            Tier::Changes,
                            format!(
                                "with it, {} of the pack's {} rules do not do as their cases say: {}",
                                broken.len(),
                                trial.rules.len(),
                                broken.join("; ")
                            ),
                        ),
                        _ if !derived.is_empty() => (
                            Tier::Changes,
                            format!(
                                "with it, {} of the pack's {} derivations do not make the \
                                 events their cases say: {}",
                                derived.len(),
                                trial.derivations.len(),
                                derived.join("; ")
                            ),
                        ),
                        None => (
                            Tier::Adds,
                            "the dataset has no mapping, so this takes nothing away".to_string(),
                        ),
                        Some(change) if change.only_adds(&tried.recent) => (
                            Tier::Adds,
                            format!(
                                "over {} records, the {} lately received and the samples the \
                                 mapping there is was accepted on, it alters no column and \
                                 empties none",
                                change.records, tried.recent.records
                            ),
                        ),
                        Some(change) => (
                            Tier::Changes,
                            format!(
                                "over {} records it alters {} columns, empties {}, and loses \
                                 {} events",
                                change.records,
                                change.altered.len(),
                                change.dropped.len(),
                                change.no_longer_events
                            ),
                        ),
                    };
                    proposal.state = State::Waiting;
                    proposal.tier = Some(tier);
                    proposal.why = why;
                    // Whatever else it does, a mapping with which a planted
                    // attack is no longer seen is not one for a person to
                    // weigh: it is refused, and says which.
                    let lost = lost(api, &proposal.pack, &trial, None);
                    if !lost.is_empty() {
                        proposal.state = State::Refused;
                        proposal.tier = None;
                        proposal.why = lost.join("; ");
                    }
                }
                // The samples as the trial found them are the pack's tests
                // from here on.
                let pack_dir = dir.join("pack");
                let dataset = asked.dataset.clone();
                let kept = trial.clone();
                tokio::task::spawn_blocking(move || bless(&pack_dir, &dataset, &kept))
                    .await
                    .map_err(|e| internal(e.into()))?
                    .map_err(internal)?;
                proposal.trial = Some(trial);
            }
        }
        // One proposer has one proposal waiting for a dataset: the newest.
        if proposal.state == State::Waiting {
            for mut older in all {
                if older.state == State::Waiting
                    && older.kind == proposal.kind
                    && older.dataset == proposal.dataset
                    && older.by == by
                {
                    older.state = State::Replaced;
                    older.note = Some(format!("replaced by {}", proposal.id));
                    self.save(&older).map_err(internal)?;
                }
            }
        }
        self.save(&proposal).map_err(internal)?;
        tracing::info!(
            id = proposal.id,
            dataset = proposal.dataset,
            by,
            state = ?proposal.state,
            tier = ?proposal.tier,
            "a mapping was proposed"
        );
        if proposal.state == State::Waiting
            && proposal.tier == Some(Tier::Adds)
            && self.settings.apply_what_only_adds
        {
            let note = "it only adds sight, and Helios is set to apply such without waiting";
            return self.decided(api, proposal, true, "helios", note).await;
        }
        Ok(proposal)
    }

    /// Takes a description of a source. There is nothing to try: what Helios
    /// can check is that there is such a source, and what it has measured of
    /// it is kept beside what the proposer says. Describing a source takes
    /// nothing away from what is seen, so it is of the tier `adds`, unless
    /// it would replace a description a person accepted.
    pub(crate) async fn propose_source(
        &self,
        api: &Api,
        by: &str,
        asked: AskedSource,
    ) -> Result<Proposal, Failed> {
        let invalid = |message: &str| failed("invalid_arguments", message);
        if !valid_dataset(&asked.dataset) {
            return Err(invalid("a dataset's name is 1 to 64 of a-z 0-9 _ . -"));
        }
        if asked
            .belongs_in
            .as_deref()
            .is_some_and(|d| !valid_dataset(d))
        {
            return Err(invalid(
                "belongs_in is a dataset's name: 1 to 64 of a-z 0-9 _ . -",
            ));
        }
        if asked.what.trim().is_empty() || asked.what.len() > 500 {
            return Err(invalid("what the source is, in 1 to 500 bytes"));
        }
        if asked.rationale.len() > MOST_RATIONALE_BYTES {
            return Err(invalid("the rationale is too long"));
        }
        if let Some(format) = &asked.format
            && !["json", "syslog", "text"].contains(&format.as_str())
        {
            return Err(invalid("format is json, syslog or text"));
        }
        let (_, heard) = api.core.coverage.report(helios_types::now_micros());
        let Some(row) = heard
            .iter()
            .find(|row| row.dataset == asked.dataset && row.source == asked.source)
        else {
            return Err(failed(
                "not_found",
                format!(
                    "nothing has been heard in {} from a source of that name; get_coverage gives the names there are",
                    asked.dataset
                ),
            ));
        };
        let replaces = api.sources.get(&asked.dataset, &asked.source).is_some();

        let _one = self.one.lock().await;
        let all = self.list().map_err(internal)?;
        let waiting = all.iter().filter(|p| p.state == State::Waiting).count();
        if waiting >= MOST_WAITING {
            return Err(failed(
                "too_many_waiting",
                format!(
                    "{waiting} proposals are waiting for a person; no more are taken until some are decided"
                ),
            ));
        }
        let id = {
            let mut next = self.next.lock().unwrap();
            let id = format!("p{:06}", *next);
            *next += 1;
            id
        };
        let (tier, why) = if replaces {
            (
                Tier::Changes,
                "the source has a description already, which this would replace",
            )
        } else {
            (
                Tier::Adds,
                "nobody has described the source, so this takes nothing away",
            )
        };
        let proposal = Proposal {
            id,
            kind: "source".to_string(),
            dataset: asked.dataset.clone(),
            pack: String::new(),
            version: String::new(),
            by: by.to_string(),
            untrusted_rationale: asked.rationale,
            state: State::Waiting,
            tier: Some(tier),
            why: why.to_string(),
            proposed_at: now(),
            decided_at: None,
            decided_by: None,
            note: None,
            applied: None,
            trial: None,
            source: Some(Described {
                untrusted_source: asked.source,
                untrusted_what: asked.what,
                format: asked.format,
                belongs_in: asked.belongs_in,
                expected_per_day: asked.expected_per_day,
                heard: Heard {
                    state: row.state.to_string(),
                    first_heard: at(row.first_heard),
                    last_heard: at(row.last_heard),
                    records: row.records,
                    records_last_day: row.records_last_day,
                    usual_per_day: row.usual_per_day,
                },
                replaces,
            }),
            detection: None,
        };
        let said = proposal.source.as_ref().expect("set above");
        for mut older in all {
            if older.state == State::Waiting
                && older.dataset == proposal.dataset
                && older.by == by
                && older
                    .source
                    .as_ref()
                    .is_some_and(|s| s.untrusted_source == said.untrusted_source)
            {
                older.state = State::Replaced;
                older.note = Some(format!("replaced by {}", proposal.id));
                self.save(&older).map_err(internal)?;
            }
        }
        std::fs::create_dir_all(self.settings.dir.join(&proposal.id))
            .map_err(|e| internal(e.into()))?;
        self.save(&proposal).map_err(internal)?;
        tracing::info!(
            id = proposal.id,
            dataset = proposal.dataset,
            by,
            tier = ?proposal.tier,
            "a description of a source was proposed"
        );
        if proposal.tier == Some(Tier::Adds) && self.settings.apply_what_only_adds {
            let note = "it only adds sight, and Helios is set to apply such without waiting";
            return self.decided(api, proposal, true, "helios", note).await;
        }
        Ok(proposal)
    }

    /// Takes a proposed detection: a rule for the pack of a dataset, with the
    /// records that test it. Helios runs the rule over those, in the process
    /// that tries packs, and then over what is stored of the last week, and
    /// keeps what both found. One that does not parse, cannot run on the
    /// dataset or does not do as its own cases say is refused with why.
    pub(crate) async fn propose_detection(
        &self,
        api: &Api,
        by: &str,
        asked: AskedDetection,
    ) -> Result<Proposal, Failed> {
        let invalid = |message: String| failed("invalid_arguments", message);
        let Some(trier) = self.settings.trier.clone() else {
            return Err(failed(
                "unavailable",
                "this Helios has no program to try a pack with, so nothing can be proposed",
            ));
        };
        let Some(packs) = self.settings.packs.clone() else {
            return Err(failed(
                "unavailable",
                "Helios was started without a directory of packs, so a rule has no pack to go in",
            ));
        };
        if !valid_dataset(&asked.dataset) {
            return Err(invalid(
                "a dataset's name is 1 to 64 of a-z 0-9 _ . -".into(),
            ));
        }
        let name_is_plain = !asked.name.is_empty()
            && asked.name.len() <= 64
            && asked
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if !name_is_plain {
            return Err(invalid("a rule's name is 1 to 64 of a-z 0-9 _".into()));
        }
        if asked.rule.is_empty() || asked.rule.len() > MOST_RULE_BYTES {
            return Err(invalid(format!("a rule is 1 to {MOST_RULE_BYTES} bytes")));
        }
        if asked.cases.len() < 2 || asked.cases.len() > MOST_CASES {
            return Err(invalid(format!(
                "a rule has 2 to {MOST_CASES} cases: at least one record it fires on and one \
                 it does not"
            )));
        }
        if asked.rationale.len() > MOST_RATIONALE_BYTES {
            return Err(invalid("the rationale is too long".into()));
        }
        for case in &asked.cases {
            let bytes = serde_json::to_vec(&case.record).map_or(0, |v| v.len());
            if bytes > MOST_SAMPLE_BYTES || case.name.is_empty() || case.name.len() > 200 {
                return Err(invalid(format!(
                    "the case {:?} is too large, or has no name",
                    case.name
                )));
            }
            if let Some(format) = &case.format
                && !["json", "syslog", "text"].contains(&format.as_str())
            {
                return Err(invalid("a case's format is json, syslog or text".into()));
            }
        }

        let _one = self.one.lock().await;
        let all = self.list().map_err(internal)?;
        let waiting = all.iter().filter(|p| p.state == State::Waiting).count();
        if waiting >= MOST_WAITING {
            return Err(failed(
                "too_many_waiting",
                format!(
                    "{waiting} proposals are waiting for a person; no more are taken until some are decided"
                ),
            ));
        }
        let there = {
            let dataset = asked.dataset.clone();
            tokio::task::spawn_blocking(move || route::pack_of(&packs, &dataset))
                .await
                .map_err(|e| internal(e.into()))?
                .map_err(internal)?
        };
        let Some((there, datasets)) = there else {
            return Err(failed(
                "not_found",
                format!(
                    "no pack maps {}: a rule goes in the pack of a dataset that has a mapping, \
                     and list_datasets says which those are",
                    asked.dataset
                ),
            ));
        };
        if datasets > 1 {
            return Err(failed(
                "unsupported",
                format!(
                    "the pack {} defines {datasets} datasets; a proposal replaces a whole pack, \
                     so this one is changed by hand",
                    there.file_name().unwrap_or_default().to_string_lossy()
                ),
            ));
        }

        let id = {
            let mut next = self.next.lock().unwrap();
            let id = format!("p{:06}", *next);
            *next += 1;
            id
        };
        let dir = self.settings.dir.join(&id);
        let (pack, version, replaces) = {
            let (dir, asked) = (dir.clone(), asked.clone());
            tokio::task::spawn_blocking(move || write_rule(&dir, &there, &asked))
                .await
                .map_err(|e| internal(e.into()))?
                .map_err(internal)?
        };
        let outcome = self.try_out(&trier, &dir, true).await;
        let mut proposal = Proposal {
            id: id.clone(),
            kind: "detection".to_string(),
            dataset: asked.dataset.clone(),
            pack: pack.clone(),
            version,
            by: by.to_string(),
            untrusted_rationale: asked.rationale.clone(),
            state: State::Refused,
            tier: None,
            why: String::new(),
            proposed_at: now(),
            decided_at: None,
            decided_by: None,
            note: None,
            applied: None,
            trial: None,
            source: None,
            detection: None,
        };
        // What the trial says of this rule, then the rule itself, read here
        // only once the trial has read it within its limits.
        let tried = outcome.and_then(|trial| {
            let Some(rule) = trial.rules.iter().find(|rule| rule.name == asked.name) else {
                return Err("the trial says nothing of the rule".to_string());
            };
            if !rule.failures.is_empty() {
                return Err(rule.failures.join("; "));
            }
            // A rule that takes another's place and misses a planted attack
            // the other caught is refused before a person sees it.
            let lost = lost(api, &pack, &trial, Some(&asked.name));
            if !lost.is_empty() {
                return Err(lost.join("; "));
            }
            let mut parsed = helios_detect::parse(&asked.rule)?;
            if parsed.len() != 1 {
                return Err("a proposal is of one rule".to_string());
            }
            Ok(parsed.remove(0))
        });
        let mut quiet_enough = false;
        match tried {
            Err(why) => proposal.why = why,
            Ok(rule) => {
                let detection = Arc::new(helios_detect::Detection::of(
                    format!("{pack}/{}", asked.name),
                    &asked.rule,
                    &rule,
                ));
                let to = helios_types::now_micros();
                let from = to - REPLAY_MICROS;
                // Where it would take a rule's place, that one is run
                // beside it: what it finds and this would not is what
                // is taken away, and Helios says so itself.
                let instead_of = replaces
                    .then(|| crate::tools::instead_of(api, &detection.id))
                    .flatten();
                let replayed = crate::replay::replay(
                    api,
                    &crate::people::Who::Operator,
                    detection.clone(),
                    true,
                    &rule,
                    instead_of.as_ref(),
                    (from, to),
                )
                .await;
                match replayed {
                    Err(why) => {
                        use crate::replay::NotReplayed;
                        proposal.why = match why {
                            NotReplayed::Cannot(why) | NotReplayed::Refused(why) => why,
                            NotReplayed::Busy => "it could not be replayed just now: as many \
                                queries are running as may. Propose it again"
                                .to_string(),
                            NotReplayed::OutOfTime(why) => why,
                            NotReplayed::Failed(e) => {
                                tracing::error!(id, error = %format!("{e:#}"), "replaying a proposed detection");
                                "it could not be replayed: Helios failed, and has logged why"
                                    .to_string()
                            }
                        };
                    }
                    Ok(report) => {
                        let (_, severity) = helios_detect::signal::severity(detection.level);
                        let busiest = report.busiest_day().map(|(day, n)| (day.to_string(), n));
                        let (tier, mut why) = if replaces {
                            (
                                Tier::Changes,
                                "the pack has a rule of this name, which this would replace: \
                                 what that one finds and this would not is sight taken away"
                                    .to_string(),
                            )
                        } else {
                            (
                                Tier::Adds,
                                "it is a new detection, whose signals alert nobody, so it \
                                 takes nothing away"
                                    .to_string(),
                            )
                        };
                        // What is turned on with nobody having looked is
                        // something whose replay was looked at by Helios at
                        // least: that there was something to see, and that
                        // it did not fire on everything.
                        match &busiest {
                            _ if report.events == 0 => why.push_str(
                                "; its replay read no events, so nothing is known of how often \
                                 it would fire",
                            ),
                            Some((day, most)) if *most > MOST_UNSEEN_A_DAY => {
                                why.push_str(&format!(
                                    "; it would have made {most} signals on {day}, more than \
                                     the {MOST_UNSEEN_A_DAY} a day a detection is turned on \
                                     with before a person has looked"
                                ));
                            }
                            _ => quiet_enough = true,
                        }
                        let caught: Vec<&str> = report
                            .planted
                            .iter()
                            .filter(|one| one.fired > 0)
                            .map(|one| &one.attack[..])
                            .collect();
                        if !report.planted.is_empty() {
                            why.push_str(&format!(
                                "; of the {} planted attacks for what it runs on it catches {}{}",
                                report.planted.len(),
                                caught.len(),
                                if caught.is_empty() {
                                    String::new()
                                } else {
                                    format!(": {}", caught.join(", "))
                                }
                            ));
                        }
                        if let Some(taken) = &report.takes_away {
                            why.push_str(&format!(
                                "; of the events replayed, the rule as it is fires on {} and \
                                 this would not fire on {} of those",
                                taken.fires_now, taken.no_longer
                            ));
                            if taken.looked_for < taken.no_longer {
                                why.push_str(&format!(
                                    ", of which the first {} were looked for among the cases",
                                    taken.looked_for
                                ));
                            }
                            let cases: Vec<String> = taken
                                .true_cases
                                .iter()
                                .map(|case| format!("case {case}"))
                                .collect();
                            match cases.len() {
                                0 if taken.no_longer == 0 => {}
                                0 => why.push_str(
                                    "; none of them is part of a case a person said was true",
                                ),
                                _ => why.push_str(&format!(
                                    "; some of them are part of what a person said was true, \
                                     which this would not have found: {}",
                                    cases.join(", ")
                                )),
                            }
                        }
                        proposal.state = State::Waiting;
                        proposal.tier = Some(tier);
                        proposal.why = why;
                        proposal.detection = Some(ProposedDetection {
                            id: detection.id.clone(),
                            name: asked.name.clone(),
                            untrusted_title: detection.title.clone(),
                            severity: severity.to_string(),
                            techniques: detection.techniques.clone(),
                            version: detection.version.clone(),
                            replaces,
                            cases: asked.cases.len(),
                            replay_from: from,
                            replay_to: to,
                            replayed_at: to,
                            replay_events: report.events,
                            replay_signals: report.signals,
                            replay: report.for_a_model(),
                        });
                    }
                }
            }
        }
        // One proposer has one proposal waiting for a rule: the newest.
        if proposal.state == State::Waiting {
            for mut older in all {
                if older.state == State::Waiting
                    && older.by == by
                    && older.detection.as_ref().map(|d| &d.id)
                        == proposal.detection.as_ref().map(|d| &d.id)
                {
                    older.state = State::Replaced;
                    older.note = Some(format!("replaced by {}", proposal.id));
                    self.save(&older).map_err(internal)?;
                }
            }
        }
        self.save(&proposal).map_err(internal)?;
        tracing::info!(
            id = proposal.id,
            dataset = proposal.dataset,
            by,
            state = ?proposal.state,
            tier = ?proposal.tier,
            "a detection was proposed"
        );
        if proposal.state == State::Waiting
            && proposal.tier == Some(Tier::Adds)
            && quiet_enough
            && self.settings.apply_what_only_adds
        {
            let note = "it only adds sight, and Helios is set to apply such without waiting";
            return self.decided(api, proposal, true, "helios", note).await;
        }
        Ok(proposal)
    }

    /// Runs the trial, in a process of its own. Gives why it was refused or
    /// did not finish, in words fit for whoever proposed it.
    async fn try_out(&self, trier: &Path, dir: &Path, against: bool) -> Result<Trial, String> {
        let mut command = tokio::process::Command::new(trier);
        command
            .args(["pack", "try", "pack", "--records", "recent.jsonl"])
            .current_dir(dir)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if against {
            command.args(["--against", "against"]);
        }
        let unfinished = |why: String| {
            tracing::warn!(dir = %dir.display(), why, "a trial did not finish");
            format!("trying it out did not finish: {why}")
        };
        let child = command
            .spawn()
            .map_err(|e| unfinished(format!("it could not be started ({e})")))?;
        let output =
            match tokio::time::timeout(self.settings.trial_timeout, child.wait_with_output()).await
            {
                // Dropping the wait stops the process.
                Err(_) => return Err(unfinished("it ran out of time".to_string())),
                Ok(Err(e)) => return Err(unfinished(e.to_string())),
                Ok(Ok(output)) => output,
            };
        if !output.status.success() {
            // Stopped by a limit, most likely: on memory or processor time.
            return Err(unfinished(format!(
                "it was stopped ({}), most likely by its limit on memory or time",
                output.status
            )));
        }
        match serde_json::from_slice::<TrialOutcome>(&output.stdout) {
            Ok(TrialOutcome::Trial(trial)) => Ok(*trial),
            // Where the pack was kept is nothing to its author.
            Ok(TrialOutcome::Refused(why)) => Err(why
                .replace(&format!("{}/", dir.join("pack").display()), "")
                .replace("pack/", "")),
            Err(e) => Err(unfinished(format!("what it said could not be read ({e})"))),
        }
    }

    /// A person's decision on a proposal that is waiting.
    pub(crate) async fn decide(
        &self,
        api: &Api,
        id: &str,
        accept: bool,
        by: &str,
        note: &str,
    ) -> Result<Proposal, Failed> {
        let _one = self.one.lock().await;
        let Some(proposal) = self.get(id).map_err(internal)? else {
            return Err(failed("not_found", format!("there is no proposal {id}")));
        };
        if proposal.state != State::Waiting {
            return Err(failed(
                "not_waiting",
                format!(
                    "the proposal {id} is not waiting: it is {:?}",
                    proposal.state
                )
                .to_lowercase(),
            ));
        }
        if by.is_empty() || by.len() > 200 || note.len() > MOST_RATIONALE_BYTES {
            return Err(failed(
                "invalid_arguments",
                "a decision names who made it, and its note is short",
            ));
        }
        self.decided(api, proposal, accept, by, note).await
    }

    async fn decided(
        &self,
        api: &Api,
        mut proposal: Proposal,
        accept: bool,
        by: &str,
        note: &str,
    ) -> Result<Proposal, Failed> {
        if let (true, Some(said)) = (accept, &proposal.source) {
            api.sources
                .put(crate::sources::Named {
                    dataset: proposal.dataset.clone(),
                    source: said.untrusted_source.clone(),
                    what: said.untrusted_what.clone(),
                    format: said.format.clone(),
                    belongs_in: said.belongs_in.clone(),
                    expected_per_day: said.expected_per_day,
                    named_at: helios_types::now_micros(),
                    proposed_by: proposal.by.clone(),
                    decided_by: by.to_string(),
                    proposal: proposal.id.clone(),
                })
                .map_err(internal)?;
            proposal.state = State::Accepted;
            proposal.applied = Some("now".to_string());
        } else if accept {
            let Some(packs) = self.settings.packs.clone() else {
                return Err(failed(
                    "unavailable",
                    "Helios was started without a directory of packs, so there is nowhere to \
                     put an accepted one",
                ));
            };
            let dir = self.settings.dir.join(&proposal.id);
            // What was free when it was proposed may have been taken since.
            let (dataset, apps) = manifest_of(&dir.join("pack")).map_err(internal)?;
            if let Some(clash) = clash(api, &dataset, &apps) {
                return Err(failed("stale", format!("{clash}, as of now")));
            }
            let name = proposal.pack.clone();
            let placed = {
                let (dir, packs) = (dir.clone(), packs.clone());
                tokio::task::spawn_blocking(move || put_pack(&dir, &packs, &name))
                    .await
                    .map_err(|e| internal(e.into()))?
            };
            let placed = match placed {
                Ok(placed) => placed,
                Err(Put::Stale) => {
                    return Err(failed(
                        "stale",
                        format!(
                            "the pack for {} has changed since the proposal {} was tried, so \
                             what the trial found is no longer what would happen; it must be \
                             proposed again",
                            proposal.dataset, proposal.id
                        ),
                    ));
                }
                Err(Put::Failed(e)) => return Err(internal(e)),
            };
            // A pack Helios cannot go by must not stay among the packs: it
            // would be read again at the next start.
            if let Err(e) = api.core.take_up_packs().await {
                let undone = tokio::task::spawn_blocking(move || take_back(&dir, &placed))
                    .await
                    .map_err(|e| internal(e.into()))?;
                tracing::error!(
                    id = proposal.id,
                    error = %format!("{e:#}"),
                    undone = ?undone.as_ref().err().map(|e| format!("{e:#}")),
                    "an accepted pack could not be taken up"
                );
                return Err(failed(
                    "failed",
                    match undone {
                        Ok(()) => format!(
                            "the pack could not be taken up, and the packs are as they were: {e:#}"
                        ),
                        Err(undo) => format!(
                            "the pack could not be taken up ({e:#}), and could not be taken \
                             back out of the packs either ({undo:#}): see to it by hand"
                        ),
                    },
                ));
            }
            proposal.state = State::Accepted;
            proposal.applied = Some("now".to_string());
            // A detection accepted is a detection turned on: the replay
            // the proposal was judged by is the one its turning on rests on.
            if let Some(detection) = &proposal.detection {
                let on = turn_on(api, &proposal, detection, by).await;
                if let Err(why) = on {
                    tracing::error!(
                        id = proposal.id,
                        why,
                        "an accepted detection was not turned on"
                    );
                    proposal.applied = Some(format!(
                        "the rule is in its pack, and was not turned on: {why}"
                    ));
                }
            }
        } else {
            proposal.state = State::Rejected;
        }
        proposal.decided_at = Some(now());
        proposal.decided_by = Some(by.to_string());
        proposal.note = Some(note.to_string());
        self.save(&proposal).map_err(internal)?;
        tracing::info!(
            id = proposal.id,
            dataset = proposal.dataset,
            by,
            state = ?proposal.state,
            applied = proposal.applied,
            "a proposal was decided"
        );
        Ok(proposal)
    }
}

/// Turns on a detection whose proposal was accepted, as the text that was
/// proposed and on the replay the proposal holds.
async fn turn_on(
    api: &Api,
    proposal: &Proposal,
    detection: &ProposedDetection,
    by: &str,
) -> Result<(), String> {
    let detections = &api.core.detections;
    match detections.rule(&detection.id) {
        Some((now, _)) if now.version == detection.version => {}
        Some(_) => return Err("the rule in the pack is not the one proposed".to_string()),
        None => return Err("the packs hold no such rule".to_string()),
    }
    detections
        .replayed(
            &detection.id,
            crate::detect::Replayed {
                version: detection.version.clone(),
                from: detection.replay_from,
                to: detection.replay_to,
                events: detection.replay_events,
                signals: detection.replay_signals,
                by: proposal.by.clone(),
                at: detection.replayed_at,
            },
        )
        .map_err(|e| format!("{e:#}"))?;
    // Between two segments, as any turning on is.
    let _held = api.core.gate.lock().await;
    let note = format!("the proposal {}", proposal.id);
    detections
        .decide(&detection.id, true, by, &note, helios_types::now_micros())
        .map(|_| ())
        .map_err(|refused| match refused {
            crate::detect::Refused::Unknown => "the packs hold no such rule".to_string(),
            crate::detect::Refused::Cannot(why) => why,
            crate::detect::Refused::Failed(e) => format!("{e:#}"),
        })
}

/// Writes a proposal's pack for a proposed rule: the pack there is, and the
/// rule with its cases among its rules. Gives the pack's name and version,
/// and whether it had a rule of that name.
/// Why a pack as proposed would lose a planted attack, if it would: one
/// line for each. `proposed` is the rule a proposed detection adds, which
/// accepting it turns on.
///
/// Two things are a loss. A rule the attack names as what must catch it no
/// longer does: the pack has failed its own test. Or some detection that is
/// on sees the attack now, and none that would be on sees it with this.
fn lost(api: &Api, pack: &str, trial: &Trial, proposed: Option<&str>) -> Vec<String> {
    let mut why = Vec::new();
    for tried in &trial.attacks {
        for failure in &tried.failures {
            why.push(format!(
                "the planted attack {pack}/{} would be lost: {failure}",
                tried.name
            ));
        }
    }
    let on: BTreeSet<String> = api
        .core
        .detections
        .list()
        .into_iter()
        .filter(|detection| detection.enabled)
        .map(|detection| detection.id)
        .collect();
    let within = format!("{pack}/");
    for attack in api.core.detections.attacks() {
        if attack.pack != pack || attack.caught_by.is_empty() {
            continue;
        }
        let tried = trial
            .attacks
            .iter()
            .find(|tried| attack.id.strip_prefix(&within) == Some(&tried.name));
        if tried.is_some_and(|tried| !tried.failures.is_empty()) {
            // Said above.
            continue;
        }
        let still = tried.is_some_and(|tried| {
            tried
                .caught_by
                .iter()
                .any(|rule| proposed == Some(&rule[..]) || on.contains(&format!("{pack}/{rule}")))
        });
        // A detection of another pack is not changed by a rule proposed
        // for this one. With another mapping it was not tried, and is not
        // counted on.
        let elsewhere =
            proposed.is_some() && attack.caught_by.iter().any(|id| !id.starts_with(&within));
        if !still && !elsewhere {
            why.push(format!(
                "the planted attack {} would be lost: {} {} it now, and with this no \
                 detection that is on would",
                attack.id,
                attack.caught_by.join(" and "),
                if attack.caught_by.len() == 1 {
                    "catches"
                } else {
                    "catch"
                },
            ));
        }
    }
    why
}

fn write_rule(dir: &Path, there: &Path, asked: &AskedDetection) -> Result<(String, String, bool)> {
    #[derive(Deserialize)]
    struct Named {
        name: String,
        version: String,
    }
    let was: Named = toml::from_str(&std::fs::read_to_string(there.join("pack.toml"))?)?;
    let pack_dir = dir.join("pack");
    copy_dir(there, &dir.join("against"))?;
    copy_dir(there, &pack_dir)?;
    let rules = pack_dir.join(RULES_DIR);
    std::fs::create_dir_all(&rules)?;
    let mut replaces = false;
    // A rule is one file by one name, whichever ending it had.
    for ending in ["yml", "yaml"] {
        let path = rules.join(format!("{}.{ending}", asked.name));
        if path.exists() {
            replaces = true;
            std::fs::remove_file(path)?;
        }
    }
    std::fs::write(rules.join(format!("{}.yml", asked.name)), &asked.rule)?;
    let mut cases = serde_json::to_vec_pretty(&asked.cases)?;
    cases.push(b'\n');
    std::fs::write(rules.join(format!("{}.json", asked.name)), cases)?;
    // The trial is given no records: the mapping is the one there is.
    std::fs::write(dir.join("recent.jsonl"), b"")?;
    Ok((was.name, was.version, replaces))
}

/// What a pack for this dataset, taking these programs' syslog messages,
/// would take from another dataset, if anything.
fn clash(api: &Api, dataset: &str, apps: &[String]) -> Option<String> {
    let table = route::table_name(dataset);
    let routes = api.core.routes.read().unwrap().clone();
    for target in &routes.targets {
        if target.dataset == dataset {
            continue;
        }
        if target.table == table {
            return Some(format!(
                "the dataset {} already has the table {table}",
                target.dataset
            ));
        }
        if let Some(app) = apps.iter().find(|app| target.apps.contains(app)) {
            return Some(format!(
                "the program {app} is the dataset {}'s",
                target.dataset
            ));
        }
    }
    None
}

/// The dataset a proposed pack is for, and the programs it claims.
fn manifest_of(pack: &Path) -> Result<(String, Vec<String>)> {
    #[derive(Deserialize)]
    struct Manifest {
        dataset: Vec<Named>,
    }
    #[derive(Deserialize)]
    struct Named {
        name: String,
        #[serde(default)]
        syslog_app: Vec<String>,
    }
    let text = std::fs::read_to_string(pack.join("pack.toml"))?;
    let manifest: Manifest = toml::from_str(&text)?;
    let Some(dataset) = manifest.dataset.into_iter().next() else {
        bail!("the proposed pack defines no dataset");
    };
    Ok((dataset.name, dataset.syslog_app))
}

/// The dataset's newest records of the last day, as they arrived.
async fn recent_records(api: &Api, asked: &Asked) -> Result<Vec<Recent>, Failed> {
    let since = helios_types::now_micros() - RECENT_MICROS;
    let table = api
        .core
        .store
        .tables()
        .into_iter()
        .find(|table| table.dataset.as_deref() == Some(asked.dataset.as_str()));
    let mut queries = Vec::new();
    match &table {
        Some(table) => queries.push(format!(
            "SELECT arrow_cast(metadata.logged_time, 'Int64') AS received_at, \
             '{}' AS dataset, metadata.log_source AS source, metadata.log_format AS format, \
             raw_data AS raw FROM \"{}\" \
             WHERE metadata.logged_time >= to_timestamp_micros({since}) \
             ORDER BY metadata.logged_time DESC LIMIT {RECENT}",
            asked.dataset, table.name
        )),
        None => {
            queries.push(format!(
                "SELECT arrow_cast(received_at, 'Int64') AS received_at, dataset, source, \
                 format, raw FROM records \
                 WHERE dataset = '{}' AND received_at >= to_timestamp_micros({since}) \
                 ORDER BY received_at DESC LIMIT {RECENT}",
                asked.dataset
            ));
            // And what the programs it claims have sent by syslog, which is
            // kept under whatever dataset the listener puts messages in.
            for app in &asked.syslog_app {
                queries.push(format!(
                    "SELECT arrow_cast(received_at, 'Int64') AS received_at, dataset, source, \
                     format, raw FROM records \
                     WHERE format = 'syslog' AND dataset <> '{}' AND strpos(raw, '{}') > 0 \
                     AND received_at >= to_timestamp_micros({since}) \
                     ORDER BY received_at DESC LIMIT {RECENT}",
                    asked.dataset,
                    app.replace('\'', "''")
                ));
            }
        }
    }
    let mut recent = Vec::new();
    for sql in queries {
        let ran = match run_sql(api, &crate::api::Asker::helios(), &sql, RECENT).await {
            Ok(ran) => ran,
            Err(NotRun::Busy) => {
                return Err(failed(
                    "busy",
                    "as many queries are running as may; propose again in a moment",
                ));
            }
            Err(NotRun::OutOfTime) => {
                return Err(failed(
                    "out_of_time",
                    "reading the dataset's recent records ran out of time",
                ));
            }
            Err(NotRun::Failed(why) | NotRun::Refused(why)) => return Err(internal(anyhow!(why))),
        };
        for line in ran.lines.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            if let Ok(one) = serde_json::from_slice::<Recent>(line) {
                recent.push(one);
            }
        }
    }
    Ok(recent)
}

/// Writes what was proposed as a pack in the proposal's directory, beside
/// the pack there is and the records to try it on. Gives the pack's name
/// and version.
fn write_pack(
    dir: &Path,
    asked: &Asked,
    there: Option<&(PathBuf, usize)>,
    recent: &[Recent],
) -> Result<(String, String)> {
    let pack_dir = dir.join("pack");
    std::fs::create_dir_all(pack_dir.join("samples"))?;
    // A pack that takes the place of another keeps its name and is the
    // next version of it.
    let (name, version, sigma) = match there {
        Some((there, _)) => {
            copy_dir(there, &dir.join("against"))?;
            #[derive(Deserialize)]
            struct Named {
                name: String,
                version: String,
                #[serde(default)]
                dataset: Vec<toml::Table>,
            }
            let text = std::fs::read_to_string(there.join("pack.toml"))?;
            let was: Named = toml::from_str(&text)?;
            let version = match was.version.parse::<u64>() {
                Ok(n) => (n + 1).to_string(),
                Err(_) => format!("{}.1", was.version),
            };
            // The pack's rules are not the mapping's to drop: they go with
            // the pack that takes this one's place, and the trial says
            // whether each still does as its cases say.
            // Nor are its planted attacks, which what is proposed is judged
            // by and has no way to alter.
            // Nor its derivations, which read what the mapping makes as the
            // rules do.
            for kept in [RULES_DIR, ATTACKS_DIR, helios_derive::pack::DIR] {
                if there.join(kept).is_dir() {
                    copy_dir(&there.join(kept), &pack_dir.join(kept))?;
                }
            }
            let sigma = was
                .dataset
                .iter()
                .find(|d| d.get("name").and_then(|n| n.as_str()) == Some(&asked.dataset))
                .and_then(|d| d.get("sigma").cloned());
            (was.name, version, sigma)
        }
        None => (asked.dataset.clone(), "1".to_string(), None),
    };
    let manifest = Manifest {
        name: &name,
        version: &version,
        description: &asked.description,
        ocsf: helios_ocsf::CURRENT,
        dataset: [ManifestDataset {
            name: &asked.dataset,
            format: asked.format.as_deref(),
            mapping: MAPPING_FILE,
            columns: &asked.columns,
            personal: &asked.personal,
            index: &asked.index,
            syslog_app: &asked.syslog_app,
            sigma,
        }],
    };
    std::fs::write(pack_dir.join("pack.toml"), toml::to_string(&manifest)?)?;
    std::fs::write(pack_dir.join(MAPPING_FILE), &asked.mapping)?;
    let samples: Vec<Sample> = asked
        .samples
        .iter()
        .map(|sample| Sample {
            name: sample.name.clone(),
            record: sample.record.clone(),
            format: sample.format.clone(),
            received_at: sample.received_at.clone(),
            source: sample.source.clone(),
            event: Json::Null,
        })
        .collect();
    std::fs::write(
        pack_dir
            .join("samples")
            .join(format!("{}.json", asked.dataset)),
        serde_json::to_vec_pretty(&samples)?,
    )?;
    let mut lines = Vec::new();
    for one in recent {
        serde_json::to_writer(&mut lines, one)?;
        lines.push(b'\n');
    }
    std::fs::write(dir.join("recent.jsonl"), lines)?;
    Ok((name, version))
}

/// Writes into a proposed pack's samples the events the trial found.
fn bless(pack_dir: &Path, dataset: &str, trial: &Trial) -> Result<()> {
    let path = pack_dir.join("samples").join(format!("{dataset}.json"));
    let samples: Vec<Sample> = serde_json::from_slice(&std::fs::read(&path)?)?;
    let Some(tried) = trial.datasets.iter().find(|t| t.dataset == dataset) else {
        bail!("the trial says nothing of the dataset {dataset}");
    };
    if tried.samples.len() != samples.len() {
        bail!("the trial tried other samples than the pack has");
    }
    let with_events: Vec<Sample> = samples
        .into_iter()
        .zip(&tried.samples)
        .map(|(sample, tried)| Sample {
            event: tried.event.clone(),
            ..sample
        })
        .collect();
    let mut text = serde_json::to_vec_pretty(&with_events)?;
    text.push(b'\n');
    write_atomically(&path, &text)
}

enum Put {
    /// The pack there is has changed since the trial.
    Stale,
    Failed(anyhow::Error),
}

impl From<std::io::Error> for Put {
    fn from(e: std::io::Error) -> Self {
        Put::Failed(e.into())
    }
}

/// Puts a proposal's pack among the packs, in the place of the one it was
/// tried against, if that one is still as it was.
fn put_pack(proposal: &Path, packs: &Path, name: &str) -> Result<PathBuf, Put> {
    let (dataset, _) = manifest_of(&proposal.join("pack")).map_err(Put::Failed)?;
    let there = route::pack_of(packs, &dataset).map_err(Put::Failed)?;
    let against = proposal.join("against");
    let in_place = match (against.is_dir(), there) {
        // The pack it was tried against, if that is still as it was.
        (true, Some((there, _))) => {
            let same = files_of(&there).map_err(Put::Failed)?
                == files_of(&against).map_err(Put::Failed)?;
            if !same {
                return Err(Put::Stale);
            }
            there
        }
        // That pack is gone, or one has appeared since.
        (true, None) | (false, Some(_)) => return Err(Put::Stale),
        (false, None) => {
            let place = packs.join(name);
            if place.exists() {
                return Err(Put::Failed(anyhow!(
                    "{} is there already and is not a pack for this dataset",
                    place.display()
                )));
            }
            place
        }
    };
    let file_name = in_place
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    // Made whole beside its place, then moved into it: a pack half written
    // is never one Helios would read.
    let coming = packs.join(format!(".{file_name}.coming"));
    let going = packs.join(format!(".{file_name}.going"));
    for stale in [&coming, &going] {
        if stale.exists() {
            std::fs::remove_dir_all(stale)?;
        }
    }
    copy_dir(&proposal.join("pack"), &coming).map_err(Put::Failed)?;
    if in_place.exists() {
        std::fs::rename(&in_place, &going)?;
    }
    std::fs::rename(&coming, &in_place)?;
    if going.exists() {
        std::fs::remove_dir_all(&going)?;
    }
    Ok(in_place)
}

/// Undoes `put_pack`: the pack there was is put back, from the copy the
/// proposal was tried against, or the place is left empty if there was none.
fn take_back(proposal: &Path, in_place: &Path) -> Result<()> {
    let against = proposal.join("against");
    if against.is_dir() {
        let coming = in_place.with_file_name(format!(
            ".{}.coming",
            in_place.file_name().unwrap_or_default().to_string_lossy()
        ));
        if coming.exists() {
            std::fs::remove_dir_all(&coming)?;
        }
        copy_dir(&against, &coming)?;
        std::fs::remove_dir_all(in_place)?;
        std::fs::rename(&coming, in_place)?;
    } else {
        std::fs::remove_dir_all(in_place)?;
    }
    Ok(())
}
