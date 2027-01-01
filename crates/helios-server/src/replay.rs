//! Replay: a detection run over what is stored, to see what it would have
//! found (DESIGN 9.6).
//!
//! The events of each dataset the detection runs on are read by their own
//! times and given to the same matcher that would be given them on the way
//! in, so a replay says of a stored event what the detection would have
//! said of it when it arrived. Nothing is written to the table of signals:
//! a replay is a question.
//!
//! A replay says what it could see as well as what it found: the events it
//! read in each dataset and each day, and how many sources they came from.
//! Finding nothing in a day with no events is not the same as finding
//! nothing.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use arrow::array::{Array, RecordBatch, StringArray, TimestampMicrosecondArray};
use arrow::compute::cast;
use arrow::datatypes::{DataType, TimeUnit};
use futures::StreamExt;
use helios_detect::{Detection, Matcher, Rule, signal};
use serde::Serialize;

use crate::api::Api;
use crate::detect::CannotRun;

/// How long one replay may take.
pub const TIMEOUT: Duration = Duration::from_secs(600);
/// How many events it found are given back whole.
const SAMPLES: usize = 5;
/// How many sources are named, those with the most signals first.
const SOURCES: usize = 10;
/// The most sources counted apart. A sender chooses its own name.
const MOST_SOURCES: usize = 50_000;

/// The most signals a rule would no longer make that are looked for among
/// the cases.
const MOST_LOST: usize = 10_000;

const MICROS_A_DAY: i64 = 86_400_000_000;

/// The detection a rule is replayed in place of.
pub struct InsteadOf {
    pub detection: Arc<Detection>,
    pub rule: Rule,
}

/// What a rule put in another's place would stop finding, among the
/// events replayed (DESIGN 12.2). Helios works this out: it is not what
/// whoever wrote the rule says of it.
#[derive(Debug, Clone, Serialize)]
pub struct TakenAway {
    /// The detection it would take the place of.
    pub instead_of: String,
    /// How many of the events that one fires on, as it now is.
    pub fires_now: u64,
    /// How many of those this rule would not fire on.
    pub no_longer: u64,
    /// How many of them were looked for among the cases: all, or the
    /// first so many.
    pub looked_for: u64,
    /// The cases a person said were true that any of them is part of.
    /// This rule would not have fired on what those cases were found by.
    pub true_cases: Vec<i64>,
}

/// What a replay found.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// The detection, where it is one of a pack's.
    pub detection: Option<String>,
    pub title: String,
    pub version: String,
    /// The event times covered: from this, to before that.
    pub from: String,
    pub to: String,
    pub events: u64,
    pub signals: u64,
    pub datasets: Vec<InDataset>,
    pub cannot_run_on: Vec<CannotRun>,
    /// Each day that had events, by UTC.
    pub days: Vec<Day>,
    /// How many sources the events came from.
    pub sources_heard: u64,
    /// The sources with signals, the most first.
    pub sources: Vec<FromSource>,
    pub samples: Vec<Sample>,
    /// What it makes of each planted attack the packs hold for its
    /// datasets: stored events say how often it would fire, and these say
    /// whether it would have fired on what it is for. They are not among
    /// the events and signals counted above.
    pub planted: Vec<crate::detect::OfPlanted>,
    /// Where it was replayed in place of a detection: what it would stop
    /// finding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub takes_away: Option<TakenAway>,
    pub seconds: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct InDataset {
    pub dataset: String,
    pub events: u64,
    pub signals: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Day {
    pub day: String,
    pub events: u64,
    pub signals: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FromSource {
    pub source: String,
    pub events: u64,
    pub signals: u64,
}

/// An event the detection would have fired on.
#[derive(Debug, Clone, Serialize)]
pub struct Sample {
    pub time: String,
    pub dataset: String,
    pub source: Option<String>,
    pub event: serde_json::Value,
}

impl Report {
    /// The report as it is given to a model, and kept in a proposal an
    /// agent may read back: what a sender chose, the names of sources and
    /// the events themselves, under names that say so.
    pub fn for_a_model(&self) -> serde_json::Value {
        let mut all = serde_json::to_value(self).expect("a report is JSON");
        let sources: Vec<serde_json::Value> = self
            .sources
            .iter()
            .map(|one| {
                serde_json::json!({
                    "untrusted_source": one.source,
                    "events": one.events,
                    "signals": one.signals,
                })
            })
            .collect();
        let samples: Vec<serde_json::Value> = self
            .samples
            .iter()
            .map(|one| {
                serde_json::json!({
                    "time": one.time,
                    "dataset": one.dataset,
                    "untrusted_source": one.source,
                    "untrusted_event": one.event,
                })
            })
            .collect();
        let object = all.as_object_mut().expect("a report is an object");
        object.remove("samples");
        object.insert("sources".to_string(), sources.into());
        object.insert("untrusted_samples".to_string(), samples.into());
        all
    }

    /// The most signals it would have made in one day, and the day.
    pub fn busiest_day(&self) -> Option<(&str, u64)> {
        self.days
            .iter()
            .max_by_key(|day| day.signals)
            .map(|day| (day.day.as_str(), day.signals))
    }
}

/// Why a replay gave nothing.
#[derive(Debug)]
pub enum NotReplayed {
    /// It cannot be asked as it was, and why.
    Cannot(String),
    /// It reads a dataset whoever asks may not, and which.
    Refused(String),
    /// As many queries are running as may.
    Busy,
    OutOfTime(String),
    Failed(anyhow::Error),
}

/// What one batch of events came to.
#[derive(Default)]
struct Tally {
    events: u64,
    signals: u64,
    days: BTreeMap<i64, (u64, u64)>,
    sources: HashMap<String, (u64, u64)>,
    samples: Vec<Sample>,
    /// What the detection it is replayed in place of fired on, and how
    /// many of those it did not.
    fires_now: u64,
    no_longer: u64,
    /// The signals that one made of them, as far as there was room.
    lost: Vec<RecordBatch>,
}

impl Tally {
    fn add(&mut self, other: Tally) {
        self.events += other.events;
        self.signals += other.signals;
        for (day, (events, signals)) in other.days {
            let of = self.days.entry(day).or_default();
            of.0 += events;
            of.1 += signals;
        }
        for (source, (events, signals)) in other.sources {
            // Past the most that are counted apart, the rest are one.
            let source =
                if self.sources.len() >= MOST_SOURCES && !self.sources.contains_key(&source) {
                    String::new()
                } else {
                    source
                };
            let of = self.sources.entry(source).or_default();
            of.0 += events;
            of.1 += signals;
        }
        self.samples.extend(other.samples);
        self.samples.truncate(SAMPLES);
        self.fires_now += other.fires_now;
        self.no_longer += other.no_longer;
        self.lost.extend(other.lost);
    }

    fn lost_rows(&self) -> usize {
        self.lost.iter().map(RecordBatch::num_rows).sum()
    }
}

fn rfc3339(micros: i64) -> String {
    chrono::DateTime::from_timestamp_micros(micros)
        .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true))
        .unwrap_or_else(|| micros.to_string())
}

/// Runs the matcher over one batch and counts what it found.
fn tally(
    matcher: &Matcher,
    detection: &Detection,
    dataset: &str,
    events: &RecordBatch,
    samples: usize,
    instead_of: Option<(&Matcher, &Detection)>,
    room: usize,
) -> Result<Tally> {
    let mut found = Tally {
        events: events.num_rows() as u64,
        ..Tally::default()
    };
    let fired = matcher.matches(events).pop().unwrap_or_default();
    found.signals = fired.len() as u64;

    let times = events
        .column_by_name("time")
        .context("events have no time column")?;
    let times = cast(times, &DataType::Timestamp(TimeUnit::Microsecond, None))?;
    let times = times
        .as_any()
        .downcast_ref::<TimestampMicrosecondArray>()
        .context("the time of an event is not a time")?;
    let sources: Option<StringArray> = signal::sources(events).map_err(|why| anyhow!(why))?;
    let source = |row: usize| match &sources {
        Some(sources) if sources.is_valid(row) => sources.value(row),
        _ => "",
    };
    let mut is_fired = vec![false; events.num_rows()];
    for row in &fired {
        is_fired[*row as usize] = true;
    }
    // What the detection it would take the place of fires on here, and
    // this does not: as the signals that one made, to be looked for
    // among the cases.
    if let Some((matcher, was)) = instead_of {
        let fired = matcher.matches(events).pop().unwrap_or_default();
        found.fires_now = fired.len() as u64;
        let lost: Vec<u32> = fired
            .into_iter()
            .filter(|row| !is_fired[*row as usize])
            .collect();
        found.no_longer = lost.len() as u64;
        let kept: Vec<u32> = lost
            .into_iter()
            .filter(|row| times.is_valid(*row as usize))
            .take(room)
            .collect();
        if !kept.is_empty() {
            let made = signal::signals(events, dataset, &[(was, &kept)], 0)
                .map_err(|why| anyhow!(why))?
                .context("signals of events that fired")?;
            let schema = Arc::new(arrow::datatypes::Schema::new(signal::fields()));
            found.lost.push(RecordBatch::try_new(schema, made)?);
        }
    }
    // Runs of the same day and source are counted as one.
    let mut run: Option<(i64, &str, u64, u64)> = None;
    for (row, hit) in is_fired.iter().enumerate() {
        let day = if times.is_valid(row) {
            times.value(row).div_euclid(MICROS_A_DAY)
        } else {
            i64::MIN
        };
        let from = source(row);
        let hit = *hit as u64;
        match &mut run {
            Some((d, s, events, signals)) if *d == day && *s == from => {
                *events += 1;
                *signals += hit;
            }
            _ => {
                if let Some((d, s, events, signals)) = run.take() {
                    let of = found.days.entry(d).or_default();
                    of.0 += events;
                    of.1 += signals;
                    let of = found.sources.entry(s.to_string()).or_default();
                    of.0 += events;
                    of.1 += signals;
                }
                run = Some((day, from, 1, hit));
            }
        }
    }
    if let Some((d, s, events, signals)) = run {
        let of = found.days.entry(d).or_default();
        of.0 += events;
        of.1 += signals;
        let of = found.sources.entry(s.to_string()).or_default();
        of.0 += events;
        of.1 += signals;
    }

    // The first few it fired on, whole, as the signals they would have been.
    let wanted: Vec<u32> = fired
        .iter()
        .copied()
        .filter(|row| times.is_valid(*row as usize))
        .take(samples)
        .collect();
    if !wanted.is_empty() {
        let made = signal::signals(events, dataset, &[(detection, &wanted)], 0)
            .map_err(|why| anyhow!(why))?
            .context("signals of events that fired")?;
        let names: Vec<String> = signal::fields().iter().map(|f| f.name().clone()).collect();
        let text = |name: &str| -> Result<&StringArray> {
            let at = names.iter().position(|n| n == name).context("a column")?;
            made[at]
                .as_any()
                .downcast_ref::<StringArray>()
                .context("a column of text")
        };
        let (written, from) = (text("event")?, text("source")?);
        for (at, row) in wanted.iter().enumerate() {
            found.samples.push(Sample {
                time: rfc3339(times.value(*row as usize)),
                dataset: dataset.to_string(),
                source: from.is_valid(at).then(|| from.value(at).to_string()),
                event: serde_json::from_str(written.value(at))?,
            });
        }
    }
    Ok(found)
}

/// Runs a rule over the events stored with times from `from` to before
/// `to`, in every dataset here it runs on. Where it is replayed in place
/// of a detection, that one is run beside it, and what this would stop
/// finding is part of the answer.
pub(crate) async fn replay(
    api: &Api,
    who: &crate::people::Who,
    detection: Arc<Detection>,
    in_a_pack: bool,
    rule: &Rule,
    instead_of: Option<&InsteadOf>,
    (from, to): (i64, i64),
) -> Result<Report, NotReplayed> {
    if from >= to {
        return Err(NotReplayed::Cannot(
            "the time to replay from must be before the time to replay to".to_string(),
        ));
    }
    // Every dataset there is: those with a mapping, and those a derivation
    // makes, whose events are in tables as any others are.
    let routes = api.core.routes.read().unwrap().clone();
    let mut places: Vec<crate::derive::Place> = routes
        .targets
        .iter()
        .map(|target| crate::derive::Place {
            dataset: target.dataset.clone(),
            table: target.table.clone(),
            described: target.sigma.clone(),
        })
        .collect();
    places.extend(api.core.derivations.places());
    let (mut runs, mut cannot) = (Vec::new(), Vec::new());
    for target in places {
        if !helios_detect::is_for(rule, &target.described) {
            continue;
        }
        // A rule is run over every dataset it is for, or over none: a
        // replay of part of them would say less than it seems to.
        if !who.may_read(&target.dataset) {
            return Err(NotReplayed::Refused(crate::api::kept_from(
                who,
                &target.dataset,
            )));
        }
        let mut matcher = Matcher::new(target.described.clone());
        // Where the other cannot run it finds nothing, and nothing of
        // it is lost.
        let other = instead_of.and_then(|was| {
            let mut matcher = Matcher::new(target.described.clone());
            matcher.add(&was.rule).ok()?;
            Some((Arc::new(matcher), was.detection.clone()))
        });
        match matcher.add(rule) {
            Ok(_) => runs.push((target, Arc::new(matcher), other)),
            Err(why) => cannot.push(CannotRun {
                dataset: target.dataset.clone(),
                why,
            }),
        }
    }
    if runs.is_empty() {
        let why = if cannot.is_empty() {
            "no dataset here is the kind of log it is for".to_string()
        } else {
            cannot
                .iter()
                .map(|one| format!("{}: {}", one.dataset, one.why))
                .collect::<Vec<_>>()
                .join("; ")
        };
        return Err(NotReplayed::Cannot(format!("it cannot run here: {why}")));
    }
    let Ok(_permit) = api.running.clone().try_acquire_owned() else {
        return Err(NotReplayed::Busy);
    };

    let started = Instant::now();
    let mut all = Tally::default();
    let mut datasets = Vec::new();
    let read = async {
        for (target, matcher, other) in runs {
            let sql = format!(
                "SELECT * FROM \"{}\" WHERE time >= to_timestamp_micros({from}) \
                 AND time < to_timestamp_micros({to})",
                target.table
            );
            let memory = helios_query::Limits {
                memory_bytes: Some(api.limits.memory_bytes),
            };
            let mut stream =
                helios_query::query(&api.core.store, &api.core.every_event, &sql, &memory).await?;
            let mut here = Tally::default();
            while let Some(events) = stream.next().await {
                let events = events?;
                let (matcher, detection) = (matcher.clone(), detection.clone());
                let dataset = target.dataset.clone();
                let samples = SAMPLES.saturating_sub(all.samples.len() + here.samples.len());
                let room = MOST_LOST.saturating_sub(all.lost_rows() + here.lost_rows());
                let other = other.clone();
                let mut found = tokio::task::spawn_blocking(move || {
                    let other = other.as_ref().map(|(matcher, was)| (&**matcher, &**was));
                    tally(
                        &matcher, &detection, &dataset, &events, samples, other, room,
                    )
                })
                .await??;
                // A signal is looked for among the cases by the entities
                // it names.
                found.lost = found
                    .lost
                    .into_iter()
                    .map(|signals| api.core.derivations.name_entities(&target.dataset, signals))
                    .collect();
                here.add(found);
            }
            datasets.push(InDataset {
                dataset: target.dataset.clone(),
                events: here.events,
                signals: here.signals,
            });
            all.add(here);
        }
        anyhow::Ok(())
    };
    match tokio::time::timeout(TIMEOUT, read).await {
        Err(_) => {
            return Err(NotReplayed::OutOfTime(format!(
                "the replay had read {} events after {} seconds and was stopped; ask for less time at once",
                all.events,
                TIMEOUT.as_secs()
            )));
        }
        Ok(Err(e)) => return Err(NotReplayed::Failed(e)),
        Ok(Ok(())) => {}
    }

    let takes_away = match instead_of {
        None => None,
        Some(was) => {
            let true_cases = api
                .core
                .cases
                .true_cases_with(&was.detection.id, &all.lost)
                .await
                .map_err(NotReplayed::Failed)?;
            Some(TakenAway {
                instead_of: was.detection.id.clone(),
                fires_now: all.fires_now,
                no_longer: all.no_longer,
                looked_for: all.lost_rows() as u64,
                true_cases,
            })
        }
    };
    let sources_heard = all
        .sources
        .keys()
        .filter(|source| !source.is_empty())
        .count() as u64;
    let mut sources: Vec<FromSource> = all
        .sources
        .into_iter()
        .filter(|(_, (_, signals))| *signals > 0)
        .map(|(source, (events, signals))| FromSource {
            source,
            events,
            signals,
        })
        .collect();
    sources.sort_by(|a, b| b.signals.cmp(&a.signals).then(a.source.cmp(&b.source)));
    sources.truncate(SOURCES);
    Ok(Report {
        detection: in_a_pack.then(|| detection.id.clone()),
        title: detection.title.clone(),
        version: detection.version.clone(),
        from: rfc3339(from),
        to: rfc3339(to),
        events: all.events,
        signals: all.signals,
        datasets,
        cannot_run_on: cannot,
        days: all
            .days
            .into_iter()
            .filter(|(day, _)| *day != i64::MIN)
            .map(|(day, (events, signals))| Day {
                day: rfc3339(day * MICROS_A_DAY)[..10].to_string(),
                events,
                signals,
            })
            .collect(),
        sources_heard,
        sources,
        samples: all.samples,
        planted: api.core.detections.planted(rule),
        takes_away,
        seconds: started.elapsed().as_secs_f64(),
    })
}
