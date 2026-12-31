//! Who is being heard from (DESIGN 9.6).
//!
//! "No failed sign-ins" is a fact only where the source that would have
//! reported them was being heard from. So for every dataset and every
//! source that sends to it, Helios keeps when it was first and last heard,
//! how much it sends against what it usually sends, how far its clock runs
//! behind, which classes of event it produces, and the longest it has been
//! quiet. From the last comes the judgement that it has gone silent.
//!
//! A source is silent when it has been quiet for twice the longest it was
//! quiet in the last fourteen days, and for ten minutes at the least. The
//! rule is learned from the source itself because sources differ: a
//! firewall that says nothing for ten minutes is down, and a backup job
//! that says nothing for a day is on time. A source heard for under an hour
//! is new and is not judged.
//!
//! What is kept is small, a few hundred bytes a source, and is written to
//! `coverage.json` every minute and at a clean stop. It is reckoned from
//! the time each record was received, which the log keeps, so replaying the
//! log after a crash tells the same story.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use arrow::array::{
    Array, ArrayRef, AsArray, Int32Array, Int64Array, RecordBatch, StringArray,
    TimestampMicrosecondArray, UInt64Array,
};
use arrow::datatypes::TimestampMicrosecondType;
use arrow::datatypes::{DataType, Field, Int32Type, Schema, SchemaRef, TimeUnit};
use helios_types::Record;
use serde::{Deserialize, Serialize};

const SECOND: i64 = 1_000_000;
const HOUR: i64 = 3600 * SECOND;
const DAY: i64 = 24 * HOUR;

/// The days a source's habits are learned from.
const DAYS: usize = 14;
/// The hours kept one by one.
const HOURS: usize = 24;
/// A source is not called silent sooner than this.
const SOONEST: i64 = 10 * 60 * SECOND;
/// Nor before it has been heard for this long.
const NEW_FOR: i64 = HOUR;
/// A source not heard for this long is forgotten.
const FORGOTTEN_AFTER: i64 = 30 * DAY;
/// The most sources kept. A sender names its own source, so without a limit
/// anyone who can send can fill memory with names. Past it, new sources of
/// a dataset are counted together under [`OTHERS`].
const MOST_SOURCES: usize = 50_000;
/// The source that stands for those over the limit.
pub const OTHERS: &str = "(others)";

/// A number for each of the last so many periods (hours, or days).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Ring {
    /// The newest period there is a number for.
    newest: i64,
    slots: Vec<i64>,
}

impl Ring {
    fn new(periods: usize) -> Self {
        Self {
            newest: i64::MIN,
            slots: vec![0; periods],
        }
    }

    fn at(&self, period: i64) -> usize {
        period.rem_euclid(self.slots.len() as i64) as usize
    }

    /// The slot for a period, if it is not older than the ring reaches.
    /// Periods the ring has moved past since are emptied on the way.
    fn slot(&mut self, period: i64) -> Option<&mut i64> {
        let periods = self.slots.len() as i64;
        if period > self.newest {
            let from = self.newest.max(period.saturating_sub(periods)) + 1;
            for emptied in from..=period {
                let at = self.at(emptied);
                self.slots[at] = 0;
            }
            self.newest = period;
        }
        if period <= self.newest - periods {
            return None;
        }
        let at = self.at(period);
        Some(&mut self.slots[at])
    }

    /// The number for a period, with `now` the period it is: zero for one
    /// the ring does not reach or has not come to.
    fn get(&self, period: i64, now: i64) -> i64 {
        let periods = self.slots.len() as i64;
        if period > self.newest || period <= now.max(self.newest) - periods {
            return 0;
        }
        self.slots[self.at(period)]
    }
}

/// One class of event a source produces.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Class {
    /// OCSF's number for the class. None for records kept as they came.
    uid: Option<i32>,
    records: u64,
    last_heard: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Source {
    first_heard: i64,
    last_heard: i64,
    records: u64,
    /// Records received in each of the last hours, and days.
    by_hour: Ring,
    by_day: Ring,
    /// The longest it was quiet, by the day the quiet ended.
    longest_quiet: Ring,
    /// How far behind its records' own times the last ones arrived, and the
    /// most by the hour.
    lag: i64,
    most_lag: Ring,
    classes: Vec<Class>,
    /// Whether it has been said to be silent since it was last heard.
    said_silent: bool,
}

/// What some records of one source and class came to. See [`gather`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct From {
    pub dataset: String,
    pub source: String,
    pub class: Option<i32>,
}

#[derive(Debug, Clone, Copy)]
pub struct Heard {
    pub records: u64,
    pub first: i64,
    pub last: i64,
    /// Receipt less the record's own time: the mean of it is `lag / records`.
    pub lag: i64,
    pub most_lag: i64,
}

/// Adds rows to what was heard: the records they were made of, and the
/// batches made of them, row for row in the same order. `dataset` is the
/// one whose mapping made them events, which is not always the one they
/// were sent to: a line of sshd's that came by syslog is sshd's. None for
/// records kept as they came, which are their own dataset's.
pub fn gather<'a>(
    heard: &mut HashMap<From, Heard>,
    dataset: Option<&str>,
    records: impl Iterator<Item = &'a Record>,
    batches: &[RecordBatch],
) -> Result<()> {
    let mut records = records;
    for batch in batches {
        let time = batch
            .column_by_name("time")
            .context("rows have a time")?
            .as_primitive_opt::<TimestampMicrosecondType>()
            .context("time is in microseconds")?;
        let class = batch
            .column_by_name("class_uid")
            .and_then(|c| c.as_primitive_opt::<Int32Type>());
        // Rows of one source and class come together more often than not.
        let mut run: Option<(From, Heard)> = None;
        for row in 0..batch.num_rows() {
            let record = records.next().context("a row for every record")?;
            let class = class.and_then(|c| c.is_valid(row).then(|| c.value(row)));
            let lag = record.received_at - time.value(row);
            let dataset = dataset.unwrap_or(&record.dataset);
            let same = run.as_ref().is_some_and(|(from, _)| {
                from.class == class && from.source == record.source && from.dataset == dataset
            });
            if !same {
                if let Some((from, one)) = run.take() {
                    add(heard, from, one);
                }
                let from = From {
                    dataset: dataset.to_string(),
                    source: record.source.clone(),
                    class,
                };
                let none = Heard {
                    records: 0,
                    first: i64::MAX,
                    last: i64::MIN,
                    lag: 0,
                    most_lag: i64::MIN,
                };
                run = Some((from, none));
            }
            let (_, one) = run.as_mut().expect("set above");
            one.records += 1;
            one.first = one.first.min(record.received_at);
            one.last = one.last.max(record.received_at);
            one.lag = one.lag.saturating_add(lag);
            one.most_lag = one.most_lag.max(lag);
        }
        if let Some((from, one)) = run {
            add(heard, from, one);
        }
    }
    Ok(())
}

fn add(heard: &mut HashMap<From, Heard>, from: From, one: Heard) {
    heard
        .entry(from)
        .and_modify(|all| {
            all.records += one.records;
            all.first = all.first.min(one.first);
            all.last = all.last.max(one.last);
            all.lag = all.lag.saturating_add(one.lag);
            all.most_lag = all.most_lag.max(one.most_lag);
        })
        .or_insert(one);
}

/// What is known of one source's one class, as it is reported.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Row {
    pub dataset: String,
    pub source: String,
    /// `new`, `reporting` or `silent`.
    pub state: &'static str,
    pub class_uid: Option<i32>,
    /// Of this class.
    pub class_records: u64,
    pub class_last_heard: i64,
    /// Of the source, whatever the class. Times are microseconds since 1970.
    pub first_heard: i64,
    pub last_heard: i64,
    pub quiet_seconds: i64,
    /// How long it must be quiet to be called silent.
    pub silent_after_seconds: i64,
    /// The longest it was quiet in the last fourteen days.
    pub longest_quiet_seconds: i64,
    pub records: u64,
    /// In the last whole hour by the clock, and the last whole day (UTC).
    pub records_last_hour: u64,
    pub records_last_day: u64,
    /// A whole day's records, on average over the days it has been heard,
    /// up to fourteen. None before it has been heard for a whole day.
    pub usual_per_day: Option<u64>,
    /// How far behind their own times its last records arrived, and the
    /// furthest in the last day.
    pub lag_seconds: f64,
    pub most_lag_seconds: f64,
}

/// What a look at every source found.
#[derive(Debug, Default, PartialEq)]
pub struct Checked {
    pub sources: u64,
    pub silent: u64,
    /// Those found silent that had not been said to be: dataset, source and
    /// the seconds quiet.
    pub went_silent: Vec<(String, String, i64)>,
    pub forgotten: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct Kept {
    /// When Helios began keeping this. Nothing is known of before.
    since: i64,
    /// The newest log segment counted.
    through: Option<u64>,
    sources: Vec<(String, String, Source)>,
}

#[derive(Default)]
struct Inner {
    since: i64,
    through: Option<u64>,
    sources: HashMap<(String, String), Source>,
    changed: bool,
}

/// Who is being heard from.
pub struct Coverage {
    path: PathBuf,
    inner: Mutex<Inner>,
    /// When this was opened: since when Helios has been listening, this
    /// time.
    opened: i64,
}

impl Source {
    fn new(at: i64) -> Self {
        Self {
            first_heard: at,
            last_heard: at,
            records: 0,
            by_hour: Ring::new(HOURS),
            by_day: Ring::new(DAYS + 1),
            longest_quiet: Ring::new(DAYS + 1),
            lag: 0,
            most_lag: Ring::new(HOURS),
            classes: Vec::new(),
            said_silent: false,
        }
    }

    fn hear(&mut self, class: Option<i32>, heard: &Heard) {
        // The quiet this ends, if it comes after everything heard before.
        if heard.first > self.last_heard {
            let quiet = heard.first - self.last_heard;
            if let Some(longest) = self.longest_quiet.slot(heard.first.div_euclid(DAY)) {
                *longest = (*longest).max(quiet);
            }
        }
        self.first_heard = self.first_heard.min(heard.first);
        if heard.last >= self.last_heard {
            self.last_heard = heard.last;
            self.lag = heard.lag / heard.records.max(1) as i64;
            self.said_silent = false;
        }
        self.records += heard.records;
        let records = heard.records as i64;
        if let Some(hour) = self.by_hour.slot(heard.last.div_euclid(HOUR)) {
            *hour += records;
        }
        if let Some(day) = self.by_day.slot(heard.last.div_euclid(DAY)) {
            *day += records;
        }
        if let Some(most) = self.most_lag.slot(heard.last.div_euclid(HOUR)) {
            // An hour with nothing in it yet holds zero, which a lag behind
            // zero must not be hidden by.
            *most = if *most == 0 {
                heard.most_lag
            } else {
                (*most).max(heard.most_lag)
            };
        }
        match self.classes.iter_mut().find(|c| c.uid == class) {
            Some(known) => {
                known.records += heard.records;
                known.last_heard = known.last_heard.max(heard.last);
            }
            None => self.classes.push(Class {
                uid: class,
                records: heard.records,
                last_heard: heard.last,
            }),
        }
    }

    /// The longest it was quiet in the days the ring reaches.
    fn longest_quiet(&self, now: i64) -> i64 {
        let today = now.div_euclid(DAY);
        (0..=DAYS as i64)
            .map(|back| self.longest_quiet.get(today - back, today))
            .max()
            .unwrap_or(0)
    }

    fn silent_after(&self, now: i64) -> i64 {
        SOONEST.max(self.longest_quiet(now).saturating_mul(2))
    }

    fn state(&self, now: i64) -> &'static str {
        if self.last_heard - self.first_heard < NEW_FOR {
            "new"
        } else if now - self.last_heard > self.silent_after(now) {
            "silent"
        } else {
            "reporting"
        }
    }
}

impl Coverage {
    /// What was kept in `dir`, or nothing from now on if nothing was.
    pub fn open(dir: &Path, now: i64) -> Self {
        let path = dir.join("coverage.json");
        let kept = match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<Kept>(&bytes) {
                Ok(kept) => Some(kept),
                Err(e) => {
                    tracing::warn!(path = %path.display(), error = %e, "what was known of sources cannot be read; starting again from now");
                    None
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "what was known of sources cannot be read; starting again from now");
                None
            }
        };
        let inner = match kept {
            Some(kept) => Inner {
                since: kept.since,
                through: kept.through,
                sources: kept
                    .sources
                    .into_iter()
                    .map(|(dataset, source, known)| ((dataset, source), known))
                    .collect(),
                changed: false,
            },
            None => Inner {
                since: now,
                changed: true,
                ..Inner::default()
            },
        };
        Self {
            path,
            inner: Mutex::new(inner),
            opened: now,
        }
    }

    /// The newest log segment counted. One replayed that is no newer has
    /// been counted already.
    pub fn through(&self) -> Option<u64> {
        self.inner.lock().unwrap().through
    }

    /// Counts what was heard in one log segment.
    pub fn hear(&self, seq: u64, heard: HashMap<From, Heard>) {
        let mut inner = self.inner.lock().unwrap();
        inner.through = inner.through.max(Some(seq));
        inner.changed = true;
        for (from, heard) in heard {
            let mut key = (from.dataset, from.source);
            if !inner.sources.contains_key(&key) && inner.sources.len() >= MOST_SOURCES {
                key.1 = OTHERS.to_string();
            }
            inner
                .sources
                .entry(key)
                .or_insert_with(|| Source::new(heard.first))
                .hear(from.class, &heard);
        }
    }

    /// Looks at every source as of `now`: counts the silent, names those not
    /// yet said to be, and forgets those not heard for thirty days.
    pub fn check(&self, now: i64) -> Checked {
        let mut inner = self.inner.lock().unwrap();
        let mut checked = Checked::default();
        let before = inner.sources.len();
        inner
            .sources
            .retain(|_, known| now - known.last_heard <= FORGOTTEN_AFTER);
        checked.forgotten = (before - inner.sources.len()) as u64;
        let mut changed = checked.forgotten > 0;
        for ((dataset, source), known) in &mut inner.sources {
            checked.sources += 1;
            if known.state(now) == "silent" {
                checked.silent += 1;
                if !known.said_silent {
                    known.said_silent = true;
                    changed = true;
                    let quiet = (now - known.last_heard) / SECOND;
                    checked
                        .went_silent
                        .push((dataset.clone(), source.clone(), quiet));
                }
            }
        }
        checked.went_silent.sort();
        inner.changed |= changed;
        checked
    }

    /// How many records each dataset received in each whole hour of the
    /// last day that is over by `now`: the dataset, the hour's beginning,
    /// and the count, every source of the dataset together. An hour that
    /// was over before Helios was started this time is not given: it was
    /// given then if Helios was running, and if it was not, nothing
    /// received is not what is known of it. For the `series` feed.
    pub fn hourly(&self, now: i64) -> Vec<(String, i64, u64)> {
        let inner = self.inner.lock().unwrap();
        let hour = now.div_euclid(HOUR);
        let first = (hour - HOURS as i64 + 1)
            .max(inner.since.div_euclid(HOUR) + 1)
            .max(self.opened.div_euclid(HOUR));
        let mut sums: std::collections::BTreeMap<(String, i64), u64> = Default::default();
        for ((dataset, _), known) in &inner.sources {
            for period in first..hour {
                *sums.entry((dataset.clone(), period)).or_default() +=
                    known.by_hour.get(period, hour) as u64;
            }
        }
        sums.into_iter()
            .map(|((dataset, period), records)| (dataset, period * HOUR, records))
            .collect()
    }

    /// When Helios began keeping this, and what it knows as of `now`: a row
    /// for each class of each source, in order.
    pub fn report(&self, now: i64) -> (i64, Vec<Row>) {
        let inner = self.inner.lock().unwrap();
        let (hour, day) = (now.div_euclid(HOUR), now.div_euclid(DAY));
        let mut rows = Vec::new();
        for ((dataset, source), known) in &inner.sources {
            // The whole days it has been heard on, not counting today.
            let first_day = known.first_heard.div_euclid(DAY);
            let whole_days = (day - 1 - first_day).clamp(0, DAYS as i64);
            let usual = (whole_days > 0).then(|| {
                let sum: i64 = (1..=whole_days)
                    .map(|back| known.by_day.get(day - back, day))
                    .sum();
                (sum / whole_days) as u64
            });
            let most_lag = (0..HOURS as i64)
                .map(|back| known.most_lag.get(hour - back, hour))
                .filter(|lag| *lag != 0)
                .max()
                .unwrap_or(known.lag);
            for class in &known.classes {
                rows.push(Row {
                    dataset: dataset.clone(),
                    source: source.clone(),
                    state: known.state(now),
                    class_uid: class.uid,
                    class_records: class.records,
                    class_last_heard: class.last_heard,
                    first_heard: known.first_heard,
                    last_heard: known.last_heard,
                    quiet_seconds: (now - known.last_heard).max(0) / SECOND,
                    silent_after_seconds: known.silent_after(now) / SECOND,
                    longest_quiet_seconds: known.longest_quiet(now) / SECOND,
                    records: known.records,
                    records_last_hour: known.by_hour.get(hour - 1, hour) as u64,
                    records_last_day: known.by_day.get(day - 1, day) as u64,
                    usual_per_day: usual,
                    lag_seconds: known.lag as f64 / SECOND as f64,
                    most_lag_seconds: most_lag as f64 / SECOND as f64,
                });
            }
        }
        rows.sort_by(|a, b| {
            (&a.dataset, &a.source, a.class_uid).cmp(&(&b.dataset, &b.source, b.class_uid))
        });
        (inner.since, rows)
    }

    /// Writes what is known beside the tables, if it has changed: whole, to
    /// a new file that then takes the old one's place.
    pub fn save(&self) -> Result<bool> {
        let bytes = {
            let mut inner = self.inner.lock().unwrap();
            if !inner.changed {
                return Ok(false);
            }
            inner.changed = false;
            let mut sources: Vec<_> = inner
                .sources
                .iter()
                .map(|((dataset, source), known)| (dataset.clone(), source.clone(), known.clone()))
                .collect();
            sources.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
            serde_json::to_vec(&Kept {
                since: inner.since,
                through: inner.through,
                sources,
            })?
        };
        let written = (|| -> std::io::Result<()> {
            use std::io::Write;
            let new = self.path.with_extension("json.new");
            let mut file = std::fs::File::create(&new)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            std::fs::rename(&new, &self.path)
        })();
        if let Err(e) = written {
            self.inner.lock().unwrap().changed = true;
            return Err(e).with_context(|| format!("writing {}", self.path.display()));
        }
        Ok(true)
    }
}

/// The columns of the table `coverage`.
pub fn schema() -> SchemaRef {
    let time = || DataType::Timestamp(TimeUnit::Microsecond, Some("UTC".into()));
    let field = |name: &str, kind: DataType, nullable: bool| Field::new(name, kind, nullable);
    Arc::new(Schema::new(vec![
        field("dataset", DataType::Utf8, false),
        field("source", DataType::Utf8, false),
        field("state", DataType::Utf8, false),
        field("class_uid", DataType::Int32, true),
        field("class_records", DataType::UInt64, false),
        field("class_last_heard", time(), false),
        field("first_heard", time(), false),
        field("last_heard", time(), false),
        field("quiet_seconds", DataType::Int64, false),
        field("silent_after_seconds", DataType::Int64, false),
        field("longest_quiet_seconds", DataType::Int64, false),
        field("records", DataType::UInt64, false),
        field("records_last_hour", DataType::UInt64, false),
        field("records_last_day", DataType::UInt64, false),
        field("usual_per_day", DataType::UInt64, true),
        field("lag_seconds", DataType::Float64, false),
        field("most_lag_seconds", DataType::Float64, false),
    ]))
}

/// The rows of a report as the table `coverage`.
pub fn table(rows: &[Row]) -> Result<RecordBatch> {
    use arrow::array::Float64Array;
    let text = |of: fn(&Row) -> &str| -> ArrayRef {
        Arc::new(StringArray::from_iter_values(rows.iter().map(of)))
    };
    let time = |of: fn(&Row) -> i64| -> ArrayRef {
        Arc::new(
            TimestampMicrosecondArray::from_iter_values(rows.iter().map(of)).with_timezone("UTC"),
        )
    };
    let whole = |of: fn(&Row) -> i64| -> ArrayRef {
        Arc::new(Int64Array::from_iter_values(rows.iter().map(of)))
    };
    let count = |of: fn(&Row) -> u64| -> ArrayRef {
        Arc::new(UInt64Array::from_iter_values(rows.iter().map(of)))
    };
    let real = |of: fn(&Row) -> f64| -> ArrayRef {
        Arc::new(Float64Array::from_iter_values(rows.iter().map(of)))
    };
    let columns: Vec<ArrayRef> = vec![
        text(|r| &r.dataset),
        text(|r| &r.source),
        text(|r| r.state),
        Arc::new(rows.iter().map(|r| r.class_uid).collect::<Int32Array>()),
        count(|r| r.class_records),
        time(|r| r.class_last_heard),
        time(|r| r.first_heard),
        time(|r| r.last_heard),
        whole(|r| r.quiet_seconds),
        whole(|r| r.silent_after_seconds),
        whole(|r| r.longest_quiet_seconds),
        count(|r| r.records),
        count(|r| r.records_last_hour),
        count(|r| r.records_last_day),
        Arc::new(
            rows.iter()
                .map(|r| r.usual_per_day)
                .collect::<UInt64Array>(),
        ),
        real(|r| r.lag_seconds),
        real(|r| r.most_lag_seconds),
    ];
    Ok(RecordBatch::try_new(schema(), columns)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Noon on a day far from any edge.
    const NOON: i64 = 20_000 * DAY + 12 * HOUR;
    const MINUTE: i64 = 60 * SECOND;

    fn heard(records: u64, first: i64, last: i64) -> Heard {
        Heard {
            records,
            first,
            last,
            lag: 2 * SECOND * records as i64,
            most_lag: 3 * SECOND,
        }
    }

    fn from(source: &str, class: Option<i32>) -> From {
        From {
            dataset: "sshd".into(),
            source: source.into(),
            class,
        }
    }

    fn coverage(dir: &Path) -> Coverage {
        Coverage::open(dir, NOON)
    }

    /// Hears one record from `source` at each of `times`.
    fn hear_at(coverage: &Coverage, seq: &mut u64, source: &str, times: impl Iterator<Item = i64>) {
        for at in times {
            *seq += 1;
            coverage.hear(
                *seq,
                HashMap::from([(from(source, Some(3002)), heard(1, at, at))]),
            );
        }
    }

    fn row(coverage: &Coverage, source: &str, now: i64) -> Row {
        let (_, rows) = coverage.report(now);
        rows.into_iter().find(|r| r.source == source).unwrap()
    }

    #[test]
    fn a_ring_keeps_the_last_periods_and_drops_what_it_has_moved_past() {
        let mut ring = Ring::new(3);
        *ring.slot(10).unwrap() += 5;
        *ring.slot(11).unwrap() += 7;
        assert_eq!(
            (ring.get(10, 11), ring.get(11, 11), ring.get(9, 11)),
            (5, 7, 0)
        );
        // Too old to keep, and nothing is disturbed.
        assert!(ring.slot(8).is_none());
        // Moving on empties what is moved past, however far.
        *ring.slot(13).unwrap() += 1;
        assert_eq!(
            (
                ring.get(10, 13),
                ring.get(11, 13),
                ring.get(12, 13),
                ring.get(13, 13)
            ),
            (0, 7, 0, 1)
        );
        *ring.slot(100).unwrap() += 2;
        assert_eq!(
            (ring.get(13, 100), ring.get(99, 100), ring.get(100, 100)),
            (0, 0, 2)
        );
        // Read long after the last thing put in, what it held is too old.
        assert_eq!(ring.get(100, 102), 2);
        assert_eq!(ring.get(100, 103), 0);
        // A period not come to yet holds nothing.
        assert_eq!(ring.get(101, 101), 0);
    }

    #[test]
    fn a_source_is_new_then_reporting_then_silent_and_reporting_again() {
        let dir = tempfile::tempdir().unwrap();
        let coverage = coverage(dir.path());
        let mut seq = 0;
        // Every minute for half an hour: too little to judge.
        hear_at(
            &coverage,
            &mut seq,
            "web-1",
            (0..30).map(|m| NOON + m * MINUTE),
        );
        let now = NOON + 30 * MINUTE;
        assert_eq!(row(&coverage, "web-1", now).state, "new");
        assert_eq!(row(&coverage, "web-1", now + DAY).state, "new");
        assert_eq!(
            coverage.check(now + DAY),
            Checked {
                sources: 1,
                ..Checked::default()
            }
        );

        // For two hours: it reports, and ten minutes of nothing is silence.
        hear_at(
            &coverage,
            &mut seq,
            "web-1",
            (30..=120).map(|m| NOON + m * MINUTE),
        );
        let last = NOON + 120 * MINUTE;
        let known = row(&coverage, "web-1", last + 9 * MINUTE);
        assert_eq!(known.state, "reporting");
        assert_eq!(
            (
                known.quiet_seconds,
                known.silent_after_seconds,
                known.longest_quiet_seconds
            ),
            (540, 600, 60)
        );
        assert_eq!(known.records, 121);
        assert_eq!(row(&coverage, "web-1", last + 11 * MINUTE).state, "silent");

        // It is said once to have gone silent, and counted for as long as it is.
        let found = coverage.check(last + 11 * MINUTE);
        assert_eq!((found.sources, found.silent), (1, 1));
        assert_eq!(
            found.went_silent,
            vec![("sshd".to_string(), "web-1".to_string(), 660)]
        );
        let again = coverage.check(last + 12 * MINUTE);
        assert_eq!((again.silent, again.went_silent.len()), (1, 0));

        // Heard again, it reports, and will be said to be silent the next time.
        let back = last + 40 * MINUTE;
        hear_at(&coverage, &mut seq, "web-1", [back].into_iter());
        let known = row(&coverage, "web-1", back + MINUTE);
        assert_eq!(known.state, "reporting");
        // The forty minutes are now the longest it has been quiet, so it
        // takes eighty to be silent.
        assert_eq!(
            (known.longest_quiet_seconds, known.silent_after_seconds),
            (2400, 4800)
        );
        assert_eq!(coverage.check(back + 79 * MINUTE).silent, 0);
        assert_eq!(coverage.check(back + 81 * MINUTE).went_silent.len(), 1);
    }

    #[test]
    fn a_source_quiet_every_night_is_not_silent_every_night() {
        let dir = tempfile::tempdir().unwrap();
        let coverage = coverage(dir.path());
        let mut seq = 0;
        // Every ten minutes from nine to five, for three days.
        let day_one = 20_000 * DAY;
        for day in 0..3 {
            let nine = day_one + day * DAY + 9 * HOUR;
            hear_at(
                &coverage,
                &mut seq,
                "office",
                (0..=48).map(|n| nine + n * 10 * MINUTE),
            );
        }
        let five = day_one + 2 * DAY + 17 * HOUR;
        // The night is sixteen hours; at midnight it has been quiet seven.
        let known = row(&coverage, "office", five + 7 * HOUR);
        assert_eq!(known.state, "reporting");
        assert_eq!(known.longest_quiet_seconds, 16 * 3600);
        // It is silent when quiet for twice the longest night.
        assert_eq!(
            row(&coverage, "office", five + 31 * HOUR).state,
            "reporting"
        );
        assert_eq!(row(&coverage, "office", five + 33 * HOUR).state, "silent");

        // A habit not seen for fourteen days is forgotten: back to ten
        // minutes at the least... were it heard every ten minutes since.
        let later = five + 20 * DAY;
        hear_at(
            &coverage,
            &mut seq,
            "office",
            (0..=12).map(|n| later + n * 10 * MINUTE),
        );
        let now = later + 2 * HOUR + 15 * DAY;
        assert_eq!(row(&coverage, "office", now).longest_quiet_seconds, 0);
    }

    #[test]
    fn what_each_dataset_received_in_each_hour_that_is_over() {
        let dir = tempfile::tempdir().unwrap();
        let coverage = coverage(dir.path());
        let mut seq = 0;
        // Two sources of one dataset in the hour after noon, one of them
        // again two hours on, and another dataset once.
        hear_at(
            &coverage,
            &mut seq,
            "web-1",
            (0..5).map(|n| NOON + HOUR + n * MINUTE),
        );
        hear_at(
            &coverage,
            &mut seq,
            "web-2",
            (0..3).map(|n| NOON + HOUR + n * MINUTE),
        );
        hear_at(
            &coverage,
            &mut seq,
            "web-1",
            (0..2).map(|n| NOON + 3 * HOUR + n * MINUTE),
        );
        coverage.hear(
            seq + 1,
            HashMap::from([(
                From {
                    dataset: "dns".into(),
                    source: "ns-1".into(),
                    class: None,
                },
                heard(7, NOON + 3 * HOUR, NOON + 3 * HOUR),
            )]),
        );
        // Twenty minutes into the hour after: the hour now is not over,
        // and the one Helios began in is not whole.
        let now = NOON + 4 * HOUR + 20 * MINUTE;
        let hours = |dataset: &str| -> Vec<(i64, u64)> {
            coverage
                .hourly(now)
                .into_iter()
                .filter(|(of, _, _)| of == dataset)
                .map(|(_, start, records)| ((start - NOON) / HOUR, records))
                .collect()
        };
        assert_eq!(hours("sshd"), [(1, 8), (2, 0), (3, 2)]);
        assert_eq!(hours("dns"), [(1, 0), (2, 0), (3, 7)]);
        // Two days on with nothing heard, every hour of the last day had
        // nothing in it.
        let later = coverage.hourly(now + 2 * DAY);
        assert!(
            later.iter().all(|(_, _, records)| *records == 0),
            "{later:?}"
        );
        assert_eq!(later.len(), 2 * (HOURS - 1));

        // Stopped, and started half way through the fourth hour: the
        // hours over by then are not this start's to tell of, and the one
        // it started in has what the last one heard in it.
        coverage.save().unwrap();
        let again = Coverage::open(dir.path(), NOON + 3 * HOUR + 30 * MINUTE);
        let hours: Vec<(i64, u64)> = again
            .hourly(now)
            .into_iter()
            .filter(|(of, _, _)| of == "sshd")
            .map(|(_, start, records)| ((start - NOON) / HOUR, records))
            .collect();
        assert_eq!(hours, [(3, 2)]);
    }

    #[test]
    fn counts_by_hour_and_day_and_the_usual_day() {
        let dir = tempfile::tempdir().unwrap();
        let coverage = coverage(dir.path());
        let midnight = 20_000 * DAY;
        let mut seq = 0;
        // 100 records at noon on each of four days, in two classes.
        for day in 0..4 {
            seq += 1;
            let noon = midnight + day * DAY + 12 * HOUR;
            coverage.hear(
                seq,
                HashMap::from([
                    (from("web-1", Some(3002)), heard(90, noon, noon + SECOND)),
                    (from("web-1", None), heard(10, noon, noon + SECOND)),
                ]),
            );
        }
        // At one o'clock on the fourth day.
        let now = midnight + 3 * DAY + 13 * HOUR;
        let (since, rows) = coverage.report(now);
        assert_eq!(since, NOON);
        assert_eq!(rows.len(), 2);
        // Kept as it came sorts before a class.
        assert_eq!((rows[0].class_uid, rows[0].class_records), (None, 40));
        assert_eq!(
            (rows[1].class_uid, rows[1].class_records),
            (Some(3002), 360)
        );
        for row in &rows {
            assert_eq!(row.records, 400);
            assert_eq!(row.records_last_hour, 100);
            assert_eq!(row.records_last_day, 100);
            // Three whole days before today.
            assert_eq!(row.usual_per_day, Some(100));
            assert_eq!((row.lag_seconds, row.most_lag_seconds), (2.0, 3.0));
        }
        // An hour later the last whole hour had nothing in it.
        assert_eq!(coverage.report(now + HOUR).1[0].records_last_hour, 0);
        // On its first day there is no usual day yet.
        let fresh = Coverage::open(&dir.path().join("none"), NOON);
        fresh.hear(1, HashMap::from([(from("a", None), heard(1, NOON, NOON))]));
        assert_eq!(fresh.report(NOON + HOUR).1[0].usual_per_day, None);

        // As a table, with the same in it.
        let batch = table(&rows).unwrap();
        assert_eq!(batch.num_rows(), 2);
        assert_eq!(batch.schema(), schema());
        assert!(batch.column_by_name("class_uid").unwrap().is_null(0));
        assert!(batch.column_by_name("usual_per_day").unwrap().is_valid(0));
    }

    #[test]
    fn what_is_known_is_kept_across_a_restart_and_a_replayed_segment_is_not_counted_twice() {
        let dir = tempfile::tempdir().unwrap();
        let first = coverage(dir.path());
        let mut seq = 0;
        hear_at(
            &first,
            &mut seq,
            "web-1",
            (0..=90).map(|m| NOON + m * MINUTE),
        );
        assert!(first.save().unwrap());
        // Nothing has changed, so nothing is written.
        assert!(!first.save().unwrap());
        let now = NOON + 2 * HOUR;
        first.check(now);
        assert!(first.save().unwrap());

        let second = Coverage::open(dir.path(), now + DAY);
        assert_eq!(second.through(), Some(91));
        assert_eq!(second.report(now), first.report(now));
        // It had been said to be silent, and is not said to be again.
        assert_eq!(second.check(now).went_silent.len(), 0);
        assert_eq!(second.check(now).silent, 1);

        // A file that cannot be read is said so and begun again.
        std::fs::write(dir.path().join("coverage.json"), b"{not json").unwrap();
        let third = Coverage::open(dir.path(), now);
        assert_eq!(third.report(now), (now, vec![]));
        assert_eq!(third.through(), None);
    }

    #[test]
    fn a_source_not_heard_for_thirty_days_is_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let coverage = coverage(dir.path());
        let mut seq = 0;
        hear_at(
            &coverage,
            &mut seq,
            "gone",
            (0..=90).map(|m| NOON + m * MINUTE),
        );
        hear_at(
            &coverage,
            &mut seq,
            "here",
            (0..=90).map(|m| NOON + 29 * DAY + m * MINUTE),
        );
        let now = NOON + 31 * DAY;
        let found = coverage.check(now);
        assert_eq!((found.sources, found.forgotten), (1, 1));
        assert_eq!(coverage.report(now).1.len(), 1);
    }

    #[test]
    fn sources_past_the_limit_are_counted_together() {
        let dir = tempfile::tempdir().unwrap();
        let coverage = coverage(dir.path());
        let mut all = HashMap::new();
        for n in 0..MOST_SOURCES + 10 {
            all.insert(from(&format!("s{n}"), None), heard(1, NOON, NOON));
        }
        coverage.hear(1, all);
        let (_, rows) = coverage.report(NOON);
        assert_eq!(rows.len(), MOST_SOURCES + 1);
        let others = rows.iter().find(|r| r.source == OTHERS).unwrap();
        assert_eq!(others.records, 10);
        // One already known is still counted as itself.
        let known = rows
            .iter()
            .find(|r| r.source != OTHERS)
            .unwrap()
            .source
            .clone();
        coverage.hear(
            2,
            HashMap::from([(from(&known, None), heard(5, NOON, NOON))]),
        );
        assert_eq!(row(&coverage, &known, NOON).records, 6);
    }
}
