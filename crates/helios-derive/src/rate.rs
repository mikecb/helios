//! The rate of something against its own past: a state change that tells
//! of a rate that left its usual range (DESIGN 6.1, 9.3).
//!
//! Events are counted for each key in buckets `within` long. Each bucket,
//! once it is over, is judged against what that key usually does in that
//! hour of the week, and then becomes part of what is usual. Horae's rule
//! decides what is a departure: three buckets in a row further from what
//! was expected than `beyond` times the spread, the same way. It is told
//! of then, open, and again when the rate has been back inside for three
//! buckets, under one id.
//!
//! This is one series against itself, which is Helios's to judge. What no
//! one series shows, many unlike things departing together, is Horae's.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::aggregate::{Counts, Group, Seen, Telling};
use crate::define::Definition;

const HOUR: i64 = 3_600_000_000;
/// The hours of a week: what is usual is kept for each.
const SLOTS: usize = 168;
/// How many buckets in a row make a departure, and how many back inside
/// end one.
pub const IN_A_ROW: u32 = 3;
/// How many weeks an hour of the week must have been seen for before
/// what is usual for it is taken from it alone, and not from every hour
/// together.
const WEEKS_ENOUGH: f64 = 2.0;
/// What is usual is what about this many weeks were.
const WEEKS_REMEMBERED: i64 = 4;
/// A key that has sent nothing for this long is forgotten.
const FORGOTTEN_AFTER: i64 = 14 * 24 * HOUR;
/// A rate that has been outside for this long is where it now is: the
/// departure is ended, and what is usual is learnt again.
const SETTLED_AFTER: i64 = 7 * 24 * HOUR;

pub mod outcome {
    pub const ABOVE: &str = "above";
    pub const BELOW: &str = "below";
}

/// What a departure was a departure from, and how far: in what `emit` is
/// given as `rate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rate {
    /// How many events a bucket was expected to have, when it began.
    pub usual: f64,
    /// The spread that was judged against.
    pub spread: f64,
    /// The bucket furthest from usual: how many events it had.
    pub furthest: u64,
    /// How many buckets were outside.
    pub buckets: u64,
    /// Whether it ended by staying where it went for so long that there
    /// is where it now is, and not by coming back.
    #[serde(default)]
    pub settled: bool,
}

/// A mean and a spread that follow what they are given, weighted towards
/// the last `most` of it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
struct Usual {
    n: f32,
    mean: f32,
    var: f32,
}

impl Usual {
    fn take(&mut self, value: f64, most: f32) {
        self.n = (self.n + 1.0).min(most.max(1.0));
        let value = value as f32;
        let before = value - self.mean;
        self.mean += before / self.n;
        self.var += (before * (value - self.mean) - self.var) / self.n;
        self.var = self.var.max(0.0);
    }
}

/// A departure that is open.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Open {
    group: Group,
    above: bool,
    /// How many buckets in a row have been back inside.
    inside: u32,
}

/// Buckets outside in a row, not yet enough to be a departure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Run {
    above: bool,
    /// The first of them.
    began: i64,
    buckets: u32,
    events: u64,
    furthest: u64,
    usual: f64,
    spread: f64,
}

/// One key's rate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Series {
    key: Vec<String>,
    /// The first bucket it had an event in: what learning is counted from.
    began: i64,
    /// The latest bucket it had an event in.
    latest: i64,
    /// The next bucket to be judged. Every one before it has been.
    next: i64,
    /// Events counted in buckets not yet judged.
    counted: BTreeMap<i64, u64>,
    /// What is usual over every hour, and for each hour of the week.
    all: Usual,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    slots: Vec<Usual>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    run: Option<Run>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    open: Option<Open>,
    /// What the buckets since the rate first went outside are to add to
    /// what is usual, once it is known how that ended: for each hour of
    /// the week, their sum and how many. Until then they are judged by
    /// what was usual before them, and not by each other.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    waiting: BTreeMap<usize, (f64, u32)>,
}

#[derive(Default)]
pub struct Rates {
    series: HashMap<Vec<String>, Series>,
    /// Every bucket before this one has been judged, for every key.
    judged: Option<i64>,
}

/// The same, as it is kept across a restart.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Kept {
    series: Vec<Series>,
    judged: Option<i64>,
}

impl Rates {
    pub fn held(&self) -> usize {
        self.series.len()
    }

    /// Counts one event.
    pub fn add(&mut self, definition: &Definition, counts: &mut Counts, seen: Seen<'_>) {
        let bucket = seen.time.div_euclid(definition.within.0);
        self.count(definition, counts, seen.key, bucket, 1);
    }

    /// Counts so many events of a key in one bucket.
    fn count(
        &mut self,
        definition: &Definition,
        counts: &mut Counts,
        key: Vec<String>,
        bucket: i64,
        events: u64,
    ) {
        // Its bucket has been judged without it.
        if self.judged.is_some_and(|judged| bucket < judged) {
            counts.late += events;
            return;
        }
        let held = self.series.len();
        let series = match self.series.entry(key) {
            std::collections::hash_map::Entry::Occupied(at) => at.into_mut(),
            std::collections::hash_map::Entry::Vacant(_) if held >= definition.most() => {
                counts.over += events;
                return;
            }
            std::collections::hash_map::Entry::Vacant(at) => {
                let key = at.key().clone();
                at.insert(Series {
                    key,
                    began: bucket,
                    latest: bucket,
                    next: bucket,
                    counted: BTreeMap::new(),
                    all: Usual::default(),
                    slots: Vec::new(),
                    run: None,
                    open: None,
                    waiting: BTreeMap::new(),
                })
            }
        };
        if bucket < series.next {
            counts.late += events;
            return;
        }
        series.latest = series.latest.max(bucket);
        *series.counted.entry(bucket).or_default() += events;
    }

    /// Judges every bucket that ended, with its wait, at or before `now`.
    /// Returns what is to be told of, the earliest first.
    pub fn close(
        &mut self,
        definition: &Definition,
        counts: &mut Counts,
        now: i64,
    ) -> Vec<Telling> {
        let within = definition.within.0;
        // The first bucket still open: one is over when the clock is
        // `wait` past its end.
        let through = now.saturating_sub(definition.wait().0).div_euclid(within);
        if self.judged.is_some_and(|judged| through <= judged) {
            return Vec::new();
        }
        self.judged = Some(through);
        let mut out = Vec::new();
        let mut gone = Vec::new();
        for series in self.series.values_mut() {
            // Nothing for so long that there is no more to say of it: what
            // was open is ended as it stands.
            let quiet_from = series.latest.saturating_add(FORGOTTEN_AFTER / within + 1);
            let until = through.min(quiet_from);
            while series.next < until {
                series.judge(definition, counts, &mut out);
            }
            if through >= quiet_from {
                if let Some(mut open) = series.open.take() {
                    open.group.told += 1;
                    out.push(Telling {
                        group: open.group,
                        open: false,
                        at: end(series.next - 1, definition),
                    });
                }
                gone.push(series.key.clone());
            }
        }
        for key in gone {
            self.series.remove(&key);
        }
        out.sort_by(|a, b| (a.at, &a.group.key).cmp(&(b.at, &b.group.key)));
        out
    }

    pub fn keep(&self) -> Kept {
        let mut series: Vec<Series> = self.series.values().cloned().collect();
        series.sort_by(|a, b| a.key.cmp(&b.key));
        Kept {
            series,
            judged: self.judged,
        }
    }

    pub fn restore(&mut self, kept: Kept) {
        self.judged = kept.judged;
        self.series = kept
            .series
            .into_iter()
            .map(|series| (series.key.clone(), series))
            .collect();
    }
}

/// When a bucket is told of: its end, and the wait.
fn end(bucket: i64, definition: &Definition) -> i64 {
    bucket
        .saturating_add(1)
        .saturating_mul(definition.within.0)
        .saturating_add(definition.wait().0)
}

impl Series {
    /// Judges the next bucket, and makes it part of what is usual.
    fn judge(&mut self, definition: &Definition, counts: &mut Counts, out: &mut Vec<Telling>) {
        let within = definition.within.0;
        let bucket = self.next;
        self.next += 1;
        let events = self.counted.remove(&bucket).unwrap_or(0);
        let seen = events as f64;
        let slot =
            (bucket.saturating_mul(within).div_euclid(HOUR)).rem_euclid(SLOTS as i64) as usize;
        if self.slots.is_empty() {
            self.slots = vec![Usual::default(); SLOTS];
        }
        // How many buckets an hour of the week has in a week, and so how
        // many are a few weeks of it, and of every hour.
        let in_an_hour = (HOUR as f64 / within as f64).max(1.0);
        let enough = (WEEKS_ENOUGH * in_an_hour).max(3.0) as f32;
        let of_slot = (WEEKS_REMEMBERED as f64 * in_an_hour).max(enough as f64 * 2.0) as f32;
        let of_all = (WEEKS_REMEMBERED as f64 * SLOTS as f64 * HOUR as f64 / within as f64)
            .max(of_slot as f64) as f32;
        // Nothing is judged until it has been watched for long enough, and
        // everything until then is what is usual, whatever it was. Then
        // what was expected is what this hour of the week has been, once
        // it has been seen for a couple of weeks, and until then what
        // every hour has been.
        let learnt = (bucket - self.began).saturating_mul(within) >= definition.learn().0;
        if !learnt {
            counts.learned += events;
            self.slots[slot].take(seen, of_slot);
            self.all.take(seen, of_all);
            return;
        }
        let expected = match self.slots[slot] {
            usual if usual.n >= enough => usual,
            _ => self.all,
        };
        let usual = expected.mean as f64;
        // A count is no steadier than chance makes it, whatever its past
        // happened to be: three a bucket, every bucket, does not make four
        // a departure.
        let spread = (expected.var as f64).sqrt().max(usual.max(1.0).sqrt());
        let reach = definition.beyond() * spread;
        let (above, below) = (seen > usual + reach, seen < usual - reach);
        let outside = above || below;
        let told = end(bucket, definition);
        let start = bucket.saturating_mul(within);
        let finish = start.saturating_add(within);

        match &mut self.open {
            Some(open) if outside && open.above == above => {
                open.inside = 0;
                let group = &mut open.group;
                group.count += events;
                group.last = finish;
                if let Some(rate) = &mut group.rate {
                    rate.buckets += 1;
                    let further = match above {
                        true => events > rate.furthest,
                        false => events < rate.furthest,
                    };
                    if further {
                        rate.furthest = events;
                    }
                }
                if finish.saturating_sub(group.first) >= SETTLED_AFTER {
                    // It is not coming back. What it was is forgotten, and
                    // what it is now is learnt as anything new is.
                    let mut open = self.open.take().expect("it was just matched");
                    open.group.told += 1;
                    if let Some(rate) = &mut open.group.rate {
                        rate.settled = true;
                    }
                    out.push(Telling {
                        group: open.group,
                        open: false,
                        at: told,
                    });
                    self.began = bucket + 1;
                    self.all = Usual::default();
                    self.slots = vec![Usual::default(); SLOTS];
                    self.waiting.clear();
                    self.run = None;
                    return;
                }
            }
            Some(open) => {
                open.inside += 1;
                if open.inside >= IN_A_ROW {
                    let mut open = self.open.take().expect("it was just matched");
                    open.group.told += 1;
                    out.push(Telling {
                        group: open.group,
                        open: false,
                        at: told,
                    });
                }
            }
            None => {
                let run = match self.run.take() {
                    Some(mut run) if outside && run.above == above => {
                        run.buckets += 1;
                        run.events += events;
                        let further = match above {
                            true => events > run.furthest,
                            false => events < run.furthest,
                        };
                        if further {
                            run.furthest = events;
                        }
                        Some(run)
                    }
                    _ if outside => Some(Run {
                        above,
                        began: bucket,
                        buckets: 1,
                        events,
                        furthest: events,
                        usual,
                        spread,
                    }),
                    _ => None,
                };
                match run {
                    Some(run) if run.buckets >= IN_A_ROW => {
                        let began = run.began.saturating_mul(within);
                        let mut group = Group::new(definition, self.key.clone(), began, began);
                        group.count = run.events;
                        group.last = finish;
                        group.told = 1;
                        group.outcome = Some(
                            match run.above {
                                true => outcome::ABOVE,
                                false => outcome::BELOW,
                            }
                            .to_string(),
                        );
                        group.rate = Some(Rate {
                            usual: run.usual,
                            spread: run.spread,
                            furthest: run.furthest,
                            buckets: run.buckets as u64,
                            settled: false,
                        });
                        out.push(Telling {
                            group: group.clone(),
                            open: true,
                            at: told,
                        });
                        self.open = Some(Open {
                            group,
                            above: run.above,
                            inside: 0,
                        });
                    }
                    run => self.run = run,
                }
            }
        }

        // It becomes part of what is usual, but no further out than the
        // edge of what was, so that one burst does not make the next one
        // ordinary; and not until the rate is back, so that the buckets of
        // a burst are each judged by what was usual before it and not by
        // the ones before them. What comes round every night is learnt
        // that way, night by night.
        let taken = seen.clamp(usual - reach, usual + reach).max(0.0);
        let waiting = self.waiting.entry(slot).or_default();
        waiting.0 += taken;
        waiting.1 += 1;
        if self.run.is_none() && self.open.is_none() {
            for (slot, (sum, buckets)) in std::mem::take(&mut self.waiting) {
                let each = sum / buckets as f64;
                for _ in 0..buckets {
                    self.slots[slot].take(each, of_slot);
                    self.all.take(each, of_all);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: i64 = 60_000_000;
    const BUCKET: i64 = 10 * MINUTE;

    fn rate(more: &str) -> Definition {
        Definition::read(&format!(
            "title: t\nkind: state_change\nchange: departed\ndataset: made\nreads: read\n\
             key:\n  host: host\nwithin: 10m\nwait: 1m\n{more}emit: .class_uid = 0\n"
        ))
        .unwrap()
    }

    /// A run of buckets from `from`, each with so many events of one key,
    /// and then the clock at their end.
    fn feed(
        state: &mut Rates,
        d: &Definition,
        counts: &mut Counts,
        key: &str,
        from: i64,
        each: &[u64],
    ) -> Vec<Telling> {
        put(state, d, counts, key, from, each);
        state.close(d, counts, (from + each.len() as i64) * BUCKET + MINUTE)
    }

    fn put(
        state: &mut Rates,
        d: &Definition,
        counts: &mut Counts,
        key: &str,
        from: i64,
        each: &[u64],
    ) {
        for (at, events) in each.iter().enumerate() {
            let time = (from + at as i64) * BUCKET + MINUTE;
            for _ in 0..*events {
                state.add(
                    d,
                    counts,
                    Seen {
                        key: vec![key.to_string()],
                        time,
                        logged: time,
                        measured: &[],
                        carried: &[],
                        source: 0,
                    },
                );
            }
        }
    }

    /// What was told of, as (outcome, open, revision, first bucket, the
    /// bucket it ran to, events).
    fn told(tellings: &[Telling]) -> Vec<(String, bool, u32, i64, i64, u64)> {
        tellings
            .iter()
            .map(|telling| {
                let group = &telling.group;
                (
                    group.outcome.clone().unwrap_or_default(),
                    telling.open,
                    group.told,
                    group.first / BUCKET,
                    group.last / BUCKET,
                    group.count,
                )
            })
            .collect()
    }

    const DAY: i64 = 144;

    #[test]
    fn three_buckets_far_above_usual_are_a_departure_and_three_back_inside_end_it() {
        let d = rate("");
        let mut state = Rates::default();
        let mut counts = Counts::default();
        // A day of two a bucket.
        let steady = vec![2; DAY as usize];
        assert!(feed(&mut state, &d, &mut counts, "web", 0, &steady).is_empty());
        // Two buckets of thirty are not yet one; the third makes it.
        assert!(feed(&mut state, &d, &mut counts, "web", DAY, &[30, 30]).is_empty());
        let open = feed(&mut state, &d, &mut counts, "web", DAY + 2, &[40]);
        assert_eq!(
            told(&open),
            [("above".to_string(), true, 1, DAY, DAY + 3, 100)]
        );
        let rate = open[0].group.rate.clone().unwrap();
        assert!((rate.usual - 2.0).abs() < 0.01, "{rate:?}");
        assert!((rate.spread - 2f64.sqrt()).abs() < 0.01, "{rate:?}");
        assert_eq!((rate.furthest, rate.buckets), (40, 3));
        assert_eq!(open[0].at, (DAY + 3) * BUCKET + MINUTE);
        // It goes on, then comes back: two inside are not the end of it.
        let more = feed(&mut state, &d, &mut counts, "web", DAY + 3, &[50, 2, 2]);
        assert!(more.is_empty());
        let closed = feed(&mut state, &d, &mut counts, "web", DAY + 6, &[2]);
        assert_eq!(
            told(&closed),
            [("above".to_string(), false, 2, DAY, DAY + 4, 150)]
        );
        assert_eq!(closed[0].group.window, open[0].group.window);
        assert_eq!(closed[0].group.rate.as_ref().unwrap().furthest, 50);
        assert!(!closed[0].group.rate.as_ref().unwrap().settled);
        // And the burst did not become what is usual: the same again is
        // told of again.
        let again = feed(&mut state, &d, &mut counts, "web", DAY + 7, &[30, 30, 30]);
        assert_eq!(told(&again).len(), 1);
    }

    #[test]
    fn nothing_is_judged_while_learning_and_a_rate_that_falls_is_told_of_too() {
        let d = rate("");
        let mut state = Rates::default();
        let mut counts = Counts::default();
        // The first day is anything at all, and is what is usual.
        let mut wild = vec![40; DAY as usize];
        wild[10] = 4_000;
        wild[11] = 4_000;
        wild[12] = 4_000;
        let steady = vec![40; DAY as usize];
        put(&mut state, &d, &mut counts, "db", 0, &steady);
        assert!(feed(&mut state, &d, &mut counts, "web", 0, &wild).is_empty());
        assert_eq!(counts.learned, 40 * (2 * DAY as u64 - 3) + 12_000);
        // Then both stop. Nothing is an event too, bucket after bucket,
        // for the one whose day was steady; the other's day was so wide
        // that nothing is inside it.
        let fell = state.close(&d, &mut counts, (DAY + 3) * BUCKET + MINUTE);
        assert_eq!(
            told(&fell),
            [("below".to_string(), true, 1, DAY, DAY + 3, 0)]
        );
        assert_eq!(fell[0].group.key, ["db"]);
    }

    #[test]
    fn what_is_usual_is_what_that_hour_of_the_week_has_been() {
        let d = rate("");
        let mut state = Rates::default();
        let mut counts = Counts::default();
        // Three weeks: busy for the first six hours of each day, quiet
        // for the rest.
        let day: Vec<u64> = (0..DAY).map(|at| if at < 36 { 60 } else { 2 }).collect();
        let mut made = Vec::new();
        for at in 0..21 {
            made.extend(feed(&mut state, &d, &mut counts, "web", at * DAY, &day));
        }
        // It was like that from the first day, and nothing was told of.
        assert!(made.is_empty(), "{:?}", told(&made));
        // The busy hours' rate in a quiet hour is a departure.
        let more = feed(&mut state, &d, &mut counts, "web", 21 * DAY, &day[..60]);
        assert!(more.is_empty(), "{:?}", told(&more));
        let odd = feed(
            &mut state,
            &d,
            &mut counts,
            "web",
            21 * DAY + 60,
            &[60, 60, 60],
        );
        assert_eq!(told(&odd).len(), 1, "{:?}", told(&odd));
        assert_eq!(odd[0].group.outcome.as_deref(), Some("above"));
    }

    #[test]
    fn what_begins_to_come_round_every_day_is_learnt_in_a_few_weeks() {
        let d = rate("");
        let mut state = Rates::default();
        let mut counts = Counts::default();
        let quiet = vec![2; DAY as usize];
        for at in 0..21 {
            feed(&mut state, &d, &mut counts, "web", at * DAY, &quiet);
        }
        // Then a job that runs for an hour each night, from now on.
        let mut nightly = quiet.clone();
        nightly[12..18].fill(40);
        let mut opened = Vec::new();
        for at in 21..21 + 70 {
            let made = feed(&mut state, &d, &mut counts, "web", at * DAY, &nightly);
            opened.extend(
                made.iter()
                    .filter(|telling| telling.open)
                    .map(|telling| telling.group.first / BUCKET / DAY - 21),
            );
        }
        // Told of on the nights it was new, and then no more.
        assert_eq!(opened.first(), Some(&0));
        let last = *opened.last().unwrap();
        assert!(last < 35, "{opened:?}");
        println!("a nightly job was told of on nights {opened:?}");
    }

    #[test]
    fn a_level_that_stays_becomes_usual_and_what_goes_quiet_for_good_is_forgotten() {
        let d = rate("");
        let mut state = Rates::default();
        let mut counts = Counts::default();
        let steady = vec![2; DAY as usize];
        feed(&mut state, &d, &mut counts, "web", 0, &steady);
        // From the second day on it is thirty a bucket, and stays so.
        let mut made = Vec::new();
        for at in 1..40 {
            let more = vec![30; DAY as usize];
            made.extend(feed(&mut state, &d, &mut counts, "web", at * DAY, &more));
        }
        // Told of when it went there, and ended a week on as settled:
        // there is where it now is, and that is learnt afresh.
        assert_eq!(
            told(&made),
            [
                ("above".to_string(), true, 1, DAY, DAY + 3, 90),
                (
                    "above".to_string(),
                    false,
                    2,
                    DAY,
                    8 * DAY,
                    30 * 7 * DAY as u64
                ),
            ]
        );
        assert!(made[1].group.rate.as_ref().unwrap().settled);

        // Then nothing, ever: told of as below, and in the end let go.
        let after = state.close(&d, &mut counts, 80 * DAY * BUCKET);
        let after = told(&after);
        assert_eq!(
            after.first().map(|t| (t.0.as_str(), t.1)),
            Some(("below", true))
        );
        assert_eq!(
            after.last().map(|t| (t.0.as_str(), t.1)),
            Some(("below", false))
        );
        assert_eq!(state.held(), 0);
    }

    #[test]
    fn a_bucket_judged_is_judged_once_and_what_is_kept_goes_on_as_it_was() {
        let d = rate("most: 1\n");
        let mut counts = Counts::default();
        let mut whole = Rates::default();
        let mut halves = Rates::default();
        let steady = vec![2; DAY as usize];
        for state in [&mut whole, &mut halves] {
            feed(state, &d, &mut counts, "web", 0, &steady);
            feed(state, &d, &mut counts, "web", DAY, &[30, 30]);
        }
        let kept = serde_json::to_vec(&halves.keep()).unwrap();
        let mut halves = Rates::default();
        halves.restore(serde_json::from_slice(&kept).unwrap());
        let mut end = |state: &mut Rates| {
            told(&feed(
                state,
                &d,
                &mut counts,
                "web",
                DAY + 2,
                &[30, 2, 2, 2],
            ))
        };
        let wanted = end(&mut whole);
        assert_eq!(wanted.len(), 2);
        assert_eq!(end(&mut halves), wanted);

        // An event for a bucket already judged is late, and one more key
        // than may be held is left out.
        let before = counts.late;
        feed(&mut whole, &d, &mut counts, "web", DAY, &[1]);
        assert_eq!(counts.late, before + 1);
        feed(&mut whole, &d, &mut counts, "db", DAY + 8, &[1]);
        assert_eq!(counts.over, 1);
    }

    #[test]
    fn a_rate_says_what_it_can_be() {
        let refused = |more: &str| {
            Definition::read(&format!(
                "title: t\nkind: state_change\nchange: departed\ndataset: made\nreads: read\n\
                 key:\n  host: host\n{more}emit: .class_uid = 0\n"
            ))
            .unwrap_err()
        };
        assert_eq!(
            refused("within: 10s\n"),
            "within is 10s: a rate is counted over from 1m to 1d"
        );
        assert_eq!(
            refused("within: 1h\nlearn: 10m\n"),
            "learn is 10m, and is from within, which is 1h, to 90d"
        );
        assert_eq!(
            refused("within: 1h\nbeyond: 0.5\n"),
            "beyond is 0.5, and is from 1 to 100"
        );
        assert!(refused("within: 1h\nmost: 50000\n").starts_with("most is 50000: a rate is kept"));
        assert_eq!(
            refused("within: 1h\nafter: 2\n"),
            "after is for what goes silent"
        );
        assert!(refused("within: 1h\ncarry:\n  a: b\n").contains("carry"));
        let d = rate("");
        assert_eq!((d.learn().0, d.beyond(), d.most()), (24 * HOUR, 4.0, 1_000));
        // And beyond is for nothing else.
        let other = Definition::read(
            "title: t\nkind: state_change\nchange: silent\ndataset: made\nreads: read\n\
             key:\n  host: host\nwithin: 1h\nbeyond: 3\nemit: .class_uid = 0\n",
        );
        assert!(other.unwrap_err().contains("beyond"));
    }

    /// Numbers that are the same every run.
    struct Dice(u64);

    impl Dice {
        fn unit(&mut self) -> f64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) as f64 / (1u64 << 53) as f64
        }

        /// How many events a bucket has when it has `mean` on average and
        /// they come independently.
        fn poisson(&mut self, mean: f64) -> u64 {
            if mean < 30.0 {
                let floor = (-mean).exp();
                let (mut events, mut chance) = (0, self.unit());
                while chance > floor {
                    events += 1;
                    chance *= self.unit();
                }
                return events;
            }
            let (a, b) = (self.unit().max(1e-12), self.unit());
            let normal = (-2.0 * a.ln()).sqrt() * (std::f64::consts::TAU * b).cos();
            (mean + mean.sqrt() * normal).round().max(0.0) as u64
        }
    }

    /// What a host does: busier in its working hours, quieter at the
    /// weekend. The rate of bucket `at`, as a multiple of its base.
    fn shape(at: i64) -> f64 {
        let hour = at / 6 % 24;
        let day = at / DAY % 7;
        let working = if (8..18).contains(&hour) { 5.0 } else { 1.0 };
        let weekend = if day >= 5 { 0.4 } else { 1.0 };
        working * weekend
    }

    /// Six weeks of one series at a base rate, with a fault of so many
    /// times its rate for an hour somewhere in the last week if one is
    /// asked for. Returns how many departures were told of that the fault
    /// does not account for, and whether the fault was found.
    fn six_weeks(dice: &mut Dice, base: f64, fault: Option<f64>) -> (usize, bool) {
        let d = rate("");
        let mut state = Rates::default();
        let mut counts = Counts::default();
        let weeks = 6;
        let fault_at = (weeks - 1) * 7 * DAY + (dice.unit() * (6 * DAY) as f64) as i64;
        let in_fault = |at: i64| (fault_at..fault_at + 6).contains(&at);
        let mut told = Vec::new();
        for at in 0..weeks * 7 * DAY {
            let mut mean = base * shape(at);
            if let (Some(times), true) = (fault, in_fault(at)) {
                mean *= times;
            }
            let events = dice.poisson(mean);
            if events > 0 {
                state.count(&d, &mut counts, vec!["web".to_string()], at, events);
            }
            told.extend(state.close(&d, &mut counts, (at + 1) * BUCKET + MINUTE));
        }
        let opened: Vec<i64> = told
            .iter()
            .filter(|telling| telling.open)
            .map(|telling| telling.group.first / BUCKET)
            .collect();
        // The fault's own, and what is told of as the rate comes back
        // from it, are not false.
        let near = |at: i64| fault.is_some() && (fault_at - 3..fault_at + 12).contains(&at);
        let found = opened.iter().any(|at| near(*at));
        let other = opened.iter().filter(|at| !near(**at)).count();
        (other, found)
    }

    /// How far to trust it, measured. The bounds here are a little looser
    /// than what is seen, which `packs/README.md` gives.
    #[test]
    fn ordinary_weeks_are_seldom_called_departures_and_faults_seldom_missed() {
        let mut dice = Dice(0x2545f4914f6cdd1d);
        let series = 60;
        for (base, false_at_most, tenfold_at_least, tripled_at_least, stopped_at_least) in [
            (0.05, 2, 0.0, 0.0, 0.0),
            (0.5, 2, 0.4, 0.0, 0.0),
            (5.0, 2, 0.95, 0.3, 0.3),
            (50.0, 2, 0.95, 0.95, 0.9),
        ] {
            let mut ordinary = 0;
            let (mut tenfold, mut tripled, mut doubled, mut stopped) = (0, 0, 0, 0);
            for _ in 0..series {
                ordinary += six_weeks(&mut dice, base, None).0;
                tenfold += usize::from(six_weeks(&mut dice, base, Some(10.0)).1);
                tripled += usize::from(six_weeks(&mut dice, base, Some(3.0)).1);
                doubled += usize::from(six_weeks(&mut dice, base, Some(2.0)).1);
                stopped += usize::from(six_weeks(&mut dice, base, Some(0.0)).1);
            }
            let of = |found: usize| found as f64 / series as f64;
            println!(
                "base {base}: {ordinary} false in {series} series of six weeks; found {:.2} \
                 tenfold, {:.2} tripled, {:.2} doubled, {:.2} stopped",
                of(tenfold),
                of(tripled),
                of(doubled),
                of(stopped)
            );
            assert!(ordinary <= false_at_most, "{base}: {ordinary}");
            assert!(of(tenfold) >= tenfold_at_least, "{base}: {}", of(tenfold));
            assert!(of(tripled) >= tripled_at_least, "{base}: {}", of(tripled));
            assert!(of(stopped) >= stopped_at_least, "{base}: {}", of(stopped));
        }
    }
}
