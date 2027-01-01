//! Profiles, and who resembles whom (DESIGN 7.2, 7.1).
//!
//! A **profile** is a summary of what an entity did over a time: how
//! much, at what hours of the day and on which days, what kinds of thing
//! and how it went. It is worked out from the edges in memory when it is
//! asked for. Those are kept by the minute for two days, by the hour for
//! ninety and by the day beyond, so a profile of last year knows the
//! days and not the hours.
//!
//! Two entities **resemble** each other when they act alike beyond what
//! their peers do. Their peers are the others of their kind that did
//! enough to be compared. How alike two are is how far their hours of
//! the day and their mix of what they did point the same way. That is
//! set against how alike each of the two is to everybody else: a team
//! that all keep office hours are alike and none resembles another,
//! since that is what the peers do. Two that keep the same odd hours
//! where nobody else does resemble each other.
//!
//! Two **take turns** when the days one is busy are the days the other
//! is not, and what they do together is steadier than what either does
//! alone: accounts worked in shifts, or one load split across several.
//!
//! Like a share, a resemblance accuses nobody. Hours are by the clock in
//! UTC. The thresholds are guesses, measured on made-up activity only.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::graph::{Key, maybe_time, seen};
use crate::{Entity, Graph, Kind, Outcome, Predicate, Window};

const HOUR: i64 = 3_600_000_000;
const DAY: i64 = 24 * HOUR;

/// An entity that did less than this in the time asked about is compared
/// with nobody: too little to say what is usual for it.
pub const FEWEST_EVENTS: u64 = 20;
/// With fewer peers than this, nothing is known of what peers usually
/// are, and nobody resembles anybody.
pub const FEWEST_PEERS: usize = 10;
/// The most peers compared: those that did the most.
pub const MOST_PEERS: usize = 2_000;
/// How many spreads beyond what is usual for each of the two a likeness
/// must be.
pub const BEYOND: f64 = 3.0;
/// The least days two must span between them to be said to take turns.
pub const FEWEST_DAYS: usize = 14;
/// The most days of a profile that are listed: the latest.
pub const MOST_DAYS: usize = 400;

/// One thing an entity did, to what kind of thing, and how it went.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Did {
    pub predicate: &'static str,
    pub to: &'static str,
    pub outcome: &'static str,
    pub count: u64,
}

/// What an entity did on a day.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OnDay {
    /// As `2026-12-30`.
    pub day: String,
    pub count: u64,
}

/// What an entity did over a time, summed up.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Profile {
    pub entity: String,
    /// Whether the graph holds the entity at all.
    pub known: bool,
    /// How many times it did anything, in the time asked about. What
    /// was done to it is not counted.
    pub events: u64,
    #[serde(serialize_with = "maybe_time")]
    pub first: Option<i64>,
    #[serde(serialize_with = "maybe_time")]
    pub last: Option<i64>,
    /// The days it did anything on, and to how many things.
    pub active_days: usize,
    pub others: usize,
    /// How many of those times it failed or was denied.
    pub refused: u64,
    /// By the hour of the day, UTC, from midnight: of the times whose
    /// hour is still kept, which `hours_of` counts.
    pub hours: Vec<u64>,
    pub hours_of: u64,
    /// By the day of the week, from Monday.
    pub weekdays: Vec<u64>,
    /// What it did, the most first.
    pub did: Vec<Did>,
    /// Day by day, the latest last.
    pub days: Vec<OnDay>,
    #[serde(serialize_with = "maybe_time")]
    pub from: Option<i64>,
    #[serde(serialize_with = "maybe_time")]
    pub to: Option<i64>,
}

/// A profile as it is compared.
#[derive(Debug, Clone, Default)]
struct Raw {
    events: u64,
    first: Option<i64>,
    last: Option<i64>,
    refused: u64,
    hours: [u64; 24],
    hours_of: u64,
    mix: BTreeMap<(Predicate, Kind, Outcome), u64>,
    days: BTreeMap<i64, u64>,
    others: BTreeSet<u32>,
}

impl Raw {
    fn add(
        &mut self,
        graph: &Graph,
        key: &Key,
        stretches: &[crate::graph::Stretch],
        window: Window,
    ) {
        for stretch in stretches {
            let Some(seen) = seen(std::slice::from_ref(stretch), window) else {
                continue;
            };
            self.events += stretch.count;
            self.first = Some(self.first.map_or(seen.first, |first| first.min(seen.first)));
            self.last = Some(self.last.map_or(seen.last, |last| last.max(seen.last)));
            if matches!(key.outcome, Outcome::Failed | Outcome::Denied) {
                self.refused += stretch.count;
            }
            // A stretch a day wide no longer says the hour.
            if stretch.end - stretch.start <= HOUR {
                let hour = stretch.start.rem_euclid(DAY) / HOUR;
                self.hours[hour as usize] += stretch.count;
                self.hours_of += stretch.count;
            }
            let kind = graph.entities[key.object as usize].kind;
            *self
                .mix
                .entry((key.predicate, kind, key.outcome))
                .or_default() += stretch.count;
            *self.days.entry(stretch.start.div_euclid(DAY)).or_default() += stretch.count;
            self.others.insert(key.object);
        }
    }
}

/// What one entity did in a window.
fn raw(graph: &Graph, id: u32, window: Window) -> Raw {
    let mut raw = Raw::default();
    for (key, stretches) in graph.edges.range(Key::lowest(id)..=Key::highest(id)) {
        raw.add(graph, key, stretches, window);
    }
    raw
}

/// What every entity of a kind did in a window, but for those that did
/// too little to compare. With how many were left out for being past the
/// most that are compared: those that did the least.
fn peers(graph: &Graph, kind: Kind, window: Window) -> (Vec<(u32, Raw)>, usize) {
    let mut all: Vec<(u32, Raw)> = Vec::new();
    let mut current: Option<(u32, Raw)> = None;
    for (key, stretches) in &graph.edges {
        if graph.entities[key.subject as usize].kind != kind {
            continue;
        }
        if current.as_ref().is_none_or(|(id, _)| *id != key.subject) {
            all.extend(current.take());
            current = Some((key.subject, Raw::default()));
        }
        if let Some((_, raw)) = &mut current {
            raw.add(graph, key, stretches, window);
        }
    }
    all.extend(current);
    all.retain(|(_, raw)| raw.events >= FEWEST_EVENTS);
    let left_out = all.len().saturating_sub(MOST_PEERS);
    if left_out > 0 {
        all.sort_by_key(|(id, raw)| (std::cmp::Reverse(raw.events), *id));
        all.truncate(MOST_PEERS);
        all.sort_by_key(|(id, _)| *id);
    }
    (all, left_out)
}

fn day(days: i64) -> String {
    chrono::DateTime::from_timestamp_micros(days * DAY)
        .map(|at| at.format("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

/// What an entity did over a time, summed up.
pub fn profile_of(graph: &Graph, entity: &Entity, window: Window) -> Profile {
    let found = graph.id(entity).map(|id| raw(graph, id, window));
    let known = found.is_some();
    let raw = found.unwrap_or_default();
    let mut weekdays = vec![0u64; 7];
    for (day, count) in &raw.days {
        // The first of January 1970 was a Thursday.
        weekdays[(day + 3).rem_euclid(7) as usize] += count;
    }
    let mut did: Vec<Did> = raw
        .mix
        .iter()
        .map(|((predicate, to, outcome), count)| Did {
            predicate: predicate.as_str(),
            to: to.as_str(),
            outcome: outcome.as_str(),
            count: *count,
        })
        .collect();
    did.sort_by_key(|one| std::cmp::Reverse(one.count));
    let skip = raw.days.len().saturating_sub(MOST_DAYS);
    Profile {
        entity: entity.to_string(),
        known,
        events: raw.events,
        first: raw.first,
        last: raw.last,
        active_days: raw.days.len(),
        others: raw.others.len(),
        refused: raw.refused,
        hours: raw.hours.to_vec(),
        hours_of: raw.hours_of,
        weekdays,
        did,
        days: raw
            .days
            .iter()
            .skip(skip)
            .map(|(on, count)| OnDay {
                day: day(*on),
                count: *count,
            })
            .collect(),
        from: window.from,
        to: window.to,
    }
}

/// How far two counts of the same things point the same way: one where
/// they are in the same proportions, nothing where they have nothing in
/// common. `None` where either is empty.
fn cosine(a: impl Iterator<Item = (f64, f64)>) -> Option<f64> {
    let (mut dot, mut aa, mut bb) = (0.0, 0.0, 0.0);
    for (x, y) in a {
        dot += x * y;
        aa += x * x;
        bb += y * y;
    }
    (aa > 0.0 && bb > 0.0).then(|| (dot / (aa.sqrt() * bb.sqrt())).clamp(0.0, 1.0))
}

/// How alike two are in their hours and in what they did.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Likeness {
    /// `None` where the hours of either are no longer kept.
    hours: Option<f64>,
    mix: f64,
}

impl Likeness {
    fn of(a: &Raw, b: &Raw) -> Likeness {
        let hours = cosine((0..24).map(|hour| (a.hours[hour] as f64, b.hours[hour] as f64)));
        let keys: BTreeSet<_> = a.mix.keys().chain(b.mix.keys()).collect();
        let count = |raw: &Raw, key| raw.mix.get(key).copied().unwrap_or(0) as f64;
        let mix = cosine(keys.into_iter().map(|key| (count(a, key), count(b, key))));
        Likeness {
            hours,
            mix: mix.unwrap_or(0.0),
        }
    }

    fn overall(&self) -> f64 {
        match self.hours {
            Some(hours) => (hours + self.mix) / 2.0,
            None => self.mix,
        }
    }
}

/// What is usual: the mean and the spread of some likenesses. The spread
/// is never taken for less than a hundredth, or among peers all exactly
/// alike the least difference would be beyond any number of spreads.
fn usual(all: impl Iterator<Item = f64>) -> Option<(f64, f64)> {
    let (mut count, mut sum, mut squares) = (0.0, 0.0, 0.0);
    for one in all {
        count += 1.0;
        sum += one;
        squares += one * one;
    }
    (count > 0.0).then(|| {
        let mean = sum / count;
        let spread = (squares / count - mean * mean).max(0.0).sqrt();
        (mean, spread.max(0.01))
    })
}

/// How two fit together day by day: how their days go against each other,
/// and how much steadier the two are together than the steadier is alone.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Fit {
    days: usize,
    correlation: f64,
    /// How much a day varies, against a usual day: of the two together,
    /// and of whichever varies less.
    together: f64,
    alone: f64,
}

impl Fit {
    fn of(a: &Raw, b: &Raw) -> Option<Fit> {
        let first = *a.days.keys().next()?.min(b.days.keys().next()?);
        let last = *a.days.keys().next_back()?.max(b.days.keys().next_back()?);
        let days = (last - first + 1) as usize;
        if !(FEWEST_DAYS..=4 * MOST_DAYS).contains(&days) {
            return None;
        }
        let on = |raw: &Raw, day: i64| raw.days.get(&day).copied().unwrap_or(0) as f64;
        let n = days as f64;
        let (mut sa, mut sb, mut saa, mut sbb, mut sab) = (0.0, 0.0, 0.0, 0.0, 0.0);
        for day in first..=last {
            let (x, y) = (on(a, day), on(b, day));
            sa += x;
            sb += y;
            saa += x * x;
            sbb += y * y;
            sab += x * y;
        }
        let (va, vb) = (saa / n - (sa / n).powi(2), sbb / n - (sb / n).powi(2));
        if va <= 0.0 || vb <= 0.0 {
            return None;
        }
        let covariance = sab / n - (sa / n) * (sb / n);
        let varies = |variance: f64, sum: f64| variance.max(0.0).sqrt() / (sum / n);
        Some(Fit {
            days,
            correlation: covariance / (va.sqrt() * vb.sqrt()),
            together: varies(va + vb + 2.0 * covariance, sa + sb),
            alone: varies(va, sa).min(varies(vb, sb)),
        })
    }

    /// Whether that is taking turns: busy on each other's quiet days, and
    /// together twice as steady as either.
    fn turns(&self) -> bool {
        self.correlation <= -0.5 && self.together <= 0.5 * self.alone
    }
}

/// Another entity that acts as the one asked about does.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Alike {
    pub with: String,
    /// From nothing to one: the mean of `hours` and `mix`, or `mix` where
    /// the hours are no longer kept.
    pub likeness: f64,
    pub hours: Option<f64>,
    pub mix: f64,
    /// How many spreads beyond what is usual that is: for the entity
    /// asked about among its peers, and for the other among its own.
    pub beyond: f64,
    pub beyond_for_it: f64,
    /// How much the other did.
    pub events: u64,
}

/// Another entity whose busy days are the quiet days of the one asked
/// about.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Turns {
    pub with: String,
    /// Over how many days, first to last of either.
    pub days: usize,
    /// From minus one, where each is busy only when the other is not.
    pub correlation: f64,
    /// How much a day varies against a usual day: of the two together,
    /// and of whichever of them varies less.
    pub together: f64,
    pub alone: f64,
    pub events: u64,
}

/// Who an entity resembles.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Resembles {
    pub entity: String,
    pub known: bool,
    /// How much it did, and whether that is enough to compare.
    pub events: u64,
    pub enough: bool,
    /// How many others of its kind did enough, and how many of those were
    /// left out for being past the most that are compared.
    pub peers: usize,
    pub peers_left_out: usize,
    /// How alike it is to a peer, usually, and how much that varies.
    /// `None` with too few peers to say.
    pub usual: Option<f64>,
    pub spread: Option<f64>,
    /// The most alike first.
    pub resembles: Vec<Alike>,
    pub takes_turns: Vec<Turns>,
    pub more: bool,
    #[serde(serialize_with = "maybe_time")]
    pub from: Option<i64>,
    #[serde(serialize_with = "maybe_time")]
    pub to: Option<i64>,
}

/// How many spreads beyond the usual a likeness is, for one of `all`
/// (by where it is in it) against all the others but `but`.
fn beyond(all: &[(u32, Raw)], at: usize, likeness: f64) -> f64 {
    let others = all
        .iter()
        .enumerate()
        .filter(|(other, _)| *other != at)
        .map(|(_, (_, raw))| Likeness::of(&all[at].1, raw).overall());
    match usual(others) {
        Some((mean, spread)) => (likeness - mean) / spread,
        None => 0.0,
    }
}

/// Who an entity resembles among its peers, and who it takes turns with:
/// `limit` of each at most.
pub fn resembles_of(graph: &Graph, entity: &Entity, window: Window, limit: usize) -> Resembles {
    let mut found = Resembles {
        entity: entity.to_string(),
        known: false,
        events: 0,
        enough: false,
        peers: 0,
        peers_left_out: 0,
        usual: None,
        spread: None,
        resembles: Vec::new(),
        takes_turns: Vec::new(),
        more: false,
        from: window.from,
        to: window.to,
    };
    let Some(id) = graph.id(entity) else {
        return found;
    };
    found.known = true;
    let mine = raw(graph, id, window);
    found.events = mine.events;
    found.enough = mine.events >= FEWEST_EVENTS;
    if !found.enough {
        return found;
    }
    let (mut all, left_out) = peers(graph, entity.kind, window);
    found.peers_left_out = left_out;
    // The one asked about is compared whether or not it is among the
    // busiest.
    let at = match all.iter().position(|(peer, _)| *peer == id) {
        Some(at) => at,
        None => {
            all.push((id, mine));
            all.len() - 1
        }
    };
    found.peers = all.len() - 1;
    let name = |peer: u32| graph.entities[peer as usize].to_string();
    for (other, (peer, raw)) in all.iter().enumerate() {
        if other == at {
            continue;
        }
        if let Some(fit) = Fit::of(&all[at].1, raw).filter(Fit::turns) {
            found.takes_turns.push(Turns {
                with: name(*peer),
                days: fit.days,
                correlation: fit.correlation,
                together: fit.together,
                alone: fit.alone,
                events: raw.events,
            });
        }
    }
    found.takes_turns.sort_by(|a, b| {
        a.correlation
            .total_cmp(&b.correlation)
            .then_with(|| a.with.cmp(&b.with))
    });
    found.more = found.takes_turns.len() > limit;
    found.takes_turns.truncate(limit);
    if found.peers < FEWEST_PEERS {
        return found;
    }
    let likenesses: Vec<(usize, Likeness)> = all
        .iter()
        .enumerate()
        .filter(|(other, _)| *other != at)
        .map(|(other, (_, raw))| (other, Likeness::of(&all[at].1, raw)))
        .collect();
    let Some((mean, spread)) = usual(likenesses.iter().map(|(_, one)| one.overall())) else {
        return found;
    };
    found.usual = Some(mean);
    found.spread = Some(spread);
    for (other, likeness) in likenesses {
        let overall = likeness.overall();
        let mine = (overall - mean) / spread;
        if mine < BEYOND {
            continue;
        }
        // And it is as far beyond what is usual for the other.
        let theirs = beyond(&all, other, overall);
        if theirs < BEYOND {
            continue;
        }
        found.resembles.push(Alike {
            with: name(all[other].0),
            likeness: overall,
            hours: likeness.hours,
            mix: likeness.mix,
            beyond: mine,
            beyond_for_it: theirs,
            events: all[other].1.events,
        });
    }
    found.resembles.sort_by(|a, b| {
        b.likeness
            .total_cmp(&a.likeness)
            .then_with(|| a.with.cmp(&b.with))
    });
    found.more |= found.resembles.len() > limit;
    found.resembles.truncate(limit);
    found
}

/// Why two are tied by how they act.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum How {
    /// They act alike beyond what the peers of each do.
    Alike { likeness: f64, beyond: f64 },
    /// The busy days of each are the quiet days of the other.
    Turns { correlation: f64, days: usize },
}

/// Two entities that resemble each other or take turns: the first named
/// is the lesser.
#[derive(Debug, Clone, PartialEq)]
pub struct Pair {
    pub a: Entity,
    pub b: Entity,
    pub how: How,
}

/// Every two of a kind that resemble each other or take turns, for
/// finding rings (DESIGN 7.3). In the order of their names.
pub fn all(graph: &Graph, kind: Kind, window: Window) -> Vec<Pair> {
    let (all, _) = peers(graph, kind, window);
    let mut pairs = Vec::new();
    let mut push = |a: u32, b: u32, how: How| {
        let (a, b) = (&graph.entities[a as usize], &graph.entities[b as usize]);
        let (a, b) = if a <= b { (a, b) } else { (b, a) };
        pairs.push(Pair {
            a: a.clone(),
            b: b.clone(),
            how,
        });
    };
    // What is usual for each, and then which pairs are beyond it for both.
    let n = all.len();
    let mut sums = vec![(0.0f64, 0.0f64); n];
    for i in 0..n {
        for j in i + 1..n {
            let overall = Likeness::of(&all[i].1, &all[j].1).overall();
            for at in [i, j] {
                sums[at].0 += overall;
                sums[at].1 += overall * overall;
            }
            if let Some(fit) = Fit::of(&all[i].1, &all[j].1).filter(Fit::turns) {
                let how = How::Turns {
                    correlation: fit.correlation,
                    days: fit.days,
                };
                push(all[i].0, all[j].0, how);
            }
        }
    }
    if n > FEWEST_PEERS {
        let others = (n - 1) as f64;
        let usual: Vec<(f64, f64)> = sums
            .iter()
            .map(|(sum, squares)| {
                let mean = sum / others;
                let spread = (squares / others - mean * mean).max(0.0).sqrt();
                (mean, spread.max(0.01))
            })
            .collect();
        for i in 0..n {
            for j in i + 1..n {
                let overall = Likeness::of(&all[i].1, &all[j].1).overall();
                let mine = (overall - usual[i].0) / usual[i].1;
                let theirs = (overall - usual[j].0) / usual[j].1;
                if mine >= BEYOND && theirs >= BEYOND {
                    let how = How::Alike {
                        likeness: overall,
                        beyond: mine.min(theirs),
                    };
                    push(all[i].0, all[j].0, how);
                }
            }
        }
    }
    pairs.sort_by(|x, y| (&x.a, &x.b).cmp(&(&y.a, &y.b)));
    pairs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Row;

    const T: i64 = 20_000 * DAY;

    fn did(graph: &mut Graph, who: &str, day: i64, hour: i64, count: u64) {
        let time = T + day * DAY + hour * HOUR;
        assert!(graph.add(&Row {
            time,
            within: 60_000_000,
            subject: Entity::parse(who).unwrap(),
            predicate: Predicate::AuthenticatedTo,
            object: Entity::parse("host:web-1").unwrap(),
            outcome: Outcome::Succeeded,
            count,
            first: time,
            last: time,
            derivation: "test/logins".to_string(),
            version: "v".to_string(),
            reads: "[]".to_string(),
            uid: format!("{who} {time}"),
            subject_was: None,
            object_was: None,
        }));
    }

    /// Fourteen accounts that each log in at an hour of their own, every
    /// day for ten days; and ann and bob, who both log in at three.
    fn office() -> Graph {
        let mut graph = Graph::default();
        for day in 0..10 {
            for peer in 0..12 {
                did(&mut graph, &format!("user:p{peer}"), day, peer * 2, 3);
            }
            did(&mut graph, "user:ann", day, 3, 3);
            did(&mut graph, "user:bob", day, 3, 2);
        }
        graph
    }

    fn user(name: &str) -> Entity {
        Entity::new(Kind::User, name).unwrap()
    }

    #[test]
    fn a_profile_says_when_and_what_and_how_much() {
        let mut graph = office();
        let time = T + 2 * DAY + 5 * HOUR;
        assert!(graph.add(&Row {
            time,
            within: 60_000_000,
            subject: user("ann"),
            predicate: Predicate::Used,
            object: Entity::parse("address:10.0.0.5").unwrap(),
            outcome: Outcome::Failed,
            count: 4,
            first: time,
            last: time + 9,
            derivation: "test/used".to_string(),
            version: "v".to_string(),
            reads: "[]".to_string(),
            uid: "ann used".to_string(),
            subject_was: None,
            object_was: None,
        }));
        let found = profile_of(&graph, &user("ann"), Window::default());
        assert!(found.known);
        assert_eq!(found.events, 34);
        assert_eq!(found.refused, 4);
        assert_eq!((found.active_days, found.others), (10, 2));
        assert_eq!(found.hours[3], 30);
        assert_eq!(found.hours[5], 4);
        assert_eq!(found.hours_of, 34);
        assert_eq!(found.weekdays.iter().sum::<u64>(), 34);
        assert_eq!(found.first, Some(T + 3 * HOUR));
        assert_eq!(found.last, Some(T + 9 * DAY + 3 * HOUR));
        assert_eq!(
            found.did[0],
            Did {
                predicate: "authenticated_to",
                to: "host",
                outcome: "succeeded",
                count: 30
            }
        );
        assert_eq!(found.did[1].predicate, "used");
        assert_eq!(found.days.len(), 10);
        assert_eq!(found.days[2].count, 7);
        assert_eq!(found.days[0].day, day(20_000));
        // Of two days only.
        let two = Window {
            from: Some(T + DAY),
            to: Some(T + 3 * DAY),
        };
        assert_eq!(profile_of(&graph, &user("ann"), two).events, 10);
        let nobody = profile_of(&graph, &user("zed"), Window::default());
        assert!(!nobody.known);
        assert_eq!(nobody.events, 0);
    }

    #[test]
    fn two_that_keep_the_same_odd_hours_resemble_each_other_and_the_rest_do_not() {
        let graph = office();
        let found = resembles_of(&graph, &user("ann"), Window::default(), 10);
        assert!(found.known && found.enough);
        assert_eq!(found.peers, 13);
        assert_eq!(found.resembles.len(), 1, "{found:?}");
        let bob = &found.resembles[0];
        assert_eq!(bob.with, "user:bob");
        assert!(bob.likeness > 0.999, "{bob:?}");
        assert_eq!(bob.hours, Some(1.0));
        assert!(bob.beyond >= BEYOND && bob.beyond_for_it >= BEYOND);
        assert_eq!(bob.events, 20);
        assert!(found.takes_turns.is_empty());
        // One that keeps an hour of its own resembles nobody: what is
        // alike in it and the others is alike in them all.
        let found = resembles_of(&graph, &user("p4"), Window::default(), 10);
        assert_eq!(found.peers, 13);
        assert!(found.resembles.is_empty(), "{found:?}");
        assert!(found.usual.unwrap() > 0.49 && found.usual.unwrap() < 0.51);
        // And the pair is the one pair there is.
        let pairs = all(&graph, Kind::User, Window::default());
        assert_eq!(pairs.len(), 1, "{pairs:?}");
        assert_eq!(
            (pairs[0].a.to_string(), pairs[0].b.to_string()),
            ("user:ann".into(), "user:bob".into())
        );
        assert!(matches!(pairs[0].how, How::Alike { .. }));
    }

    #[test]
    fn too_little_or_too_few_peers_and_nobody_resembles_anybody() {
        let mut graph = Graph::default();
        for day in 0..10 {
            did(&mut graph, "user:ann", day, 3, 3);
            did(&mut graph, "user:bob", day, 3, 3);
            did(&mut graph, "user:cy", day, 9, 1);
        }
        let found = resembles_of(&graph, &user("ann"), Window::default(), 10);
        assert!(found.enough);
        assert_eq!(found.peers, 1);
        assert_eq!(found.usual, None);
        assert!(found.resembles.is_empty());
        let found = resembles_of(&graph, &user("cy"), Window::default(), 10);
        assert!(!found.enough);
        assert_eq!(found.events, 10);
        assert!(all(&graph, Kind::User, Window::default()).is_empty());
    }

    #[test]
    fn two_whose_busy_days_are_each_other_s_quiet_days_take_turns() {
        let mut graph = Graph::default();
        for day in 0..20 {
            // cy and dee work alternate days; eve works every day.
            let (early, late) = if day % 2 == 0 { (9, 1) } else { (1, 9) };
            did(&mut graph, "user:cy", day, 10, early);
            did(&mut graph, "user:dee", day, 10, late);
            did(&mut graph, "user:eve", day, 10, 5);
        }
        let found = resembles_of(&graph, &user("cy"), Window::default(), 10);
        assert_eq!(found.takes_turns.len(), 1, "{found:?}");
        let dee = &found.takes_turns[0];
        assert_eq!(dee.with, "user:dee");
        assert_eq!(dee.days, 20);
        assert!(dee.correlation < -0.99);
        assert!(dee.together < 0.01 && dee.alone > 0.7, "{dee:?}");
        assert!(
            resembles_of(&graph, &user("eve"), Window::default(), 10)
                .takes_turns
                .is_empty()
        );
        let pairs = all(&graph, Kind::User, Window::default());
        assert_eq!(pairs.len(), 1);
        assert!(matches!(pairs[0].how, How::Turns { days: 20, .. }));
    }
}
