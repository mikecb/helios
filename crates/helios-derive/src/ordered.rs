//! The kinds that need their events in the order they happened: the span
//! and the state change (DESIGN 6.1).
//!
//! An aggregate can take events as they come, since adding one to a group
//! gives the same group in any order. A session cannot: whether a logout
//! ends it depends on the login having been seen first. So events for
//! these kinds wait, and are taken in the order of their own times once
//! the records being received are `wait` past them. What is received later
//! than that after it happened is late, and left out.
//!
//! That makes these kinds slower than the aggregate by `wait`: a session
//! is told of as open that long after its first event. It is the price of
//! the same records giving the same events however they arrive.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::aggregate::{Counts, Group, Measured, Part, Seen, Telling};
use crate::define::{Change, Definition, Kind, SOURCES};

/// The most events one derivation holds waiting for their turn. Past it
/// they are left out, and counted.
pub const MOST_WAITING: usize = 1_000_000;

/// How a span ended, or what changed: `outcome` in what `emit` is given.
pub mod outcome {
    /// An event that ends spans ended it.
    pub const ENDED: &str = "ended";
    /// Nothing came for as long as `gap`.
    pub const QUIET: &str = "quiet";
    /// It outlasted `within`, and was closed as it stood.
    pub const UNFINISHED: &str = "unfinished";
    /// Another began for the same key before it ended.
    pub const REPLACED: &str = "replaced";
    pub const APPEARED: &str = "appeared";
    pub const SILENT: &str = "silent";
    pub const RETURNED: &str = "returned";
}

/// What an event does to a span. In this order where two are of one
/// instant: what begins comes before what ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Role {
    Start,
    Other,
    End,
    /// For a sequence: which of its steps the event is, as a bit for each,
    /// and the earliest of them. Of events of one instant, the earlier
    /// step is taken first: what happened in the same second is taken to
    /// have happened in the order the sequence asks for.
    Step {
        first: u8,
        steps: u32,
    },
}

/// One event waiting for its turn.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Waiting {
    key: Vec<String>,
    time: i64,
    role: Role,
    /// The order it arrived in, to keep events of one instant and one role
    /// in it.
    arrived: u64,
    measured: Vec<Measured>,
    carried: Vec<Option<String>>,
    /// Which of the datasets read it is from.
    #[serde(default)]
    source: usize,
}

/// What is held for one key: an open span, something known, the
/// beginnings of a sequence, or the accounts of one occurrence so far.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Held {
    group: Group,
    /// For silence: whether it has been told of as silent.
    silent: bool,
    /// For a sequence: for each number of steps, the events that are its
    /// first so many, in order: of all the ways there are to have come
    /// that far, the one that began last, which has the longest left to
    /// finish in. Empty where the key has not come that far.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    begun: Vec<Vec<Part>>,
    /// For a sequence: when the key's last one ended. None begins in that
    /// same instant, so that no two of a key begin together and each has
    /// an id of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ended: Option<i64>,
}

pub struct Ordered {
    waiting: BTreeMap<(i64, Role, u64), Waiting>,
    arrived: u64,
    /// Every event that happened at or before this has had its turn.
    through: i64,
    held: HashMap<Vec<String>, Held>,
    /// When each key held is next to be looked at with no event of its own:
    /// to end its span, to call it silent, or to forget it.
    due: BTreeSet<(i64, Vec<String>)>,
    /// When the first event taken happened: what learning is counted from.
    began: Option<i64>,
}

impl Default for Ordered {
    fn default() -> Self {
        Ordered {
            waiting: BTreeMap::new(),
            arrived: 0,
            through: i64::MIN,
            held: HashMap::new(),
            due: BTreeSet::new(),
            began: None,
        }
    }
}

/// The same, as it is kept across a restart.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Kept {
    waiting: Vec<Waiting>,
    through: Option<i64>,
    held: Vec<Held>,
    began: Option<i64>,
}

/// How long something that went silent is remembered, in lengths of the
/// silence that made it so, before it is forgotten and never returns.
const FORGET_AFTER: i64 = 30;

impl Ordered {
    pub fn held(&self) -> usize {
        self.held.len()
    }

    /// How many events are waiting for their turn.
    pub fn waiting(&self) -> usize {
        self.waiting.len()
    }

    /// Takes an event in, to have its turn when the clock is past it.
    pub fn push(
        &mut self,
        definition: &Definition,
        counts: &mut Counts,
        seen: Seen<'_>,
        role: Role,
    ) {
        if seen.logged.saturating_sub(seen.time) > definition.wait().0 {
            counts.late += 1;
            return;
        }
        if seen.time <= self.through {
            counts.missed += 1;
            return;
        }
        if self.waiting.len() >= MOST_WAITING {
            counts.over += 1;
            return;
        }
        self.arrived += 1;
        self.waiting.insert(
            (seen.time, role, self.arrived),
            Waiting {
                key: seen.key,
                time: seen.time,
                role,
                arrived: self.arrived,
                measured: seen.measured.to_vec(),
                carried: seen.carried.to_vec(),
                source: seen.source,
            },
        );
    }

    /// Gives every event that happened `wait` or more before `now` its
    /// turn, in order, then looks at what is due with no event of its own.
    /// Returns what is to be told of.
    pub fn advance(
        &mut self,
        definition: &Definition,
        counts: &mut Counts,
        now: i64,
    ) -> Vec<Telling> {
        let through = now.saturating_sub(definition.wait().0);
        if through <= self.through {
            return Vec::new();
        }
        let mut out = Vec::new();
        loop {
            let event = self.waiting.first_key_value().map(|(at, _)| at.0);
            let due = self.due.first().map(|(at, _)| *at);
            // What is due at or before an event is seen to before it: a
            // span that went quiet ten minutes ago is not carried on by
            // what happens now.
            match (
                event.filter(|at| *at <= through),
                due.filter(|at| *at <= through),
            ) {
                (None, None) => break,
                (event, Some(due)) if event.is_none_or(|event| due <= event) => {
                    let (at, key) = self.due.pop_first().expect("it was just seen");
                    self.fall_due(definition, &key, at, &mut out);
                }
                _ => {
                    let (_, event) = self.waiting.pop_first().expect("it was just seen");
                    match definition.kind {
                        Kind::Span => self.span(definition, counts, event, &mut out),
                        Kind::StateChange => self.change(definition, counts, event, &mut out),
                        Kind::Sequence => self.step(definition, counts, event, &mut out),
                        Kind::Fusion => self.account(definition, counts, event),
                        Kind::Aggregate | Kind::Interaction | Kind::Binding => {}
                    }
                }
            }
        }
        self.through = through;
        out
    }

    fn span(
        &mut self,
        definition: &Definition,
        counts: &mut Counts,
        event: Waiting,
        out: &mut Vec<Telling>,
    ) {
        let told = event.time.saturating_add(definition.wait().0);
        match (event.role, self.held.contains_key(&event.key)) {
            // Begun twice in one instant, it is begun once: a line logged
            // twice is not two sessions, and two spans of one key that
            // began together would be one id.
            (Role::Start, true) if self.held[&event.key].group.window == event.time => {
                self.add(definition, &event)
            }
            (Role::Start, true) => {
                self.end(definition, &event.key, outcome::REPLACED, told, out);
                self.open(definition, counts, event, out);
            }
            (Role::Start, false) => self.open(definition, counts, event, out),
            (Role::End, true) => {
                self.add(definition, &event);
                self.end(definition, &event.key, outcome::ENDED, told, out);
            }
            (Role::End, false) => counts.unmatched += 1,
            (Role::Other, true) => self.add(definition, &event),
            (Role::Other, false) if definition.starts.is_none() => {
                self.open(definition, counts, event, out)
            }
            (Role::Other, false) => counts.outside += 1,
            // A span's events are none of them steps.
            (Role::Step { .. }, _) => {}
        }
    }

    fn change(
        &mut self,
        definition: &Definition,
        counts: &mut Counts,
        event: Waiting,
        out: &mut Vec<Telling>,
    ) {
        let wait = definition.wait().0;
        let told = event.time.saturating_add(wait);
        let began = *self.began.get_or_insert(event.time);
        match self.held.get(&event.key) {
            Some(held) if held.silent => {
                // It is back. What was said of its silence is finished,
                // under the id that had, and it is known afresh.
                let mut group = held.group.clone();
                group.window = group.last;
                group.first = group.last;
                group.last = event.time;
                group.outcome = Some(outcome::RETURNED.to_string());
                group.told = 2;
                out.push(Telling {
                    group,
                    open: false,
                    at: told,
                });
                self.forget(definition, &event.key);
                self.know(definition, counts, event);
            }
            Some(_) => self.add(definition, &event),
            None => {
                let time = event.time;
                let Some(group) = self.know(definition, counts, event) else {
                    return;
                };
                if definition.change != Some(Change::Appeared) {
                    return;
                }
                // Everything is new to what has only just begun to look.
                if time.saturating_sub(began) < definition.learn().0 {
                    counts.learned += 1;
                    return;
                }
                let mut group = group.clone();
                group.outcome = Some(outcome::APPEARED.to_string());
                group.told = 1;
                out.push(Telling {
                    group,
                    open: false,
                    at: told,
                });
            }
        }
    }

    /// Takes an event that is one or more steps of a sequence.
    ///
    /// A sequence is found wherever its steps happened in order within
    /// `within`, whatever else happened between them and however often a
    /// step was repeated: an attacker who repeats the first step does not
    /// throw it off. For that it is enough to keep, for each number of
    /// steps, the one beginning that started last.
    fn step(
        &mut self,
        definition: &Definition,
        counts: &mut Counts,
        event: Waiting,
        out: &mut Vec<Telling>,
    ) {
        let Role::Step { steps, .. } = event.role else {
            return;
        };
        let is = |at: usize| steps & (1 << at) != 0;
        let last = definition.steps.len() - 1;
        if !self.held.contains_key(&event.key) {
            if !is(0) {
                counts.outside += 1;
                return;
            }
            if self.held.len() >= definition.most() {
                counts.over += 1;
                return;
            }
            let held = Held {
                group: Group::new(definition, event.key.clone(), event.time, event.time),
                silent: false,
                begun: vec![Vec::new(); last],
                ended: None,
            };
            self.due.insert((due(definition, &held), event.key.clone()));
            self.held.insert(event.key.clone(), held);
        }
        let held = self.held.get_mut(&event.key).expect("it is held");
        let begins = is(0) && held.ended != Some(event.time);
        let part = Part {
            time: event.time,
            carried: event.carried.clone(),
        };
        let began = |so_far: &[Part]| so_far.first().map(|part| part.time);
        let mut moved = false;
        // The furthest step first, so that one event is not two steps.
        for at in (0..=last).rev().filter(|at| is(*at)) {
            let so_far = match at {
                0 if !begins => continue,
                0 => vec![part.clone()],
                _ => {
                    let before = &held.begun[at - 1];
                    match began(before) {
                        Some(first) if event.time.saturating_sub(first) <= definition.within.0 => {
                            let mut so_far = before.clone();
                            so_far.push(part.clone());
                            so_far
                        }
                        _ => continue,
                    }
                }
            };
            if at == last {
                // All of it. What the key had begun is used up, and it is
                // remembered only for when this ended.
                self.due.remove(&(due(definition, held), event.key.clone()));
                held.begun = vec![Vec::new(); last];
                held.ended = Some(event.time);
                held.group.last = event.time;
                self.due.insert((due(definition, held), event.key.clone()));
                let key = event.key;
                let mut group = Group::new(definition, key, so_far[0].time, so_far[0].time);
                for part in &so_far {
                    group.take(part.time, &[], &part.carried);
                }
                group.steps = so_far;
                group.told = 1;
                out.push(Telling {
                    group,
                    open: false,
                    at: event.time.saturating_add(definition.wait().0),
                });
                return;
            }
            if began(&held.begun[at]) < began(&so_far) {
                held.begun[at] = so_far;
                moved = true;
            }
        }
        if !moved {
            counts.outside += 1;
            return;
        }
        self.due.remove(&(due(definition, held), event.key.clone()));
        held.group.last = held.group.last.max(event.time);
        self.due.insert((due(definition, held), event.key));
    }

    /// Takes one dataset's account of something into the fusion of them.
    /// The first account of a key opens it, and it takes what comes within
    /// `within` of that: no longer, however many come, so that one thing
    /// that goes on happening is not one event without end.
    fn account(&mut self, definition: &Definition, counts: &mut Counts, event: Waiting) {
        if !self.held.contains_key(&event.key) {
            if self.held.len() >= definition.most() {
                counts.over += 1;
                return;
            }
            let held = Held {
                group: Group::new(definition, event.key.clone(), event.time, event.time),
                silent: false,
                begun: Vec::new(),
                ended: None,
            };
            self.due.insert((due(definition, &held), event.key.clone()));
            self.held.insert(event.key.clone(), held);
        }
        let held = self.held.get_mut(&event.key).expect("it is held");
        held.group.take(event.time, &event.measured, &event.carried);
        held.group.sources.entry(event.source).or_insert(Part {
            time: event.time,
            carried: event.carried,
        });
    }

    /// What is held for a key has come due with no event of its own.
    fn fall_due(
        &mut self,
        definition: &Definition,
        key: &[String],
        at: i64,
        out: &mut Vec<Telling>,
    ) {
        let wait = definition.wait().0;
        let Some(held) = self.held.get(key) else {
            return;
        };
        // Only by the time it now has: one it had before an event moved it
        // is nothing.
        if due(definition, held) != at {
            return;
        }
        match (definition.kind, definition.change) {
            (Kind::Fusion, _) => {
                let said = held.group.sources.len() as f64;
                let wanted = definition.when.get(SOURCES);
                let Some(mut group) = self.forget(definition, key) else {
                    return;
                };
                if wanted.is_none_or(|bound| bound.holds(said)) {
                    group.told = 1;
                    out.push(Telling {
                        group,
                        open: false,
                        at: at.saturating_add(wait),
                    });
                }
            }
            (Kind::Span, _) => {
                let why = match definition.gap {
                    Some(gap) if held.group.last.saturating_add(gap.0) < at => outcome::QUIET,
                    _ => outcome::UNFINISHED,
                };
                self.end(definition, key, why, at.saturating_add(wait), out);
            }
            (_, Some(Change::Silent)) if !held.silent => {
                if held.group.count < definition.after() {
                    // It never sent enough to be missed.
                    self.held.remove(key);
                    return;
                }
                let held = self.held.get_mut(key).expect("it was just read");
                held.silent = true;
                let mut group = held.group.clone();
                group.window = group.last;
                group.first = group.last;
                group.outcome = Some(outcome::SILENT.to_string());
                group.told = 1;
                out.push(Telling {
                    group,
                    open: true,
                    at: at.saturating_add(wait),
                });
                let forget = due(definition, held);
                self.due.insert((forget, key.to_vec()));
            }
            // Something not seen for as long as it is remembered, or silent
            // for long enough that it is not coming back.
            _ => {
                self.held.remove(key);
            }
        }
    }

    /// Begins a span. One more than may be held is left out.
    fn open(
        &mut self,
        definition: &Definition,
        counts: &mut Counts,
        event: Waiting,
        out: &mut Vec<Telling>,
    ) {
        let told = event.time.saturating_add(definition.wait().0);
        let Some(group) = self.know(definition, counts, event) else {
            return;
        };
        group.told = 1;
        out.push(Telling {
            group: group.clone(),
            open: true,
            at: told,
        });
    }

    /// Begins holding something for a key, from its first event.
    fn know(
        &mut self,
        definition: &Definition,
        counts: &mut Counts,
        event: Waiting,
    ) -> Option<&mut Group> {
        if self.held.len() >= definition.most() {
            counts.over += 1;
            return None;
        }
        let mut group = Group::new(definition, event.key.clone(), event.time, event.time);
        group.take(event.time, &event.measured, &event.carried);
        let held = Held {
            group,
            silent: false,
            begun: Vec::new(),
            ended: None,
        };
        self.due.insert((due(definition, &held), event.key.clone()));
        let held = self.held.entry(event.key).or_insert(held);
        Some(&mut held.group)
    }

    /// Adds an event to what is held for its key.
    fn add(&mut self, definition: &Definition, event: &Waiting) {
        let Some(held) = self.held.get_mut(&event.key) else {
            return;
        };
        self.due.remove(&(due(definition, held), event.key.clone()));
        held.group.take(event.time, &event.measured, &event.carried);
        self.due.insert((due(definition, held), event.key.clone()));
    }

    fn forget(&mut self, definition: &Definition, key: &[String]) -> Option<Group> {
        let held = self.held.remove(key)?;
        self.due.remove(&(due(definition, &held), key.to_vec()));
        Some(held.group)
    }

    /// Ends the span of a key, and tells of it.
    fn end(
        &mut self,
        definition: &Definition,
        key: &[String],
        why: &str,
        at: i64,
        out: &mut Vec<Telling>,
    ) {
        let Some(mut group) = self.forget(definition, key) else {
            return;
        };
        group.outcome = Some(why.to_string());
        group.told += 1;
        out.push(Telling {
            group,
            open: false,
            at,
        });
    }

    pub fn keep(&self) -> Kept {
        let mut held: Vec<Held> = self.held.values().cloned().collect();
        held.sort_by(|a, b| a.group.key.cmp(&b.group.key));
        Kept {
            waiting: self.waiting.values().cloned().collect(),
            through: (self.through != i64::MIN).then_some(self.through),
            held,
            began: self.began,
        }
    }

    pub fn restore(&mut self, definition: &Definition, kept: Kept) {
        self.arrived = kept.waiting.iter().map(|w| w.arrived).max().unwrap_or(0);
        self.waiting = kept
            .waiting
            .into_iter()
            .map(|waiting| ((waiting.time, waiting.role, waiting.arrived), waiting))
            .collect();
        self.through = kept.through.unwrap_or(i64::MIN);
        self.began = kept.began;
        self.due = kept
            .held
            .iter()
            .map(|held| (due(definition, held), held.group.key.clone()))
            .collect();
        self.held = kept
            .held
            .into_iter()
            .map(|held| (held.group.key.clone(), held))
            .collect();
    }
}

/// When what is held is next to be looked at with no event of its own.
fn due(definition: &Definition, held: &Held) -> i64 {
    let group = &held.group;
    let within = definition.within.0;
    match (definition.kind, definition.change) {
        (Kind::Fusion, _) => group.window.saturating_add(within).saturating_add(1),
        (Kind::Span, _) => {
            let longest = group.window.saturating_add(within);
            match definition.gap {
                Some(gap) => longest.min(group.last.saturating_add(gap.0).saturating_add(1)),
                None => longest,
            }
        }
        (_, Some(Change::Silent)) if held.silent => group
            .last
            .saturating_add(within.saturating_mul(FORGET_AFTER)),
        _ => group.last.saturating_add(within).saturating_add(1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: i64 = 60_000_000;

    fn span(more: &str) -> Definition {
        Definition::read(&format!(
            "title: t\nkind: span\ndataset: made\nreads: read\nkey:\n  user: user.name\n\
             within: 1h\nwait: 1m\n{more}emit: .class_uid = 0\n"
        ))
        .unwrap()
    }

    fn change(more: &str) -> Definition {
        Definition::read(&format!(
            "title: t\nkind: state_change\ndataset: made\nreads: read\nkey:\n  host: host\n\
             wait: 1m\n{more}emit: .class_uid = 0\n"
        ))
        .unwrap()
    }

    fn at(key: &str, minute: i64) -> Seen<'static> {
        Seen {
            key: vec![key.to_string()],
            time: minute * MINUTE,
            logged: minute * MINUTE,
            measured: &[],
            carried: &[],
            source: 0,
        }
    }

    /// What was told of, as (key, outcome or "open", count, first minute,
    /// last minute, revision).
    fn told(tellings: &[Telling]) -> Vec<(String, String, u64, i64, i64, u32)> {
        tellings
            .iter()
            .map(|telling| {
                let group = &telling.group;
                let what = match (&group.outcome, telling.open) {
                    (Some(outcome), _) => outcome.clone(),
                    (None, _) => "open".to_string(),
                };
                (
                    group.key[0].clone(),
                    what,
                    group.count,
                    group.first / MINUTE,
                    group.last / MINUTE,
                    group.told,
                )
            })
            .collect()
    }

    fn row(
        key: &str,
        what: &str,
        count: u64,
        first: i64,
        last: i64,
        told: u32,
    ) -> (String, String, u64, i64, i64, u32) {
        (key.to_string(), what.to_string(), count, first, last, told)
    }

    #[test]
    fn a_span_runs_from_what_starts_it_to_what_ends_it_whatever_order_they_come_in() {
        let d = span(
            "gap: 30m\nstarts:\n  s:\n    a: 1\n  condition: s\nends:\n  e:\n    a: 2\n  condition: e\n",
        );
        let mut state = Ordered::default();
        let mut counts = Counts::default();
        // The end arrives before the start, and something between them last.
        state.push(&d, &mut counts, at("jo", 12), Role::End);
        state.push(&d, &mut counts, at("jo", 10), Role::Start);
        state.push(&d, &mut counts, at("jo", 11), Role::Other);
        // Nothing has its turn until the clock is the wait past it.
        assert!(state.advance(&d, &mut counts, 10 * MINUTE).is_empty());
        let open = state.advance(&d, &mut counts, 11 * MINUTE);
        assert_eq!(told(&open), [row("jo", "open", 1, 10, 10, 1)]);
        assert!(open[0].open);
        let closed = state.advance(&d, &mut counts, 13 * MINUTE);
        assert_eq!(told(&closed), [row("jo", "ended", 3, 10, 12, 2)]);
        assert!(!closed[0].open);
        assert_eq!(state.held(), 0);
        assert!(state.due.is_empty());
    }

    #[test]
    fn a_span_begun_twice_in_one_instant_is_begun_once() {
        let d = span(
            "gap: 30m\nstarts:\n  s:\n    a: 1\n  condition: s\nends:\n  e:\n    a: 2\n  condition: e\n",
        );
        let mut state = Ordered::default();
        let mut counts = Counts::default();
        state.push(&d, &mut counts, at("jo", 10), Role::Start);
        state.push(&d, &mut counts, at("jo", 10), Role::Start);
        state.push(&d, &mut counts, at("jo", 12), Role::End);
        let all = state.advance(&d, &mut counts, 20 * MINUTE);
        assert_eq!(
            told(&all),
            [
                row("jo", "open", 1, 10, 10, 1),
                row("jo", "ended", 3, 10, 12, 2)
            ]
        );
    }

    #[test]
    fn a_span_with_nothing_to_end_it_ends_when_it_goes_quiet_or_runs_too_long() {
        let d = span("gap: 10m\n");
        let mut state = Ordered::default();
        let mut counts = Counts::default();
        for minute in [0, 5, 9] {
            state.push(&d, &mut counts, at("jo", minute), Role::Other);
        }
        // Ten minutes and no more after the last is not yet quiet.
        let so_far = state.advance(&d, &mut counts, 20 * MINUTE);
        assert_eq!(told(&so_far), [row("jo", "open", 1, 0, 0, 1)]);
        let quiet = state.advance(&d, &mut counts, 20 * MINUTE + 2);
        assert_eq!(told(&quiet), [row("jo", "quiet", 3, 0, 9, 2)]);

        // One that never goes quiet is closed at its longest, and what
        // comes next begins another.
        let mut state = Ordered::default();
        for minute in (0..=65).step_by(5) {
            state.push(&d, &mut counts, at("jo", minute), Role::Other);
        }
        let all = state.advance(&d, &mut counts, 67 * MINUTE);
        assert_eq!(
            told(&all),
            [
                row("jo", "open", 1, 0, 0, 1),
                row("jo", "unfinished", 12, 0, 55, 2),
                row("jo", "open", 1, 60, 60, 1),
            ]
        );
        assert_eq!(state.held(), 1);
    }

    #[test]
    fn what_fits_no_span_is_counted_and_a_second_start_replaces_the_first() {
        let d = span(
            "starts:\n  s:\n    a: 1\n  condition: s\nends:\n  e:\n    a: 2\n  condition: e\n",
        );
        let mut state = Ordered::default();
        let mut counts = Counts::default();
        state.push(&d, &mut counts, at("jo", 1), Role::End);
        state.push(&d, &mut counts, at("jo", 2), Role::Other);
        state.push(&d, &mut counts, at("jo", 3), Role::Start);
        state.push(&d, &mut counts, at("jo", 4), Role::Start);
        // Received two minutes after it happened, with a wait of one.
        let mut late = at("jo", 5);
        late.logged += 2 * MINUTE;
        state.push(&d, &mut counts, late, Role::Other);
        let all = state.advance(&d, &mut counts, 10 * MINUTE);
        assert_eq!(
            told(&all),
            [
                row("jo", "open", 1, 3, 3, 1),
                row("jo", "replaced", 1, 3, 3, 2),
                row("jo", "open", 1, 4, 4, 1),
            ]
        );
        assert_eq!((counts.unmatched, counts.outside, counts.late), (1, 1, 1));
        // In time, and its turn has passed.
        state.push(&d, &mut counts, at("jo", 6), Role::Other);
        assert_eq!(counts.missed, 1);
    }

    #[test]
    fn what_appears_is_told_of_once_and_not_while_learning() {
        let d = change("change: appeared\nwithin: 1h\nlearn: 10m\n");
        let mut state = Ordered::default();
        let mut counts = Counts::default();
        state.push(&d, &mut counts, at("old", 0), Role::Other);
        state.push(&d, &mut counts, at("new", 20), Role::Other);
        state.push(&d, &mut counts, at("new", 21), Role::Other);
        let all = state.advance(&d, &mut counts, 30 * MINUTE);
        assert_eq!(told(&all), [row("new", "appeared", 1, 20, 20, 1)]);
        assert_eq!(counts.learned, 1);
        // Forgotten after an hour unseen, it appears again.
        state.push(&d, &mut counts, at("old", 90), Role::Other);
        let all = state.advance(&d, &mut counts, 100 * MINUTE);
        assert_eq!(told(&all), [row("old", "appeared", 1, 90, 90, 1)]);
        assert_eq!(state.held(), 1);
    }

    #[test]
    fn what_goes_silent_is_told_of_and_again_when_it_returns() {
        let d = change("change: silent\nwithin: 10m\nafter: 2\n");
        let mut state = Ordered::default();
        let mut counts = Counts::default();
        for minute in [0, 5, 8] {
            state.push(&d, &mut counts, at("web", minute), Role::Other);
        }
        // Once is not a habit, and its silence nothing.
        state.push(&d, &mut counts, at("once", 1), Role::Other);
        let all = state.advance(&d, &mut counts, 30 * MINUTE);
        assert_eq!(told(&all), [row("web", "silent", 3, 8, 8, 1)]);
        assert!(all[0].open);
        assert_eq!(state.held(), 1);
        state.push(&d, &mut counts, at("web", 40), Role::Other);
        state.push(&d, &mut counts, at("web", 43), Role::Other);
        let back = state.advance(&d, &mut counts, 45 * MINUTE);
        assert_eq!(told(&back), [row("web", "returned", 3, 8, 40, 2)]);
        // The silence is one thing, said twice.
        assert_eq!(all[0].group.window, back[0].group.window);
        // And it can go silent again.
        let again = state.advance(&d, &mut counts, 60 * MINUTE);
        assert_eq!(told(&again), [row("web", "silent", 2, 43, 43, 1)]);
    }

    #[test]
    fn what_is_kept_and_read_back_goes_on_as_it_was() {
        let d = span("gap: 10m\n");
        let mut counts = Counts::default();
        let mut whole = Ordered::default();
        let mut halves = Ordered::default();
        for state in [&mut whole, &mut halves] {
            state.push(&d, &mut counts, at("jo", 0), Role::Other);
            state.push(&d, &mut counts, at("jo", 4), Role::Other);
            state.advance(&d, &mut counts, 2 * MINUTE);
        }
        let kept = serde_json::to_vec(&halves.keep()).unwrap();
        let mut halves = Ordered::default();
        halves.restore(&d, serde_json::from_slice(&kept).unwrap());
        let mut end = |state: &mut Ordered| {
            state.push(&d, &mut counts, at("jo", 6), Role::Other);
            told(&state.advance(&d, &mut counts, 60 * MINUTE))
        };
        assert_eq!(end(&mut halves), end(&mut whole));
    }

    fn sequence(steps: usize) -> Definition {
        let steps: String = (0..steps)
            .map(|at| {
                format!(
                    "  - name: s{at}\n    where:\n      is:\n        a: {at}\n      condition: is\n"
                )
            })
            .collect();
        Definition::read(&format!(
            "title: t\nkind: sequence\ndataset: made\nreads: read\nkey:\n  user: user\n\
             wait: 1m\nwithin: 30m\nsteps:\n{steps}emit: .class_uid = 0\n"
        ))
        .unwrap()
    }

    fn step(at: u8) -> Role {
        Role::Step {
            first: at,
            steps: 1 << at,
        }
    }

    /// The minutes of the steps of each sequence told of.
    fn steps(tellings: &[Telling]) -> Vec<Vec<i64>> {
        tellings
            .iter()
            .map(|telling| {
                assert!(!telling.open);
                assert_eq!(telling.group.told, 1);
                assert_eq!(telling.group.count as usize, telling.group.steps.len());
                telling
                    .group
                    .steps
                    .iter()
                    .map(|s| s.time / MINUTE)
                    .collect()
            })
            .collect()
    }

    #[test]
    fn a_sequence_is_its_steps_in_order_whatever_comes_between_or_arrives_first() {
        let d = sequence(3);
        let mut state = Ordered::default();
        let mut counts = Counts::default();
        // Arriving backwards, with a step out of its place among them.
        state.push(&d, &mut counts, at("jo", 9), step(2));
        state.push(&d, &mut counts, at("jo", 4), step(2));
        state.push(&d, &mut counts, at("jo", 6), step(1));
        state.push(&d, &mut counts, at("jo", 2), step(0));
        // Another's steps are another's.
        state.push(&d, &mut counts, at("sam", 3), step(1));
        state.push(&d, &mut counts, at("sam", 5), step(2));
        assert!(state.advance(&d, &mut counts, 9 * MINUTE).is_empty());
        let made = state.advance(&d, &mut counts, 10 * MINUTE);
        assert_eq!(steps(&made), [[2, 6, 9]]);
        assert_eq!(made[0].group.key, ["jo"]);
        assert_eq!(made[0].at, 10 * MINUTE);
        // It is used up: nothing is told twice, and nothing is held once
        // the key has been quiet as long as a sequence may take.
        assert!(state.advance(&d, &mut counts, 600 * MINUTE).is_empty());
        assert_eq!(state.held(), 0);
        assert!(state.due.is_empty());
        // What was no step of anything begun: sam's two, and jo's early last.
        assert_eq!(counts.outside, 3);
    }

    #[test]
    fn a_sequence_is_not_thrown_off_by_a_step_repeated_and_begins_as_late_as_it_can() {
        let d = sequence(3);
        let mut state = Ordered::default();
        let mut counts = Counts::default();
        // The first step at 0 has run out by the time the last comes at 35.
        // The one at 10 has not, and the second step followed both.
        for (minute, which) in [(0, 0), (10, 0), (12, 1), (35, 2)] {
            state.push(&d, &mut counts, at("jo", minute), step(which));
        }
        let made = state.advance(&d, &mut counts, 60 * MINUTE);
        assert_eq!(steps(&made), [[10, 12, 35]]);

        // Longer than it may take, it is not the sequence.
        for (minute, which) in [(100, 0), (110, 1), (131, 2)] {
            state.push(&d, &mut counts, at("jo", minute), step(which));
        }
        assert!(state.advance(&d, &mut counts, 200 * MINUTE).is_empty());
        // And what was begun is forgotten once it can no longer finish.
        assert_eq!(state.held(), 0);
        assert!(state.due.is_empty());
    }

    #[test]
    fn one_event_is_one_step_and_one_instant_is_taken_in_the_order_asked_for() {
        // Two steps that the same events are: it takes two of them.
        let d = sequence(2);
        let both = Role::Step { first: 0, steps: 3 };
        let mut state = Ordered::default();
        let mut counts = Counts::default();
        state.push(&d, &mut counts, at("jo", 1), both);
        assert!(state.advance(&d, &mut counts, 5 * MINUTE).is_empty());
        state.push(&d, &mut counts, at("jo", 7), both);
        assert_eq!(steps(&state.advance(&d, &mut counts, 9 * MINUTE)), [[1, 7]]);
        // Four of them in one instant are one sequence and not two that
        // began together: no second begins in the instant the first ended.
        let mut state = Ordered::default();
        for _ in 0..4 {
            state.push(&d, &mut counts, at("jo", 3), both);
        }
        state.push(&d, &mut counts, at("jo", 4), both);
        state.push(&d, &mut counts, at("jo", 5), both);
        let made = state.advance(&d, &mut counts, 9 * MINUTE);
        assert_eq!(steps(&made), [[3, 3], [4, 5]]);

        // Steps of the same instant, the later of them arriving first.
        let d = sequence(3);
        let mut state = Ordered::default();
        for which in [2, 1, 0] {
            state.push(&d, &mut counts, at("jo", 20), step(which));
        }
        let made = state.advance(&d, &mut counts, 30 * MINUTE);
        assert_eq!(steps(&made), [[20, 20, 20]]);
    }

    /// Whether the steps happened in order within `within`, ending with the
    /// event at `last`: by trying every way.
    fn in_order(events: &[(i64, usize)], last: usize, count: usize, within: i64) -> Option<i64> {
        fn from(
            events: &[(i64, usize)],
            before: usize,
            step: usize,
            end: i64,
            within: i64,
        ) -> Option<i64> {
            // The latest beginning of steps 0..=step among events[..before].
            (0..before)
                .filter(|at| events[*at].1 == step)
                .filter_map(|at| match step {
                    0 => Some(events[at].0),
                    _ => from(events, at, step - 1, end, within),
                })
                .filter(|began| end - began <= within)
                .max()
        }
        if events[last].1 != count - 1 {
            return None;
        }
        from(events, last, count - 2, events[last].0, within)
    }

    #[test]
    fn a_sequence_is_found_wherever_trying_every_way_finds_one() {
        let d = sequence(3);
        let within = 30;
        // A plain generator: the same events every run.
        let mut seed = 0x9e3779b97f4a7c15u64;
        let mut next = |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        let mut found = 0;
        for _ in 0..400 {
            // Events a minute or more apart, each some step.
            let mut minute = 0;
            let events: Vec<(i64, usize)> = (0..10)
                .map(|_| {
                    minute += 1 + next(12) as i64;
                    (minute, next(3) as usize)
                })
                .collect();
            // The first sequence there is, by trying every way: where it
            // ends, and the latest it could have begun.
            let expected = (0..events.len())
                .find_map(|last| Some((events[last].0, in_order(&events, last, 3, within)?)));
            let mut state = Ordered::default();
            let mut counts = Counts::default();
            // Arriving in another order than they happened.
            let mut order: Vec<usize> = (0..events.len()).collect();
            for at in (1..order.len()).rev() {
                order.swap(at, next(at as u64 + 1) as usize);
            }
            for at in order {
                let (minute, which) = events[at];
                state.push(&d, &mut counts, at_minute("jo", minute), step(which as u8));
            }
            let made = state.advance(&d, &mut counts, 1_000 * MINUTE);
            let first = steps(&made).first().map(|s| (s[2], s[0]));
            assert_eq!(first, expected, "{events:?}");
            found += usize::from(expected.is_some());
            assert_eq!(state.held(), 0);
        }
        // Enough of both to have tested either.
        assert!((50..350).contains(&found), "{found}");
    }

    fn at_minute(key: &str, minute: i64) -> Seen<'static> {
        at(key, minute)
    }

    fn fusion(more: &str) -> Definition {
        Definition::read(&format!(
            "title: t\nkind: fusion\ndataset: made\nreads: [wall, proxy, agent]\nkey:\n  \
             to: to\nwait: 1m\nwithin: 2m\n{more}emit: .class_uid = 0\n"
        ))
        .unwrap()
    }

    fn from(key: &str, minute: i64, source: usize) -> Seen<'static> {
        Seen {
            source,
            ..at(key, minute)
        }
    }

    /// What was fused, as (first minute, last minute, accounts, the
    /// datasets that gave one).
    fn fused(tellings: &[Telling]) -> Vec<(i64, i64, u64, Vec<usize>)> {
        tellings
            .iter()
            .map(|telling| {
                let group = &telling.group;
                assert!(!telling.open);
                assert_eq!(group.told, 1);
                (
                    group.first / MINUTE,
                    group.last / MINUTE,
                    group.count,
                    group.sources.keys().copied().collect(),
                )
            })
            .collect()
    }

    #[test]
    fn accounts_of_one_thing_are_one_event_and_what_goes_on_is_not_one_without_end() {
        let d = fusion("");
        let mut state = Ordered::default();
        let mut counts = Counts::default();
        // Three accounts of one connection, the last arriving first; then
        // the same again every minute, which is other connections.
        state.push(&d, &mut counts, from("db", 12, 2), Role::Other);
        state.push(&d, &mut counts, from("db", 10, 0), Role::Other);
        state.push(&d, &mut counts, from("db", 11, 1), Role::Other);
        state.push(&d, &mut counts, from("db", 11, 1), Role::Other);
        for minute in 13..=17 {
            state.push(&d, &mut counts, from("db", minute, 0), Role::Other);
        }
        // Only one saw the other.
        state.push(&d, &mut counts, from("mail", 10, 1), Role::Other);
        // Told of once it can take no more: its two minutes, and the wait.
        assert!(state.advance(&d, &mut counts, 13 * MINUTE).is_empty());
        let made = state.advance(&d, &mut counts, 13 * MINUTE + 1);
        assert_eq!(
            fused(&made),
            [(10, 12, 4, vec![0, 1, 2]), (10, 10, 1, vec![1])]
        );
        // The first account each gave is the one kept.
        assert_eq!(made[0].group.sources[&1].time, 11 * MINUTE);
        let rest = state.advance(&d, &mut counts, 60 * MINUTE);
        assert_eq!(fused(&rest), [(13, 15, 3, vec![0]), (16, 17, 2, vec![0])]);
        assert_eq!(state.held(), 0);
        assert!(state.due.is_empty());
    }

    #[test]
    fn a_fusion_may_ask_for_more_than_one_account() {
        let d = fusion("when:\n  sources:\n    gte: 2\n");
        let mut state = Ordered::default();
        let mut counts = Counts::default();
        state.push(&d, &mut counts, from("db", 10, 0), Role::Other);
        state.push(&d, &mut counts, from("db", 11, 0), Role::Other);
        state.push(&d, &mut counts, from("mail", 10, 0), Role::Other);
        state.push(&d, &mut counts, from("mail", 12, 2), Role::Other);
        let made = state.advance(&d, &mut counts, 60 * MINUTE);
        assert_eq!(fused(&made), [(10, 12, 2, vec![0, 2])]);
        assert_eq!(made[0].group.key, ["mail"]);
        assert_eq!(state.held(), 0);
    }

    #[test]
    fn a_sequence_begun_and_a_fusion_open_are_kept_and_read_back() {
        let mut counts = Counts::default();
        let d = sequence(3);
        let mut state = Ordered::default();
        state.push(&d, &mut counts, at("jo", 1), step(0));
        state.push(&d, &mut counts, at("jo", 2), step(1));
        state.push(&d, &mut counts, at("jo", 9), step(2));
        state.advance(&d, &mut counts, 5 * MINUTE);
        let kept = serde_json::to_vec(&state.keep()).unwrap();
        let mut back = Ordered::default();
        back.restore(&d, serde_json::from_slice(&kept).unwrap());
        assert_eq!(
            steps(&back.advance(&d, &mut counts, 20 * MINUTE)),
            [[1, 2, 9]]
        );

        let d = fusion("");
        let mut state = Ordered::default();
        state.push(&d, &mut counts, from("db", 10, 0), Role::Other);
        state.push(&d, &mut counts, from("db", 11, 2), Role::Other);
        state.advance(&d, &mut counts, 11 * MINUTE + 1);
        let kept = serde_json::to_vec(&state.keep()).unwrap();
        let mut back = Ordered::default();
        back.restore(&d, serde_json::from_slice(&kept).unwrap());
        let made = back.advance(&d, &mut counts, 20 * MINUTE);
        assert_eq!(fused(&made), [(10, 11, 2, vec![0, 2])]);
    }
}
