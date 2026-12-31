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

use crate::aggregate::{Counts, Group, Measured, Seen, Telling};
use crate::define::{Change, Definition, Kind};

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
}

/// What is held for one key: an open span, or something known.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Held {
    group: Group,
    /// For silence: whether it has been told of as silent.
    silent: bool,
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
                        Kind::Aggregate => {}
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
}
