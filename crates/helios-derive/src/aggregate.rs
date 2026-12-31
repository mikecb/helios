//! The aggregate: one event from many alike (DESIGN 6.1).
//!
//! Events are put in windows of a fixed length that begin where the clock
//! says, not where the first event falls: with `within: 5m`, 12:00 to
//! 12:05, then 12:05 to 12:10. Each window of each key is a group, and a
//! group that meets `when` is an event.
//!
//! Adding an event to a group gives the same group whatever order events
//! come in, so nothing here waits to put them in order. What does depend on
//! the order is the first telling of a group that can be told early, which
//! says what was known when `when` was first met; the telling when the
//! window closes does not.

use std::collections::{BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::define::{COUNT, Definition, MOST_DISTINCT, Measure};

/// One event, as much of it as a group takes.
pub struct Seen<'a> {
    pub key: Vec<String>,
    /// When it happened.
    pub time: i64,
    /// When Helios received it.
    pub logged: i64,
    /// A value for each measure, in the order of their names.
    pub measured: &'a [Measured],
    /// A value for each carried column, likewise.
    pub carried: &'a [Option<String>],
}

#[derive(Debug, Clone)]
pub enum Measured {
    Nothing,
    Text(String),
    Number(f64),
}

/// The value of a carried column in the earliest and the latest event that
/// has one. Where two events are of one instant, the lesser value is the
/// first and the greater the last, so that the order they came in does not
/// decide it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Carried {
    pub first: Option<(i64, String)>,
    pub last: Option<(i64, String)>,
}

/// One window of one key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Group {
    pub key: Vec<String>,
    /// Where its window begins.
    pub window: i64,
    pub count: u64,
    /// When its earliest and latest events happened.
    pub first: i64,
    pub last: i64,
    /// For each measure that counts different values, those seen.
    pub distinct: Vec<BTreeSet<String>>,
    /// Which of those stopped counting at [`MOST_DISTINCT`].
    pub full: Vec<bool>,
    pub sums: Vec<f64>,
    pub carried: Vec<Carried>,
    /// How many times it has been told of.
    pub told: u32,
}

impl Group {
    /// What each measure has come to, in the order of their names.
    pub fn measures(&self, definition: &Definition) -> Vec<f64> {
        definition
            .measures
            .values()
            .enumerate()
            .map(|(at, measure)| match measure {
                Measure::Distinct(_) => self.distinct[at].len() as f64,
                Measure::Sum(_) => self.sums[at],
            })
            .collect()
    }

    fn holds(&self, definition: &Definition) -> bool {
        let measures = self.measures(definition);
        definition.when.iter().all(|(name, bound)| {
            let value = if name == COUNT {
                self.count as f64
            } else {
                let at = definition.measures.keys().position(|m| m == name);
                at.map_or(0.0, |at| measures[at])
            };
            bound.holds(value)
        })
    }
}

/// A group to be told of.
#[derive(Debug, Clone, PartialEq)]
pub struct Telling {
    pub group: Group,
    /// Whether its window is still open.
    pub open: bool,
    /// When it is told: for a window that closed, when it did.
    pub at: i64,
}

/// What has become of the events a derivation read, since start.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    /// Events of the datasets it reads.
    pub read: u64,
    /// Those `where` took.
    pub picked: u64,
    /// Those left out for having no value in a column of the key.
    pub without_key: u64,
    /// Those received after their window had closed.
    pub late: u64,
    /// Those received in time whose window was closed before they were
    /// reached. There should be none.
    pub missed: u64,
    /// Those left out because the most groups were already held.
    pub over: u64,
    /// Events made.
    pub made: u64,
    /// Events that could not be written as the derivation says.
    pub failed: u64,
}

/// A derivation's groups.
#[derive(Default)]
pub struct State {
    groups: HashMap<(Vec<String>, i64), Group>,
    /// Every window that ends, with its wait, at or before this is closed.
    closed_through: i64,
    pub counts: Counts,
}

/// The state as it is kept across a restart.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Kept {
    pub closed_through: i64,
    pub groups: Vec<Group>,
}

impl State {
    pub fn held(&self) -> usize {
        self.groups.len()
    }

    /// Adds one event. Returns its group where that is now to be told of
    /// for the first time, its window still open.
    pub fn add(&mut self, definition: &Definition, seen: Seen<'_>) -> Option<Telling> {
        let within = definition.within.0;
        let window = seen.time.div_euclid(within) * within;
        let closes = window
            .saturating_add(within)
            .saturating_add(definition.wait().0);
        if closes <= seen.logged {
            self.counts.late += 1;
            return None;
        }
        if closes <= self.closed_through {
            self.counts.missed += 1;
            return None;
        }
        let held = self.groups.len();
        let group = match self.groups.entry((seen.key, window)) {
            std::collections::hash_map::Entry::Occupied(at) => at.into_mut(),
            std::collections::hash_map::Entry::Vacant(_) if held >= definition.most() => {
                self.counts.over += 1;
                return None;
            }
            std::collections::hash_map::Entry::Vacant(at) => {
                let key = at.key().0.clone();
                at.insert(Group {
                    key,
                    window,
                    count: 0,
                    first: seen.time,
                    last: seen.time,
                    distinct: vec![BTreeSet::new(); definition.measures.len()],
                    full: vec![false; definition.measures.len()],
                    sums: vec![0.0; definition.measures.len()],
                    carried: vec![Carried::default(); definition.carry.len()],
                    told: 0,
                })
            }
        };
        group.count += 1;
        group.first = group.first.min(seen.time);
        group.last = group.last.max(seen.time);
        for (at, measured) in seen.measured.iter().enumerate() {
            match measured {
                Measured::Nothing => {}
                Measured::Text(value) => {
                    if group.distinct[at].len() < MOST_DISTINCT {
                        group.distinct[at].insert(value.clone());
                    } else if !group.distinct[at].contains(value) {
                        group.full[at] = true;
                    }
                }
                Measured::Number(value) => group.sums[at] += value,
            }
        }
        for (at, value) in seen.carried.iter().enumerate() {
            let Some(value) = value else { continue };
            let this = (seen.time, value.clone());
            let carried = &mut group.carried[at];
            if carried.first.as_ref().is_none_or(|first| this < *first) {
                carried.first = Some(this.clone());
            }
            if carried.last.as_ref().is_none_or(|last| this > *last) {
                carried.last = Some(this);
            }
        }
        if group.told == 0 && definition.can_be_told_early() && group.holds(definition) {
            group.told = 1;
            return Some(Telling {
                group: group.clone(),
                open: true,
                at: seen.logged,
            });
        }
        None
    }

    /// Closes every window that ended, with its wait, at or before `now`.
    /// Returns those that are events, the earliest first.
    pub fn close(&mut self, definition: &Definition, now: i64) -> Vec<Telling> {
        self.closed_through = self.closed_through.max(now);
        let closes = |window: i64| {
            window
                .saturating_add(definition.within.0)
                .saturating_add(definition.wait().0)
        };
        let mut due: Vec<(Vec<String>, i64)> = self
            .groups
            .keys()
            .filter(|(_, window)| closes(*window) <= now)
            .cloned()
            .collect();
        due.sort_by(|a, b| (a.1, &a.0).cmp(&(b.1, &b.0)));
        let mut tellings = Vec::new();
        for at in due {
            let Some(mut group) = self.groups.remove(&at) else {
                continue;
            };
            // One told of while it was open is told of again as it ended,
            // whether or not it would be an event if it were new: what was
            // said of it has to be finished.
            if group.told > 0 || group.holds(definition) {
                group.told += 1;
                let at = closes(group.window);
                tellings.push(Telling {
                    group,
                    open: false,
                    at,
                });
            }
        }
        tellings
    }

    pub fn keep(&self) -> Kept {
        let mut groups: Vec<Group> = self.groups.values().cloned().collect();
        groups.sort_by(|a, b| (a.window, &a.key).cmp(&(b.window, &b.key)));
        Kept {
            closed_through: self.closed_through,
            groups,
        }
    }

    pub fn restore(&mut self, kept: Kept) {
        self.closed_through = kept.closed_through;
        self.groups = kept
            .groups
            .into_iter()
            .map(|group| ((group.key.clone(), group.window), group))
            .collect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: i64 = 60_000_000;

    fn definition(when: &str, most: usize) -> Definition {
        Definition::read(&format!(
            "title: t\nkind: aggregate\ndataset: made\nreads: read\nkey:\n  user: user.name\n\
             within: 5m\nwait: 1m\nmost: {most}\nmeasures:\n  ports:\n    distinct: port\n  bytes:\n    sum: bytes\n\
             carry:\n  host: host\nwhen:\n{when}\nemit: .class_uid = 0\n"
        ))
        .unwrap()
    }

    fn seen<'a>(
        user: &str,
        time: i64,
        measured: &'a [Measured],
        carried: &'a [Option<String>],
    ) -> Seen<'a> {
        Seen {
            key: vec![user.to_string()],
            time,
            logged: time,
            measured,
            carried,
        }
    }

    fn port(port: &str, bytes: f64) -> [Measured; 2] {
        // In the order of the measures' names: bytes, then ports.
        [Measured::Number(bytes), Measured::Text(port.to_string())]
    }

    #[test]
    fn a_group_is_told_once_when_it_is_met_and_once_when_it_ends() {
        let d = definition("  count:\n    gte: 3", 10);
        let mut state = State::default();
        let host = [Some("a".to_string())];
        assert!(
            state
                .add(&d, seen("jo", MINUTE, &port("22", 1.0), &host))
                .is_none()
        );
        assert!(
            state
                .add(&d, seen("jo", 2 * MINUTE, &port("23", 2.0), &host))
                .is_none()
        );
        let told = state
            .add(&d, seen("jo", 3 * MINUTE, &port("22", 4.0), &host))
            .unwrap();
        assert!(told.open);
        assert_eq!((told.group.count, told.group.told), (3, 1));
        // More of the same says nothing more until the window ends.
        assert!(
            state
                .add(&d, seen("jo", 4 * MINUTE, &port("24", 8.0), &host))
                .is_none()
        );
        // Another's events are another group, and too few to be an event.
        assert!(
            state
                .add(&d, seen("al", MINUTE, &port("22", 1.0), &host))
                .is_none()
        );

        // The window ends at five minutes and is kept open one more.
        assert!(state.close(&d, 6 * MINUTE - 1).is_empty());
        let ended = state.close(&d, 6 * MINUTE);
        assert_eq!(ended.len(), 1);
        let group = &ended[0].group;
        assert!(!ended[0].open);
        assert_eq!(ended[0].at, 6 * MINUTE);
        assert_eq!((group.count, group.told), (4, 2));
        assert_eq!((group.first, group.last), (MINUTE, 4 * MINUTE));
        assert_eq!(group.measures(&d), [15.0, 3.0]);
        assert_eq!(state.held(), 0);
    }

    #[test]
    fn the_order_events_come_in_does_not_change_what_a_window_comes_to() {
        let d = definition("  count:\n    gte: 1", 10);
        let events: Vec<(i64, [Measured; 2], [Option<String>; 1])> = vec![
            (3 * MINUTE, port("1", 1.0), [Some("c".into())]),
            (MINUTE, port("2", 2.0), [Some("b".into())]),
            (MINUTE, port("1", 4.0), [Some("a".into())]),
            (4 * MINUTE, port("3", 8.0), [None]),
            (4 * MINUTE, port("3", 16.0), [Some("d".into())]),
        ];
        let run = |order: &[usize]| {
            let mut state = State::default();
            for &at in order {
                let (time, measured, carried) = &events[at];
                state.add(&d, seen("jo", *time, measured, carried));
            }
            state.close(&d, 60 * MINUTE).remove(0).group
        };
        let forwards = run(&[0, 1, 2, 3, 4]);
        assert_eq!(forwards, run(&[4, 3, 2, 1, 0]));
        assert_eq!(forwards, run(&[2, 4, 0, 3, 1]));
        assert_eq!(forwards.carried[0].first, Some((MINUTE, "a".to_string())));
        assert_eq!(
            forwards.carried[0].last,
            Some((4 * MINUTE, "d".to_string()))
        );
    }

    #[test]
    fn what_is_late_or_over_is_counted_and_left_out() {
        let d = definition("  count:\n    gte: 1", 1);
        let mut state = State::default();
        // Received after its window closed.
        let late = Seen {
            key: vec!["jo".into()],
            time: MINUTE,
            logged: 6 * MINUTE,
            measured: &[],
            carried: &[],
        };
        assert!(state.add(&d, late).is_none());
        assert_eq!(state.counts.late, 1);
        // In time, and its window already closed here.
        state.close(&d, 6 * MINUTE);
        assert!(
            state
                .add(&d, seen("jo", 2 * MINUTE, &[], &[None]))
                .is_none()
        );
        assert_eq!(state.counts.missed, 1);
        // One group is the most this may hold.
        assert!(
            state
                .add(&d, seen("jo", 7 * MINUTE, &port("1", 1.0), &[None]))
                .is_some()
        );
        assert!(
            state
                .add(&d, seen("al", 7 * MINUTE, &port("1", 1.0), &[None]))
                .is_none()
        );
        assert_eq!((state.counts.over, state.held()), (1, 1));
    }

    #[test]
    fn a_bound_from_above_is_only_judged_when_the_window_ends() {
        let d = definition("  count:\n    lte: 2", 10);
        let mut state = State::default();
        for minute in 1..=2 {
            assert!(
                state
                    .add(&d, seen("jo", minute * MINUTE, &[], &[None]))
                    .is_none()
            );
        }
        for minute in 1..=3 {
            assert!(
                state
                    .add(&d, seen("al", minute * MINUTE, &[], &[None]))
                    .is_none()
            );
        }
        let ended = state.close(&d, 6 * MINUTE);
        assert_eq!(ended.len(), 1);
        assert_eq!(
            (ended[0].group.key[0].as_str(), ended[0].group.told),
            ("jo", 1)
        );
    }

    #[test]
    fn what_is_kept_is_what_there_was() {
        let d = definition("  count:\n    gte: 2", 10);
        let mut state = State::default();
        state.add(
            &d,
            seen("jo", MINUTE, &port("22", 1.0), &[Some("a".into())]),
        );
        let mut again = State::default();
        again
            .restore(serde_json::from_str(&serde_json::to_string(&state.keep()).unwrap()).unwrap());
        let told = again.add(&d, seen("jo", 2 * MINUTE, &port("23", 1.0), &[None]));
        assert_eq!(told.unwrap().group.count, 2);
    }
}
