//! Walks that respect time (DESIGN 7.4).
//!
//! A walk follows edges from an entity, and an edge can be followed only
//! after the one before it: what a host did at noon did not follow from a
//! login to it at one. That rule is what keeps "what followed from this"
//! from reaching the whole estate, and it is why this is not a question
//! for a general graph engine.
//!
//! Forward, a walk finds for each entity the earliest it could have been
//! reached, within so many steps: what followed. Backward, the latest an
//! entity could have set out and still have reached where the walk began:
//! how it came about. A path is the forward walk, stopped at one entity.
//!
//! What is known of an edge is the stretches it was seen in: the count,
//! and the first and the last time, exactly. Where a walk must take an
//! edge from the middle of a stretch, the time it gives is the nearest
//! that is certain, and it says so.

use std::collections::HashMap;

use serde::Serialize;

use crate::graph::{Graph, Key, Stretch, Window, time};
use crate::{Entity, Outcome, Predicate};

/// How many steps a walk takes unless it is asked for another number, and
/// the most it may be asked for.
pub const USUAL_DEPTH: usize = 4;
pub const MOST_DEPTH: usize = 8;
/// How many entities a walk gives unless asked, and the most.
pub const USUAL_REACHED: usize = 100;
pub const MOST_REACHED: usize = 1000;
/// The most edges one walk reads. Past it the walk stops and says it is
/// not whole.
const MOST_READ: usize = 500_000;

/// Which way a walk goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// What followed: each step later than the last.
    Forward,
    /// How it came about: each step earlier.
    Backward,
}

impl Way {
    pub fn named(name: &str) -> Option<Way> {
        match name {
            "forward" => Some(Way::Forward),
            "backward" => Some(Way::Backward),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Way::Forward => "forward",
            Way::Backward => "backward",
        }
    }
}

/// Which edges a walk may follow.
#[derive(Debug, Clone, Copy)]
pub struct Follow<'a> {
    /// Forward, nothing before `from` is followed and nothing at or after
    /// `to`; backward the same. A walk forward begins at `from`, and one
    /// backward at `to`.
    pub window: Window,
    /// Only what went one of these ways. Any way, where there are none.
    pub outcomes: &'a [Outcome],
    /// Only these things done. Anything, where there are none.
    pub predicates: &'a [Predicate],
    /// How many steps at most.
    pub depth: usize,
}

/// One step of a walk: the edge an entity was reached by.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Step {
    /// How many steps from where the walk began this is.
    pub depth: usize,
    pub subject: String,
    pub predicate: &'static str,
    pub object: String,
    pub outcome: &'static str,
    /// When: forward, the earliest the edge could have been followed;
    /// backward, the latest.
    #[serde(serialize_with = "time")]
    pub at: i64,
    /// The edge was seen many times in a stretch the walk entered part
    /// way through, and only the first and the last of them are kept:
    /// `at` is the one that is certain, and the real one may be nearer.
    pub approximate: bool,
}

/// What a walk found.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Walk {
    pub entity: String,
    /// Whether the graph holds the entity at all.
    pub known: bool,
    pub way: &'static str,
    /// For each entity reached, the step it was reached by: forward the
    /// earliest first, backward the latest first.
    pub steps: Vec<Step>,
    /// There is more than was given: more entities than were asked for,
    /// or the walk read as many edges as it may and stopped.
    pub more: bool,
    /// The walk stopped at its depth with somewhere still to go.
    pub deeper: bool,
}

/// Whether one entity could have reached another, and how.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Path {
    pub subject: String,
    pub object: String,
    /// Whether the graph holds both.
    pub known: bool,
    pub found: bool,
    /// The steps, in order, each later than the one before. The path that
    /// arrives earliest, and not the one with the fewest steps.
    pub steps: Vec<Step>,
    /// Whether the whole of what could be followed was read. Where it
    /// was not, no path found is not no path.
    pub whole: bool,
    /// No path was found within the depth, and there was further to go.
    pub deeper: bool,
}

/// An entity as a walk reached it.
#[derive(Debug, Clone, Copy)]
struct Reached {
    entity: u32,
    at: i64,
    approximate: bool,
    depth: usize,
    /// The edge it was reached by, and where from: none for the start.
    by: Option<(Key, usize)>,
}

struct Found {
    /// Every way an entity was reached that was better than the last.
    reached: Vec<Reached>,
    /// The best of them for each entity.
    best: HashMap<u32, usize>,
    /// As many edges were read as may be.
    cut: bool,
    deeper: bool,
}

/// The nearest time an edge could have been followed, at or after `t`
/// and before `to`: and whether that is only the nearest that is certain.
fn after(stretches: &[Stretch], t: i64, to: Option<i64>) -> Option<(i64, bool)> {
    let mut best: Option<(i64, bool)> = None;
    for stretch in stretches {
        let found = if stretch.last < t {
            continue;
        } else if stretch.first >= t {
            (stretch.first, false)
        } else {
            // The first was too early and the last was not. With two in
            // the stretch the last is the next; with more, one between
            // may have been.
            (stretch.last, stretch.count > 2)
        };
        if to.is_some_and(|to| found.0 >= to) {
            continue;
        }
        if best.is_none_or(|(at, _)| found.0 < at) {
            best = Some(found);
        }
    }
    best
}

/// The same, backward: at or before `t`, and not before `from`.
fn before(stretches: &[Stretch], t: i64, from: Option<i64>) -> Option<(i64, bool)> {
    let mut best: Option<(i64, bool)> = None;
    for stretch in stretches {
        let found = if stretch.first > t {
            continue;
        } else if stretch.last <= t {
            (stretch.last, false)
        } else {
            (stretch.first, stretch.count > 2)
        };
        if from.is_some_and(|from| found.0 < from) {
            continue;
        }
        if best.is_none_or(|(at, _)| found.0 > at) {
            best = Some(found);
        }
    }
    best
}

impl Graph {
    /// Follows edges from one entity, a step at a time, so that what is
    /// found for each entity is the best within the depth: the earliest
    /// it could be reached going forward, the latest it could have set
    /// out going backward. With `until`, nothing is followed from where
    /// that one could no longer be reached any sooner.
    fn follow(&self, start: u32, way: Way, follow: &Follow<'_>, until: Option<u32>) -> Found {
        let begins = match way {
            Way::Forward => follow.window.from.unwrap_or(i64::MIN),
            Way::Backward => follow.window.to.map_or(i64::MAX, |to| to - 1),
        };
        let mut found = Found {
            reached: vec![Reached {
                entity: start,
                at: begins,
                approximate: false,
                depth: 0,
                by: None,
            }],
            best: HashMap::from([(start, 0)]),
            cut: false,
            deeper: false,
        };
        let wanted = |key: &Key| {
            (follow.outcomes.is_empty() || follow.outcomes.contains(&key.outcome))
                && (follow.predicates.is_empty() || follow.predicates.contains(&key.predicate))
        };
        let better = |new: i64, old: i64| match way {
            Way::Forward => new < old,
            Way::Backward => new > old,
        };
        let mut frontier = vec![0usize];
        let mut read = 0usize;
        for depth in 1..=follow.depth + 1 {
            let mut next = Vec::new();
            for from in std::mem::take(&mut frontier) {
                let here = found.reached[from];
                // Something better was found for it in the same step, and
                // is gone from there instead. What was found for it in
                // this step is a step further on, and does not stand in:
                // from here there may be one step more to take.
                let best = found.best[&here.entity];
                if best != from && found.reached[best].depth <= here.depth {
                    continue;
                }
                if until
                    .and_then(|until| found.best.get(&until))
                    .is_some_and(|best| !better(here.at, found.reached[*best].at))
                {
                    continue;
                }
                let keys: Box<dyn Iterator<Item = Key> + '_> = match way {
                    Way::Forward => Box::new(
                        self.edges
                            .range(Key::lowest(here.entity)..=Key::highest(here.entity))
                            .map(|(key, _)| *key),
                    ),
                    Way::Backward => Box::new(
                        self.into
                            .range(
                                (here.entity, Key::lowest(0))
                                    ..=(here.entity, Key::highest(u32::MAX)),
                            )
                            .map(|(_, key)| *key),
                    ),
                };
                for key in keys {
                    let other = match way {
                        Way::Forward => key.object,
                        Way::Backward => key.subject,
                    };
                    if other == here.entity || other == start || !wanted(&key) {
                        continue;
                    }
                    read += 1;
                    if read > MOST_READ {
                        found.cut = true;
                        return found;
                    }
                    let stretches = &self.edges[&key];
                    let taken = match way {
                        Way::Forward => after(stretches, here.at, follow.window.to),
                        Way::Backward => before(stretches, here.at, follow.window.from),
                    };
                    let Some((at, approximate)) = taken else {
                        continue;
                    };
                    if found
                        .best
                        .get(&other)
                        .is_some_and(|best| !better(at, found.reached[*best].at))
                    {
                        continue;
                    }
                    // One step past the depth is looked at and not taken:
                    // to say there was further to go.
                    if depth > follow.depth {
                        found.deeper = true;
                        continue;
                    }
                    found.reached.push(Reached {
                        entity: other,
                        at,
                        approximate,
                        depth,
                        by: Some((key, from)),
                    });
                    found.best.insert(other, found.reached.len() - 1);
                    next.push(found.reached.len() - 1);
                }
            }
            if next.is_empty() {
                break;
            }
            frontier = next;
        }
        found
    }

    fn step(&self, reached: &Reached) -> Option<Step> {
        let (key, _) = reached.by?;
        Some(Step {
            depth: reached.depth,
            subject: self.entities[key.subject as usize].to_string(),
            predicate: key.predicate.as_str(),
            object: self.entities[key.object as usize].to_string(),
            outcome: key.outcome.as_str(),
            at: reached.at,
            approximate: reached.approximate,
        })
    }

    /// What followed from an entity, or how it came about: every entity
    /// a walk from it reaches, with the step it was reached by, `limit`
    /// of them at most.
    pub fn walk(&self, entity: &Entity, way: Way, follow: &Follow<'_>, limit: usize) -> Walk {
        let mut walk = Walk {
            entity: entity.to_string(),
            known: false,
            way: way.as_str(),
            steps: Vec::new(),
            more: false,
            deeper: false,
        };
        let Some(start) = self.id(entity) else {
            return walk;
        };
        walk.known = true;
        let found = self.follow(start, way, follow, None);
        let mut reached: Vec<&Reached> = found
            .best
            .values()
            .map(|at| &found.reached[*at])
            .filter(|reached| reached.by.is_some())
            .collect();
        reached.sort_by_key(|reached| {
            let order = match way {
                Way::Forward => reached.at,
                Way::Backward => reached.at.saturating_neg(),
            };
            (order, reached.depth, reached.entity)
        });
        walk.more = found.cut || reached.len() > limit;
        walk.deeper = found.deeper;
        walk.steps = reached
            .into_iter()
            .take(limit)
            .filter_map(|reached| self.step(reached))
            .collect();
        walk
    }

    /// Whether there is a path of real interactions from one entity to
    /// another, each step later than the one before, and which.
    pub fn path(&self, subject: &Entity, object: &Entity, follow: &Follow<'_>) -> Path {
        let mut path = Path {
            subject: subject.to_string(),
            object: object.to_string(),
            known: false,
            found: false,
            steps: Vec::new(),
            whole: true,
            deeper: false,
        };
        let (Some(from), Some(to)) = (self.id(subject), self.id(object)) else {
            return path;
        };
        path.known = true;
        if from == to {
            return path;
        }
        let found = self.follow(from, Way::Forward, follow, Some(to));
        path.whole = !found.cut;
        let Some(mut at) = found.best.get(&to).copied() else {
            path.deeper = found.deeper;
            return path;
        };
        path.found = true;
        while let Some((_, from)) = found.reached[at].by {
            path.steps.extend(self.step(&found.reached[at]));
            at = from;
        }
        path.steps.reverse();
        path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Kind, Row};

    const T: i64 = 1_800_000_000_000_000;
    const MINUTE: i64 = 60_000_000;

    fn entity(text: &str) -> Entity {
        Entity::parse(text).unwrap()
    }

    /// An edge seen `count` times in one minute's stretch: first at
    /// `first` and last at `last`, in minutes after `T`.
    fn row(
        subject: &str,
        object: &str,
        outcome: Outcome,
        first: i64,
        last: i64,
        count: u64,
    ) -> Row {
        let (subject, object) = (entity(subject), entity(object));
        Row {
            time: T + first * MINUTE,
            within: (last - first + 1) * MINUTE,
            predicate: match (subject.kind, object.kind) {
                (Kind::Host, _) => Predicate::ConnectedTo,
                _ => Predicate::AuthenticatedTo,
            },
            uid: format!("{subject}{object}{outcome:?}{first}"),
            subject,
            object,
            outcome,
            count,
            first: T + first * MINUTE,
            last: T + last * MINUTE,
            derivation: "test/edges".to_string(),
            version: "v".to_string(),
            reads: "[]".to_string(),
            subject_was: None,
            object_was: None,
        }
    }

    /// An address logs in to `web` at minute 10; `web` connects to `db`
    /// at 5 (before) and at 20 (after), and to `cache` at 8 only; `db`
    /// connects to `vault` at 30, and was refused at `hr` at 25.
    fn estate() -> Graph {
        let mut graph = Graph::default();
        let ok = Outcome::Succeeded;
        for row in [
            row("address:198.51.100.7", "host:web", ok, 10, 10, 1),
            row("host:web", "host:db", ok, 5, 5, 1),
            row("host:web", "host:db", ok, 20, 20, 1),
            row("host:web", "host:cache", ok, 8, 8, 1),
            row("host:db", "host:vault", ok, 30, 30, 1),
            row("host:db", "host:hr", Outcome::Denied, 25, 25, 1),
            row("address:203.0.113.9", "host:vault", ok, 40, 40, 1),
        ] {
            assert!(graph.add(&row));
        }
        graph
    }

    fn any(depth: usize) -> Follow<'static> {
        Follow {
            window: Window::default(),
            outcomes: &[],
            predicates: &[],
            depth,
        }
    }

    fn reached(walk: &Walk) -> Vec<(&str, i64, usize)> {
        walk.steps
            .iter()
            .map(|step| {
                let other = match walk.way {
                    "forward" => step.object.as_str(),
                    _ => step.subject.as_str(),
                };
                (other, (step.at - T) / MINUTE, step.depth)
            })
            .collect()
    }

    #[test]
    fn what_followed_is_only_what_came_after() {
        let graph = estate();
        let walk = graph.walk(&entity("address:198.51.100.7"), Way::Forward, &any(4), 10);
        assert!(walk.known);
        // The cache was connected to before the login, and did not follow
        // from it. The refusal at hr is a step like any other.
        assert_eq!(
            reached(&walk),
            [
                ("host:web", 10, 1),
                ("host:db", 20, 2),
                ("host:hr", 25, 3),
                ("host:vault", 30, 3),
            ]
        );
        assert!(!walk.more && !walk.deeper);
        assert_eq!(walk.steps[2].outcome, "denied");
        // Only what worked.
        let worked = Follow {
            outcomes: &[Outcome::Succeeded],
            ..any(4)
        };
        let walk = graph.walk(&entity("address:198.51.100.7"), Way::Forward, &worked, 10);
        assert_eq!(reached(&walk).len(), 3);
        // Two steps, and there was further to go; one entity, and more.
        let walk = graph.walk(&entity("address:198.51.100.7"), Way::Forward, &any(2), 10);
        assert_eq!(reached(&walk).len(), 2);
        assert!(walk.deeper && !walk.more);
        let walk = graph.walk(&entity("address:198.51.100.7"), Way::Forward, &any(4), 1);
        assert_eq!(reached(&walk), [("host:web", 10, 1)]);
        assert!(walk.more);
        // From a time on, and before another.
        let late = Follow {
            window: Window {
                from: Some(T + 6 * MINUTE),
                to: Some(T + 30 * MINUTE),
            },
            ..any(4)
        };
        let walk = graph.walk(&entity("host:web"), Way::Forward, &late, 10);
        assert_eq!(
            reached(&walk),
            [("host:cache", 8, 1), ("host:db", 20, 1), ("host:hr", 25, 2)]
        );
        // Something the graph does not hold.
        let walk = graph.walk(&entity("host:nowhere"), Way::Forward, &any(4), 10);
        assert!(!walk.known && walk.steps.is_empty());
    }

    #[test]
    fn how_it_came_about_is_only_what_came_before() {
        let graph = estate();
        let walk = graph.walk(&entity("host:vault"), Way::Backward, &any(4), 10);
        // The other address logged in to the vault itself, last of all.
        // Behind the database is the web host at twenty, and behind that
        // the login at ten: the connection at five is too early to be
        // how, but the web host's is the latest that is not.
        assert_eq!(
            reached(&walk),
            [
                ("address:203.0.113.9", 40, 1),
                ("host:db", 30, 1),
                ("host:web", 20, 2),
                ("address:198.51.100.7", 10, 3),
            ]
        );
        // As of before the second address came.
        let early = Follow {
            window: Window {
                from: None,
                to: Some(T + 35 * MINUTE),
            },
            ..any(4)
        };
        let walk = graph.walk(&entity("host:vault"), Way::Backward, &early, 10);
        assert_eq!(reached(&walk).len(), 3);
    }

    #[test]
    fn a_path_is_steps_each_later_than_the_last() {
        let graph = estate();
        let from = entity("address:198.51.100.7");
        let path = graph.path(&from, &entity("host:vault"), &any(4));
        assert!(path.known && path.found && path.whole);
        let steps: Vec<(&str, &str, i64)> = path
            .steps
            .iter()
            .map(|step| {
                (
                    step.subject.as_str(),
                    step.object.as_str(),
                    (step.at - T) / MINUTE,
                )
            })
            .collect();
        assert_eq!(
            steps,
            [
                ("address:198.51.100.7", "host:web", 10),
                ("host:web", "host:db", 20),
                ("host:db", "host:vault", 30),
            ]
        );
        // The cache was reached before the login: there are edges all the
        // way, and no path.
        let path = graph.path(&from, &entity("host:cache"), &any(4));
        assert!(path.known && !path.found && path.whole && !path.deeper);
        // Too far for two steps, and it says there was further to go.
        let path = graph.path(&from, &entity("host:vault"), &any(2));
        assert!(!path.found && path.deeper);
        // Nothing gets to hr by what worked.
        let worked = Follow {
            outcomes: &[Outcome::Succeeded],
            ..any(4)
        };
        assert!(!graph.path(&from, &entity("host:hr"), &worked).found);
        assert!(graph.path(&from, &entity("host:hr"), &any(4)).found);
        assert!(!graph.path(&from, &entity("host:nowhere"), &any(4)).known);
    }

    #[test]
    fn a_stretch_entered_part_way_gives_the_time_that_is_certain() {
        let mut graph = Graph::default();
        let ok = Outcome::Succeeded;
        // Forty connections from minute 0 to minute 50, of which only the
        // first and the last are kept; and the login at twenty.
        graph.add(&row("address:198.51.100.7", "host:web", ok, 20, 20, 1));
        graph.add(&row("host:web", "host:db", ok, 0, 50, 40));
        let walk = graph.walk(&entity("address:198.51.100.7"), Way::Forward, &any(4), 10);
        assert_eq!(reached(&walk), [("host:web", 20, 1), ("host:db", 50, 2)]);
        assert!(!walk.steps[0].approximate);
        assert!(walk.steps[1].approximate);
        // With two in the stretch the last is the next, and is exact.
        let mut graph = Graph::default();
        graph.add(&row("address:198.51.100.7", "host:web", ok, 20, 20, 1));
        graph.add(&row("host:web", "host:db", ok, 0, 50, 2));
        let walk = graph.walk(&entity("address:198.51.100.7"), Way::Forward, &any(4), 10);
        assert!(!walk.steps[1].approximate);
    }

    #[test]
    fn a_later_and_nearer_way_still_counts_where_steps_are_few() {
        let mut graph = Graph::default();
        let ok = Outcome::Succeeded;
        // The database is reached at fifty in one step, and by way of the
        // cache at thirty in two. The vault follows at sixty either way:
        // in two steps by the first, in three by the second.
        graph.add(&row("host:web", "host:cache", ok, 10, 10, 1));
        graph.add(&row("host:web", "host:db", ok, 50, 50, 1));
        graph.add(&row("host:cache", "host:db", ok, 30, 30, 1));
        graph.add(&row("host:db", "host:vault", ok, 60, 60, 1));
        let walk = graph.walk(&entity("host:web"), Way::Forward, &any(2), 10);
        assert_eq!(
            reached(&walk),
            [
                ("host:cache", 10, 1),
                ("host:db", 30, 2),
                ("host:vault", 60, 2)
            ]
        );
        let path = graph.path(&entity("host:web"), &entity("host:vault"), &any(2));
        assert!(path.found);
        assert_eq!(path.steps.len(), 2);
        assert_eq!(path.steps[0].at, T + 50 * MINUTE);
    }

    #[test]
    fn the_earliest_way_is_given_though_another_has_fewer_steps() {
        let mut graph = Graph::default();
        let ok = Outcome::Succeeded;
        // Straight to the vault at sixty, or by way of the database by
        // thirty.
        graph.add(&row("host:web", "host:vault", ok, 60, 60, 1));
        graph.add(&row("host:web", "host:db", ok, 10, 10, 1));
        graph.add(&row("host:db", "host:vault", ok, 30, 30, 1));
        let path = graph.path(&entity("host:web"), &entity("host:vault"), &any(4));
        assert_eq!(path.steps.len(), 2);
        assert_eq!(path.steps[1].at, T + 30 * MINUTE);
        // Within one step, the straight way is the only way.
        let path = graph.path(&entity("host:web"), &entity("host:vault"), &any(1));
        assert_eq!(path.steps.len(), 1);
        assert_eq!(path.steps[0].at, T + 60 * MINUTE);
    }
}
