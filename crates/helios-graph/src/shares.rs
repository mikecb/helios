//! What entities share that entities rarely share (DESIGN 7.1).
//!
//! An interaction whose predicate is `used` says that its subject acted by
//! means of its object: the address an account came from, the key it
//! presented, the device it was on. Such a thing is an **observable**, and
//! the entities that used one **carry** it. Two entities that carry the
//! same observable share it.
//!
//! Shares counts only the rare. An office's outbound address joins
//! everyone behind it and means nothing, so an observable that more than
//! a few carry joins nobody. The fewer carry it, the more it weighs: one
//! that only two carry weighs one, and one that five carry a quarter.
//!
//! A share accuses nobody. A household shares an address, and one person
//! has two accounts. It is an edge for detection to weigh with the rest.
//!
//! Only use that worked counts. An address that tried three names and was
//! refused each time did not make those three accounts share anything.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::graph::{maybe_time, seen, time};
use crate::{Entity, Graph, Outcome, Predicate, Window};

/// An observable that more than this many carry joins nobody, unless a
/// question says otherwise; and the most it may say.
pub const USUAL_BOUND: usize = 5;
pub const MOST_BOUND: usize = 50;
/// The most observables one entity's are looked through, the latest used.
pub const MOST_CARRIED: usize = 1_000;

/// What shares are asked of.
#[derive(Debug, Clone, Copy)]
pub struct Ask {
    /// The time the use was in.
    pub window: Window,
    /// The most that may carry an observable for it to join any of them.
    pub bound: usize,
}

impl Default for Ask {
    fn default() -> Ask {
        Ask {
            window: Window::default(),
            bound: USUAL_BOUND,
        }
    }
}

/// One thing two entities both used.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Through {
    /// The observable, as `kind:name`.
    pub observable: String,
    /// How many carry it, these two among them.
    pub carriers: usize,
    /// What it weighs: one over how many others carry it.
    pub weight: f64,
    /// When each of the two first and last used it, in the time asked
    /// about: the later of the firsts, since that is when both had, and
    /// the earlier of the lasts.
    #[serde(serialize_with = "time")]
    pub both_since: i64,
    #[serde(serialize_with = "time")]
    pub both_until: i64,
}

/// Another entity, and what it shares with the one asked about.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Shared {
    pub with: String,
    /// What the observables they share weigh together.
    pub weight: f64,
    /// The heaviest first.
    pub through: Vec<Through>,
}

/// What one entity shares, and with whom.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Shares {
    pub entity: String,
    /// Whether the graph holds the entity at all.
    pub known: bool,
    /// How many observables it carries in the time asked about, and how
    /// many of them too many carry to join anybody.
    pub carries: usize,
    pub too_common: usize,
    pub bound: usize,
    /// Those it shares the most with first.
    pub shares: Vec<Shared>,
    /// Whether there were more than were asked for, or more observables
    /// than are looked through.
    pub more: bool,
    #[serde(serialize_with = "maybe_time")]
    pub from: Option<i64>,
    #[serde(serialize_with = "maybe_time")]
    pub to: Option<i64>,
}

/// Two entities and what they share: the first named is the lesser.
#[derive(Debug, Clone, PartialEq)]
pub struct Tie {
    pub a: Entity,
    pub b: Entity,
    pub weight: f64,
    pub through: Vec<Through>,
}

fn weight(carriers: usize) -> f64 {
    1.0 / (carriers.max(2) - 1) as f64
}

/// Who used an observable and it worked, in a window, with when each
/// first and last did.
fn carriers(graph: &Graph, observable: u32, window: Window) -> BTreeMap<u32, (i64, i64)> {
    let mut all: BTreeMap<u32, (i64, i64)> = BTreeMap::new();
    let lowest = (observable, crate::graph::Key::lowest(0));
    for (_, key) in graph
        .into
        .range(lowest..)
        .take_while(|(object, _)| *object == observable)
    {
        if key.predicate != Predicate::Used || key.outcome != Outcome::Succeeded {
            continue;
        }
        let Some(seen) = graph.edges.get(key).and_then(|s| seen(s, window)) else {
            continue;
        };
        all.entry(key.subject)
            .and_modify(|(first, last)| {
                *first = (*first).min(seen.first);
                *last = (*last).max(seen.last);
            })
            .or_insert((seen.first, seen.last));
    }
    all
}

fn through(
    graph: &Graph,
    observable: u32,
    carriers: usize,
    a: (i64, i64),
    b: (i64, i64),
) -> Through {
    Through {
        observable: graph.entities[observable as usize].to_string(),
        carriers,
        weight: weight(carriers),
        both_since: a.0.max(b.0),
        both_until: a.1.min(b.1),
    }
}

fn heaviest_first(through: &mut [Through]) {
    through.sort_by(|a, b| {
        b.weight
            .total_cmp(&a.weight)
            .then_with(|| a.observable.cmp(&b.observable))
    });
}

/// What an entity shares with others, and through what: `limit` of them
/// at most, those it shares the most with.
pub fn shares_of(graph: &Graph, entity: &Entity, ask: Ask, limit: usize) -> Shares {
    let bound = ask.bound.clamp(2, MOST_BOUND);
    let mut found = Shares {
        entity: entity.to_string(),
        known: false,
        carries: 0,
        too_common: 0,
        bound,
        shares: Vec::new(),
        more: false,
        from: ask.window.from,
        to: ask.window.to,
    };
    let Some(id) = graph.id(entity) else {
        return found;
    };
    found.known = true;
    // What it carries, the latest used first.
    let mut carried: BTreeMap<u32, i64> = BTreeMap::new();
    let range = crate::graph::Key::lowest(id)..=crate::graph::Key::highest(id);
    for (key, stretches) in graph.edges.range(range) {
        if key.predicate != Predicate::Used || key.outcome != Outcome::Succeeded {
            continue;
        }
        if let Some(seen) = seen(stretches, ask.window) {
            let last = carried.entry(key.object).or_insert(seen.last);
            *last = (*last).max(seen.last);
        }
    }
    found.carries = carried.len();
    let mut latest: Vec<(u32, i64)> = carried.into_iter().collect();
    latest.sort_by_key(|(observable, last)| (std::cmp::Reverse(*last), *observable));
    found.more = latest.len() > MOST_CARRIED;
    latest.truncate(MOST_CARRIED);
    let mut with: BTreeMap<u32, Vec<Through>> = BTreeMap::new();
    for (observable, _) in latest {
        let all = carriers(graph, observable, ask.window);
        if all.len() > bound {
            found.too_common += 1;
            continue;
        }
        let Some(mine) = all.get(&id).copied() else {
            continue;
        };
        for (other, theirs) in &all {
            if *other != id {
                with.entry(*other).or_default().push(through(
                    graph,
                    observable,
                    all.len(),
                    mine,
                    *theirs,
                ));
            }
        }
    }
    let mut shares: Vec<Shared> = with
        .into_iter()
        .map(|(other, mut through)| {
            heaviest_first(&mut through);
            Shared {
                with: graph.entities[other as usize].to_string(),
                weight: through.iter().map(|one| one.weight).sum(),
                through,
            }
        })
        .collect();
    shares.sort_by(|a, b| {
        b.weight
            .total_cmp(&a.weight)
            .then_with(|| a.with.cmp(&b.with))
    });
    found.more |= shares.len() > limit;
    shares.truncate(limit);
    found.shares = shares;
    found
}

/// Every two entities that share anything, with what: for finding rings
/// (DESIGN 7.3). In the order of their names.
pub fn all(graph: &Graph, ask: Ask) -> Vec<Tie> {
    let bound = ask.bound.clamp(2, MOST_BOUND);
    let mut observables = BTreeSet::new();
    for key in graph.edges.keys() {
        if key.predicate == Predicate::Used && key.outcome == Outcome::Succeeded {
            observables.insert(key.object);
        }
    }
    let mut pairs: BTreeMap<(u32, u32), Vec<Through>> = BTreeMap::new();
    for observable in observables {
        let all = carriers(graph, observable, ask.window);
        if all.len() < 2 || all.len() > bound {
            continue;
        }
        let each: Vec<(u32, (i64, i64))> = all.iter().map(|(id, seen)| (*id, *seen)).collect();
        for (at, (a, first)) in each.iter().enumerate() {
            for (b, second) in &each[at + 1..] {
                pairs.entry((*a, *b)).or_default().push(through(
                    graph,
                    observable,
                    all.len(),
                    *first,
                    *second,
                ));
            }
        }
    }
    let mut ties: Vec<Tie> = pairs
        .into_iter()
        .map(|((a, b), mut through)| {
            heaviest_first(&mut through);
            let (a, b) = (&graph.entities[a as usize], &graph.entities[b as usize]);
            let (a, b) = if a <= b { (a, b) } else { (b, a) };
            Tie {
                a: a.clone(),
                b: b.clone(),
                weight: through.iter().map(|one| one.weight).sum(),
                through,
            }
        })
        .collect();
    ties.sort_by(|x, y| (&x.a, &x.b).cmp(&(&y.a, &y.b)));
    ties
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Kind, Row};

    const MINUTE: i64 = 60_000_000;
    const T: i64 = 1_800_000_000_000_000;

    fn edge(subject: &str, predicate: Predicate, object: &str, outcome: Outcome, time: i64) -> Row {
        Row {
            time,
            within: MINUTE,
            subject: Entity::parse(subject).unwrap(),
            predicate,
            object: Entity::parse(object).unwrap(),
            outcome,
            count: 1,
            first: time,
            last: time,
            derivation: "test/used".to_string(),
            version: "v".to_string(),
            reads: "[]".to_string(),
            uid: format!("{subject} {object} {time} {}", outcome.as_str()),
            subject_was: None,
            object_was: None,
        }
    }

    fn used(subject: &str, object: &str, time: i64) -> Row {
        edge(subject, Predicate::Used, object, Outcome::Succeeded, time)
    }

    fn graph(rows: &[Row]) -> Graph {
        let mut graph = Graph::default();
        for row in rows {
            assert!(graph.add(row));
        }
        graph
    }

    #[test]
    fn two_that_used_one_rare_thing_share_it_and_a_common_thing_joins_nobody() {
        let mut rows = vec![
            // A laptop only ann and bob come from.
            used("user:ann", "address:10.0.0.7", T),
            used("user:bob", "address:10.0.0.7", T + 5 * MINUTE),
            used("user:ann", "address:10.0.0.7", T + 9 * MINUTE),
            // A key ann, bob and cy present.
            used("user:ann", "key:k1", T),
            used("user:bob", "key:k1", T + MINUTE),
            used("user:cy", "key:k1", T + 2 * MINUTE),
            // dee tried ann's laptop and was refused: that is not use.
            edge(
                "user:dee",
                Predicate::Used,
                "address:10.0.0.7",
                Outcome::Failed,
                T,
            ),
            // And logging in to a host is not carrying it.
            edge(
                "user:ann",
                Predicate::AuthenticatedTo,
                "host:web-1",
                Outcome::Succeeded,
                T,
            ),
            edge(
                "user:eve",
                Predicate::AuthenticatedTo,
                "host:web-1",
                Outcome::Succeeded,
                T,
            ),
        ];
        // The office's address, which everyone comes from.
        for name in ["ann", "bob", "cy", "dee", "eve", "fay"] {
            rows.push(used(&format!("user:{name}"), "address:192.0.2.1", T));
        }
        let graph = graph(&rows);
        let ann = Entity::new(Kind::User, "ann").unwrap();
        let found = shares_of(&graph, &ann, Ask::default(), 10);
        assert!(found.known);
        assert_eq!(found.carries, 3);
        assert_eq!(found.too_common, 1);
        let with: Vec<(&str, f64)> = found
            .shares
            .iter()
            .map(|shared| (shared.with.as_str(), shared.weight))
            .collect();
        assert_eq!(with, [("user:bob", 1.5), ("user:cy", 0.5)]);
        let bob = &found.shares[0].through;
        assert_eq!(bob[0].observable, "address:10.0.0.7");
        assert_eq!((bob[0].carriers, bob[0].weight), (2, 1.0));
        // Both had used it once bob had, and until bob last did.
        assert_eq!(bob[0].both_since, T + 5 * MINUTE);
        assert_eq!(bob[0].both_until, T + 5 * MINUTE);
        assert_eq!((bob[1].observable.as_str(), bob[1].carriers), ("key:k1", 3));
        // With a wider bound the office joins them all, weakly.
        let wide = Ask {
            bound: 6,
            ..Ask::default()
        };
        let found = shares_of(&graph, &ann, wide, 2);
        assert_eq!(found.too_common, 0);
        assert_eq!(found.shares.len(), 2);
        assert!(found.more);
        assert_eq!(found.shares[0].weight, 1.7);
        // Before bob came from the laptop, nobody shared it.
        let early = Ask {
            window: Window {
                from: None,
                to: Some(T + MINUTE + 1),
            },
            ..Ask::default()
        };
        let found = shares_of(&graph, &ann, early, 10);
        assert_eq!(found.shares.len(), 1);
        assert_eq!(found.shares[0].with, "user:bob");
        assert_eq!(found.shares[0].through[0].observable, "key:k1");
        assert_eq!(found.shares[0].through[0].carriers, 2);
        // Every tie there is, once each.
        let ties = all(&graph, Ask::default());
        let named: Vec<(String, String, f64)> = ties
            .iter()
            .map(|tie| (tie.a.to_string(), tie.b.to_string(), tie.weight))
            .collect();
        assert_eq!(
            named,
            [
                ("user:ann".to_string(), "user:bob".to_string(), 1.5),
                ("user:ann".to_string(), "user:cy".to_string(), 0.5),
                ("user:bob".to_string(), "user:cy".to_string(), 0.5),
            ]
        );
        let nobody = Entity::new(Kind::User, "zed").unwrap();
        assert!(!shares_of(&graph, &nobody, Ask::default(), 10).known);
    }
}
