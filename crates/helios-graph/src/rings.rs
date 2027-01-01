//! Rings (DESIGN 7.3): sets of entities bound together more tightly than
//! chance allows.
//!
//! What ties two entities, and how much each counts for:
//!
//! - **They share** a thing few carry ([`crate::shares`]): one over how
//!   many others carry it, so a whole where only the two do, a half where
//!   three do and a quarter where five do. Several things add up.
//! - **Each did to the other** what the other did to it, and it worked:
//!   a half. Two that each approve the other's changes.
//! - **They take turns** ([`crate::profile`]): a half.
//! - **They act alike** beyond what their peers do: a quarter. It is the
//!   least sure of the four, so alone it ties nobody, and it is what
//!   makes up the difference where four or five share one thing.
//!
//! Two are **joined** when what ties them comes to a half. A ring is
//! everything joined to each other, directly or through others, where
//! that is two at least and fifty at most: more is a crowd, and says that
//! something taken for rare was not.
//!
//! A ring that already stands holds more easily than a new one forms:
//! two of its members stay joined while what ties them comes to a quarter.
//! Otherwise a ring of three that share one address would fall apart on
//! the day a fourth came from it, which is the day it matters most.
//!
//! A ring's **marks** are the things its members are joined by sharing.
//! Somebody new who uses one is worth a signal (DESIGN 9.4).
//!
//! Finding rings is a batch over the whole graph: every share, and every
//! two of a kind compared. A ring accuses nobody. The numbers here are
//! guesses.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::graph::seen;
use crate::profile::{self, How};
use crate::shares::{self, Ask, USUAL_BOUND};
use crate::{Entity, Graph, Kind, Outcome, Predicate, Window};

/// What ties two must come to for them to be joined.
pub const JOIN: f64 = 0.5;
/// And for two of a ring that stands to stay joined.
pub const STAY: f64 = 0.25;
/// What each doing to the other what the other did counts for.
pub const EACH: f64 = 0.5;
/// What taking turns counts for.
pub const TURNS: f64 = 0.5;
/// What acting alike counts for.
pub const ALIKE: f64 = 0.25;
/// The most members of a ring.
pub const MOST_MEMBERS: usize = 50;
/// The kinds whose entities are compared for how they act.
pub const COMPARED: [Kind; 3] = [Kind::User, Kind::Service, Kind::Key];

/// One thing that ties two entities.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "because", rename_all = "snake_case")]
pub enum Why {
    /// Both used it, and `carriers` do in all.
    Shares {
        observable: String,
        carriers: usize,
        weight: f64,
    },
    /// Each did it to the other.
    EachDid {
        predicate: &'static str,
        weight: f64,
    },
    TakesTurns {
        correlation: f64,
        days: usize,
        weight: f64,
    },
    ActsAlike {
        likeness: f64,
        beyond: f64,
        weight: f64,
    },
}

impl Why {
    fn weight(&self) -> f64 {
        match self {
            Why::Shares { weight, .. }
            | Why::EachDid { weight, .. }
            | Why::TakesTurns { weight, .. }
            | Why::ActsAlike { weight, .. } => *weight,
        }
    }
}

/// Everything that ties two entities: the first named is the lesser.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Bond {
    pub a: String,
    pub b: String,
    /// What it all comes to.
    pub weight: f64,
    pub why: Vec<Why>,
}

/// A ring as it was found.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Found {
    /// In the order of their names.
    pub members: Vec<String>,
    /// Every tie between two members, those too weak to join them too.
    pub bonds: Vec<Bond>,
    /// The things two members or more are joined by sharing.
    pub marks: Vec<String>,
}

/// What a search for rings found.
#[derive(Debug, Clone, PartialEq, Serialize, Default)]
pub struct Finding {
    /// In the order of their first members.
    pub rings: Vec<Found>,
    /// How many pairs anything tied, and how many of those were joined.
    pub tied: usize,
    pub joined: usize,
    /// How many sets were joined that were too many to be a ring.
    pub too_large: usize,
}

/// Every two of one kind that each did to the other, with success and in
/// the window, what the other did to it.
fn each_did(graph: &Graph, window: Window) -> Vec<(u32, u32, Predicate)> {
    let mut did = BTreeSet::new();
    for (key, stretches) in &graph.edges {
        if key.outcome != Outcome::Succeeded || key.subject == key.object {
            continue;
        }
        let (subject, object) = (
            &graph.entities[key.subject as usize],
            &graph.entities[key.object as usize],
        );
        if subject.kind == object.kind && seen(stretches, window).is_some() {
            did.insert((key.subject, key.object, key.predicate));
        }
    }
    did.iter()
        .filter(|(subject, object, predicate)| {
            subject < object && did.contains(&(*object, *subject, *predicate))
        })
        .copied()
        .collect()
}

/// Which of some things one is in: each points at one before it, or at
/// itself.
fn root(parents: &mut [usize], mut at: usize) -> usize {
    while parents[at] != at {
        parents[at] = parents[parents[at]];
        at = parents[at];
    }
    at
}

/// Every tie there is between two entities, in the window.
fn bonds(graph: &Graph, window: Window) -> BTreeMap<(Entity, Entity), Vec<Why>> {
    let mut all: BTreeMap<(Entity, Entity), Vec<Why>> = BTreeMap::new();
    let ask = Ask {
        window,
        bound: USUAL_BOUND,
    };
    for tie in shares::all(graph, ask) {
        let why = all.entry((tie.a, tie.b)).or_default();
        why.extend(tie.through.into_iter().map(|through| Why::Shares {
            observable: through.observable,
            carriers: through.carriers,
            weight: through.weight,
        }));
    }
    for (a, b, predicate) in each_did(graph, window) {
        let (a, b) = (&graph.entities[a as usize], &graph.entities[b as usize]);
        let pair = if a <= b { (a, b) } else { (b, a) };
        all.entry((pair.0.clone(), pair.1.clone()))
            .or_default()
            .push(Why::EachDid {
                predicate: predicate.as_str(),
                weight: EACH,
            });
    }
    for kind in COMPARED {
        for pair in profile::all(graph, kind, window) {
            let why = match pair.how {
                How::Turns { correlation, days } => Why::TakesTurns {
                    correlation,
                    days,
                    weight: TURNS,
                },
                How::Alike { likeness, beyond } => Why::ActsAlike {
                    likeness,
                    beyond,
                    weight: ALIKE,
                },
            };
            all.entry((pair.a, pair.b)).or_default().push(why);
        }
    }
    all
}

/// The rings there are in a window. `together` says whether two entities
/// are members of one ring that stands, by their names: those stay joined
/// by less than joins two others.
pub fn find(graph: &Graph, window: Window, together: &dyn Fn(&str, &str) -> bool) -> Finding {
    let all: Vec<Bond> = bonds(graph, window)
        .into_iter()
        .map(|((a, b), why)| Bond {
            a: a.to_string(),
            b: b.to_string(),
            weight: why.iter().map(Why::weight).sum(),
            why,
        })
        .collect();
    let mut found = Finding {
        tied: all.len(),
        ..Finding::default()
    };
    // Every entity anything ties, numbered, and each with those it is
    // joined to.
    let names: BTreeSet<String> = all
        .iter()
        .flat_map(|bond| [bond.a.clone(), bond.b.clone()])
        .collect();
    let names: Vec<String> = names.into_iter().collect();
    let at = |name: &str| {
        names
            .binary_search_by(|one| one.as_str().cmp(name))
            .unwrap_or(0)
    };
    let mut parents: Vec<usize> = (0..names.len()).collect();
    // A little slack, so that a half made of parts that do not add up
    // exactly is still a half.
    let comes_to = |weight: f64, wanted: f64| weight >= wanted - 1e-9;
    let is_joined = |bond: &Bond| {
        comes_to(bond.weight, JOIN) || (comes_to(bond.weight, STAY) && together(&bond.a, &bond.b))
    };
    for bond in &all {
        if is_joined(bond) {
            found.joined += 1;
            let (a, b) = (
                root(&mut parents, at(&bond.a)),
                root(&mut parents, at(&bond.b)),
            );
            // The lesser stays the root, so a ring is named by its first.
            parents[a.max(b)] = a.min(b);
        }
    }
    let mut members: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for one in 0..names.len() {
        let of = root(&mut parents, one);
        members.entry(of).or_default().push(one);
    }
    let mut rings: BTreeMap<usize, Found> = BTreeMap::new();
    for (of, members) in &members {
        if members.len() < 2 {
            continue;
        }
        if members.len() > MOST_MEMBERS {
            found.too_large += 1;
            continue;
        }
        rings.insert(
            *of,
            Found {
                members: members.iter().map(|one| names[*one].clone()).collect(),
                bonds: Vec::new(),
                marks: Vec::new(),
            },
        );
    }
    for bond in all {
        let of = root(&mut parents, at(&bond.a));
        if of != root(&mut parents, at(&bond.b)) {
            continue;
        }
        let Some(ring) = rings.get_mut(&of) else {
            continue;
        };
        if is_joined(&bond) {
            for why in &bond.why {
                if let Why::Shares { observable, .. } = why
                    && !ring.marks.contains(observable)
                {
                    ring.marks.push(observable.clone());
                }
            }
        }
        ring.bonds.push(bond);
    }
    found.rings = rings.into_values().collect();
    for ring in &mut found.rings {
        ring.marks.sort();
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Row;

    const MINUTE: i64 = 60_000_000;
    const DAY: i64 = 24 * 60 * MINUTE;
    const T: i64 = 20_000 * DAY;

    fn did(graph: &mut Graph, subject: &str, predicate: Predicate, object: &str, time: i64) {
        assert!(graph.add(&Row {
            time,
            within: MINUTE,
            subject: Entity::parse(subject).unwrap(),
            predicate,
            object: Entity::parse(object).unwrap(),
            outcome: Outcome::Succeeded,
            count: 1,
            first: time,
            last: time,
            derivation: "test/did".to_string(),
            version: "v".to_string(),
            reads: "[]".to_string(),
            uid: format!("{subject} {object} {time}"),
            subject_was: None,
            object_was: None,
        }));
    }

    fn used(graph: &mut Graph, who: &str, what: &str, time: i64) {
        did(graph, who, Predicate::Used, what, time);
    }

    fn nobody(_: &str, _: &str) -> bool {
        false
    }

    #[test]
    fn those_that_share_what_few_carry_are_a_ring_and_what_they_share_marks_it() {
        let mut graph = Graph::default();
        // ann and bob come from one address; bob and cy present one key.
        used(&mut graph, "user:ann", "address:10.0.0.5", T);
        used(&mut graph, "user:bob", "address:10.0.0.5", T + MINUTE);
        used(&mut graph, "user:bob", "key:k1", T);
        used(&mut graph, "user:cy", "key:k1", T + MINUTE);
        // dee and eve come from an address that six do: no ring.
        for who in ["dee", "eve", "f", "g", "h", "i"] {
            used(&mut graph, &format!("user:{who}"), "address:10.9.9.9", T);
        }
        // jo and kim are two of four from one address: a third each, and
        // not joined.
        for who in ["jo", "kim", "lee", "mo"] {
            used(&mut graph, &format!("user:{who}"), "address:10.0.0.7", T);
        }
        let found = find(&graph, Window::default(), &nobody);
        assert_eq!(found.rings.len(), 1, "{found:?}");
        let ring = &found.rings[0];
        assert_eq!(ring.members, ["user:ann", "user:bob", "user:cy"]);
        assert_eq!(ring.marks, ["address:10.0.0.5", "key:k1"]);
        assert_eq!(ring.bonds.len(), 2);
        assert_eq!(
            (ring.bonds[0].a.as_str(), ring.bonds[0].b.as_str()),
            ("user:ann", "user:bob")
        );
        assert_eq!(ring.bonds[0].weight, 1.0);
        assert_eq!(
            ring.bonds[0].why,
            [Why::Shares {
                observable: "address:10.0.0.5".to_string(),
                carriers: 2,
                weight: 1.0
            }]
        );
        // Eight pairs are tied: two of the ring, six among the four.
        assert_eq!((found.tied, found.joined, found.too_large), (8, 2, 0));

        // The four are a ring once they stand as one: a third holds what
        // it does not join.
        let standing = |a: &str, b: &str| {
            let of = ["user:jo", "user:kim", "user:lee", "user:mo"];
            of.contains(&a) && of.contains(&b)
        };
        let found = find(&graph, Window::default(), &standing);
        assert_eq!(found.rings.len(), 2);
        assert_eq!(
            found.rings[1].members,
            ["user:jo", "user:kim", "user:lee", "user:mo"]
        );
        assert_eq!(found.rings[1].marks, ["address:10.0.0.7"]);
        assert_eq!(found.rings[1].bonds.len(), 6);
    }

    #[test]
    fn two_that_each_did_to_the_other_what_the_other_did_are_a_ring() {
        let mut graph = Graph::default();
        did(&mut graph, "user:ann", Predicate::Wrote, "user:bob", T);
        did(
            &mut graph,
            "user:bob",
            Predicate::Wrote,
            "user:ann",
            T + DAY,
        );
        // One way only, and the other way another thing: not each other.
        did(&mut graph, "user:cy", Predicate::Wrote, "user:dee", T);
        did(&mut graph, "user:dee", Predicate::Read, "user:cy", T);
        // Two kinds are not each other's like.
        did(&mut graph, "user:eve", Predicate::ConnectedTo, "host:h", T);
        did(&mut graph, "host:h", Predicate::ConnectedTo, "user:eve", T);
        let found = find(&graph, Window::default(), &nobody);
        assert_eq!(found.rings.len(), 1, "{found:?}");
        assert_eq!(found.rings[0].members, ["user:ann", "user:bob"]);
        assert!(found.rings[0].marks.is_empty());
        assert_eq!(
            found.rings[0].bonds[0].why,
            [Why::EachDid {
                predicate: "wrote",
                weight: EACH
            }]
        );
        // And not where the second was before the time asked about.
        let later = Window {
            from: Some(T + DAY),
            to: None,
        };
        assert!(find(&graph, later, &nobody).rings.is_empty());
    }

    #[test]
    fn more_joined_than_a_ring_can_be_is_no_ring() {
        let mut graph = Graph::default();
        // A chain of sixty, each sharing a key with the next.
        for at in 0..60 {
            used(
                &mut graph,
                &format!("user:u{at:02}"),
                &format!("key:k{at}"),
                T,
            );
            used(
                &mut graph,
                &format!("user:u{:02}", at + 1),
                &format!("key:k{at}"),
                T,
            );
        }
        let found = find(&graph, Window::default(), &nobody);
        assert!(found.rings.is_empty());
        assert_eq!((found.joined, found.too_large), (60, 1));
    }
}
