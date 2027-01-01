//! Rings against working them out by hand: whatever a few accounts used
//! and did to each other, the rings found are the sets that joining every
//! two tied by a half gives. No account is in two, every ring is two at
//! least, every tie in one is between two of its members and comes to
//! what its parts do, and a ring that stands is found again at least as
//! large as it was.
#![no_main]

use std::collections::{BTreeMap, BTreeSet};

use arbitrary::Arbitrary;
use helios_graph::rings::{EACH, JOIN, find};
use helios_graph::{Entity, Graph, Kind, Outcome, Predicate, Row, Window};
use libfuzzer_sys::fuzz_target;

const MINUTE: i64 = 60_000_000;
const BEGAN: i64 = 500 * 24 * 60 * MINUTE;
const ACCOUNTS: u8 = 12;

#[derive(Arbitrary, Debug)]
struct Edge {
    account: u8,
    /// A thing, or with `to_account` another account.
    other: u8,
    to_account: bool,
    worked: bool,
    wrote: bool,
}

#[derive(Arbitrary, Debug)]
struct Input {
    edges: Vec<Edge>,
}

fn account(at: u8) -> Entity {
    Entity::new(Kind::User, &format!("u{:02}", at % ACCOUNTS)).unwrap()
}

fn thing(at: u8) -> Entity {
    Entity::new(Kind::Key, &format!("k{}", at % 9)).unwrap()
}

/// The sets that joining pairs gives, of two or more.
fn joined(pairs: &BTreeSet<(String, String)>) -> BTreeSet<BTreeSet<String>> {
    let mut sets: Vec<BTreeSet<String>> = Vec::new();
    for (a, b) in pairs {
        let mut one: BTreeSet<String> = [a.clone(), b.clone()].into();
        let (with, without): (Vec<_>, Vec<_>) = sets
            .into_iter()
            .partition(|set| set.contains(a) || set.contains(b));
        for set in with {
            one.extend(set);
        }
        sets = without;
        sets.push(one);
    }
    sets.into_iter().collect()
}

fuzz_target!(|input: Input| {
    if input.edges.len() > 60 {
        return;
    }
    let mut graph = Graph::default();
    let mut carried: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut did: BTreeSet<(String, String, bool)> = BTreeSet::new();
    for (at, edge) in input.edges.iter().enumerate() {
        let subject = account(edge.account);
        let (predicate, object) = match edge.to_account {
            true => (
                if edge.wrote {
                    Predicate::Wrote
                } else {
                    Predicate::Read
                },
                account(edge.other),
            ),
            false => (Predicate::Used, thing(edge.other)),
        };
        let outcome = if edge.worked {
            Outcome::Succeeded
        } else {
            Outcome::Failed
        };
        let time = BEGAN + at as i64 * MINUTE;
        assert!(graph.add(&Row {
            time,
            within: MINUTE,
            subject: subject.clone(),
            predicate,
            object: object.clone(),
            outcome,
            count: 1,
            first: time,
            last: time,
            derivation: "fuzz/did".to_string(),
            version: "v".to_string(),
            reads: "[]".to_string(),
            uid: format!("{at}"),
            subject_was: None,
            object_was: None,
        }));
        if !edge.worked {
            continue;
        }
        match edge.to_account {
            true if subject != object => {
                did.insert((subject.to_string(), object.to_string(), edge.wrote));
            }
            true => {}
            false => {
                carried
                    .entry(object.to_string())
                    .or_default()
                    .insert(subject.to_string());
            }
        }
    }
    // By hand: what ties each two comes to.
    let mut weights: BTreeMap<(String, String), f64> = BTreeMap::new();
    for carriers in carried.values() {
        if !(2..=5).contains(&carriers.len()) {
            continue;
        }
        for a in carriers {
            for b in carriers.iter().filter(|b| a < *b) {
                *weights.entry((a.clone(), b.clone())).or_default() +=
                    1.0 / (carriers.len() - 1) as f64;
            }
        }
    }
    for (a, b, wrote) in &did {
        if a < b && did.contains(&(b.clone(), a.clone(), *wrote)) {
            *weights.entry((a.clone(), b.clone())).or_default() += EACH;
        }
    }
    let pairs: BTreeSet<(String, String)> = weights
        .iter()
        .filter(|(_, weight)| **weight >= JOIN - 1e-9)
        .map(|(pair, _)| pair.clone())
        .collect();
    let wanted = joined(&pairs);

    let found = find(&graph, Window::default(), &|_, _| false);
    assert_eq!(found.too_large, 0);
    assert_eq!(found.tied, weights.len());
    assert_eq!(found.joined, pairs.len());
    let rings: BTreeSet<BTreeSet<String>> = found
        .rings
        .iter()
        .map(|ring| ring.members.iter().cloned().collect())
        .collect();
    assert_eq!(rings, wanted, "{found:?}");
    let mut seen = BTreeSet::new();
    for ring in &found.rings {
        assert!(ring.members.len() >= 2);
        assert!(ring.members.is_sorted());
        for member in &ring.members {
            assert!(seen.insert(member.clone()), "{member} is in two rings");
        }
        for bond in &ring.bonds {
            assert!(bond.a < bond.b);
            assert!(ring.members.contains(&bond.a) && ring.members.contains(&bond.b));
            let by_hand = weights[&(bond.a.clone(), bond.b.clone())];
            assert!(
                (bond.weight - by_hand).abs() < 1e-9,
                "{bond:?} against {by_hand}"
            );
        }
        for mark in &ring.marks {
            let carriers = &carried[mark];
            let of_ring = carriers
                .iter()
                .filter(|carrier| ring.members.contains(carrier))
                .count();
            assert!(
                of_ring >= 2,
                "{mark} marks a ring two of which do not carry it"
            );
        }
    }

    // With those standing, each is found again, and no smaller.
    let standing = |a: &str, b: &str| {
        found
            .rings
            .iter()
            .any(|ring| ring.members.iter().any(|m| m == a) && ring.members.iter().any(|m| m == b))
    };
    let again = find(&graph, Window::default(), &standing);
    for ring in &found.rings {
        assert!(
            again.rings.iter().any(|later| ring
                .members
                .iter()
                .all(|member| later.members.contains(member))),
            "{ring:?} did not stand in {again:?}"
        );
    }
});
