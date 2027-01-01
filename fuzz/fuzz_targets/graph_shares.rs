//! What is shared against working it out by hand: whatever a few accounts
//! used and however it went, what one of them shares is what comparing
//! every two accounts' things gives: the same others, through the same
//! things, each weighing one over how many others carry it, and nothing
//! through a thing too many carry or that was only ever refused. And every
//! tie there is says the same as asking each of its two ends.
#![no_main]

use std::collections::{BTreeMap, BTreeSet};

use arbitrary::Arbitrary;
use helios_graph::shares::{Ask, all, shares_of};
use helios_graph::{Entity, Graph, Kind, Outcome, Predicate, Row, Window};
use libfuzzer_sys::fuzz_target;

const MINUTE: i64 = 60_000_000;
const BEGAN: i64 = 500 * 24 * 60 * MINUTE;

#[derive(Arbitrary, Debug)]
struct Edge {
    account: u8,
    thing: u8,
    minute: u8,
    how: u8,
    used: bool,
}

#[derive(Arbitrary, Debug)]
struct Input {
    edges: Vec<Edge>,
    who: u8,
    bound: u8,
    from: Option<u8>,
    to: Option<u8>,
}

fn account(at: u8) -> Entity {
    Entity::new(Kind::User, &format!("u{}", at % 8)).unwrap()
}

fn thing(at: u8) -> Entity {
    match at % 6 < 4 {
        true => Entity::new(Kind::Address, &format!("10.0.0.{}", at % 6)).unwrap(),
        false => Entity::new(Kind::Key, &format!("k{}", at % 6)).unwrap(),
    }
}

fuzz_target!(|input: Input| {
    if input.edges.len() > 80 {
        return;
    }
    let window = Window {
        from: input.from.map(|minute| BEGAN + minute as i64 * MINUTE),
        to: input.to.map(|minute| BEGAN + minute as i64 * MINUTE),
    };
    let inside = |time: i64| {
        window.from.is_none_or(|from| time >= from) && window.to.is_none_or(|to| time < to)
    };
    let bound = (input.bound as usize % 7) + 2;
    let mut graph = Graph::default();
    // For each thing, who used it and it worked, in the time asked about.
    let mut carried: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut known = BTreeSet::new();
    for (at, edge) in input.edges.iter().enumerate() {
        let (subject, object) = (account(edge.account), thing(edge.thing));
        let time = BEGAN + edge.minute as i64 * MINUTE;
        let outcome = Outcome::ALL[edge.how as usize % Outcome::ALL.len()];
        let predicate = match edge.used {
            true => Predicate::Used,
            false => Predicate::AuthenticatedTo,
        };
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
            derivation: "fuzz/used".to_string(),
            version: "v".to_string(),
            reads: "[]".to_string(),
            uid: format!("{at}"),
            subject_was: None,
            object_was: None,
        }));
        known.insert(subject.to_string());
        if edge.used && outcome == Outcome::Succeeded && inside(time) {
            carried
                .entry(object.to_string())
                .or_default()
                .insert(subject.to_string());
        }
    }
    let by_hand = |who: &str| -> BTreeMap<String, BTreeMap<String, usize>> {
        let mut with: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
        for (thing, carriers) in &carried {
            if !carriers.contains(who) || carriers.len() > bound {
                continue;
            }
            for other in carriers.iter().filter(|other| *other != who) {
                with.entry(other.clone())
                    .or_default()
                    .insert(thing.clone(), carriers.len());
            }
        }
        with
    };
    let ask = Ask { window, bound };
    let who = account(input.who);
    let found = shares_of(&graph, &who, ask, 1000);
    assert_eq!(found.known, known.contains(&who.to_string()));
    let wanted = by_hand(&who.to_string());
    let got: BTreeMap<String, BTreeMap<String, usize>> = found
        .shares
        .iter()
        .map(|shared| {
            let through = shared
                .through
                .iter()
                .map(|one| (one.observable.clone(), one.carriers))
                .collect();
            (shared.with.clone(), through)
        })
        .collect();
    assert_eq!(got, wanted, "what {who} shares");
    let mine = carried
        .values()
        .filter(|carriers| carriers.contains(&who.to_string()));
    assert_eq!(found.carries, mine.clone().count());
    assert_eq!(
        found.too_common,
        mine.filter(|carriers| carriers.len() > bound).count()
    );
    let mut last = f64::INFINITY;
    for shared in &found.shares {
        let sum: f64 = shared
            .through
            .iter()
            .map(|one| 1.0 / (one.carriers - 1) as f64)
            .sum();
        assert!((shared.weight - sum).abs() < 1e-9);
        assert!(shared.weight <= last + 1e-9, "the heaviest first");
        last = shared.weight;
        for one in &shared.through {
            assert!(one.both_since <= one.both_until || one.carriers >= 2);
        }
    }
    // Every tie, once, and as each end says it.
    let ties = all(&graph, ask);
    let mut pairs = BTreeSet::new();
    for tie in &ties {
        assert!(tie.a < tie.b);
        assert!(pairs.insert((tie.a.to_string(), tie.b.to_string())));
        let of_a = by_hand(&tie.a.to_string());
        let through: BTreeMap<String, usize> = tie
            .through
            .iter()
            .map(|one| (one.observable.clone(), one.carriers))
            .collect();
        assert_eq!(of_a.get(&tie.b.to_string()), Some(&through));
    }
    let wanted: usize = known.iter().map(|who| by_hand(who).len()).sum();
    assert_eq!(ties.len() * 2, wanted, "every tie has two ends");
});
