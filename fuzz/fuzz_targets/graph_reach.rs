//! What is within reach against working it out by hand: whatever was done
//! between a few accounts and hosts, what one of them could get to in so
//! many steps is what following every edge that worked, and every account
//! back from a host it logs in to, finds: the same things, each at its
//! fewest steps, and further to go said just when one step more would find
//! something new.
#![no_main]

use std::collections::{BTreeMap, BTreeSet};

use arbitrary::Arbitrary;
use helios_graph::reach::{Ask, How, reach};
use helios_graph::{Entity, Graph, Kind, Outcome, Predicate, Row};
use libfuzzer_sys::fuzz_target;

const MINUTE: i64 = 60_000_000;
const BEGAN: i64 = 500 * 24 * 60 * MINUTE;
const THINGS: u8 = 10;

#[derive(Arbitrary, Debug)]
struct Edge {
    subject: u8,
    object: u8,
    minute: u8,
    logs_in: bool,
    failed: bool,
}

#[derive(Arbitrary, Debug)]
struct Input {
    edges: Vec<Edge>,
    start: u8,
    depth: u8,
}

/// The first four are accounts and the rest hosts.
fn thing(at: u8) -> Entity {
    let at = at % THINGS;
    match at < 4 {
        true => Entity::new(Kind::User, &format!("u{at}")).unwrap(),
        false => Entity::new(Kind::Host, &format!("h{at}")).unwrap(),
    }
}

fn by_hand(
    ways: &BTreeSet<(String, String)>,
    start: &str,
    depth: usize,
) -> BTreeMap<String, usize> {
    let mut steps = BTreeMap::from([(start.to_string(), 0)]);
    let mut last = vec![start.to_string()];
    for step in 1..=depth {
        let mut next = Vec::new();
        for (from, to) in ways {
            if last.contains(from) && !steps.contains_key(to) {
                steps.insert(to.clone(), step);
                next.push(to.clone());
            }
        }
        last = next;
    }
    steps.remove(start);
    steps
}

fuzz_target!(|input: Input| {
    if input.edges.len() > 60 {
        return;
    }
    let mut graph = Graph::default();
    let mut ways = BTreeSet::new();
    let mut known = BTreeSet::new();
    for edge in &input.edges {
        let (subject, object) = (thing(edge.subject), thing(edge.object));
        let time = BEGAN + edge.minute as i64 * MINUTE;
        let predicate = match edge.logs_in {
            true => Predicate::AuthenticatedTo,
            false => Predicate::ConnectedTo,
        };
        assert!(graph.add(&Row {
            time,
            within: MINUTE,
            subject: subject.clone(),
            predicate,
            object: object.clone(),
            outcome: if edge.failed {
                Outcome::Failed
            } else {
                Outcome::Succeeded
            },
            count: 1,
            first: time,
            last: time,
            derivation: "fuzz/edges".to_string(),
            version: "v".to_string(),
            reads: "[]".to_string(),
            uid: format!("{subject} {object} {time} {} {}", edge.logs_in, edge.failed),
            subject_was: None,
            object_was: None,
        }));
        known.insert(subject.to_string());
        known.insert(object.to_string());
        if edge.failed {
            continue;
        }
        // It did it, and can again.
        ways.insert((subject.to_string(), object.to_string()));
        // An account that logs in to something is left there.
        if edge.logs_in && subject.kind == Kind::User {
            ways.insert((object.to_string(), subject.to_string()));
        }
    }
    let start = thing(input.start);
    let depth = input.depth as usize % 6 + 1;
    let ask = Ask {
        since: None,
        depth,
        limit: 500,
    };
    let found = reach(&graph, None, std::slice::from_ref(&start), ask);
    if !known.contains(&start.to_string()) {
        assert_eq!(found.not_known, [start.to_string()]);
        assert!(found.reached.is_empty());
        return;
    }
    assert_eq!(found.began, [start.to_string()]);
    assert!(!found.more && !found.nomos);
    let wanted = by_hand(&ways, &start.to_string(), depth);
    let got: BTreeMap<String, usize> = found
        .reached
        .iter()
        .map(|reached| (reached.thing.clone(), reached.steps))
        .collect();
    assert_eq!(got.len(), found.reached.len(), "a thing is given once");
    assert_eq!(got, wanted, "from {start} in {depth}");
    // The nearest first, and each reached from something one step nearer
    // by a way there is.
    let mut last = 0;
    for reached in &found.reached {
        assert!(reached.steps >= last);
        last = reached.steps;
        let from = reached.from.clone().unwrap();
        let before = if from == start.to_string() {
            0
        } else {
            got[&from]
        };
        assert_eq!(before + 1, reached.steps);
        assert!(ways.contains(&(from, reached.thing.clone())));
        assert!(matches!(reached.how, How::Did | How::LeftThere));
    }
    let further = by_hand(&ways, &start.to_string(), depth + 1);
    assert_eq!(found.deeper, further.len() > wanted.len(), "deeper");
});
