//! Walks against working it out by hand: whatever edges there are between
//! a few hosts, what followed from one of them within so many steps, and
//! how another came about, is what trying every step finds. A path is
//! found just when the walk reaches its end, and is a chain of real edges
//! each no earlier than the one before. Once the stretches are widened and
//! only their first and last times are left, a walk may miss what it can
//! no longer show, and never claims what did not happen.
#![no_main]

use std::collections::BTreeMap;

use arbitrary::Arbitrary;
use helios_graph::walk::{Follow, Way};
use helios_graph::{Entity, Graph, Kind, Outcome, Predicate, Row, Window};
use libfuzzer_sys::fuzz_target;

const MINUTE: i64 = 60_000_000;
const DAY: i64 = 24 * 60 * MINUTE;
const BEGAN: i64 = 500 * DAY;
const HOSTS: u8 = 6;

#[derive(Arbitrary, Debug)]
struct Edge {
    subject: u8,
    object: u8,
    /// Which minute, of a few days.
    minute: u16,
    failed: bool,
}

#[derive(Arbitrary, Debug)]
struct Input {
    edges: Vec<Edge>,
    start: u8,
    end: u8,
    depth: u8,
    from: Option<u16>,
    to: Option<u16>,
    only_what_worked: bool,
}

fn host(at: u8) -> Entity {
    Entity::new(Kind::Host, &format!("h{}", at % HOSTS)).unwrap()
}

fn at(minute: u16) -> i64 {
    BEGAN + (minute as i64 % (3 * 24 * 60)) * MINUTE
}

/// The best time each host can be got to from `start` in at most `depth`
/// steps, by trying every edge at every step: forward the earliest it is
/// reached, backward the latest it could have set out.
fn by_hand(
    edges: &[(u8, u8, i64)],
    start: u8,
    way: Way,
    window: Window,
    depth: usize,
) -> BTreeMap<u8, i64> {
    let begins = match way {
        Way::Forward => window.from.unwrap_or(i64::MIN),
        Way::Backward => window.to.map_or(i64::MAX, |to| to - 1),
    };
    let better = |new: i64, old: i64| match way {
        Way::Forward => new < old,
        Way::Backward => new > old,
    };
    let mut best = BTreeMap::from([(start, begins)]);
    let mut last = best.clone();
    for _ in 0..depth {
        let mut next = last.clone();
        for (subject, object, time) in edges {
            let (here, other) = match way {
                Way::Forward => (subject, object),
                Way::Backward => (object, subject),
            };
            let Some(reached) = last.get(here) else {
                continue;
            };
            let in_order = match way {
                Way::Forward => time >= reached,
                Way::Backward => time <= reached,
            };
            let inside = window.from.is_none_or(|from| *time >= from)
                && window.to.is_none_or(|to| *time < to);
            if here == other || *other == start || !in_order || !inside {
                continue;
            }
            if next.get(other).is_none_or(|old| better(*time, *old)) {
                next.insert(*other, *time);
            }
        }
        for (host, time) in &next {
            if best.get(host).is_none_or(|old| better(*time, *old)) {
                best.insert(*host, *time);
            }
        }
        last = next;
    }
    best.remove(&start);
    best
}

fuzz_target!(|input: Input| {
    if input.edges.len() > 200 {
        return;
    }
    let mut graph = Graph::default();
    let mut edges = Vec::new();
    for edge in &input.edges {
        let (subject, object) = (edge.subject % HOSTS, edge.object % HOSTS);
        let time = at(edge.minute);
        let outcome = if edge.failed {
            Outcome::Failed
        } else {
            Outcome::Succeeded
        };
        assert!(graph.add(&Row {
            time,
            within: MINUTE,
            subject: host(subject),
            predicate: Predicate::ConnectedTo,
            object: host(object),
            outcome,
            count: 1,
            first: time,
            last: time,
            derivation: "fuzz/edges".to_string(),
            version: "v".to_string(),
            reads: "[]".to_string(),
            uid: format!("{subject} {object} {time} {}", edge.failed),
            subject_was: None,
            object_was: None,
        }));
        if !(edge.failed && input.only_what_worked) {
            edges.push((subject, object, time));
        }
    }
    let window = Window {
        from: input.from.map(at),
        to: input.to.map(at),
    };
    let depth = input.depth as usize % 8 + 1;
    let worked = [Outcome::Succeeded];
    let follow = Follow {
        window,
        outcomes: if input.only_what_worked { &worked } else { &[] },
        predicates: &[],
        depth,
    };
    let (start, end) = (input.start % HOSTS, input.end % HOSTS);
    let name = |host: u8| format!("host:h{host}");
    let micros = |step: &helios_graph::walk::Step| step.at;

    let mut exact: BTreeMap<Way2, BTreeMap<u8, i64>> = BTreeMap::new();
    for (way, which) in [
        (Way::Forward, Way2::Forward),
        (Way::Backward, Way2::Backward),
    ] {
        let wanted = by_hand(&edges, start, way, window, depth);
        let walk = graph.walk(&host(start), way, &follow, 1000);
        // A host with no edge at all is not in the graph.
        assert!(walk.known || wanted.is_empty());
        assert!(!walk.more);
        let found: BTreeMap<String, i64> = walk
            .steps
            .iter()
            .map(|step| {
                assert!(!step.approximate);
                let other = match way {
                    Way::Forward => step.object.clone(),
                    Way::Backward => step.subject.clone(),
                };
                (other, micros(step))
            })
            .collect();
        assert_eq!(found.len(), walk.steps.len(), "a host is given once");
        let wanted_named: BTreeMap<String, i64> = wanted
            .iter()
            .map(|(host, time)| (name(*host), *time))
            .collect();
        assert_eq!(found, wanted_named, "{way:?} from h{start} in {depth}");
        // One step more finds something better just when it says so.
        let further = by_hand(&edges, start, way, window, depth + 1);
        assert_eq!(walk.deeper, further != wanted, "{way:?} deeper");
        exact.insert(which, wanted);
    }

    // A path is there just when the walk forward reaches its end.
    let forward = &exact[&Way2::Forward];
    let path = graph.path(&host(start), &host(end), &follow);
    assert!(path.whole);
    assert_eq!(path.found, forward.contains_key(&end), "path to h{end}");
    if path.found {
        assert!(path.steps.len() <= depth);
        assert_eq!(path.steps[0].subject, name(start));
        assert_eq!(path.steps.last().unwrap().object, name(end));
        assert_eq!(micros(path.steps.last().unwrap()), forward[&end]);
        let mut last = window.from.unwrap_or(i64::MIN);
        for (at, step) in path.steps.iter().enumerate() {
            if at > 0 {
                assert_eq!(step.subject, path.steps[at - 1].object);
            }
            assert!(micros(step) >= last, "a step before the one before it");
            last = micros(step);
            // Every step is an edge that was told of, at that time.
            assert!(edges.iter().any(|(subject, object, time)| {
                name(*subject) == step.subject && name(*object) == step.object && *time == last
            }));
        }
    }

    // Widened to days, all that is left of a stretch is its count and its
    // first and last times. What a walk then finds is still something
    // that happened in that order: no sooner than it really could have.
    graph.tidy(BEGAN + 400 * DAY);
    let walk = graph.walk(&host(start), Way::Forward, &follow, 1000);
    for step in &walk.steps {
        let host = forward
            .iter()
            .find(|(host, _)| name(**host) == step.object)
            .unwrap_or_else(|| panic!("{} was not reached, and is said to be", step.object));
        assert!(micros(step) >= *host.1, "sooner than it could have been");
    }
    let back = &exact[&Way2::Backward];
    let walk = graph.walk(&host(start), Way::Backward, &follow, 1000);
    for step in &walk.steps {
        let host = back
            .iter()
            .find(|(host, _)| name(**host) == step.subject)
            .unwrap_or_else(|| panic!("{} did not lead here, and is said to", step.subject));
        assert!(micros(step) <= *host.1, "later than it could have been");
    }
});

/// Which way, as something a map can be kept by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Way2 {
    Forward,
    Backward,
}
