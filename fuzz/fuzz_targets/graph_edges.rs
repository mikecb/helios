//! The graph against a plain count: whatever rows of edges it is given,
//! in whatever order, however often each, and whenever its stretches are
//! widened, what it says of every pair of entities is what the rows say,
//! each counted once.
//!
//! Rows are as interactions make them: each version of an interaction
//! counts by one length of stretch, and a row is told of within a day and
//! an hour of its stretch.
#![no_main]

use std::collections::BTreeMap;

use arbitrary::Arbitrary;
use helios_graph::{Direction, Entity, Graph, Kind, Outcome, Predicate, Row, Window};
use libfuzzer_sys::fuzz_target;

const MINUTE: i64 = 60_000_000;
/// The stretch each of the three interactions counts by.
const WITHIN: [i64; 3] = [MINUTE, 5 * MINUTE, 60 * MINUTE];

#[derive(Arbitrary, Debug)]
struct Step {
    subject: u8,
    object: u8,
    outcome: u8,
    said_by: u8,
    /// How many minutes back from the clock its stretch began.
    back: u16,
    count: u8,
    /// Whether the row is given again at once, with as much or less.
    again: Option<u8>,
    /// How far the clock then goes forward, in hours, and whether the
    /// stretches are widened there.
    forward: u16,
    tidy: bool,
}

#[derive(Arbitrary, Debug)]
struct Input {
    most: Option<u8>,
    steps: Vec<Step>,
}

fuzz_target!(|input: Input| {
    if input.steps.len() > 300 {
        return;
    }
    let most = input.most.map_or(1_000, |most| most as usize % 12 + 1);
    let mut graph = Graph::new(most);
    let entity = |kind, at: u8| Entity::new(kind, &format!("e{}", at % 4)).unwrap();
    // Each stretch of each edge, as each interaction says it: how many,
    // and when first and last.
    type Edge = (u8, u8, usize);
    let mut said: BTreeMap<(Edge, usize, i64), (u64, i64, i64)> = BTreeMap::new();
    let mut held: std::collections::BTreeSet<(Edge, usize)> = Default::default();
    let mut not_held = 0u64;
    let mut clock = 500 * 24 * 60 * MINUTE;

    for step in &input.steps {
        let said_by = step.said_by as usize % WITHIN.len();
        let within = WITHIN[said_by];
        let outcome = step.outcome as usize % Outcome::ALL.len();
        let edge: Edge = (step.subject % 4, step.object % 4, outcome);
        // Within two days of the clock, as a row told of in time is.
        let begun = clock - (step.back as i64 % (2 * 24 * 60 - 60)) * MINUTE;
        let time = begun.div_euclid(within) * within;
        let row = |count: u64| Row {
            time,
            within,
            subject: entity(Kind::User, edge.0),
            predicate: Predicate::AuthenticatedTo,
            object: entity(Kind::Host, edge.1),
            outcome: Outcome::ALL[outcome],
            count,
            first: time + (count as i64 % 7),
            last: time + within - 1 - (count as i64 % 5),
            derivation: format!("pack/said{said_by}"),
            version: "v".to_string(),
            reads: "[]".to_string(),
            uid: String::new(),
            subject_was: None,
            object_was: None,
        };
        let count = step.count as u64 + 1;
        let mut give = |count: u64| {
            let row = row(count);
            let is_held = graph.add(&row);
            let known = held.contains(&(edge, said_by));
            assert_eq!(is_held, known || held.len() < most, "{row:?}");
            if !is_held {
                not_held += 1;
                return;
            }
            held.insert((edge, said_by));
            let so_far = said
                .entry((edge, said_by, time))
                .or_insert((0, i64::MAX, i64::MIN));
            *so_far = (
                so_far.0.max(count),
                so_far.1.min(row.first),
                so_far.2.max(row.last),
            );
        };
        give(count);
        if let Some(less) = step.again {
            give(count.saturating_sub(less as u64 % 3).max(1));
        }
        clock += (step.forward as i64 % 3_000) * 60 * MINUTE;
        if step.tidy {
            graph.tidy(clock);
        }

        // Every pair, each way it went: as the rows say.
        let mut wanted: BTreeMap<Edge, (u64, i64, i64)> = BTreeMap::new();
        for ((edge, _, _), (count, first, last)) in &said {
            let so_far = wanted.entry(*edge).or_insert((0, i64::MAX, i64::MIN));
            *so_far = (so_far.0 + count, so_far.1.min(*first), so_far.2.max(*last));
        }
        for subject in 0..4u8 {
            for object in 0..4u8 {
                let between = graph.between(
                    &entity(Kind::User, subject),
                    &entity(Kind::Host, object),
                    Window::default(),
                );
                let found: BTreeMap<Edge, (u64, i64, i64)> = between
                    .iter()
                    .map(|b| {
                        let outcome = Outcome::ALL
                            .iter()
                            .position(|o| o.as_str() == b.outcome)
                            .unwrap();
                        assert_eq!(b.count, b.count_ever);
                        assert_eq!((b.first, b.last), (Some(b.first_ever), Some(b.last_ever)));
                        assert!(!b.approximate);
                        let told: u64 = b.said_by.iter().map(|said| said.count).sum();
                        assert_eq!(told, b.count_ever);
                        (
                            (subject, object, outcome),
                            (b.count_ever, b.first_ever, b.last_ever),
                        )
                    })
                    .collect();
                let wanted: BTreeMap<Edge, (u64, i64, i64)> = wanted
                    .iter()
                    .filter(|(edge, _)| (edge.0, edge.1) == (subject, object))
                    .map(|(edge, seen)| (*edge, *seen))
                    .collect();
                assert_eq!(found, wanted, "from {subject} to {object}");
            }
        }
        // And from each entity, all it did comes to the same.
        for subject in 0..4u8 {
            let did = graph.neighbours(
                &entity(Kind::User, subject),
                Direction::Out,
                Window::default(),
                None,
                None,
                1_000,
            );
            let total: u64 = did.neighbours.iter().map(|n| n.count).sum();
            let wanted: u64 = wanted
                .iter()
                .filter(|(edge, _)| edge.0 == subject)
                .map(|(_, seen)| seen.0)
                .sum();
            assert_eq!(total, wanted, "what {subject} did");
            assert_eq!(did.known, did.first_seen.is_some());
        }
        let stats = graph.stats();
        assert_eq!(stats.edges, held.len());
        assert!(stats.edges <= most);
        assert_eq!(stats.not_held, not_held);
        assert!(stats.stretches <= said.len());
    }
});
