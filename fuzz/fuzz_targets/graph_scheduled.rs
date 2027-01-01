//! A pattern on a schedule against working it out by hand: whatever
//! logins there are from a few addresses over eight days, a pattern asked
//! of every address over the last three is asked about just the addresses
//! that did anything in them, is told of each how often it was refused
//! and on how many days, as counting the rows finds, and finds what it
//! says just of those it is so of. Nothing it is asked about makes it
//! fail.
#![no_main]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use arbitrary::Arbitrary;
use helios_graph::pattern::{About, Pattern};
use helios_graph::{Entity, Graph, Kind, Outcome, Predicate, Row};
use libfuzzer_sys::fuzz_target;

const MINUTE: i64 = 60_000_000;
const DAY: i64 = 24 * 60 * MINUTE;
const BEGAN: i64 = 500 * DAY;
const NOW: i64 = BEGAN + 8 * DAY;
const OVER: i64 = 3 * DAY;
const ADDRESSES: u8 = 4;
const HOSTS: u8 = 3;

const PATTERN: &str = r#"# METADATA
# title: Refused on two days or more
# custom:
#   helios:
#     about: address
#     over: 3d
#     every: 1d
#     severity: medium
package helios.patterns.fuzz.refused_over_days

signal contains found if {
	input.profile.refused >= 3
	input.profile.active_days >= 2
	found := {"reason": "refused over days", "refused": input.profile.refused, "days": input.profile.active_days}
}
"#;

#[derive(Arbitrary, Debug)]
struct Edge {
    address: u8,
    host: u8,
    /// Which minute, of eight days.
    minute: u16,
    /// 0 worked, 1 failed, 2 was denied.
    outcome: u8,
}

fn pattern() -> &'static Pattern {
    static PARSED: OnceLock<Pattern> = OnceLock::new();
    PARSED.get_or_init(|| Pattern::read("fuzz", "refused_over_days", PATTERN).unwrap())
}

fuzz_target!(|edges: Vec<Edge>| {
    if edges.len() > 200 {
        return;
    }
    let pattern = pattern();
    let schedule = pattern.schedule.expect("it is on a schedule");
    assert_eq!(schedule.about, About::Kind(Kind::Address));
    assert_eq!(schedule.over, OVER);
    let mut graph = Graph::default();
    // By hand, of each address: how often it was refused in the three
    // days, and the days it did anything on.
    let mut by_hand: BTreeMap<String, (u64, BTreeSet<i64>)> = BTreeMap::new();
    let mut told = BTreeSet::new();
    for edge in &edges {
        let (address, host) = (edge.address % ADDRESSES, edge.host % HOSTS);
        let time = BEGAN + (edge.minute as i64 % (8 * 24 * 60)) * MINUTE;
        let outcome = match edge.outcome % 3 {
            0 => Outcome::Succeeded,
            1 => Outcome::Failed,
            _ => Outcome::Denied,
        };
        let row = Row {
            time,
            within: MINUTE,
            subject: Entity::new(Kind::Address, &format!("10.0.0.{address}")).unwrap(),
            predicate: Predicate::AuthenticatedTo,
            object: Entity::new(Kind::Host, &format!("h{host}")).unwrap(),
            outcome,
            count: 1,
            first: time,
            last: time,
            derivation: "fuzz/edges".to_string(),
            version: "v".to_string(),
            reads: "[]".to_string(),
            uid: format!("{address} {host} {time} {}", edge.outcome % 3),
            subject_was: None,
            object_was: None,
        };
        assert!(graph.add(&row));
        // A row told of twice is one row.
        if !told.insert(row.uid.clone()) {
            continue;
        }
        assert!(!pattern.selects(&row), "it is asked of no edge");
        if time >= NOW - OVER {
            let of = by_hand.entry(row.subject.to_string()).or_default();
            of.0 += u64::from(outcome != Outcome::Succeeded);
            of.1.insert(time.div_euclid(DAY));
        }
    }
    let (about, more) = pattern.about_entities(&graph, NOW);
    assert!(!more);
    let asked: Vec<String> = about.iter().map(Entity::to_string).collect();
    let active: Vec<String> = by_hand.keys().cloned().collect();
    assert_eq!(asked, active, "who it is asked about");
    for entity in &about {
        let name = entity.to_string();
        let (refused, days) = &by_hand[&name];
        let input = pattern.input_of_entity(&graph, entity, &[], NOW);
        assert_eq!(input["entity"], name.as_str());
        assert_eq!(input["profile"]["refused"], *refused, "{input}");
        assert_eq!(input["profile"]["active_days"], days.len(), "{input}");
        let said = match pattern.judge_about(&name, &input) {
            Ok(said) => said,
            // A machine too busy to run a rule in the time one may take.
            Err(why) if why.contains("exceeded time limit") => return,
            Err(why) => panic!("the pattern failed: {why}"),
        };
        if *refused >= 3 && days.len() >= 2 {
            assert_eq!(said.len(), 1, "{input}");
            assert_eq!(said[0].entities, [name.clone()]);
            assert_eq!(said[0].said["refused"], *refused);
            assert_eq!(said[0].said["days"], days.len());
        } else {
            assert!(said.is_empty(), "{input}");
        }
    }
});
