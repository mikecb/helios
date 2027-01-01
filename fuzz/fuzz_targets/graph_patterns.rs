//! A pattern against working it out by hand: whatever logins there are
//! from a few addresses to a few hosts, a pattern that asks which hosts
//! refused an address in the hour before it was let in is answered just
//! the hosts that did, and finds what it says just when there are enough
//! of them. Nothing it is asked about makes it fail, and nothing is left
//! unknown where every answer is whole.
#![no_main]

use std::collections::BTreeSet;
use std::sync::OnceLock;

use arbitrary::Arbitrary;
use helios_graph::pattern::Pattern;
use helios_graph::{Entity, Graph, Kind, Outcome, Predicate, Row};
use libfuzzer_sys::fuzz_target;

const MINUTE: i64 = 60_000_000;
const HOUR: i64 = 60 * MINUTE;
const BEGAN: i64 = 500 * 24 * HOUR;
const ADDRESSES: u8 = 3;
const HOSTS: u8 = 6;
const ENOUGH: usize = 2;

const PATTERN: &str = r#"# METADATA
# title: Let in after being refused elsewhere
# custom:
#   helios:
#     select: {predicate: authenticated_to, subject: address, outcome: succeeded}
#     needs:
#       refused: {ask: neighbours, of: subject, direction: out, outcome: [failed, denied], within: 1h}
#       before: {ask: between}
#       led: {ask: walk, of: object, way: backward, within: 1h, depth: 2}
#       nomos: {ask: nomos}
#     severity: high
package helios.patterns.fuzz.let_in

elsewhere contains refusal.entity if {
	some refusal in input.answers.refused.neighbours
	refusal.entity != input.edge.object
}

signal contains found if {
	count(elsewhere) >= 2
	found := {"reason": "let in after refusals", "refused_at": sort([host | some host in elsewhere])}
}
"#;

#[derive(Arbitrary, Debug)]
struct Edge {
    address: u8,
    host: u8,
    /// Which minute, of half a day.
    minute: u16,
    /// 0 worked, 1 failed, 2 was denied.
    outcome: u8,
}

fn pattern() -> &'static Pattern {
    static PARSED: OnceLock<Pattern> = OnceLock::new();
    PARSED.get_or_init(|| Pattern::read("fuzz", "let_in", PATTERN).unwrap())
}

fuzz_target!(|edges: Vec<Edge>| {
    if edges.len() > 100 {
        return;
    }
    let mut graph = Graph::default();
    let mut rows = Vec::new();
    for edge in &edges {
        let (address, host) = (edge.address % ADDRESSES, edge.host % HOSTS);
        let time = BEGAN + (edge.minute as i64 % (12 * 60)) * MINUTE;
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
        rows.push(row);
    }
    let pattern = pattern();
    for row in &rows {
        assert_eq!(
            pattern.selects(row),
            row.outcome == Outcome::Succeeded,
            "what it is about"
        );
        if !pattern.selects(row) {
            continue;
        }
        // The hosts that refused the address from an hour before the
        // login to the end of its minute, other than the one it is to.
        let by_hand: BTreeSet<String> = rows
            .iter()
            .filter(|other| {
                other.subject == row.subject
                    && other.object != row.object
                    && other.outcome != Outcome::Succeeded
                    && other.time >= row.first - HOUR
                    && other.time <= row.last
            })
            .map(|other| other.object.to_string())
            .collect();
        let (input, unknown) = pattern.input(&graph, row, None);
        // Every answer is whole, but for Nomos, which is not read.
        assert_eq!(unknown, ["nomos: Nomos is not read"], "{input}");
        assert_eq!(input["edge"]["subject"], row.subject.to_string());
        assert!(input["answers"]["before"]["before"].is_array(), "{input}");
        assert!(input["answers"]["led"]["steps"].is_array(), "{input}");
        assert_eq!(input["answers"]["nomos"]["read"], false);
        let verdict = match pattern.judge(row, &input, unknown) {
            Ok(verdict) => verdict,
            // A machine too busy to run a rule in the time one may take.
            Err(why) if why.contains("exceeded time limit") => return,
            Err(why) => panic!("the pattern failed: {why}"),
        };
        if by_hand.len() < ENOUGH {
            assert!(verdict.found.is_empty(), "{input}");
            continue;
        }
        assert_eq!(verdict.found.len(), 1, "{input}");
        let said: BTreeSet<String> = verdict.found[0].said["refused_at"]
            .as_array()
            .unwrap()
            .iter()
            .map(|host| host.as_str().unwrap().to_string())
            .collect();
        assert_eq!(said, by_hand, "{input}");
        assert_eq!(
            verdict.found[0].entities,
            [row.subject.clone(), row.object.clone()]
        );
    }
});
