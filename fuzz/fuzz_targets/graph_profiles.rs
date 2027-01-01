//! Profiles and resemblance against what must hold of them: whatever a few
//! accounts did and when, a profile counts what counting by hand does,
//! hour by hour and day by day; one account resembles another just when
//! the other resembles it, and takes turns with it just when the other
//! does with it; and every pair there is says what asking each of its
//! ends does.
#![no_main]

use std::collections::{BTreeMap, BTreeSet};

use arbitrary::Arbitrary;
use helios_graph::profile::{How, all, profile_of, resembles_of};
use helios_graph::{Entity, Graph, Kind, Outcome, Predicate, Row, Window};
use libfuzzer_sys::fuzz_target;

const SECOND: i64 = 1_000_000;
const HOUR: i64 = 3600 * SECOND;
const DAY: i64 = 24 * HOUR;
const BEGAN: i64 = 20_000 * DAY;
const ACCOUNTS: u8 = 14;

#[derive(Arbitrary, Debug)]
struct Did {
    account: u8,
    day: u8,
    hour: u8,
    count: u8,
    how: u8,
    what: u8,
}

#[derive(Arbitrary, Debug)]
struct Input {
    did: Vec<Did>,
    /// Added to every account, so that some have enough to compare.
    each: u8,
    who: u8,
    from: Option<u8>,
    to: Option<u8>,
}

fn account(at: u8) -> Entity {
    Entity::new(Kind::User, &format!("u{}", at % ACCOUNTS)).unwrap()
}

fuzz_target!(|input: Input| {
    if input.did.len() > 120 {
        return;
    }
    let window = Window {
        from: input.from.map(|day| BEGAN + (day % 30) as i64 * DAY),
        to: input.to.map(|day| BEGAN + (day % 30) as i64 * DAY),
    };
    let inside = |time: i64| {
        window.from.is_none_or(|from| time >= from) && window.to.is_none_or(|to| time < to)
    };
    let mut graph = Graph::default();
    // By hand: for each account, how much, by hour and by day, and how
    // much of it was refused.
    #[derive(Default)]
    struct Hand {
        events: u64,
        refused: u64,
        hours: [u64; 24],
        days: BTreeMap<i64, u64>,
        others: BTreeSet<String>,
    }
    let mut hand: BTreeMap<String, Hand> = BTreeMap::new();
    let mut add = |graph: &mut Graph, at: usize, did: &Did| {
        let subject = account(did.account);
        let (day, hour) = ((did.day % 30) as i64, (did.hour % 24) as i64);
        // A second of its own for each, within its hour. Two rows of one
        // edge at one time are one stretch told of twice, which the graph
        // counts once: so that no two here are that, none share a time.
        assert!(at < 3600);
        let time = BEGAN + day * DAY + hour * HOUR + at as i64 * SECOND;
        let outcome = Outcome::ALL[did.how as usize % Outcome::ALL.len()];
        let predicate = Predicate::ALL[did.what as usize % 3];
        let object = Entity::new(Kind::Host, &format!("h{}", did.what % 4)).unwrap();
        let count = did.count as u64 % 9 + 1;
        assert!(graph.add(&Row {
            time,
            within: SECOND,
            subject: subject.clone(),
            predicate,
            object: object.clone(),
            outcome,
            count,
            first: time,
            last: time,
            derivation: "fuzz/did".to_string(),
            version: "v".to_string(),
            reads: "[]".to_string(),
            uid: format!("{at}"),
            subject_was: None,
            object_was: None,
        }));
        let of = hand.entry(subject.to_string()).or_default();
        if inside(time) {
            of.events += count;
            if matches!(outcome, Outcome::Failed | Outcome::Denied) {
                of.refused += count;
            }
            of.hours[hour as usize] += count;
            *of.days.entry(20_000 + day).or_default() += count;
            of.others.insert(object.to_string());
        }
    };
    for (at, did) in input.did.iter().enumerate() {
        add(&mut graph, at, did);
    }
    // Something for every account on several days, so that there are
    // peers enough for some inputs to compare.
    for account in 0..ACCOUNTS {
        for day in 0..(input.each % 4) {
            let did = Did {
                account,
                day: day * 7 + account % 3,
                hour: account.wrapping_mul(input.each) % 24,
                count: 8,
                how: 0,
                what: 0,
            };
            add(
                &mut graph,
                1000 + account as usize * 10 + day as usize,
                &did,
            );
        }
    }
    let who = account(input.who);
    let found = profile_of(&graph, &who, window);
    let empty = Hand::default();
    let wanted = hand.get(&who.to_string()).unwrap_or(&empty);
    assert_eq!(found.known, hand.contains_key(&who.to_string()));
    assert_eq!(found.events, wanted.events);
    assert_eq!(found.refused, wanted.refused);
    assert_eq!(found.hours, wanted.hours);
    assert_eq!(found.hours_of, wanted.events);
    assert_eq!(found.weekdays.iter().sum::<u64>(), wanted.events);
    assert_eq!(found.active_days, wanted.days.len());
    assert_eq!(found.others, wanted.others.len());
    assert_eq!(
        found.days.iter().map(|on| on.count).collect::<Vec<_>>(),
        wanted.days.values().copied().collect::<Vec<_>>()
    );
    assert_eq!(
        found.did.iter().map(|one| one.count).sum::<u64>(),
        wanted.events
    );

    // Who resembles whom, asked of every account, is the same from both
    // ends, and is what the pairs say.
    let mut alike = BTreeSet::new();
    let mut turns = BTreeSet::new();
    for at in 0..ACCOUNTS {
        let one = account(at);
        let found = resembles_of(&graph, &one, window, 1000);
        assert!(!found.more);
        for other in &found.resembles {
            assert!(other.likeness >= 0.0 && other.likeness <= 1.0 + 1e-9);
            alike.insert((one.to_string(), other.with.clone()));
        }
        for other in &found.takes_turns {
            assert!(other.correlation <= -0.5);
            turns.insert((one.to_string(), other.with.clone()));
        }
    }
    for (a, b) in alike.iter().chain(&turns) {
        assert_ne!(a, b, "nothing resembles itself");
    }
    for (a, b) in &alike {
        assert!(alike.contains(&(b.clone(), a.clone())), "{a} resembles {b}");
    }
    for (a, b) in &turns {
        assert!(
            turns.contains(&(b.clone(), a.clone())),
            "{a} takes turns with {b}"
        );
    }
    let pairs = all(&graph, Kind::User, window);
    let (mut said_alike, mut said_turns) = (BTreeSet::new(), BTreeSet::new());
    for pair in &pairs {
        assert!(pair.a < pair.b);
        let both = [
            (pair.a.to_string(), pair.b.to_string()),
            (pair.b.to_string(), pair.a.to_string()),
        ];
        match pair.how {
            How::Alike { .. } => said_alike.extend(both),
            How::Turns { .. } => said_turns.extend(both),
        }
    }
    assert_eq!(said_alike, alike);
    assert_eq!(said_turns, turns);
});
