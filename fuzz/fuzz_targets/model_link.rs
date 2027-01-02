//! A model of the graph's edges says of a subject what working it out by
//! hand says: for each period, the edges that are new to it, each with
//! the chance those like it give it, and their surprise added up.
//!
//! By hand there is no graph kept from period to period: who had done
//! what before a period is found by looking through everything again.
//! What it says is of what was done and not of how that was told: the
//! same rows pushed in another order are judged the same. It says nothing
//! of anybody where there is too little that is usual to draw a line
//! through; who it says something of scored beyond its line, and is said
//! of once. An object nobody had done it to is not weighed.
#![no_main]

use std::collections::{BTreeMap, BTreeSet};

use arbitrary::Arbitrary;
use helios_model::link::{self, SHOWN};
use helios_model::read::Calls;
use helios_model::{Apart, Asked, Definition};
use libfuzzer_sys::fuzz_target;

const MINUTE: i64 = 60_000_000;
const HOUR: i64 = 60 * MINUTE;
/// 2026-01-01T00:00:00Z, and forty days after it.
const FROM: i64 = 1_767_225_600_000_000;
const UNTIL: i64 = FROM + 40 * 24 * HOUR;

#[derive(Arbitrary, Debug, Clone)]
struct Did {
    /// Minutes after the start. Forty days is 57,600 of them: some things
    /// are done after all that is read.
    at: u16,
    who: u8,
    to: u8,
}

#[derive(Arbitrary, Debug)]
struct Input {
    did: Vec<Did>,
    /// How many days back is judged.
    back: u8,
    /// Which of the subjects were said of before.
    apart: u8,
}

const WHO: u8 = 8;
const TO: u8 = 7;

fn who(one: &Did) -> String {
    format!("user:u{}", one.who % WHO)
}

fn to(one: &Did) -> String {
    format!("host:h{}", one.to % TO)
}

fn calls(did: &[Did]) -> Calls {
    let mut calls = Calls::default();
    for one in did {
        calls.push(&who(one), FROM + i64::from(one.at) * MINUTE, &to(one));
    }
    calls
}

/// What each subject's periods come to, by hand: the model's bits and its
/// baseline's, of each period since that is weighed.
fn by_hand(
    did: &[Did],
    since: i64,
    first: i64,
    left_out: &BTreeSet<String>,
) -> BTreeMap<String, BTreeMap<i64, (f64, f64)>> {
    // For each subject, what it did it to in each period.
    let mut done: BTreeMap<String, BTreeMap<i64, BTreeSet<String>>> = BTreeMap::new();
    for one in did {
        let time = FROM + i64::from(one.at) * MINUTE;
        done.entry(who(one))
            .or_default()
            .entry((time - since).div_euclid(HOUR))
            .or_default()
            .insert(to(one));
    }
    let before = |subject: &str, period: i64| -> BTreeSet<&str> {
        done[subject]
            .range(..period)
            .flat_map(|(_, objects)| objects.iter().map(String::as_str))
            .collect()
    };
    let mut found: BTreeMap<String, BTreeMap<i64, (f64, f64)>> = BTreeMap::new();
    for (subject, periods) in &done {
        for (period, objects) in periods {
            let own = before(subject, *period);
            if *period < first || own.is_empty() {
                continue;
            }
            // Who had done it to what before this period, but for those
            // left out.
            let mut users: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
            for other in done.keys().filter(|other| !left_out.contains(*other)) {
                for object in before(other, *period) {
                    users.entry(object).or_default().insert(other);
                }
            }
            let edges: usize = users.values().map(BTreeSet::len).sum();
            let weight = |other: &str| -> f64 {
                let theirs = before(other, *period);
                own.iter()
                    .filter(|object| theirs.contains(**object))
                    .map(|object| 1.0 / (1.0 + users[object].len() as f64).log2())
                    .sum()
            };
            let like: Vec<(&str, f64)> = done
                .keys()
                .filter(|other| *other != subject && !left_out.contains(*other))
                .map(|other| (other.as_str(), weight(other)))
                .collect();
            let all: f64 = like.iter().map(|(_, weight)| weight).sum();
            let (mut bits, mut alone) = (0.0, 0.0);
            for object in objects.iter().filter(|o| !own.contains(o.as_str())) {
                let have = users.get(object.as_str());
                let common = (have.map_or(0, BTreeSet::len) as f64 + 1.0)
                    / (edges as f64 + users.len() as f64 + 1.0);
                alone += -common.log2();
                let Some(have) = have else {
                    continue;
                };
                let with: f64 = like
                    .iter()
                    .filter(|(other, _)| have.contains(other))
                    .map(|(_, weight)| weight)
                    .sum();
                let chance = ((with + common) / (all + 1.0)).min(1.0);
                bits += (-chance.log2()).max(0.0);
            }
            if *period >= 0 {
                found
                    .entry(subject.clone())
                    .or_default()
                    .insert(*period, (bits, alone));
            }
        }
    }
    found
}

fuzz_target!(|input: Input| {
    let mut definition = Definition::read(
        "title: A new edge none like it have\n\
         kind: link\n\
         reads: any\n\
         edge: did\n\
         over: 40d\n\
         every: 1h\n\
         beyond: 0.9\n\
         least: 10\n",
    )
    .expect("a definition that can be");
    definition.entity.kind = "user".to_string();
    let asked = Asked {
        from: FROM,
        since: UNTIL - (i64::from(input.back % 9) + 1) * 24 * HOUR,
    };
    let apart = Apart {
        model: (0..WHO)
            .filter(|who| input.apart & (1 << who) != 0)
            .map(|who| format!("user:u{who}"))
            .collect(),
        ..Apart::default()
    };

    let judged = link::judge(
        &definition,
        &calls(&input.did).sequences(None),
        asked,
        &apart,
    );

    // The same things told in another order.
    let mut turned = input.did.clone();
    turned.reverse();
    let again = link::judge(&definition, &calls(&turned).sequences(None), asked, &apart);
    assert_eq!(judged, again, "another order of telling");

    let first = -(asked.since - asked.fitted_until()).div_euclid(HOUR);
    let hand = by_hand(&input.did, asked.since, first, &apart.model);
    let weighed: usize = hand.values().map(BTreeMap::len).sum();
    assert_eq!(judged.judged, weighed as u64);

    let mut said = BTreeSet::new();
    for found in &judged.found {
        assert!(said.insert(&found.entity), "{} twice", found.entity);
        assert!(found.model || found.baseline);
        assert!(found.score.is_finite() && found.score >= 0.0);
        assert!(found.alone.is_finite() && found.alone >= 0.0);
        assert!((0.0..=1.0).contains(&found.under));
        assert_eq!(found.model, found.periods > 0);
        assert_eq!(found.baseline, found.baseline_periods > 0);
        assert!(!found.run.is_empty() && found.run.len() <= SHOWN);
        for did in &found.run {
            assert!(did.bits.is_finite() && did.bits >= 0.0, "{did:?}");
            assert!(did.alone.is_finite() && did.alone > 0.0, "{did:?}");
            assert!(did.seen <= did.of, "{did:?}");
            assert_eq!(did.seen > 0, did.nearest.is_some(), "{did:?}");
        }
        match (found.model, judged.line) {
            (true, Some(line)) => assert!(found.score > line),
            (true, None) => panic!("said with no line"),
            (false, _) => {}
        }
        if found.baseline {
            let line = judged
                .baseline_line
                .expect("said by a baseline with no line");
            assert!(found.alone > line);
        }
        // Its highest period by each, as working it out by hand has it.
        let periods = &hand[&found.entity];
        let highest = periods.values().map(|(bits, _)| *bits).fold(0.0, f64::max);
        let rarest = periods
            .values()
            .map(|(_, alone)| *alone)
            .fold(0.0, f64::max);
        assert!((found.score - highest).abs() < 1e-6, "{found:?} {highest}");
        assert!((found.alone - rarest).abs() < 1e-6, "{found:?} {rarest}");
    }
    assert!(judged.said <= judged.judged);
    assert!(judged.baseline_said <= judged.judged);
    if judged.usual < definition.least {
        assert!(judged.line.is_none());
        assert!(judged.by_model().next().is_none());
        if apart.model.is_empty() {
            assert!(judged.found.is_empty());
        }
    }
});
