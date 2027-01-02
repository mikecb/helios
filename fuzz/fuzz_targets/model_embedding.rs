//! A model that weighs texts says of an entity what working it out by hand
//! says: against its own past, the most any text of a period is unlike
//! every text the entity used in an earlier period, and how many of the
//! period's texts it never used.
//!
//! What it says is of what was used and not of how that was told: the same
//! things pushed in another order are judged the same. It says nothing of
//! anybody where there is too little that is usual to draw a line through;
//! who it says something of scored beyond its line, and is said of once.
//! And numbers that are not the numbers of its texts, whatever they are,
//! make it say nothing and never stop it.
#![no_main]

use std::collections::{BTreeMap, BTreeSet};

use arbitrary::Arbitrary;
use helios_model::embed::{self, SHOWN, Vectors};
use helios_model::read::Calls;
use helios_model::{Apart, Asked, Definition};
use libfuzzer_sys::fuzz_target;

const MINUTE: i64 = 60_000_000;
const HOUR: i64 = 60 * MINUTE;
/// 2026-01-01T00:00:00Z, and forty days after it.
const FROM: i64 = 1_767_225_600_000_000;
const UNTIL: i64 = FROM + 40 * 24 * HOUR;

#[derive(Arbitrary, Debug, Clone)]
struct Used {
    /// Minutes after the start. Forty days is 57,600 of them: some things
    /// are used after all that is read.
    at: u16,
    who: u8,
    what: u8,
}

#[derive(Arbitrary, Debug)]
struct Input {
    used: Vec<Used>,
    /// Against its own past, everybody's, or what is known.
    against: u8,
    /// How many days back is judged.
    back: u8,
    /// Which of the entities were said of before.
    apart: u8,
    /// Numbers to give it in place of those of its texts.
    numbers: Vec<Vec<f32>>,
}

const WHO: u8 = 6;
const TEXTS: [&str; 10] = [
    "acme-sdk/1.4 python/3.12",
    "acme-sdk/1.5 python/3.12",
    "curl/8.5.0",
    "curl/8.6.0",
    "python-httpx/0.27",
    "okhttp/4.12.0",
    "a",
    "",
    "Go-http-client/2.0",
    "クライアント/1",
];
const LIKE: [&str; 2] = ["curl/8.5.0", "sqlmap/1.7"];

fn calls(used: &[Used]) -> Calls {
    let mut calls = Calls::default();
    for one in used {
        calls.push(
            &format!("user:u{}", one.who % WHO),
            FROM + i64::from(one.at) * MINUTE,
            TEXTS[usize::from(one.what) % TEXTS.len()],
        );
    }
    calls
}

fn unit(text: &str) -> Vec<f64> {
    let vector = embed::local(text);
    let length = vector
        .iter()
        .map(|x| f64::from(*x) * f64::from(*x))
        .sum::<f64>()
        .sqrt();
    vector
        .iter()
        .map(|x| {
            if length > 0.0 {
                f64::from(*x) / length
            } else {
                0.0
            }
        })
        .collect()
}

fuzz_target!(|input: Input| {
    let mode = input.against % 3;
    let more = match mode {
        0 => "against: own\n".to_string(),
        1 => "against: all\n".to_string(),
        _ => format!("like: [{:?}, {:?}]\n", LIKE[0], LIKE[1]),
    };
    let definition = Definition::read(&format!(
        "title: A text unlike any before\n\
         kind: embedding\n\
         reads: any\n\
         entity: {{ kind: user, is: actor.user.uid }}\n\
         value: http_request.user_agent\n\
         {more}\
         over: 40d\n\
         every: 1h\n\
         beyond: 0.9\n\
         least: 10\n"
    ))
    .expect("a definition that can be");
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

    let sequences = calls(&input.used).sequences(None);
    let vectors = Vectors::local(&definition, &sequences);
    let judged = embed::judge(&definition, &sequences, &vectors, asked, &apart);

    // The same things told in another order.
    let mut turned = input.used.clone();
    turned.reverse();
    let other = calls(&turned).sequences(None);
    let again = embed::judge(
        &definition,
        &other,
        &Vectors::local(&definition, &other),
        asked,
        &apart,
    );
    assert_eq!(judged, again, "another order of telling");

    // What each entity used, period by period, worked out by hand.
    let mut by_entity: BTreeMap<String, BTreeMap<i64, BTreeSet<&str>>> = BTreeMap::new();
    for one in &input.used {
        let time = FROM + i64::from(one.at) * MINUTE;
        by_entity
            .entry(format!("user:u{}", one.who % WHO))
            .or_default()
            .entry((time - asked.since).div_euclid(HOUR))
            .or_default()
            .insert(TEXTS[usize::from(one.what) % TEXTS.len()]);
    }

    let mut said = BTreeSet::new();
    for found in &judged.found {
        assert!(said.insert(&found.entity), "{} twice", found.entity);
        assert!(found.model || found.baseline);
        assert!(found.score.is_finite() && (0.0..=2.0).contains(&found.score));
        assert!(found.alone.is_finite() && found.alone >= 0.0);
        assert!((0.0..=1.0).contains(&found.under));
        assert_eq!(found.model, found.periods > 0);
        assert_eq!(found.baseline, found.baseline_periods > 0);
        assert!(!found.run.is_empty() && found.run.len() <= SHOWN);
        for did in &found.run {
            assert!(did.bits.is_finite() && (0.0..=2.0).contains(&did.bits));
            assert!(did.seen >= 1 && did.seen <= did.of, "{did:?}");
            // What was weighed against nothing scored nothing.
            if did.nearest.is_none() {
                assert_eq!(did.bits, 0.0, "{did:?}");
            }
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
        let periods = &by_entity[&found.entity];
        if mode == 0 {
            // Against its own past: every period since, by hand.
            let mut own: BTreeSet<&str> = BTreeSet::new();
            let (mut highest, mut most) = (0.0f64, 0usize);
            for (period, texts) in periods {
                if *period >= 0 && !own.is_empty() {
                    let new: Vec<&&str> = texts.iter().filter(|t| !own.contains(**t)).collect();
                    most = most.max(new.len());
                    for text in new {
                        let vector = unit(text);
                        let nearest = own
                            .iter()
                            .map(|other| {
                                let other = unit(other);
                                vector.iter().zip(&other).map(|(a, b)| a * b).sum::<f64>()
                            })
                            .fold(f64::NEG_INFINITY, f64::max);
                        highest = highest.max((1.0 - nearest).clamp(0.0, 2.0));
                    }
                }
                own.extend(texts.iter().copied());
            }
            assert!((found.score - highest).abs() < 1e-4, "{found:?} {highest}");
            assert_eq!(found.alone, most as f64, "{found:?}");
        }
        if mode == 2 && found.baseline {
            // Letter for letter one of those it is to find.
            assert!(
                periods
                    .iter()
                    .any(|(period, texts)| *period >= 0 && texts.contains(LIKE[0]))
            );
        }
        if mode != 2 && found.score > 0.0 {
            assert!(found.alone >= 1.0, "{found:?}");
        }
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

    // Numbers from anywhere: taken or refused, and never a panic.
    let texts = sequences.symbols.len();
    let mut numbers = input.numbers;
    let like = numbers.split_off(texts.min(numbers.len()));
    if let Ok(given) = Vectors::new(numbers, like) {
        let by_those = embed::judge(&definition, &sequences, &given, asked, &apart);
        for found in &by_those.found {
            assert!(found.score.is_finite() && found.score >= 0.0, "{found:?}");
        }
    }
});
