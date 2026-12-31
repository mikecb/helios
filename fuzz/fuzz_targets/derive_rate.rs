//! A rate against its own past: whatever a key's buckets held and however
//! the clock went forward, a departure is told of once as open and ended
//! once, under one id; what is told does not depend on Helios having
//! stopped and started, with or without saying it was not listening; and
//! at the end of time nothing is left open or held.
//!
//! The operator is fed directly, without a table in front of it: the
//! reading of events is `derive_aggregate`'s to try.
#![no_main]

use std::collections::{BTreeMap, BTreeSet};

use arbitrary::Arbitrary;
use helios_derive::Definition;
use helios_derive::aggregate::{Counts, Seen, Telling};
use helios_derive::rate::{IN_A_ROW, Kept, Rates};
use libfuzzer_sys::fuzz_target;

const MINUTE: i64 = 60_000_000;

#[derive(Arbitrary, Debug)]
struct Step {
    /// Which key, how many events, and how many minutes back from the
    /// clock they happened.
    key: u8,
    events: u8,
    back: u8,
    /// How far the clock then goes forward, in minutes.
    forward: u8,
    /// Whether the clock goes forward by days and not minutes.
    far: bool,
    /// Whether Helios stops and starts after it.
    stop: bool,
    /// Whether it had been stopped until now, and says so.
    resumed: bool,
}

#[derive(Arbitrary, Debug)]
struct Input {
    within: u8,
    learn: u8,
    beyond: u8,
    most: Option<u8>,
    steps: Vec<Step>,
}

fn told(tellings: &[Telling]) -> Vec<(Vec<String>, i64, bool, u32, i64, u64, Option<String>)> {
    tellings
        .iter()
        .map(|telling| {
            let group = &telling.group;
            (
                group.key.clone(),
                group.window,
                telling.open,
                group.told,
                telling.at,
                group.count,
                group.outcome.clone(),
            )
        })
        .collect()
}

fn run(definition: &Definition, input: &Input, stops: bool) -> (Vec<Telling>, Counts, usize) {
    let mut state = Rates::default();
    let mut counts = Counts::default();
    let mut all = Vec::new();
    let mut clock = 0i64;
    for step in &input.steps {
        let time = clock - step.back as i64 * MINUTE;
        for _ in 0..step.events {
            state.add(
                definition,
                &mut counts,
                Seen {
                    key: vec![format!("key-{}", step.key % 4)],
                    time,
                    logged: clock,
                    measured: &[],
                    carried: &[],
                    source: 0,
                },
            );
        }
        clock += step.forward as i64 * MINUTE * if step.far { 60 * 24 } else { 1 };
        if step.resumed {
            state.resume(definition, clock);
        }
        all.extend(state.close(definition, &mut counts, clock));
        if stops && step.stop {
            let kept = serde_json::to_vec(&state.keep()).expect("it is plain data");
            let kept: Kept = serde_json::from_slice(&kept).expect("it was just written");
            state = Rates::default();
            state.restore(kept);
        }
    }
    all.extend(state.close(definition, &mut counts, i64::MAX));
    (all, counts, state.held())
}

fuzz_target!(|input: Input| {
    if input.steps.len() > 400 {
        return;
    }
    let within = 1 + input.within as u32 % 90;
    let learn = within * (1 + input.learn as u32 % 12);
    let most = match input.most {
        Some(most) => format!("most: {}\n", 1 + most % 4),
        None => String::new(),
    };
    let text = format!(
        "title: t\nkind: state_change\nchange: departed\ndataset: fuzz.made\nreads: fuzz.read\n\
         key:\n  key: key\nwithin: {within}m\nlearn: {learn}m\nwait: 1m\nbeyond: {}\n{most}\
         emit: .class_uid = 0\n",
        1 + input.beyond % 6,
    );
    let definition = Definition::read(&text).expect("it is a definition");

    let (all, counts, held) = run(&definition, &input, false);
    assert_eq!(held, 0, "every key is let go at the end of time");

    // One id is opened once and ended once, in that order, and a key has
    // one departure open at a time.
    let mut open: BTreeMap<Vec<String>, i64> = BTreeMap::new();
    let mut ids = BTreeSet::new();
    for telling in &all {
        let group = &telling.group;
        let rate = group.rate.as_ref().expect("a departure says from what");
        assert!(rate.usual.is_finite() && rate.spread.is_finite() && rate.spread >= 1.0);
        assert!(rate.buckets >= IN_A_ROW as u64);
        assert!(group.last > group.first);
        assert!(matches!(group.outcome.as_deref(), Some("above" | "below")));
        if telling.open {
            assert_eq!(group.told, 1);
            assert!(
                ids.insert((group.key.clone(), group.window)),
                "one id, twice"
            );
            let before = open.insert(group.key.clone(), group.window);
            assert_eq!(before, None, "a second departure while one is open");
        } else {
            assert_eq!(group.told, 2);
            assert_eq!(
                open.remove(&group.key),
                Some(group.window),
                "ended, never opened"
            );
        }
    }
    assert!(open.is_empty(), "left open at the end of time: {open:?}");

    // Every event given is counted somewhere, or is in a bucket judged.
    let given: u64 = input.steps.iter().map(|step| step.events as u64).sum();
    assert!(counts.late + counts.over + counts.learned <= given);

    // And a stop and a start between any two steps changes nothing.
    let (again, counts_again, _) = run(&definition, &input, true);
    assert_eq!(told(&again), told(&all));
    assert_eq!(
        (counts_again.late, counts_again.over, counts_again.learned),
        (counts.late, counts.over, counts.learned)
    );
});
