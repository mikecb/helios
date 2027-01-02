//! A model of the order of things is counting, and what it counts comes
//! to chances: after any context, the chances of everything it has seen
//! and of one thing it has not come to one. So no surprise is below
//! nought or without end.
//!
//! What it says is of what was done and not of how that was told: the
//! same things pushed in another order are judged the same. It says
//! nothing of anybody where there is too little that is usual to draw a
//! line through; who it says something of scored beyond its line; and it
//! says each of them once.
#![no_main]

use std::collections::BTreeSet;

use arbitrary::Arbitrary;
use helios_model::read::Calls;
use helios_model::sequence::Fitted;
use helios_model::{Apart, Asked, Definition, judge};
use libfuzzer_sys::fuzz_target;

const MINUTE: i64 = 60_000_000;
/// 2026-01-01T00:00:00Z, and forty days after it.
const FROM: i64 = 1_767_225_600_000_000;
const UNTIL: i64 = FROM + 40 * 1_440 * MINUTE;

#[derive(Arbitrary, Debug, Clone)]
struct Done {
    /// Minutes after the start. Forty days is 57,600 of them: some things
    /// are done after all that is read.
    at: u16,
    who: u8,
    what: u8,
}

#[derive(Arbitrary, Debug)]
struct Input {
    done: Vec<Done>,
    order: u8,
    run: u8,
    /// How many days back is judged.
    back: u8,
    /// Which of the entities were said of before.
    apart: u8,
    /// A context to ask the chances after.
    context: Vec<u8>,
}

const WHO: u8 = 6;
const WHAT: u8 = 5;

fn calls(done: &[Done]) -> Calls {
    let mut calls = Calls::default();
    for one in done {
        calls.push(
            &format!("user:u{}", one.who % WHO),
            FROM + i64::from(one.at) * MINUTE,
            &format!("did{}", one.what % WHAT),
        );
    }
    calls
}

fuzz_target!(|input: Input| {
    let order = usize::from(input.order % 4) + 1;
    let run = usize::from(input.run % 5) + 2;
    let definition = Definition::read(&format!(
        "title: The order of things\n\
         kind: sequence\n\
         reads: any\n\
         entity: {{ kind: user, is: actor.user.uid }}\n\
         symbol: [api.operation]\n\
         order: {order}\n\
         run: {run}\n\
         over: 40d\n\
         every: 1h\n\
         beyond: 0.9\n\
         least: 10\n"
    ))
    .expect("a definition that can be");
    let asked = Asked {
        from: FROM,
        since: UNTIL - (i64::from(input.back % 9) + 1) * 1_440 * MINUTE,
    };
    let apart = Apart {
        model: (0..WHO)
            .filter(|who| input.apart & (1 << who) != 0)
            .map(|who| format!("user:u{who}"))
            .collect(),
        ..Apart::default()
    };

    let sequences = calls(&input.done).sequences(None);
    let judged = judge(&definition, &sequences, asked, &apart);

    // The same things told in another order.
    let mut turned = input.done.clone();
    turned.reverse();
    let again = judge(&definition, &calls(&turned).sequences(None), asked, &apart);
    assert_eq!(judged, again, "another order of telling");

    let mut said = BTreeSet::new();
    for found in &judged.found {
        assert!(said.insert(&found.entity), "{} twice", found.entity);
        assert!(found.model || found.baseline);
        assert!(found.score.is_finite() && found.score >= 0.0);
        assert!(found.alone.is_finite() && found.alone >= 0.0);
        assert!((0.0..=1.0).contains(&found.under));
        assert_eq!(found.model, found.periods > 0);
        assert_eq!(found.baseline, found.baseline_periods > 0);
        assert_eq!(found.run.len(), run);
        for did in &found.run {
            assert!(did.bits.is_finite() && did.bits >= 0.0, "{did:?}");
            assert!(did.alone.is_finite() && did.alone >= 0.0, "{did:?}");
            assert!(did.seen <= did.of);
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
    }
    assert!(judged.said <= judged.judged);
    assert!(judged.baseline_said <= judged.judged);
    if judged.usual < definition.least {
        assert!(judged.line.is_none());
        assert!(judged.by_model().next().is_none());
        // The baseline's line is its own: nobody was left out of it here,
        // so it may have enough that is usual where the model has not.
        if apart.model.is_empty() {
            assert!(judged.found.is_empty());
        }
    }

    // The chances after a context come to one.
    let fitted = Fitted::fit(
        order,
        sequences.each.iter().map(|sequence| &sequence.symbols[..]),
    );
    let known = sequences.symbols.len() as u32;
    let context: Vec<u32> = input
        .context
        .iter()
        .take(6)
        .map(|what| u32::from(*what) % (known + 1))
        .collect();
    let mut all = 0.0;
    // Everything seen, and one thing that never was.
    for what in 0..=known {
        let step = fitted.steps(&context, &[what])[0];
        assert!(step.bits.is_finite() && step.bits >= 0.0, "{step:?}");
        all += 2f64.powf(-step.bits);
    }
    if fitted.fitted_on() > 0 {
        assert!((all - 1.0).abs() < 1e-9, "the chances come to {all}");
    }
});
