//! Asking a model of the order of things: fitted on the first of what was
//! read, a line drawn through the rest of what was usual, and what came
//! after judged against it, by the model and by its baseline alike.

use std::collections::BTreeSet;

use serde::Serialize;

use crate::calibrate::Usual;
use crate::define::Definition;
use crate::read::Sequences;
use crate::sequence::{Fitted, Step, worst_runs};

/// What is asked about: everything read is from `from`, and what is judged
/// is what ended at or after `since`. Microseconds since 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asked {
    pub from: i64,
    pub since: i64,
}

impl Asked {
    /// Where what the model is fitted on ends and what its line is drawn
    /// through begins: three quarters of the way from the one to the other.
    pub fn fitted_until(&self) -> i64 {
        self.from + (self.since - self.from) / 4 * 3
    }
}

/// Who is left out of what is usual: those something has been said of
/// already, within what is read. What they did is still judged.
///
/// Without it an attack that goes on becomes what is usual: its own
/// earlier hours raise the line it was beyond, and then the model is
/// fitted on it, and whoever joins it later is not seen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Apart {
    /// Those the model said something of: left out of what it is fitted
    /// on and of what its line is drawn through.
    pub model: BTreeSet<String>,
    /// Those its baseline did: left out of what the baseline's line is
    /// drawn through.
    pub baseline: BTreeSet<String>,
}

/// One thing done in the run a finding rests on.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Did {
    pub at: i64,
    pub did: String,
    /// Its surprise after what came before it, and by itself, in bits.
    pub bits: f64,
    pub alone: f64,
    /// How often it followed just what it followed here, of how often
    /// that was seen.
    pub seen: u64,
    pub of: u64,
    /// Of an embedding model, where `did` is a text, `bits` is how unlike
    /// or how like it is and `alone` is whether the baseline counted it:
    /// the text it was weighed against, and `seen` of `of` is how many of
    /// the entity's events of the period had it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nearest: Option<String>,
}

/// What was found of one entity.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Found {
    pub entity: String,
    /// Whether the model says so, and whether its baseline does.
    pub model: bool,
    pub baseline: bool,
    /// Its worst run by the model: the mean surprise of the things in it,
    /// in bits, and how much of what was usual scored under that.
    pub score: f64,
    pub under: f64,
    /// Its worst run by the baseline, which may be another run.
    pub alone: f64,
    pub alone_under: f64,
    /// How many periods the model said it of, and the baseline.
    pub periods: u64,
    pub baseline_periods: u64,
    /// The run the model found worst, or the baseline's where only the
    /// baseline says anything.
    pub run: Vec<Did>,
}

/// What asking came to.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Judged {
    /// How many things done the model was fitted on, how many different
    /// things those were, and until when.
    pub fitted_on: u64,
    pub symbols: usize,
    pub fitted_until: i64,
    /// How many periods of an entity's its line was drawn through, and
    /// the lines: nothing, where that was too few.
    pub usual: usize,
    pub line: Option<f64>,
    pub baseline_line: Option<f64>,
    /// How many periods of an entity's were judged.
    pub judged: u64,
    /// Those the model said something of, and the baseline.
    pub said: u64,
    pub baseline_said: u64,
    /// Every entity either said something of, the model's highest first.
    pub found: Vec<Found>,
}

impl Judged {
    /// The entities the model says something of.
    pub fn by_model(&self) -> impl Iterator<Item = &Found> {
        self.found.iter().filter(|found| found.model)
    }

    /// The entities its baseline says something of.
    pub fn by_baseline(&self) -> impl Iterator<Item = &Found> {
        self.found.iter().filter(|found| found.baseline)
    }
}

/// Asks a model of what each entity did.
pub fn judge(
    definition: &Definition,
    sequences: &Sequences,
    asked: Asked,
    apart: &Apart,
) -> Judged {
    let fitted_until = asked.fitted_until();
    let every = definition.every.0;
    let run = definition.run;
    let cut = |times: &[i64]| times.partition_point(|time| *time < fitted_until);
    let name = |entity: u32| sequences.entities.name(entity);
    let fitted = Fitted::fit(
        definition.order,
        sequences
            .each
            .iter()
            .filter(|sequence| !apart.model.contains(name(sequence.entity)))
            .map(|sequence| &sequence.symbols[..cut(&sequence.times)]),
    );

    // Every entity's things after the fitting, as the model sees them, and
    // the worst run of each of its periods: by the model and by the
    // baseline. Periods before `since` are what was usual.
    struct Seen<'a> {
        entity: u32,
        times: &'a [i64],
        symbols: &'a [u32],
        steps: Vec<Step>,
        model: Vec<(i64, f64, usize)>,
        baseline: Vec<(i64, f64, usize)>,
    }
    let mut seen = Vec::new();
    let mut usual_model = Vec::new();
    let mut usual_baseline = Vec::new();
    for sequence in &sequences.each {
        let at = cut(&sequence.times);
        let (before, after) = sequence.symbols.split_at(at);
        let times = &sequence.times[at..];
        if after.len() < run {
            continue;
        }
        let steps = fitted.steps(before, after);
        let bits: Vec<f64> = steps.iter().map(|step| step.bits).collect();
        let alone: Vec<f64> = steps.iter().map(|step| step.alone).collect();
        let model = worst_runs(times, &bits, run, every, asked.since);
        let baseline = worst_runs(times, &alone, run, every, asked.since);
        if !apart.model.contains(name(sequence.entity)) {
            usual_model.extend(model.iter().filter(|w| w.0 < 0).map(|w| w.1));
        }
        if !apart.baseline.contains(name(sequence.entity)) {
            usual_baseline.extend(baseline.iter().filter(|w| w.0 < 0).map(|w| w.1));
        }
        if model.last().is_some_and(|w| w.0 >= 0) {
            seen.push(Seen {
                entity: sequence.entity,
                times,
                symbols: after,
                steps,
                model,
                baseline,
            });
        }
    }
    let usual_model = Usual::of(usual_model);
    let usual_baseline = Usual::of(usual_baseline);
    let line = usual_model.line(definition.beyond, definition.least);
    let baseline_line = usual_baseline.line(definition.beyond, definition.least);
    let mut judged = Judged {
        fitted_on: fitted.fitted_on(),
        symbols: fitted.symbols(),
        fitted_until,
        usual: usual_model.len(),
        line,
        baseline_line,
        ..Judged::default()
    };

    for seen in &seen {
        // Its periods since, and the worst of them by each.
        let since = |runs: &[(i64, f64, usize)], line: Option<f64>| {
            let mut periods = 0;
            let mut worst: Option<(f64, usize)> = None;
            for (_, score, end) in runs.iter().filter(|w| w.0 >= 0) {
                if line.is_some_and(|line| *score > line) {
                    periods += 1;
                }
                if worst.is_none_or(|(highest, _)| *score > highest) {
                    worst = Some((*score, *end));
                }
            }
            (periods, worst)
        };
        let (periods, by_model) = since(&seen.model, line);
        let (baseline_periods, by_baseline) = since(&seen.baseline, baseline_line);
        judged.judged += seen.model.iter().filter(|w| w.0 >= 0).count() as u64;
        judged.said += periods;
        judged.baseline_said += baseline_periods;
        if periods == 0 && baseline_periods == 0 {
            continue;
        }
        let (Some((score, end)), Some((alone, alone_end))) = (by_model, by_baseline) else {
            continue;
        };
        let end = if periods > 0 { end } else { alone_end };
        let run_of = (end + 1 - run..=end)
            .map(|at| Did {
                at: seen.times[at],
                did: sequences.symbols.name(seen.symbols[at]).to_string(),
                bits: seen.steps[at].bits,
                alone: seen.steps[at].alone,
                seen: seen.steps[at].seen,
                of: seen.steps[at].of,
                nearest: None,
            })
            .collect();
        judged.found.push(Found {
            entity: name(seen.entity).to_string(),
            model: periods > 0,
            baseline: baseline_periods > 0,
            score,
            under: usual_model.under(score),
            alone,
            alone_under: usual_baseline.under(alone),
            periods,
            baseline_periods,
            run: run_of,
        });
    }
    judged.found.sort_by(|a, b| {
        b.model
            .cmp(&a.model)
            .then(b.score.total_cmp(&a.score))
            .then(a.entity.cmp(&b.entity))
    });
    judged
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read::Calls;

    const HOUR: i64 = 3_600_000_000;
    const DAY: i64 = 24 * HOUR;

    fn definition() -> Definition {
        Definition::read(
            "title: The order of things\n\
             kind: sequence\n\
             reads: any\n\
             entity: { kind: user, is: actor.user.uid }\n\
             symbol: [api.operation]\n\
             run: 3\n\
             over: 40d\n\
             every: 1h\n\
             beyond: 0.99\n\
             least: 50\n",
        )
        .unwrap()
    }

    /// Forty days of forty accounts that each day read and then write,
    /// three times over; and the accounts named, which from day 31 on
    /// write and then read instead.
    fn calls(until: i64, turned: &[&str]) -> Calls {
        let mut calls = Calls::default();
        for day in 0..40 {
            let midnight = until - (40 - day) * DAY;
            for account in 0..40 {
                let at = midnight + (account % 20) * HOUR;
                for step in 0..6 {
                    let did = if step % 2 == 0 { "read" } else { "write" };
                    calls.push(&format!("user:u{account}"), at + step * 1_000_000, did);
                }
            }
            for account in turned {
                if day >= 31 {
                    let at = midnight + 21 * HOUR;
                    for step in 0..6 {
                        let did = if step % 2 == 0 { "write" } else { "list" };
                        calls.push(&format!("user:{account}"), at + step * 1_000_000, did);
                    }
                }
            }
        }
        calls
    }

    fn says(judged: &Judged) -> Vec<&str> {
        judged
            .by_model()
            .map(|found| found.entity.as_str())
            .collect()
    }

    #[test]
    fn what_goes_on_becomes_usual_unless_who_was_said_is_left_out() {
        let until = 2_000 * DAY;
        let asked = Asked {
            from: until - 40 * DAY,
            since: until - DAY,
        };
        // Four accounts have done what no account did, for eight days: it
        // is in what the line is drawn through, and the line is at it.
        let gone_on = ["a1", "a2", "a3", "a4"];
        let sequences = calls(until, &gone_on).sequences(None);
        let judged = judge(&definition(), &sequences, asked, &Apart::default());
        assert!(judged.line.is_some());
        assert_eq!(says(&judged), Vec::<&str>::new(), "{judged:?}");

        // Said of before, they are left out of what is usual, and are
        // said of still: and so would another be that joined them.
        let apart = Apart {
            model: gone_on.iter().map(|one| format!("user:{one}")).collect(),
            ..Apart::default()
        };
        let judged = judge(&definition(), &sequences, asked, &apart);
        assert_eq!(
            says(&judged),
            ["user:a1", "user:a2", "user:a3", "user:a4"],
            "{judged:?}"
        );
        // The baseline's line is its own: nobody was left out of it.
        assert!(judged.by_baseline().next().is_none(), "{judged:?}");
    }
}
