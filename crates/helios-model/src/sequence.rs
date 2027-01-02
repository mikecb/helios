//! The order things are done in: how likely each thing an entity did was,
//! given the few it did just before, by what everybody did before that.
//!
//! The model counts what followed what. For a context of the last `order`
//! things done it knows how often each thing came next; where it has seen
//! the context too little it leans on a shorter one, down to how common the
//! thing is by itself (Witten and Bell's interpolation: a context that has
//! been followed by many different things is trusted less about any one of
//! them). What it gives is surprise in bits: one bit is a coin's toss, ten
//! is one chance in a thousand.
//!
//! Its baseline is the bottom of that ladder alone: how rare each thing is
//! by itself, with no order in it. A model of order earns its place only
//! where it says something the baseline does not, which is where every
//! thing done was common and the order of them was not.

use std::collections::HashMap;

/// What stands before an entity's first thing, in a context.
pub const START: u32 = u32::MAX;

#[derive(Debug, Default, Clone)]
struct Followers {
    total: u64,
    each: HashMap<u32, u64>,
}

/// What followed what, counted.
#[derive(Debug, Clone)]
pub struct Fitted {
    order: usize,
    /// Each context of each length, the shortest first, and what followed
    /// it. The one context of no length is what everything follows.
    tables: Vec<HashMap<Vec<u32>, Followers>>,
    /// How many things were counted.
    fitted_on: u64,
}

/// One thing an entity did, as the model saw it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Step {
    /// The surprise of it after what came before, in bits.
    pub bits: f64,
    /// The surprise of it by itself: the baseline's.
    pub alone: f64,
    /// How often it followed just this context, of how often the context
    /// was seen.
    pub seen: u64,
    pub of: u64,
}

impl Fitted {
    /// Counts what followed what in what each entity did, each in the
    /// order it did it. `order` is how many things back a context goes.
    pub fn fit<'a>(order: usize, sequences: impl IntoIterator<Item = &'a [u32]>) -> Fitted {
        let mut tables = vec![HashMap::<Vec<u32>, Followers>::new(); order + 1];
        let mut fitted_on = 0;
        let mut context = Vec::with_capacity(order);
        for sequence in sequences {
            context.clear();
            context.resize(order, START);
            for &symbol in sequence {
                for (length, table) in tables.iter_mut().enumerate() {
                    let context = &context[order - length..];
                    if !table.contains_key(context) {
                        table.insert(context.to_vec(), Followers::default());
                    }
                    let followers = table.get_mut(context).expect("it was put there");
                    followers.total += 1;
                    *followers.each.entry(symbol).or_default() += 1;
                }
                fitted_on += 1;
                if order > 0 {
                    context.rotate_left(1);
                    context[order - 1] = symbol;
                }
            }
        }
        Fitted {
            order,
            tables,
            fitted_on,
        }
    }

    pub fn order(&self) -> usize {
        self.order
    }

    pub fn fitted_on(&self) -> u64 {
        self.fitted_on
    }

    /// How many different things it has seen done.
    pub fn symbols(&self) -> usize {
        let nothing: &[u32] = &[];
        self.tables[0].get(nothing).map_or(0, |all| all.each.len())
    }

    /// The chance of a thing after a context, leaning on shorter contexts
    /// as far as this one is thin.
    fn chance(&self, context: &[u32], symbol: u32) -> f64 {
        let shorter = match context.split_first() {
            Some((_, rest)) => self.chance(rest, symbol),
            // Below how common it is by itself: every thing seen alike,
            // and one more for whatever has never been seen.
            None => 1.0 / (self.symbols() as f64 + 1.0),
        };
        match self.tables[context.len()].get(context) {
            Some(followers) if followers.total > 0 => {
                let kinds = followers.each.len() as f64;
                let count = followers.each.get(&symbol).copied().unwrap_or(0) as f64;
                (count + kinds * shorter) / (followers.total as f64 + kinds)
            }
            _ => shorter,
        }
    }

    /// Each thing of a sequence as the model sees it. `before` is what the
    /// entity did just before the sequence, the latest last: as many as
    /// the order are read, and an entity with no past starts from nothing.
    pub fn steps(&self, before: &[u32], sequence: &[u32]) -> Vec<Step> {
        let order = self.order;
        let mut context = vec![START; order];
        let known = before.len().min(order);
        context[order - known..].copy_from_slice(&before[before.len() - known..]);
        let mut steps = Vec::with_capacity(sequence.len());
        for &symbol in sequence {
            let (seen, of) = self.tables[order]
                .get(&context[..])
                .map_or((0, 0), |followers| {
                    (
                        followers.each.get(&symbol).copied().unwrap_or(0),
                        followers.total,
                    )
                });
            steps.push(Step {
                bits: -self.chance(&context, symbol).log2(),
                alone: -self.chance(&[], symbol).log2(),
                seen,
                of,
            });
            if order > 0 {
                context.rotate_left(1);
                context[order - 1] = symbol;
            }
        }
        steps
    }
}

/// The worst run of each period: for every stretch of `run` things in a
/// row, the mean of their scores, and for each period the highest of the
/// stretches that ended in it, with where that one ended. A period is
/// `every` long and the periods are counted from `origin`, those before it
/// below nought.
///
/// One surprising thing is an accident. A run of them is somebody doing
/// something else, so it is runs that are judged; and it is the worst run
/// of a period, so that an entity that does a thousand things in an hour
/// is judged once for the hour as one that does ten is.
pub fn worst_runs(
    times: &[i64],
    scores: &[f64],
    run: usize,
    every: i64,
    origin: i64,
) -> Vec<(i64, f64, usize)> {
    let mut worst: Vec<(i64, f64, usize)> = Vec::new();
    if run == 0 || every <= 0 || scores.len() < run || times.len() != scores.len() {
        return worst;
    }
    let mut sum: f64 = scores[..run - 1].iter().sum();
    for end in run - 1..scores.len() {
        sum += scores[end];
        let mean = sum / run as f64;
        sum -= scores[end + 1 - run];
        let period = (times[end] - origin).div_euclid(every);
        match worst.last_mut() {
            Some(last) if last.0 == period => {
                if mean > last.1 {
                    (last.1, last.2) = (mean, end);
                }
            }
            _ => worst.push((period, mean, end)),
        }
    }
    worst
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: u32 = 1;
    const ASK: u32 = 2;
    const COUNT: u32 = 3;

    /// A hundred entities that list, then ask ten times, then count.
    fn usual() -> Vec<Vec<u32>> {
        let mut one = vec![LIST];
        one.extend([ASK; 10]);
        one.push(COUNT);
        vec![one; 100]
    }

    fn fitted(order: usize) -> Fitted {
        let usual = usual();
        Fitted::fit(order, usual.iter().map(Vec::as_slice))
    }

    #[test]
    fn what_always_follows_is_no_surprise_and_what_never_does_is() {
        let model = fitted(2);
        assert_eq!(model.fitted_on(), 1_200);
        assert_eq!(model.symbols(), 3);
        let steps = model.steps(&[], &[LIST, ASK, ASK]);
        // The first thing anybody does is to list.
        assert!(steps[0].bits < 0.1, "{steps:?}");
        assert_eq!((steps[0].seen, steps[0].of), (100, 100));
        assert!(steps[1].bits < 0.1);
        // Nobody counts straight after listing, though counting is as
        // common as listing is.
        let odd = model.steps(&[], &[LIST, COUNT]);
        assert!(odd[1].bits > 4.0, "{odd:?}");
        assert_eq!((odd[1].seen, odd[1].of), (0, 100));
        // By itself it is one thing in twelve, whatever it follows: the
        // baseline cannot tell the two apart.
        assert!((odd[1].alone - 12f64.log2()).abs() < 0.1);
        let usual = model.steps(&[ASK, ASK], &[COUNT]);
        assert_eq!(usual[0].alone, odd[1].alone);
        assert!(usual[0].bits < odd[1].bits);
    }

    #[test]
    fn what_was_never_seen_is_a_surprise_to_both_and_breaks_nothing() {
        let model = fitted(2);
        let steps = model.steps(&[LIST], &[77, ASK]);
        assert!(steps[0].bits > 8.0 && steps[0].alone > 8.0, "{steps:?}");
        assert!(steps[0].bits.is_finite() && steps[1].bits.is_finite());
        // After something never seen the context is unknown, and the model
        // leans on the shorter one.
        assert_eq!(steps[1].of, 0);
        assert!(steps[1].bits < 1.0);
        // A model fitted on nothing says the same of everything.
        let empty = Fitted::fit(2, std::iter::empty());
        let steps = empty.steps(&[], &[LIST, ASK]);
        assert_eq!(steps[0].bits, 0.0);
        assert_eq!(steps[0].bits, steps[1].bits);
    }

    #[test]
    fn what_came_before_the_sequence_is_its_context() {
        let model = fitted(2);
        // With the ten asks behind it, to count is what comes next less
        // often than to ask again, and is not strange.
        let after = model.steps(&[ASK, ASK], &[COUNT]);
        // With nothing behind it, to count is the first thing done, which
        // nobody does.
        let cold = model.steps(&[], &[COUNT]);
        assert!(after[0].bits < cold[0].bits);
        // More past than the order is read by its end.
        assert_eq!(model.steps(&[LIST, ASK, ASK], &[COUNT]), after);
        // With no order at all the model is its own baseline.
        let flat = fitted(0);
        for step in flat.steps(&[ASK], &[LIST, ASK, COUNT]) {
            assert_eq!(step.bits, step.alone);
        }
    }

    #[test]
    fn the_chances_of_what_may_follow_add_up_to_one() {
        let model = fitted(2);
        for context in [vec![], vec![ASK], vec![LIST, ASK], vec![COUNT, COUNT]] {
            // Every thing seen, and the one chance kept for the unseen.
            let total: f64 = [LIST, ASK, COUNT, 99]
                .iter()
                .map(|symbol| model.chance(&context, *symbol))
                .sum();
            assert!((total - 1.0).abs() < 1e-9, "{context:?}: {total}");
        }
    }

    #[test]
    fn a_period_is_judged_by_its_worst_run() {
        let hour = 3_600;
        let times = [10, 20, 30, 40, hour + 5, hour + 6, 3 * hour];
        let scores = [1.0, 1.0, 9.0, 9.0, 1.0, 1.0, 5.0];
        let worst = worst_runs(&times, &scores, 2, hour, 0);
        assert_eq!(worst, vec![(0, 9.0, 3), (1, 5.0, 4), (3, 3.0, 6)]);
        // Counted from somewhere later, the periods before it are below
        // nought.
        let earlier = worst_runs(&times, &scores, 2, hour, 2 * hour);
        assert_eq!(
            earlier.iter().map(|w| w.0).collect::<Vec<_>>(),
            vec![-2, -1, 1]
        );
        // Fewer things than a run is nothing to judge.
        assert!(worst_runs(&times[..1], &scores[..1], 2, hour, 0).is_empty());
        assert!(worst_runs(&times, &scores, 0, hour, 0).is_empty());
    }
}
