//! Asking a model of what a text is like.
//!
//! A text is turned into numbers such that texts that are alike come to
//! numbers that are near each other, and then one of two things is asked of
//! each text an entity used.
//!
//! How unlike it is to every text used before: by that entity, or by
//! anybody. A text used before scores nothing. One never used scores by how
//! far it is from the nearest that was, so that a client one version on
//! from the last is a little new and a client of another make is new
//! altogether.
//!
//! Or how like it is to texts that are known: those the model lists. Then
//! nobody's past comes into it.
//!
//! An entity is judged by the period, by the text of the period that scored
//! highest, and the line is where a stated share of the periods of what was
//! usual fall under it, as a sequence model's is.
//!
//! Its baseline is the same question asked without any notion of likeness:
//! how many texts an entity used in the period that were never used before,
//! or that are one of those listed, letter for letter.

use std::collections::BTreeMap;

use crate::calibrate::Usual;
use crate::define::{Against, Definition};
use crate::judge::{Apart, Asked, Did, Found, Judged};
use crate::read::Sequences;

/// How many numbers the embedder here turns a text into.
pub const DIMENSIONS: usize = 256;
/// What the embedder here is called, where it is said which was used.
pub const LOCAL: &str = "local (trigrams of characters, 256 numbers)";
/// How many texts of a finding's period are shown.
pub const SHOWN: usize = 5;

fn hashed(text: &[char]) -> u64 {
    // FNV-1a over the characters.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for character in text {
        for byte in (*character as u32).to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    hash
}

/// The embedder that is here, which needs nothing outside: every three
/// characters in a row of a text, counted into one of [`DIMENSIONS`] places
/// by a hash of them. Texts spelled alike come out near each other, and
/// that is all it knows: it has no notion of what a text means, and two
/// names for one thing are as far apart as any two words.
pub fn local(text: &str) -> Vec<f32> {
    let mut vector = vec![0.0; DIMENSIONS];
    let characters: Vec<char> = std::iter::once(' ')
        .chain(text.chars())
        .chain(std::iter::once(' '))
        .collect();
    for three in characters.windows(3) {
        let hash = hashed(three);
        let sign = if hash >> 63 == 0 { 1.0 } else { -1.0 };
        vector[(hash % DIMENSIONS as u64) as usize] += sign;
    }
    vector
}

/// The numbers for every text a model weighs: each of the texts that were
/// read, by its number, and each it is to find likenesses of.
#[derive(Debug, Clone, Default)]
pub struct Vectors {
    values: Vec<Vec<f32>>,
    like: Vec<Vec<f32>>,
}

fn unit(mut vector: Vec<f32>) -> Vec<f32> {
    let length = vector
        .iter()
        .map(|x| f64::from(*x) * f64::from(*x))
        .sum::<f64>()
        .sqrt();
    if length > 0.0 {
        for x in &mut vector {
            *x = (f64::from(*x) / length) as f32;
        }
    }
    vector
}

impl Vectors {
    /// Takes what an embedder gave, each made one long, or says what is
    /// wrong with it: numbers that are not numbers, or texts that came to
    /// different counts of them.
    pub fn new(values: Vec<Vec<f32>>, like: Vec<Vec<f32>>) -> Result<Vectors, String> {
        let mut dimensions = None;
        for vector in values.iter().chain(&like) {
            if vector.is_empty() || vector.iter().any(|x| !x.is_finite()) {
                return Err("a text came to no numbers, or to what is not a number".to_string());
            }
            match dimensions {
                None => dimensions = Some(vector.len()),
                Some(dimensions) if dimensions != vector.len() => {
                    return Err(format!(
                        "one text came to {dimensions} numbers and another to {}",
                        vector.len()
                    ));
                }
                Some(_) => {}
            }
        }
        Ok(Vectors {
            values: values.into_iter().map(unit).collect(),
            like: like.into_iter().map(unit).collect(),
        })
    }

    /// By the embedder that is here.
    pub fn local(definition: &Definition, sequences: &Sequences) -> Vectors {
        Vectors {
            values: sequences
                .symbols
                .all()
                .iter()
                .map(|text| unit(local(text)))
                .collect(),
            like: definition
                .like
                .iter()
                .map(|text| unit(local(text)))
                .collect(),
        }
    }
}

fn dot(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b).map(|(a, b)| a * b).sum()
}

/// The nearest of some vectors to one, and how like it is: 1 the same, 0
/// nothing in common.
fn nearest<'a>(
    vector: &[f32],
    among: impl Iterator<Item = (u32, &'a Vec<f32>)>,
) -> Option<(f32, u32)> {
    let mut best: Option<(f32, u32)> = None;
    for (number, other) in among {
        let likeness = dot(vector, other);
        if best.is_none_or(|(highest, _)| likeness > highest) {
            best = Some((likeness, number));
        }
    }
    best
}

/// For each of `wanted`, what `find` comes to, found on as many threads as
/// the work is worth.
fn each<T: Send>(wanted: &[u32], work: usize, find: impl Fn(u32) -> T + Sync) -> Vec<(u32, T)> {
    let threads = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(8);
    if threads < 2 || wanted.len() < 2 || wanted.len().saturating_mul(work) < 2_000_000 {
        return wanted.iter().map(|one| (*one, find(*one))).collect();
    }
    let find = &find;
    std::thread::scope(|scope| {
        let handles: Vec<_> = wanted
            .chunks(wanted.len().div_ceil(threads))
            .map(|some| {
                scope.spawn(move || {
                    some.iter()
                        .map(|one| (*one, find(*one)))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|handle| handle.join().unwrap_or_default())
            .collect()
    })
}

/// One text an entity used in a period.
#[derive(Debug, Clone)]
struct Used {
    symbol: u32,
    at: i64,
    times: u64,
    /// How unlike what was used before it is, or how like what is known.
    score: f64,
    /// What it was weighed against: a text read, or one that is known.
    nearest: Option<u32>,
    /// Whether the baseline counts it.
    counted: bool,
}

/// One period of an entity's.
#[derive(Debug, Clone)]
struct Period {
    period: i64,
    score: f64,
    count: f64,
    events: u64,
    used: Vec<Used>,
}

/// What a text scores where it is found among texts that are known.
#[derive(Debug, Clone, Copy, Default)]
struct Weighed {
    score: f64,
    nearest: Option<u32>,
    counted: bool,
}

fn distance(found: Option<(f32, u32)>) -> Weighed {
    match found {
        // Nothing to be unlike: it is not weighed.
        None => Weighed::default(),
        Some((likeness, number)) => Weighed {
            score: (1.0 - f64::from(likeness)).clamp(0.0, 2.0),
            nearest: Some(number),
            counted: true,
        },
    }
}

/// Asks a model of the texts each entity used.
pub fn judge(
    definition: &Definition,
    sequences: &Sequences,
    vectors: &Vectors,
    asked: Asked,
    apart: &Apart,
) -> Judged {
    let every = definition.every.0.max(1);
    let liken = !definition.like.is_empty();
    let everybody = !liken && definition.against == Against::All;
    let fitted_until = if liken {
        asked.from
    } else {
        asked.fitted_until()
    };
    let period_of = |time: i64| (time - asked.since).div_euclid(every);
    // The first period that is all after what it was fitted on.
    let first = -(asked.since - fitted_until).div_euclid(every);
    let name = |entity: u32| sequences.entities.name(entity);
    let texts = sequences.symbols.all();
    let vector = |symbol: u32| vectors.values.get(symbol as usize);
    let mut judged = Judged {
        fitted_until,
        ..Judged::default()
    };
    if vectors.values.len() != texts.len() || vectors.like.len() != definition.like.len() {
        // Not the numbers of these texts: nothing can be said by them.
        return judged;
    }

    // What every text scores where nobody's past comes into it.
    let mut known: Vec<Weighed> = Vec::new();
    // When each text was first used by anybody who is not left out, and by
    // anybody at all: the periods, and the first is never where it was
    // only ever used by somebody left out.
    let mut seen = vec![i64::MAX; texts.len()];
    let mut met = vec![i64::MAX; texts.len()];
    let mut before = vec![false; texts.len()];
    for sequence in &sequences.each {
        let left_out = apart.model.contains(name(sequence.entity));
        for (time, symbol) in sequence.times.iter().zip(&sequence.symbols) {
            let at = *symbol as usize;
            let period = period_of(*time);
            met[at] = met[at].min(period);
            if !left_out {
                seen[at] = seen[at].min(period);
            }
            if *time < fitted_until {
                judged.fitted_on += 1;
                before[at] = true;
            }
        }
    }
    judged.symbols = if liken {
        definition.like.len()
    } else {
        before.iter().filter(|before| **before).count()
    };
    let all: Vec<u32> = (0..texts.len() as u32).collect();
    if liken {
        let found = each(&all, vectors.like.len() * DIMENSIONS, |symbol| {
            vector(symbol).and_then(|vector| nearest(vector, (0..).zip(&vectors.like)))
        });
        known = vec![Weighed::default(); texts.len()];
        for (symbol, found) in found {
            let text = &texts[symbol as usize];
            known[symbol as usize] = Weighed {
                score: found.map_or(0.0, |(likeness, _)| f64::from(likeness).clamp(0.0, 1.0)),
                nearest: found.map(|(_, number)| number),
                counted: definition.like.iter().any(|like| like == text),
            };
        }
    } else if everybody {
        // Only a text first met after the fitting is ever weighed: against
        // every text that somebody had used in an earlier period.
        let wanted: Vec<u32> = all
            .iter()
            .copied()
            .filter(|symbol| met[*symbol as usize] >= first && met[*symbol as usize] != i64::MAX)
            .collect();
        let found = each(&wanted, texts.len() * DIMENSIONS, |symbol| {
            let from = met[symbol as usize];
            vector(symbol).and_then(|vector| {
                nearest(
                    vector,
                    (0..)
                        .zip(&vectors.values)
                        .filter(|(other, _)| seen[*other as usize] < from),
                )
            })
        });
        known = vec![Weighed::default(); texts.len()];
        for (symbol, found) in found {
            known[symbol as usize] = distance(found);
        }
    }

    let mut usual_model = Vec::new();
    let mut usual_baseline = Vec::new();
    let mut since: Vec<(u32, Vec<Period>)> = Vec::new();
    for sequence in &sequences.each {
        // What the entity itself used in earlier periods.
        let mut own: Vec<u32> = Vec::new();
        let mut periods: Vec<Period> = Vec::new();
        let mut at = 0;
        while at < sequence.times.len() {
            let period = period_of(sequence.times[at]);
            let mut end = at;
            let mut used: BTreeMap<u32, Used> = BTreeMap::new();
            while end < sequence.times.len() && period_of(sequence.times[end]) == period {
                used.entry(sequence.symbols[end])
                    .and_modify(|used| used.times += 1)
                    .or_insert(Used {
                        symbol: sequence.symbols[end],
                        at: sequence.times[end],
                        times: 1,
                        score: 0.0,
                        nearest: None,
                        counted: false,
                    });
                end += 1;
            }
            let events = (end - at) as u64;
            at = end;
            let symbols: Vec<u32> = used.keys().copied().collect();
            // Whether there is anything for a text of this period to be
            // unlike: an entity's first period has nothing of its own.
            let weighed = liken || everybody || !own.is_empty();
            if period >= first && weighed {
                for used in used.values_mut() {
                    let weighed = if liken {
                        known[used.symbol as usize]
                    } else if everybody {
                        match seen[used.symbol as usize] < period {
                            true => Weighed::default(),
                            false => known[used.symbol as usize],
                        }
                    } else if own.contains(&used.symbol) {
                        Weighed::default()
                    } else {
                        distance(vector(used.symbol).and_then(|vector| {
                            nearest(
                                vector,
                                own.iter().filter_map(|other| {
                                    Some((*other, vectors.values.get(*other as usize)?))
                                }),
                            )
                        }))
                    };
                    used.score = weighed.score;
                    used.nearest = weighed.nearest;
                    used.counted = weighed.counted;
                }
                periods.push(Period {
                    period,
                    score: used.values().map(|used| used.score).fold(0.0, f64::max),
                    count: used.values().filter(|used| used.counted).count() as f64,
                    events,
                    // What was used is kept only where it may be shown.
                    used: match period >= 0 {
                        true => used.into_values().collect(),
                        false => Vec::new(),
                    },
                });
            }
            if !liken && !everybody {
                for symbol in symbols {
                    if !own.contains(&symbol) {
                        own.push(symbol);
                    }
                }
            }
        }
        let entity = name(sequence.entity);
        if !apart.model.contains(entity) {
            usual_model.extend(periods.iter().filter(|p| p.period < 0).map(|p| p.score));
        }
        if !apart.baseline.contains(entity) {
            usual_baseline.extend(periods.iter().filter(|p| p.period < 0).map(|p| p.count));
        }
        periods.retain(|period| period.period >= 0);
        if !periods.is_empty() {
            since.push((sequence.entity, periods));
        }
    }

    let usual_model = Usual::of(usual_model);
    let usual_baseline = Usual::of(usual_baseline);
    judged.usual = usual_model.len();
    judged.line = usual_model.line(definition.beyond, definition.least);
    judged.baseline_line = usual_baseline.line(definition.beyond, definition.least);
    for (entity, periods) in &since {
        judged.judged += periods.len() as u64;
        let beyond = |line: Option<f64>, score: f64| line.is_some_and(|line| score > line);
        let said = periods
            .iter()
            .filter(|p| beyond(judged.line, p.score))
            .count() as u64;
        let baseline_said = periods
            .iter()
            .filter(|p| beyond(judged.baseline_line, p.count))
            .count() as u64;
        judged.said += said;
        judged.baseline_said += baseline_said;
        if said == 0 && baseline_said == 0 {
            continue;
        }
        // The first of the periods that scored highest, by each.
        let worst = |by: fn(&Period) -> f64| {
            periods
                .iter()
                .fold(None::<&Period>, |worst, period| match worst {
                    Some(worst) if by(worst) >= by(period) => Some(worst),
                    _ => Some(period),
                })
        };
        let (Some(by_model), Some(by_baseline)) = (worst(|p| p.score), worst(|p| p.count)) else {
            continue;
        };
        let shown = if said > 0 { by_model } else { by_baseline };
        let mut used = shown.used.clone();
        used.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then(b.counted.cmp(&a.counted))
                .then(a.at.cmp(&b.at))
                .then(texts[a.symbol as usize].cmp(&texts[b.symbol as usize]))
        });
        let run = used
            .iter()
            .take(SHOWN)
            .map(|used| Did {
                at: used.at,
                did: texts[used.symbol as usize].clone(),
                bits: used.score,
                alone: f64::from(u8::from(used.counted)),
                seen: used.times,
                of: shown.events,
                nearest: used.nearest.and_then(|number| {
                    match liken {
                        true => definition.like.get(number as usize),
                        false => texts.get(number as usize),
                    }
                    .cloned()
                }),
            })
            .collect();
        judged.found.push(Found {
            entity: name(*entity).to_string(),
            model: said > 0,
            baseline: baseline_said > 0,
            score: by_model.score,
            under: usual_model.under(by_model.score),
            alone: by_baseline.count,
            alone_under: usual_baseline.under(by_baseline.count),
            periods: said,
            baseline_periods: baseline_said,
            run,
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
    const SINCE: i64 = 1_767_225_600_000_000;
    const ASKED: Asked = Asked {
        from: SINCE - 30 * DAY,
        since: SINCE,
    };
    const OURS: &str = "acme-sdk/1.4 python/3.12";
    const NEXT: &str = "acme-sdk/1.5 python/3.12";
    const THEIRS: &str = "python-httpx/0.27";

    fn model(more: &str) -> Definition {
        Definition::read(&format!(
            "title: A client unlike any before\nkind: embedding\nreads: ai.api\n\
             entity:\n  kind: user\n  is: actor.user.uid\nvalue: http_request.user_agent\n\
             over: 30d\nevery: 1h\n{more}"
        ))
        .unwrap()
    }

    /// An entity using a text once an hour.
    fn hourly(calls: &mut Calls, entity: &str, text: &str, from: i64, until: i64) {
        let mut at = from + 60_000_000;
        while at < until {
            calls.push(entity, at, text);
            at += HOUR;
        }
    }

    /// Fifty accounts of one client for a month, so many of which went
    /// over to its next version two days before the end.
    fn usual(moved: usize) -> Calls {
        let mut calls = Calls::default();
        for account in 0..50 {
            let entity = format!("user:u{account}");
            let moves = if account < moved {
                SINCE - 2 * DAY
            } else {
                SINCE
            };
            hourly(&mut calls, &entity, OURS, ASKED.from, moves);
            hourly(&mut calls, &entity, NEXT, moves, SINCE);
        }
        calls
    }

    fn asked_of(definition: &Definition, calls: Calls, apart: &Apart) -> Judged {
        let sequences = calls.sequences(None);
        let vectors = Vectors::local(definition, &sequences);
        judge(definition, &sequences, &vectors, ASKED, apart)
    }

    fn said(judged: &Judged) -> (Vec<&str>, Vec<&str>) {
        (
            judged.by_model().map(|f| f.entity.as_str()).collect(),
            judged.by_baseline().map(|f| f.entity.as_str()).collect(),
        )
    }

    #[test]
    fn texts_spelled_alike_are_near_and_others_are_far() {
        let near = dot(&unit(local(OURS)), &unit(local(NEXT)));
        let far = dot(&unit(local(OURS)), &unit(local(THEIRS)));
        // Both have `python` in them, and that much is alike.
        assert!(near > 0.8 && far < 0.4, "{near} {far}");
        assert_eq!(local(OURS), local(OURS));
        assert!((dot(&unit(local(OURS)), &unit(local(OURS))) - 1.0).abs() < 1e-5);
        // Nothing comes to nothing, and is like nothing.
        assert!(unit(local("")).iter().all(|x| *x == 0.0));
    }

    #[test]
    fn a_client_of_another_make_is_found_where_a_new_version_is_usual() {
        let definition = model("");
        // Where accounts go over to a new version now and then, one new
        // client in an hour is usual: the baseline can say nothing of it.
        let mut calls = usual(12);
        calls.push("user:u20", SINCE + 2 * HOUR, THEIRS);
        calls.push("user:u21", SINCE + 2 * HOUR, NEXT);
        hourly(&mut calls, "user:u22", OURS, SINCE, SINCE + 5 * HOUR);
        let judged = asked_of(&definition, calls, &Apart::default());
        assert_eq!(judged.usual, 50 * 180);
        assert_eq!(judged.baseline_line, Some(1.0));
        let line = judged.line.unwrap();
        assert!(line > 0.0 && line < 0.3, "{line}");
        assert_eq!(said(&judged), (vec!["user:u20"], vec![]));
        let found = &judged.found[0];
        assert!(found.score > 0.6 && found.under == 1.0, "{found:?}");
        assert_eq!((found.alone, found.periods), (1.0, 1));
        assert_eq!(found.run.len(), 1);
        assert_eq!(found.run[0].did, THEIRS);
        assert_eq!(found.run[0].nearest.as_deref(), Some(OURS));
        assert_eq!((found.run[0].seen, found.run[0].of), (1, 1));
        // Three accounts' periods since: one each of two, five of the third.
        assert_eq!(judged.judged, 7);

        // Where nobody ever changes client, any new one is beyond what is
        // usual, and the model says no more than its baseline does.
        let mut calls = usual(0);
        calls.push("user:u20", SINCE + 2 * HOUR, THEIRS);
        calls.push("user:u21", SINCE + 2 * HOUR, NEXT);
        let judged = asked_of(&definition, calls, &Apart::default());
        assert_eq!((judged.line, judged.baseline_line), (Some(0.0), Some(0.0)));
        let both = vec!["user:u20", "user:u21"];
        assert_eq!(said(&judged), (both.clone(), both));
    }

    #[test]
    fn a_text_is_new_once_and_a_first_period_has_nothing_to_be_unlike() {
        let definition = model("");
        let mut calls = usual(12);
        // New in its first hour and the account's own after that.
        hourly(&mut calls, "user:u20", THEIRS, SINCE, SINCE + 6 * HOUR);
        // An account nobody had seen: its first hour is weighed against
        // nothing, and after it this client is its own.
        hourly(&mut calls, "user:new", THEIRS, SINCE, SINCE + 6 * HOUR);
        let judged = asked_of(&definition, calls, &Apart::default());
        assert_eq!(said(&judged).0, ["user:u20"]);
        assert_eq!(judged.found[0].periods, 1);
        assert_eq!(judged.judged, 6 + 5);
    }

    #[test]
    fn unlike_anybody_s_is_not_unlike_one_s_own() {
        let everybody = model("against: all\n");
        let mut calls = usual(12);
        // One account has always used the other client.
        hourly(&mut calls, "user:other", THEIRS, ASKED.from, SINCE);
        // Another's first use of it is nothing new to everybody, and a
        // client nobody has used is.
        calls.push("user:u20", SINCE + HOUR, THEIRS);
        calls.push("user:u21", SINCE + HOUR, "Go-http-client/2.0");
        let judged = asked_of(&everybody, calls.clone(), &Apart::default());
        assert_eq!(said(&judged).0, ["user:u21"]);
        assert_eq!(judged.symbols, 2);
        let found = &judged.found[0];
        assert!(found.run[0].nearest.is_some() && found.score > 0.5);
        // Against its own past, both are.
        let judged = asked_of(&model(""), calls, &Apart::default());
        assert_eq!(said(&judged).0.len(), 2);
    }

    #[test]
    fn like_what_is_known_finds_what_is_spelled_nearly_so() {
        let definition = model("like:\n  - sqlmap/1.7.2#stable (https://sqlmap.org)\n");
        let mut calls = usual(0);
        calls.push(
            "user:u20",
            SINCE + HOUR,
            "sqlmap/1.8.3#dev (https://sqlmap.org)",
        );
        calls.push(
            "user:u21",
            SINCE + HOUR,
            "sqlmap/1.7.2#stable (https://sqlmap.org)",
        );
        calls.push("user:u22", SINCE + HOUR, THEIRS);
        let judged = asked_of(&definition, calls, &Apart::default());
        // Every period of the month is what was usual: nothing is fitted.
        assert_eq!((judged.fitted_on, judged.symbols), (0, 1));
        assert_eq!(judged.usual, 50 * 720);
        assert_eq!(
            said(&judged),
            (vec!["user:u21", "user:u20"], vec!["user:u21"])
        );
        let nearly = &judged.found[1];
        assert!(nearly.score > 0.6 && nearly.score < 1.0, "{nearly:?}");
        assert_eq!(
            nearly.run[0].nearest.as_deref(),
            Some("sqlmap/1.7.2#stable (https://sqlmap.org)")
        );
    }

    #[test]
    fn who_was_said_of_is_left_out_of_what_is_usual() {
        let definition = model("");
        // Twelve accounts went over to another make of client: usual, if
        // they are counted, and then a thirteenth is nothing.
        let mut calls = Calls::default();
        for account in 0..50 {
            let entity = format!("user:u{account}");
            hourly(&mut calls, &entity, OURS, ASKED.from, SINCE);
            if account < 12 {
                calls.push(&entity, SINCE - 2 * DAY, THEIRS);
            }
        }
        calls.push("user:u20", SINCE + HOUR, THEIRS);
        let judged = asked_of(&definition, calls.clone(), &Apart::default());
        assert!(said(&judged).0.is_empty());
        let apart = Apart {
            model: (0..12).map(|account| format!("user:u{account}")).collect(),
            baseline: Default::default(),
        };
        let judged = asked_of(&definition, calls, &apart);
        assert_eq!(said(&judged), (vec!["user:u20"], vec![]));
    }

    #[test]
    fn numbers_that_are_not_the_texts_say_nothing() {
        assert!(Vectors::new(vec![vec![1.0, 0.0], vec![1.0]], vec![]).is_err());
        assert!(Vectors::new(vec![vec![f32::NAN]], vec![]).is_err());
        assert!(Vectors::new(vec![vec![]], vec![]).is_err());
        let two = Vectors::new(vec![vec![3.0, 4.0]], vec![vec![0.0, 2.0]]).unwrap();
        assert_eq!(two.values[0], [0.6, 0.8]);
        // Fewer than there are texts.
        let mut calls = usual(0);
        calls.push("user:u20", SINCE + HOUR, THEIRS);
        let sequences = calls.sequences(None);
        let definition = model("");
        let judged = judge(
            &definition,
            &sequences,
            &Vectors::default(),
            ASKED,
            &Apart::default(),
        );
        assert!(judged.line.is_none() && judged.found.is_empty());
    }
}
