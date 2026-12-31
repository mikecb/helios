//! How signals add up on an entity (DESIGN 9.5): a weighted sum with
//! decay, by a stated rule and not a learned one.
//!
//! A signal counts for its severity's weight when it happens and for half
//! of that a day later. Signals of one detection do not add without end:
//! a second counts for half what the first did, a third for a quarter, and
//! all of them together for no more than twice one. So a detection that
//! fires a thousand times on an entity says little more than one that
//! fires twice, and what raises an entity is several detections agreeing.
//!
//! What an entity's signals add up to is worked out as of the latest of
//! them, and is the same in whatever order they are told of: it is a sum
//! over the signals, not a tally that depends on its history.

use std::collections::{BTreeMap, BTreeSet, HashMap};

const HOUR: i64 = 3_600_000_000;
/// After this long a signal counts for half.
pub const HALF_LIFE: i64 = 24 * HOUR;
/// A signal older than this, against the latest on its entity, counts for
/// nothing: under one part in a hundred.
pub const WINDOW: i64 = 7 * 24 * HOUR;
/// The most others an entity is remembered as named with.
pub const MOST_WITH: usize = 32;
/// The most techniques kept for one detection on one entity.
const MOST_TECHNIQUES: usize = 16;

/// What one signal counts for when it happens, by its severity as OCSF
/// numbers it.
pub fn weight(severity_id: i32) -> f64 {
    match severity_id {
        2 => 5.0,
        3 => 20.0,
        4 => 60.0,
        5 | 6 => 100.0,
        // Informational, and what does not say.
        _ => 1.0,
    }
}

/// What a count of signals of one detection counts for, in signals: one
/// for one, one and a half for two, and never two.
fn saturated(count: f64) -> f64 {
    2.0 * (1.0 - 0.5f64.powf(count))
}

/// What a signal counts for after a time, against when it happened.
fn decayed(after: i64) -> f64 {
    0.5f64.powf(after.max(0) as f64 / HALF_LIFE as f64)
}

/// A signal, as far as adding it up needs.
#[derive(Debug, Clone, PartialEq)]
pub struct Signal<'a> {
    pub time: i64,
    pub detection: &'a str,
    pub title: &'a str,
    pub severity_id: i32,
    pub techniques: &'a [String],
}

/// What the signals of one detection on one entity come to.
#[derive(Debug, Clone, PartialEq)]
struct Told {
    title: String,
    severity_id: i32,
    /// How many signals, each counted less the older it is, as of `as_of`.
    count: f64,
    as_of: i64,
    signals: u64,
    first: i64,
    last: i64,
    techniques: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Held {
    detections: BTreeMap<String, Told>,
    /// The others it was named with by one signal, and when last.
    with: BTreeMap<String, i64>,
}

impl Held {
    fn latest(&self) -> Option<i64> {
        self.detections.values().map(|told| told.last).max()
    }
}

/// One detection's part in what an entity's signals add up to.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Part {
    pub detection: String,
    pub title: String,
    pub severity_id: i32,
    pub signals: u64,
    pub first: i64,
    pub last: i64,
    pub techniques: Vec<String>,
    /// What it adds, to one decimal place.
    pub adds: f64,
}

/// What an entity's signals add up to.
#[derive(Debug, Clone, PartialEq)]
pub struct Standing {
    pub score: f64,
    /// The latest of its signals, which the score is as of.
    pub as_of: i64,
    pub first: i64,
    /// The most first.
    pub parts: Vec<Part>,
}

/// The signals on every entity, added up.
#[derive(Debug, Default)]
pub struct Scores {
    entities: HashMap<String, Held>,
}

impl Scores {
    pub fn len(&self) -> usize {
        self.entities.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entities.is_empty()
    }

    /// Takes a signal on an entity.
    pub fn add(&mut self, entity: &str, signal: &Signal<'_>) {
        let held = self.entities.entry(entity.to_string()).or_default();
        let told = held
            .detections
            .entry(signal.detection.to_string())
            .or_insert_with(|| Told {
                title: signal.title.to_string(),
                severity_id: signal.severity_id,
                count: 0.0,
                as_of: signal.time,
                signals: 0,
                first: signal.time,
                last: signal.time,
                techniques: BTreeSet::new(),
            });
        if signal.time > told.as_of {
            told.count *= decayed(signal.time - told.as_of);
            told.as_of = signal.time;
        }
        told.count += decayed(told.as_of - signal.time);
        told.signals += 1;
        told.first = told.first.min(signal.time);
        told.last = told.last.max(signal.time);
        // A detection is as severe as it has been at its worst.
        if weight(signal.severity_id) > weight(told.severity_id) {
            told.severity_id = signal.severity_id;
            told.title = signal.title.to_string();
        }
        for technique in signal.techniques {
            if told.techniques.len() < MOST_TECHNIQUES {
                told.techniques.insert(technique.clone());
            }
        }
    }

    /// Records that one signal named two entities together.
    pub fn together(&mut self, entity: &str, other: &str, time: i64) {
        let held = self.entities.entry(entity.to_string()).or_default();
        if let Some(last) = held.with.get_mut(other) {
            *last = (*last).max(time);
        } else if held.with.len() < MOST_WITH {
            held.with.insert(other.to_string(), time);
        }
    }

    /// Whether a signal named the two together at or after a time.
    pub fn named_together(&self, entity: &str, other: &str, since: i64) -> bool {
        let named = |one: &str, with: &str| {
            self.entities
                .get(one)
                .and_then(|held| held.with.get(with))
                .is_some_and(|last| *last >= since)
        };
        named(entity, other) || named(other, entity)
    }

    /// What an entity's signals add up to, as of the latest of them.
    /// `None` where it has none.
    pub fn of(&self, entity: &str) -> Option<Standing> {
        let held = self.entities.get(entity)?;
        let as_of = held.latest()?;
        let mut parts: Vec<Part> = held
            .detections
            .iter()
            .map(|(detection, told)| {
                let count = told.count * decayed(as_of - told.as_of);
                Part {
                    detection: detection.clone(),
                    title: told.title.clone(),
                    severity_id: told.severity_id,
                    signals: told.signals,
                    first: told.first,
                    last: told.last,
                    techniques: told.techniques.iter().cloned().collect(),
                    adds: weight(told.severity_id) * saturated(count),
                }
            })
            .collect();
        let score = parts.iter().map(|part| part.adds).sum();
        for part in &mut parts {
            part.adds = (part.adds * 10.0).round() / 10.0;
        }
        parts.sort_by(|a, b| {
            b.adds
                .total_cmp(&a.adds)
                .then_with(|| a.detection.cmp(&b.detection))
        });
        Some(Standing {
            score,
            as_of,
            first: parts.iter().map(|part| part.first).min().unwrap_or(as_of),
            parts,
        })
    }

    /// Forgets what is held of an entity: its signals have been answered.
    pub fn clear(&mut self, entity: &str) {
        self.entities.remove(entity);
    }

    /// Forgets the entities whose latest signal is too old to count.
    pub fn forget_before(&mut self, time: i64) {
        self.entities
            .retain(|_, held| held.latest().is_some_and(|latest| latest >= time));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_800_000_000_000_000;

    fn signal(detection: &str, severity_id: i32, time: i64) -> Signal<'_> {
        Signal {
            time,
            detection,
            title: detection,
            severity_id,
            techniques: &[],
        }
    }

    fn score(scores: &Scores, entity: &str) -> f64 {
        scores.of(entity).unwrap().score
    }

    #[test]
    fn one_detection_counts_for_no_more_than_twice_itself() {
        let mut scores = Scores::default();
        scores.add("user:ann", &signal("a/high", 4, T));
        assert_eq!(score(&scores, "user:ann"), 60.0);
        scores.add("user:ann", &signal("a/high", 4, T));
        assert_eq!(score(&scores, "user:ann"), 90.0);
        for _ in 0..1000 {
            scores.add("user:ann", &signal("a/high", 4, T));
        }
        let all = score(&scores, "user:ann");
        assert!(all <= 120.0 && all > 119.9, "{all}");
        assert_eq!(scores.of("user:ann").unwrap().parts[0].signals, 1002);
    }

    #[test]
    fn detections_that_agree_add() {
        let mut scores = Scores::default();
        scores.add("user:ann", &signal("a/medium", 3, T));
        scores.add("user:ann", &signal("b/medium", 3, T));
        scores.add("user:ann", &signal("c/high", 4, T));
        scores.add("user:bob", &signal("c/high", 4, T));
        assert_eq!(score(&scores, "user:ann"), 100.0);
        assert_eq!(score(&scores, "user:bob"), 60.0);
        let standing = scores.of("user:ann").unwrap();
        assert_eq!(standing.parts[0].detection, "c/high");
        assert_eq!(standing.parts[0].adds, 60.0);
    }

    #[test]
    fn a_signal_counts_for_half_a_day_later() {
        let mut scores = Scores::default();
        scores.add("user:ann", &signal("a/high", 4, T));
        scores.add("user:ann", &signal("b/low", 2, T + HALF_LIFE));
        let standing = scores.of("user:ann").unwrap();
        assert_eq!(standing.as_of, T + HALF_LIFE);
        // Half a signal of sixty, saturated, and one of five.
        let half = 60.0 * saturated(0.5);
        assert!((standing.score - (half + 5.0)).abs() < 1e-9);
        assert!(half < 36.0 && half > 35.0);
    }

    #[test]
    fn the_order_signals_are_told_in_does_not_matter() {
        let told = [
            ("a/high", 4, T),
            ("b/medium", 3, T + 3 * HOUR),
            ("a/high", 4, T + 30 * HOUR),
            ("a/high", 4, T - 50 * HOUR),
            ("c/critical", 5, T + HOUR),
            ("b/medium", 3, T + 90 * HOUR),
        ];
        let added = |order: &[usize]| {
            let mut scores = Scores::default();
            for at in order {
                let (detection, severity, time) = told[*at];
                scores.add("user:ann", &signal(detection, severity, time));
            }
            scores.of("user:ann").unwrap()
        };
        let forward = added(&[0, 1, 2, 3, 4, 5]);
        for order in [[5, 4, 3, 2, 1, 0], [3, 0, 5, 1, 4, 2], [2, 5, 0, 4, 3, 1]] {
            let other = added(&order);
            assert!((forward.score - other.score).abs() < 1e-9);
            assert_eq!(forward.parts, other.parts);
            assert_eq!(forward.as_of, other.as_of);
            assert_eq!(forward.first, T - 50 * HOUR);
        }
    }

    #[test]
    fn what_was_named_together_is_remembered_and_what_is_answered_forgotten() {
        let mut scores = Scores::default();
        scores.add("user:ann", &signal("a/high", 4, T));
        scores.together("user:ann", "address:10.0.0.5", T);
        assert!(scores.named_together("address:10.0.0.5", "user:ann", T - 1));
        assert!(!scores.named_together("address:10.0.0.5", "user:ann", T + 1));
        assert!(!scores.named_together("user:ann", "user:bob", 0));
        scores.forget_before(T);
        assert_eq!(scores.len(), 1);
        scores.forget_before(T + 1);
        assert!(scores.is_empty());
        scores.add("user:ann", &signal("a/high", 4, T));
        scores.clear("user:ann");
        assert!(scores.of("user:ann").is_none());
    }
}
