//! Edges held in memory, to be asked about (DESIGN 7.1, 7.4).
//!
//! Each edge is kept with the stretches it was seen in. A stretch is as
//! narrow as it was told of for two days, then one of an hour for ninety
//! days, then one of a day: the count, the first time and the last time
//! survive every widening, and only where in the stretch the events fell
//! is lost.
//!
//! What is here is what the table of edges says, and is built from it
//! again at every start. A row given twice is counted once: after a crash
//! the log is given again, and what was told of is told of again.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Serialize, Serializer};

use crate::{Entity, Outcome, Predicate, Row};

/// The most edges held unless a deployment says otherwise. An edge past
/// it is in the table and not here, and is counted as not held.
pub const MOST_EDGES: usize = 1_000_000;

const HOUR: i64 = 3_600_000_000;
const DAY: i64 = 24 * HOUR;
/// How long a stretch stays as narrow as it was told of. Longer than the
/// longest stretch and the longest wait together (an hour and a day), so
/// that nothing is told of for the first time into a stretch already
/// widened: what falls in one of those was told of before.
const NARROW_FOR: i64 = 2 * DAY + 2 * HOUR;
/// How long it then stays an hour wide, before it is a day wide.
const HOURLY_FOR: i64 = 90 * DAY;

/// One edge as one interaction says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Key {
    pub(crate) subject: u32,
    pub(crate) predicate: Predicate,
    pub(crate) object: u32,
    pub(crate) outcome: Outcome,
    pub(crate) said_by: u32,
    /// What the events named, where a binding said that meant the entity:
    /// the name's own id, or [`AS_ITSELF`].
    pub(crate) subject_as: u32,
    pub(crate) object_as: u32,
}

/// In place of a name: the events named the entity itself.
pub(crate) const AS_ITSELF: u32 = u32::MAX;
/// How many of the names an entity went by are given in an answer.
const MOST_NAMES: usize = 10;

impl Key {
    pub(crate) fn lowest(subject: u32) -> Key {
        Key {
            subject,
            predicate: Predicate::ALL[0],
            object: 0,
            outcome: Outcome::ALL[0],
            said_by: 0,
            subject_as: 0,
            object_as: 0,
        }
    }

    pub(crate) fn highest(subject: u32) -> Key {
        Key {
            subject,
            predicate: Predicate::ALL[Predicate::ALL.len() - 1],
            object: u32::MAX,
            outcome: Outcome::ALL[Outcome::ALL.len() - 1],
            said_by: u32::MAX,
            subject_as: u32::MAX,
            object_as: u32::MAX,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Stretch {
    pub(crate) start: i64,
    pub(crate) end: i64,
    pub(crate) count: u64,
    pub(crate) first: i64,
    pub(crate) last: i64,
}

/// The time asked about: from this, to before that. Either may be left
/// open.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Window {
    pub from: Option<i64>,
    pub to: Option<i64>,
}

/// Which way from an entity to look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// What it did.
    Out,
    /// What was done to it.
    In,
    Both,
}

impl Direction {
    pub fn named(name: &str) -> Option<Direction> {
        match name {
            "out" => Some(Direction::Out),
            "in" => Some(Direction::In),
            "both" => Some(Direction::Both),
            _ => None,
        }
    }
}

/// An interaction, and how many times it said so.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Said {
    pub derivation: String,
    pub count: u64,
}

/// One thing an entity did to another, or had done to it, in the time
/// asked about.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Neighbour {
    /// `out` where the entity asked about did it, `in` where it was done
    /// to it.
    pub direction: &'static str,
    pub predicate: &'static str,
    /// The entity at the other end.
    pub entity: String,
    pub outcome: &'static str,
    /// How many times, in the time asked about.
    pub count: u64,
    #[serde(serialize_with = "time")]
    pub first: i64,
    #[serde(serialize_with = "time")]
    pub last: i64,
    /// The first time ever, whatever time was asked about.
    #[serde(serialize_with = "time")]
    pub first_ever: i64,
    /// Whether the count takes in a stretch that is only partly in the
    /// time asked about, and so may count events outside it.
    pub approximate: bool,
    /// The interactions that say so. Two that tell of one occurrence from
    /// two logs are both counted.
    pub said_by: Vec<Said>,
    /// The names the entity at the other end went by in the events, where
    /// a binding said they meant it: the address a host had. At most ten.
    pub written_as: Vec<String>,
}

/// What an entity touched and what touched it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Neighbours {
    pub entity: String,
    /// Whether the graph holds the entity at all.
    pub known: bool,
    /// The first and the last time it was at either end of anything.
    #[serde(serialize_with = "maybe_time")]
    pub first_seen: Option<i64>,
    #[serde(serialize_with = "maybe_time")]
    pub last_seen: Option<i64>,
    /// The latest first.
    pub neighbours: Vec<Neighbour>,
    /// Whether there were more than were asked for.
    pub more: bool,
}

/// One thing one entity did to another: in the time asked about, and ever.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Between {
    pub predicate: &'static str,
    pub outcome: &'static str,
    pub count: u64,
    #[serde(serialize_with = "maybe_time")]
    pub first: Option<i64>,
    #[serde(serialize_with = "maybe_time")]
    pub last: Option<i64>,
    pub approximate: bool,
    pub count_ever: u64,
    #[serde(serialize_with = "time")]
    pub first_ever: i64,
    #[serde(serialize_with = "time")]
    pub last_ever: i64,
    /// How many entities have ever done this to the object, and to how
    /// many the subject has ever done it, however it went: whether the
    /// edge is one of few or one of many.
    pub subjects_of_object: usize,
    pub objects_of_subject: usize,
    pub said_by: Vec<Said>,
    /// The names each went by in the events, where a binding said they
    /// meant it. At most ten of each.
    pub subject_written_as: Vec<String>,
    pub object_written_as: Vec<String>,
}

/// How much is held.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Stats {
    pub entities: usize,
    pub edges: usize,
    pub stretches: usize,
    /// Rows of edges past the most that are held. They are in the table.
    pub not_held: u64,
    pub most: usize,
    /// Subjects whose hours of the day are held, and rows whose subject's
    /// are not because the most are.
    pub profiles: usize,
    pub profiles_not_held: u64,
}

fn rfc3339(micros: i64) -> Option<String> {
    chrono::DateTime::from_timestamp_micros(micros)
        .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Micros, true))
}

pub(crate) fn time<S: Serializer>(micros: &i64, to: S) -> Result<S::Ok, S::Error> {
    rfc3339(*micros).serialize(to)
}

pub(crate) fn maybe_time<S: Serializer>(micros: &Option<i64>, to: S) -> Result<S::Ok, S::Error> {
    micros.and_then(rfc3339).serialize(to)
}

/// What an edge came to in a window.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Seen {
    pub(crate) count: u64,
    pub(crate) first: i64,
    pub(crate) last: i64,
    pub(crate) approximate: bool,
}

pub(crate) fn seen(stretches: &[Stretch], window: Window) -> Option<Seen> {
    let mut seen: Option<Seen> = None;
    for stretch in stretches {
        if window.to.is_some_and(|to| stretch.first >= to)
            || window.from.is_some_and(|from| stretch.last < from)
        {
            continue;
        }
        let inside = window.from.is_none_or(|from| stretch.first >= from)
            && window.to.is_none_or(|to| stretch.last < to);
        let first = window
            .from
            .map_or(stretch.first, |from| stretch.first.max(from));
        let last = window
            .to
            .map_or(stretch.last, |to| stretch.last.min(to - 1));
        seen = Some(match seen {
            None => Seen {
                count: stretch.count,
                first,
                last,
                approximate: !inside,
            },
            Some(so_far) => Seen {
                count: so_far.count.saturating_add(stretch.count),
                first: so_far.first.min(first),
                last: so_far.last.max(last),
                approximate: so_far.approximate || !inside,
            },
        });
    }
    seen
}

pub struct Graph {
    most: usize,
    pub(crate) entities: Vec<Entity>,
    ids: HashMap<Entity, u32>,
    /// Each interaction that says anything, as one version of its text:
    /// another version may count by another stretch.
    sayers: Vec<(String, String)>,
    pub(crate) sayer_ids: HashMap<(String, String), u32>,
    pub(crate) edges: BTreeMap<Key, Vec<Stretch>>,
    /// Every edge again, by its object.
    pub(crate) into: BTreeSet<(u32, Key)>,
    stretches: usize,
    not_held: u64,
    /// What the baselines count (DESIGN 9.3): for each entity, each thing
    /// done and each end of it, how many others and since when; and the
    /// hours of the day each subject did each thing in.
    pub(crate) degrees: HashMap<(u32, Predicate, bool, crate::Kind), crate::baseline::Degree>,
    pub(crate) profiles: HashMap<(u32, Predicate), crate::baseline::Profile>,
    pub(crate) most_profiles: usize,
    pub(crate) profiles_not_held: u64,
}

impl Default for Graph {
    fn default() -> Graph {
        Graph::new(MOST_EDGES)
    }
}

impl Graph {
    pub fn new(most: usize) -> Graph {
        Graph {
            most,
            entities: Vec::new(),
            ids: HashMap::new(),
            sayers: Vec::new(),
            sayer_ids: HashMap::new(),
            edges: BTreeMap::new(),
            into: BTreeSet::new(),
            stretches: 0,
            not_held: 0,
            degrees: HashMap::new(),
            profiles: HashMap::new(),
            most_profiles: crate::baseline::MOST_PROFILES,
            profiles_not_held: 0,
        }
    }

    /// The same, holding at most so many subjects' hours of the day.
    pub fn with_profiles(mut self, most: usize) -> Graph {
        self.most_profiles = most;
        self
    }

    /// The entities of a kind that did anything from a time on.
    pub fn active(&self, kind: crate::Kind, since: i64) -> Vec<Entity> {
        let window = Window {
            from: Some(since),
            to: None,
        };
        let mut active = Vec::new();
        let mut last = None;
        for (key, stretches) in &self.edges {
            if last == Some(key.subject) {
                continue;
            }
            let subject = &self.entities[key.subject as usize];
            if subject.kind == kind && seen(stretches, window).is_some() {
                active.push(subject.clone());
                last = Some(key.subject);
            }
        }
        active
    }

    pub fn stats(&self) -> Stats {
        Stats {
            entities: self.entities.len(),
            edges: self.edges.len(),
            stretches: self.stretches,
            not_held: self.not_held,
            most: self.most,
            profiles: self.profiles.len(),
            profiles_not_held: self.profiles_not_held,
        }
    }

    pub(crate) fn id(&self, entity: &Entity) -> Option<u32> {
        self.ids.get(entity).copied()
    }

    /// Whether the graph holds the entity at all.
    pub fn known(&self, entity: &Entity) -> bool {
        self.ids.contains_key(entity)
    }

    fn intern(&mut self, entity: &Entity) -> u32 {
        if let Some(id) = self.ids.get(entity) {
            return *id;
        }
        let id = self.entities.len() as u32;
        self.entities.push(entity.clone());
        self.ids.insert(entity.clone(), id);
        id
    }

    /// Takes a row of the table of edges. Returns whether it is held:
    /// a new edge is not, once the most are.
    pub fn add(&mut self, row: &Row) -> bool {
        let sayer = (row.derivation.clone(), row.version.clone());
        let known = (|| {
            let named = |was: &Option<Entity>| match was {
                None => Some(AS_ITSELF),
                Some(name) => self.id(name),
            };
            Some(Key {
                subject: self.id(&row.subject)?,
                predicate: row.predicate,
                object: self.id(&row.object)?,
                outcome: row.outcome,
                said_by: *self.sayer_ids.get(&sayer)?,
                subject_as: named(&row.subject_was)?,
                object_as: named(&row.object_was)?,
            })
        })()
        .filter(|key| self.edges.contains_key(key));
        let key = match known {
            Some(key) => key,
            None if self.edges.len() >= self.most => {
                self.not_held += 1;
                return false;
            }
            None => {
                let said_by = match self.sayer_ids.get(&sayer) {
                    Some(id) => *id,
                    None => {
                        let id = self.sayers.len() as u32;
                        self.sayers.push(sayer.clone());
                        self.sayer_ids.insert(sayer, id);
                        id
                    }
                };
                let subject_as = row.subject_was.as_ref().map(|name| self.intern(name));
                let object_as = row.object_was.as_ref().map(|name| self.intern(name));
                let key = Key {
                    subject: self.intern(&row.subject),
                    predicate: row.predicate,
                    object: self.intern(&row.object),
                    outcome: row.outcome,
                    said_by,
                    subject_as: subject_as.unwrap_or(AS_ITSELF),
                    object_as: object_as.unwrap_or(AS_ITSELF),
                };
                self.into.insert((key.object, key));
                key
            }
        };
        let pair_is_new = !self.edges.contains_key(&key) && {
            let low = Key {
                predicate: key.predicate,
                object: key.object,
                ..Key::lowest(key.subject)
            };
            let high = Key {
                predicate: key.predicate,
                object: key.object,
                ..Key::highest(key.subject)
            };
            self.edges.range(low..=high).next().is_none()
        };
        self.count(&key, row, pair_is_new);
        let stretches = self.edges.entry(key).or_default();
        let told = Stretch {
            start: row.time,
            end: row.time.saturating_add(row.within.max(1)),
            count: row.count,
            first: row.first,
            last: row.last,
        };
        let at = stretches.partition_point(|held| held.start <= told.start);
        // The stretch that begins at or before this one, if any: the one
        // this is, or one this is a part of.
        if let Some(held) = at.checked_sub(1).map(|at| &mut stretches[at])
            && held.end >= told.end
        {
            if held.start == told.start && held.end == told.end {
                // Told of again: the same stretch, and at least as much.
                held.count = held.count.max(told.count);
                held.first = held.first.min(told.first);
                held.last = held.last.max(told.last);
            }
            // Otherwise it is in a stretch that was widened, and what was
            // widened had it already.
            return true;
        }
        stretches.insert(at, told);
        self.stretches += 1;
        true
    }

    /// Widens the stretches that are old enough to be: an hour wide after
    /// two days, a day wide after ninety. Counts and first and last times are
    /// as they were.
    pub fn tidy(&mut self, now: i64) {
        let wide = |stretch: &Stretch| {
            let width = stretch.end - stretch.start;
            let aligned = |to: i64| {
                let start = stretch.start.div_euclid(to) * to;
                (start, start + to)
            };
            if stretch.end <= now - HOURLY_FOR && width < DAY {
                aligned(DAY)
            } else if stretch.end <= now - NARROW_FOR && width < HOUR {
                aligned(HOUR)
            } else {
                (stretch.start, stretch.end)
            }
        };
        let mut held = 0;
        for stretches in self.edges.values_mut() {
            let mut widened: Vec<Stretch> = Vec::with_capacity(stretches.len());
            for stretch in stretches.iter() {
                let (start, end) = wide(stretch);
                match widened.last_mut() {
                    Some(last) if last.start == start && last.end == end => {
                        last.count = last.count.saturating_add(stretch.count);
                        last.first = last.first.min(stretch.first);
                        last.last = last.last.max(stretch.last);
                    }
                    _ => widened.push(Stretch {
                        start,
                        end,
                        ..*stretch
                    }),
                }
            }
            widened.shrink_to_fit();
            held += widened.len();
            *stretches = widened;
        }
        self.stretches = held;
    }

    fn said(&self, by: &BTreeMap<u32, u64>) -> Vec<Said> {
        let mut named: BTreeMap<&str, u64> = BTreeMap::new();
        for (sayer, count) in by {
            let count = named
                .entry(self.sayers[*sayer as usize].0.as_str())
                .or_default()
                .saturating_add(*count);
            named.insert(self.sayers[*sayer as usize].0.as_str(), count);
        }
        named
            .into_iter()
            .map(|(derivation, count)| Said {
                derivation: derivation.to_string(),
                count,
            })
            .collect()
    }

    fn names(&self, of: &BTreeSet<u32>) -> Vec<String> {
        of.iter()
            .filter(|name| **name != AS_ITSELF)
            .take(MOST_NAMES)
            .map(|name| self.entities[*name as usize].to_string())
            .collect()
    }

    /// What an entity did and what was done to it in a window, the latest
    /// first, and at most `limit` of them.
    pub fn neighbours(
        &self,
        entity: &Entity,
        direction: Direction,
        window: Window,
        outcome: Option<Outcome>,
        predicate: Option<Predicate>,
        limit: usize,
    ) -> Neighbours {
        self.neighbours_of(
            entity,
            direction,
            window,
            outcome.as_slice(),
            predicate.as_slice(),
            limit,
        )
    }

    /// The same, of what went any of several ways and did any of several
    /// things: any at all, where none are named.
    pub fn neighbours_of(
        &self,
        entity: &Entity,
        direction: Direction,
        window: Window,
        outcomes: &[Outcome],
        predicates: &[Predicate],
        limit: usize,
    ) -> Neighbours {
        let Some(id) = self.id(entity) else {
            return Neighbours {
                entity: entity.to_string(),
                known: false,
                first_seen: None,
                last_seen: None,
                neighbours: Vec::new(),
                more: false,
            };
        };
        struct Group {
            seen: Seen,
            first_ever: i64,
            by: BTreeMap<u32, u64>,
            written_as: BTreeSet<u32>,
        }
        let mut groups: BTreeMap<(&'static str, u32, Predicate, Outcome), Group> = BTreeMap::new();
        let (mut first_seen, mut last_seen) = (None::<i64>, None::<i64>);
        let out = self
            .edges
            .range(Key::lowest(id)..=Key::highest(id))
            .map(|(key, _)| ("out", *key));
        let into = self
            .into
            .range((id, Key::lowest(0))..=(id, Key::highest(u32::MAX)))
            .map(|(_, key)| ("in", *key));
        for (way, key) in out.chain(into) {
            let stretches = &self.edges[&key];
            let (Some(earliest), Some(latest)) = (
                stretches.iter().map(|s| s.first).min(),
                stretches.iter().map(|s| s.last).max(),
            ) else {
                continue;
            };
            first_seen = Some(first_seen.map_or(earliest, |at| at.min(earliest)));
            last_seen = Some(last_seen.map_or(latest, |at| at.max(latest)));
            let asked = !matches!(
                (way, direction),
                ("out", Direction::In) | ("in", Direction::Out)
            );
            if !asked
                || (!outcomes.is_empty() && !outcomes.contains(&key.outcome))
                || (!predicates.is_empty() && !predicates.contains(&key.predicate))
            {
                continue;
            }
            let Some(seen) = seen(stretches, window) else {
                continue;
            };
            let (other, other_as) = match way {
                "out" => (key.object, key.object_as),
                _ => (key.subject, key.subject_as),
            };
            let group = groups
                .entry((way, other, key.predicate, key.outcome))
                .or_insert(Group {
                    seen: Seen { count: 0, ..seen },
                    first_ever: earliest,
                    by: BTreeMap::new(),
                    written_as: BTreeSet::new(),
                });
            group.written_as.insert(other_as);
            group.seen = Seen {
                count: group.seen.count.saturating_add(seen.count),
                first: group.seen.first.min(seen.first),
                last: group.seen.last.max(seen.last),
                approximate: group.seen.approximate || seen.approximate,
            };
            group.first_ever = group.first_ever.min(earliest);
            *group.by.entry(key.said_by).or_default() += seen.count;
        }
        let mut neighbours: Vec<Neighbour> = groups
            .into_iter()
            .map(|((way, other, predicate, outcome), group)| Neighbour {
                direction: way,
                predicate: predicate.as_str(),
                entity: self.entities[other as usize].to_string(),
                outcome: outcome.as_str(),
                count: group.seen.count,
                first: group.seen.first,
                last: group.seen.last,
                first_ever: group.first_ever,
                approximate: group.seen.approximate,
                said_by: self.said(&group.by),
                written_as: self.names(&group.written_as),
            })
            .collect();
        neighbours.sort_by(|a, b| {
            (b.last, &a.entity, a.direction, a.predicate, a.outcome).cmp(&(
                a.last,
                &b.entity,
                b.direction,
                b.predicate,
                b.outcome,
            ))
        });
        let more = neighbours.len() > limit;
        neighbours.truncate(limit);
        Neighbours {
            entity: entity.to_string(),
            known: true,
            first_seen,
            last_seen,
            neighbours,
            more,
        }
    }

    /// What one entity did to another: each thing, and each way it went.
    /// Nothing, where it did nothing to it or either is not known.
    pub fn between(&self, subject: &Entity, object: &Entity, window: Window) -> Vec<Between> {
        let (Some(from), Some(to)) = (self.id(subject), self.id(object)) else {
            return Vec::new();
        };
        struct Group {
            seen: Option<Seen>,
            count_ever: u64,
            first_ever: i64,
            last_ever: i64,
            by: BTreeMap<u32, u64>,
            subject_as: BTreeSet<u32>,
            object_as: BTreeSet<u32>,
        }
        let mut groups: BTreeMap<(Predicate, Outcome), Group> = BTreeMap::new();
        for (key, stretches) in self.edges.range(Key::lowest(from)..=Key::highest(from)) {
            if key.object != to || stretches.is_empty() {
                continue;
            }
            let group = groups.entry((key.predicate, key.outcome)).or_insert(Group {
                seen: None,
                count_ever: 0,
                first_ever: i64::MAX,
                last_ever: i64::MIN,
                by: BTreeMap::new(),
                subject_as: BTreeSet::new(),
                object_as: BTreeSet::new(),
            });
            group.subject_as.insert(key.subject_as);
            group.object_as.insert(key.object_as);
            let ever: u64 = stretches.iter().map(|s| s.count).sum();
            group.count_ever = group.count_ever.saturating_add(ever);
            for stretch in stretches {
                group.first_ever = group.first_ever.min(stretch.first);
                group.last_ever = group.last_ever.max(stretch.last);
            }
            *group.by.entry(key.said_by).or_default() += ever;
            if let Some(seen) = seen(stretches, window) {
                group.seen = Some(match group.seen {
                    None => seen,
                    Some(so_far) => Seen {
                        count: so_far.count.saturating_add(seen.count),
                        first: so_far.first.min(seen.first),
                        last: so_far.last.max(seen.last),
                        approximate: so_far.approximate || seen.approximate,
                    },
                });
            }
        }
        groups
            .into_iter()
            .map(|((predicate, outcome), group)| {
                let subjects: BTreeSet<u32> = self
                    .into
                    .range((to, Key::lowest(0))..=(to, Key::highest(u32::MAX)))
                    .filter(|(_, key)| key.predicate == predicate)
                    .map(|(_, key)| key.subject)
                    .collect();
                let objects: BTreeSet<u32> = self
                    .edges
                    .range(Key::lowest(from)..=Key::highest(from))
                    .filter(|(key, _)| key.predicate == predicate)
                    .map(|(key, _)| key.object)
                    .collect();
                Between {
                    predicate: predicate.as_str(),
                    outcome: outcome.as_str(),
                    count: group.seen.map_or(0, |seen| seen.count),
                    first: group.seen.map(|seen| seen.first),
                    last: group.seen.map(|seen| seen.last),
                    approximate: group.seen.is_some_and(|seen| seen.approximate),
                    count_ever: group.count_ever,
                    first_ever: group.first_ever,
                    last_ever: group.last_ever,
                    subjects_of_object: subjects.len(),
                    objects_of_subject: objects.len(),
                    said_by: self.said(&group.by),
                    subject_written_as: self.names(&group.subject_as),
                    object_written_as: self.names(&group.object_as),
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: i64 = 60_000_000;

    fn row(subject: &str, object: &str, outcome: Outcome, time: i64, count: u64) -> Row {
        Row {
            time,
            within: MINUTE,
            subject: Entity::parse(subject).unwrap(),
            predicate: Predicate::AuthenticatedTo,
            object: Entity::parse(object).unwrap(),
            outcome,
            count,
            first: time + 1,
            last: time + MINUTE - 1,
            derivation: "sshd/logins".to_string(),
            version: "0011223344556677".to_string(),
            reads: "[\"sshd\"]".to_string(),
            uid: format!("{subject}{object}{time}"),
            subject_was: None,
            object_was: None,
        }
    }

    #[test]
    fn an_edge_of_what_a_name_meant_says_the_name() {
        let mut graph = Graph::default();
        // The laptop logged in twice in one minute, from two addresses.
        for address in ["address:10.0.4.17", "address:10.0.4.99"] {
            let mut told = row("host:laptop-3", "host:web-1", Outcome::Succeeded, 0, 1);
            told.subject_was = Some(entity(address));
            assert!(graph.add(&told));
            // Told of again, it is the same row.
            graph.add(&told);
        }
        // And once under its own name.
        graph.add(&row(
            "host:laptop-3",
            "host:web-1",
            Outcome::Succeeded,
            0,
            1,
        ));
        let done = all(&graph, "host:web-1", Direction::In);
        assert_eq!(done.neighbours.len(), 1);
        assert_eq!(done.neighbours[0].entity, "host:laptop-3");
        assert_eq!(done.neighbours[0].count, 3);
        assert_eq!(
            done.neighbours[0].written_as,
            vec!["address:10.0.4.17", "address:10.0.4.99"]
        );
        let between = graph.between(
            &entity("host:laptop-3"),
            &entity("host:web-1"),
            Window::default(),
        );
        assert_eq!(between[0].count_ever, 3);
        assert_eq!(between[0].subject_written_as.len(), 2);
        assert!(between[0].object_written_as.is_empty());
        // The address did nothing itself: what it meant did.
        assert!(
            all(&graph, "address:10.0.4.17", Direction::Both)
                .neighbours
                .is_empty()
        );
    }

    fn entity(text: &str) -> Entity {
        Entity::parse(text).unwrap()
    }

    fn all(graph: &Graph, of: &str, direction: Direction) -> Neighbours {
        graph.neighbours(&entity(of), direction, Window::default(), None, None, 100)
    }

    #[test]
    fn what_an_entity_did_and_what_was_done_to_it() {
        let mut graph = Graph::default();
        graph.add(&row(
            "address:10.0.0.5",
            "host:web-1",
            Outcome::Succeeded,
            0,
            2,
        ));
        graph.add(&row(
            "address:10.0.0.5",
            "host:web-1",
            Outcome::Succeeded,
            5 * MINUTE,
            1,
        ));
        graph.add(&row(
            "address:10.0.0.5",
            "host:db-1",
            Outcome::Failed,
            9 * MINUTE,
            40,
        ));
        graph.add(&row(
            "address:10.0.0.9",
            "host:web-1",
            Outcome::Failed,
            2 * MINUTE,
            7,
        ));

        let did = all(&graph, "address:10.0.0.5", Direction::Both);
        assert!(did.known);
        assert_eq!(did.first_seen, Some(1));
        assert_eq!(did.last_seen, Some(10 * MINUTE - 1));
        // The latest first: the failures at the database, then the logins.
        let told: Vec<_> = did
            .neighbours
            .iter()
            .map(|n| (n.direction, n.entity.as_str(), n.outcome, n.count))
            .collect();
        assert_eq!(
            told,
            vec![
                ("out", "host:db-1", "failed", 40),
                ("out", "host:web-1", "succeeded", 3),
            ]
        );
        assert_eq!(did.neighbours[1].first, 1);
        assert_eq!(did.neighbours[1].last, 6 * MINUTE - 1);
        assert_eq!(
            did.neighbours[1].said_by,
            vec![Said {
                derivation: "sshd/logins".to_string(),
                count: 3
            }]
        );

        // The host from its side: two addresses, one of which only failed.
        let done_to = all(&graph, "host:web-1", Direction::In);
        assert_eq!(done_to.neighbours.len(), 2);
        assert!(done_to.neighbours.iter().all(|n| n.direction == "in"));
        assert!(
            all(&graph, "host:web-1", Direction::Out)
                .neighbours
                .is_empty()
        );
        let refused = graph.neighbours(
            &entity("host:web-1"),
            Direction::Both,
            Window::default(),
            Some(Outcome::Failed),
            None,
            100,
        );
        assert_eq!(refused.neighbours.len(), 1);
        assert_eq!(refused.neighbours[0].entity, "address:10.0.0.9");

        // Something never seen is said to be so, and is not an error.
        let unknown = all(&graph, "host:nowhere", Direction::Both);
        assert!(!unknown.known);
        assert_eq!(unknown.first_seen, None);
    }

    #[test]
    fn only_what_is_in_the_time_asked_about_and_only_so_many() {
        let mut graph = Graph::default();
        for minute in 0..10 {
            let object = format!("host:web-{minute}");
            graph.add(&row(
                "user:deploy",
                &object,
                Outcome::Succeeded,
                minute * MINUTE,
                1,
            ));
        }
        let window = Window {
            from: Some(3 * MINUTE),
            to: Some(6 * MINUTE),
        };
        let some = graph.neighbours(
            &entity("user:deploy"),
            Direction::Out,
            window,
            None,
            None,
            100,
        );
        let hosts: Vec<_> = some.neighbours.iter().map(|n| n.entity.as_str()).collect();
        assert_eq!(hosts, vec!["host:web-5", "host:web-4", "host:web-3"]);
        assert!(some.neighbours.iter().all(|n| !n.approximate));
        assert!(!some.more);
        // When it was first and last seen is of all time.
        assert_eq!(some.first_seen, Some(1));

        let few = graph.neighbours(
            &entity("user:deploy"),
            Direction::Out,
            window,
            None,
            None,
            2,
        );
        assert_eq!(few.neighbours.len(), 2);
        assert!(few.more);

        // A window that cuts a stretch counts the whole of it and says so.
        let cut = Window {
            from: Some(3 * MINUTE + 30_000_000),
            to: None,
        };
        let cut = graph.neighbours(&entity("user:deploy"), Direction::Out, cut, None, None, 100);
        let third = cut
            .neighbours
            .iter()
            .find(|n| n.entity == "host:web-3")
            .unwrap();
        assert!(third.approximate);
        assert_eq!(third.first, 3 * MINUTE + 30_000_000);
        assert_eq!(third.first_ever, 3 * MINUTE + 1);
    }

    #[test]
    fn a_row_given_twice_is_counted_once() {
        let mut graph = Graph::default();
        let told = row("address:10.0.0.5", "host:web-1", Outcome::Succeeded, 0, 4);
        assert!(graph.add(&told));
        assert!(graph.add(&told));
        assert_eq!(graph.stats().stretches, 1);
        assert_eq!(
            all(&graph, "host:web-1", Direction::In).neighbours[0].count,
            4
        );
        // Another interaction that says the same is another account of it.
        let mut other = told.clone();
        other.derivation = "firewall/logins".to_string();
        graph.add(&other);
        let both = all(&graph, "host:web-1", Direction::In);
        assert_eq!(both.neighbours.len(), 1);
        assert_eq!(both.neighbours[0].count, 8);
        assert_eq!(both.neighbours[0].said_by.len(), 2);
    }

    #[test]
    fn widening_keeps_every_count_and_the_first_and_last_times() {
        let mut graph = Graph::default();
        let start = 400 * DAY;
        for minute in 0..180 {
            graph.add(&row(
                "address:10.0.0.5",
                "host:web-1",
                Outcome::Succeeded,
                start + minute * MINUTE,
                2,
            ));
        }
        assert_eq!(graph.stats().stretches, 180);
        let before = all(&graph, "host:web-1", Direction::In);

        // Within two days nothing is widened.
        graph.tidy(start + 2 * DAY);
        assert_eq!(graph.stats().stretches, 180);
        // After them, three hours are three stretches.
        graph.tidy(start + 3 * DAY);
        assert_eq!(graph.stats().stretches, 3);
        assert_eq!(all(&graph, "host:web-1", Direction::In), before);
        // A minute told of again is in an hour that has it.
        graph.add(&row(
            "address:10.0.0.5",
            "host:web-1",
            Outcome::Succeeded,
            start + 7 * MINUTE,
            2,
        ));
        assert_eq!(all(&graph, "host:web-1", Direction::In), before);
        // After ninety, one of a day.
        graph.tidy(start + 100 * DAY);
        assert_eq!(graph.stats().stretches, 1);
        assert_eq!(all(&graph, "host:web-1", Direction::In), before);
        assert_eq!(before.neighbours[0].count, 360);

        // An hour asked about inside a day-wide stretch is the whole day,
        // and is said to be.
        let hour = Window {
            from: Some(start + HOUR),
            to: Some(start + 2 * HOUR),
        };
        let asked = graph.neighbours(&entity("host:web-1"), Direction::In, hour, None, None, 10);
        assert!(asked.neighbours[0].approximate);
        assert_eq!(asked.neighbours[0].count, 360);
    }

    #[test]
    fn past_the_most_a_new_edge_is_not_held_and_an_old_one_still_grows() {
        let mut graph = Graph::new(2);
        assert!(graph.add(&row("user:a", "host:one", Outcome::Succeeded, 0, 1)));
        assert!(graph.add(&row("user:a", "host:two", Outcome::Succeeded, 0, 1)));
        assert!(!graph.add(&row("user:a", "host:three", Outcome::Succeeded, 0, 1)));
        assert!(!graph.add(&row("user:b", "host:one", Outcome::Succeeded, 0, 1)));
        assert!(graph.add(&row("user:a", "host:one", Outcome::Succeeded, MINUTE, 1)));
        let stats = graph.stats();
        assert_eq!((stats.edges, stats.entities, stats.not_held), (2, 3, 2));
        assert!(!all(&graph, "user:b", Direction::Both).known);
    }

    #[test]
    fn between_two_how_often_how_it_went_and_whether_it_is_one_of_few() {
        let mut graph = Graph::default();
        graph.add(&row("user:deploy", "host:web-1", Outcome::Succeeded, 0, 5));
        graph.add(&row(
            "user:deploy",
            "host:web-1",
            Outcome::Failed,
            MINUTE,
            1,
        ));
        graph.add(&row(
            "user:deploy",
            "host:web-1",
            Outcome::Succeeded,
            9 * MINUTE,
            2,
        ));
        graph.add(&row("user:deploy", "host:web-2", Outcome::Succeeded, 0, 1));
        graph.add(&row("user:alice", "host:web-1", Outcome::Succeeded, 0, 1));
        graph.add(&row("user:bob", "host:web-1", Outcome::Failed, 0, 1));

        let window = Window {
            from: Some(5 * MINUTE),
            to: None,
        };
        let between = graph.between(&entity("user:deploy"), &entity("host:web-1"), window);
        assert_eq!(between.len(), 2);
        let worked = &between[0];
        assert_eq!(
            (worked.predicate, worked.outcome),
            ("authenticated_to", "succeeded")
        );
        assert_eq!((worked.count, worked.count_ever), (2, 7));
        assert_eq!(worked.first, Some(9 * MINUTE + 1));
        assert_eq!(worked.first_ever, 1);
        assert_eq!(worked.last_ever, 10 * MINUTE - 1);
        // Three accounts have tried the host, and this one two hosts.
        assert_eq!(
            (worked.subjects_of_object, worked.objects_of_subject),
            (3, 2)
        );
        // It failed once, before the time asked about.
        let failed = &between[1];
        assert_eq!(
            (failed.outcome, failed.count, failed.count_ever),
            ("failed", 0, 1)
        );
        assert_eq!(failed.first, None);

        // The other way round nothing was done, and of a stranger nothing.
        assert!(
            graph
                .between(&entity("host:web-1"), &entity("user:deploy"), window)
                .is_empty()
        );
        assert!(
            graph
                .between(&entity("user:eve"), &entity("host:web-1"), window)
                .is_empty()
        );
    }

    #[test]
    fn what_is_told_is_written_with_its_times_as_text() {
        let mut graph = Graph::default();
        graph.add(&row("user:deploy", "host:web-1", Outcome::Succeeded, 0, 5));
        let told = serde_json::to_value(all(&graph, "user:deploy", Direction::Out)).unwrap();
        assert_eq!(told["first_seen"], "1970-01-01T00:00:00.000001Z");
        assert_eq!(told["neighbours"][0]["last"], "1970-01-01T00:00:59.999999Z");
        assert_eq!(told["neighbours"][0]["predicate"], "authenticated_to");
    }
}
