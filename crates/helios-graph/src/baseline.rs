//! Counting baselines (DESIGN 9.3): what is new or rare for an entity, by
//! counting what the graph has seen of it and of those like it.
//!
//! Three things are counted, all from the rows of the table of edges, and
//! all kept with the graph:
//!
//! - **First seen.** Whether a subject has done this to this object before.
//! - **Rarity.** How many objects of the kind the subject has done it to,
//!   and how many subjects of the kind have done it to the object: its
//!   peers, for this purpose. A new edge is worth saying only where there
//!   are few.
//! - **Time of day.** In which hours of the day a subject has done it, over
//!   the four weeks before.
//!
//! A baseline does not alert. What it finds is a signal, weak on its own,
//! to be weighed with others (DESIGN 9.5).
//!
//! What is found of a row is the same whether the graph has taken the row
//! yet or not, so that a row told of twice after a crash is judged as it
//! was the first time.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::graph::{Graph, Key};
use crate::{Entity, Kind, Outcome, Predicate, Row};

const HOUR: i64 = 3_600_000_000;
const DAY: i64 = 24 * HOUR;

/// How many days of a subject's hours are kept: four weeks, so that each
/// day of the week is there four times.
pub const PROFILE_DAYS: usize = 28;
/// The most profiles of hours that are held unless a deployment says
/// otherwise. One is about a quarter of a kilobyte.
pub const MOST_PROFILES: usize = 250_000;

/// What a baseline is judged by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Settings {
    /// How long an entity must have been seen before what is new for it is
    /// said to be: before that, everything is. Microseconds.
    pub learning: i64,
    /// A new edge is said where no more than this many others are there
    /// already: where there are many, one more is usual.
    pub few: u32,
    /// How many of the four weeks before a subject must have been seen in,
    /// in days, before an hour is said to be unusual for it.
    pub days: u32,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            learning: 7 * DAY,
            few: 10,
            days: 14,
        }
    }
}

/// How many others an entity has done something to, or had it done by,
/// and since when.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Degree {
    pub others: u32,
    pub first: i64,
}

/// The hours of the day a subject did something in, for each of its last
/// days: a day's hours are bits, and a day takes the place of the one four
/// weeks before it. Rows may come in any order and more than once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Profile {
    days: [i32; PROFILE_DAYS],
    hours: [u32; PROFILE_DAYS],
}

impl Default for Profile {
    fn default() -> Profile {
        Profile {
            days: [i32::MIN; PROFILE_DAYS],
            hours: [0; PROFILE_DAYS],
        }
    }
}

fn day_of(time: i64) -> i32 {
    time.div_euclid(DAY)
        .clamp(i32::MIN as i64 + 1, i32::MAX as i64) as i32
}

fn hour_of(time: i64) -> u32 {
    time.rem_euclid(DAY).div_euclid(HOUR) as u32
}

impl Profile {
    pub(crate) fn saw(&mut self, time: i64) {
        let day = day_of(time);
        let slot = day.rem_euclid(PROFILE_DAYS as i32) as usize;
        if self.days[slot] > day {
            // Of a day whose place a later one has taken.
            return;
        }
        if self.days[slot] < day {
            self.days[slot] = day;
            self.hours[slot] = 0;
        }
        self.hours[slot] |= 1 << hour_of(time);
    }

    /// The days seen in the four weeks before a day, and every hour of
    /// the day seen in any of them, as bits.
    fn before(&self, day: i32) -> (u32, u32) {
        let (mut days, mut hours) = (0, 0);
        for slot in 0..PROFILE_DAYS {
            let held = self.days[slot];
            if held < day
                && held >= day.saturating_sub(PROFILE_DAYS as i32)
                && self.hours[slot] != 0
            {
                days += 1;
                hours |= self.hours[slot];
            }
        }
        (days, hours)
    }
}

/// What a baseline found of a row.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "baseline", rename_all = "snake_case")]
pub enum Found {
    /// The subject had not done this to the object before, and one of
    /// them had been seen long enough, with few enough others, for that to
    /// be worth saying.
    NewEdge {
        /// The object has had this done to it for long enough, by few.
        new_to_object: bool,
        /// The subject has done this for long enough, to few.
        new_for_subject: bool,
        /// How many others of the subject's kind had done it to the
        /// object, and since when.
        subjects_of_object: u32,
        #[serde(serialize_with = "time")]
        object_since: Option<i64>,
        /// How many others of the object's kind the subject had done it
        /// to, and since when.
        objects_of_subject: u32,
        #[serde(serialize_with = "time")]
        subject_since: Option<i64>,
    },
    /// The subject did this in an hour of the day that it had not, nor in
    /// the hour before or after, in any of the days it was seen in the four
    /// weeks before.
    UnusualHour {
        /// The hour of the day, by UTC.
        hour: u32,
        /// The hours it had been seen in.
        usual_hours: Vec<u32>,
        /// On how many of the twenty-eight days before it was seen.
        days_seen: u32,
    },
}

impl Found {
    /// The name of the detection this is a finding of.
    pub fn detection(&self) -> &'static str {
        match self {
            Found::NewEdge { .. } => NEW_EDGE,
            Found::UnusualHour { .. } => UNUSUAL_HOUR,
        }
    }

    /// Whether both of the two ways an edge is new hold.
    pub fn both(&self) -> bool {
        matches!(
            self,
            Found::NewEdge {
                new_to_object: true,
                new_for_subject: true,
                ..
            }
        )
    }
}

pub const NEW_EDGE: &str = "baseline/new_edge";
pub const UNUSUAL_HOUR: &str = "baseline/unusual_hour";

fn time<S: serde::Serializer>(micros: &Option<i64>, to: S) -> Result<S::Ok, S::Error> {
    micros
        .and_then(chrono::DateTime::from_timestamp_micros)
        .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .serialize(to)
}

/// For each entity, each thing done, each end of it and each kind of the
/// other end: when each edge the graph does not hold was first, in order.
type Fresh<'a> = BTreeMap<(&'a Entity, Predicate, bool, Kind), Vec<i64>>;

/// A finding, and which of the rows judged it is of.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub row: usize,
    pub found: Found,
}

impl Graph {
    /// Counts a row that is held towards what is usual. `pair_is_new`
    /// says the graph had no edge of this subject, predicate and object.
    pub(crate) fn count(&mut self, key: &Key, row: &Row, pair_is_new: bool) {
        for (entity, other, as_subject) in [
            (key.subject, key.object, true),
            (key.object, key.subject, false),
        ] {
            // Others of one kind: the accounts that log in to a host are
            // not the addresses that do.
            let kind = self.entities[other as usize].kind;
            let degree = self
                .degrees
                .entry((entity, key.predicate, as_subject, kind))
                .or_insert(Degree {
                    others: 0,
                    first: row.first,
                });
            degree.first = degree.first.min(row.first);
            if pair_is_new {
                degree.others = degree.others.saturating_add(1);
            }
        }
        let held = self.profiles.len();
        match self.profiles.get_mut(&(key.subject, key.predicate)) {
            Some(profile) => profile.saw(row.first),
            None if held >= self.most_profiles => self.profiles_not_held += 1,
            None => {
                let mut profile = Profile::default();
                profile.saw(row.first);
                self.profiles.insert((key.subject, key.predicate), profile);
            }
        }
    }

    /// The earliest any edge of a subject, a predicate and an object was
    /// seen, and by which key, if any was.
    fn earliest(&self, subject: u32, predicate: Predicate, object: u32) -> Option<(i64, Key)> {
        let low = Key {
            predicate,
            object,
            ..Key::lowest(subject)
        };
        let high = Key {
            predicate,
            object,
            ..Key::highest(subject)
        };
        self.edges
            .range(low..=high)
            .filter_map(|(key, stretches)| {
                let first = stretches.iter().map(|stretch| stretch.first).min()?;
                Some((first, *key))
            })
            .min()
    }

    /// How many others of a kind an entity had done a thing to, or had it
    /// done by, before a time: the others but one, which is the other end
    /// of the row asked about.
    fn others_before(
        &self,
        entity: u32,
        predicate: Predicate,
        as_subject: bool,
        kind: Kind,
        but: u32,
        before: i64,
    ) -> u32 {
        let earlier = |key: &Key, other: u32| {
            other != but
                && self.entities[other as usize].kind == kind
                && self
                    .edges
                    .get(key)
                    .is_some_and(|stretches| stretches.iter().any(|stretch| stretch.first < before))
        };
        let mut others = std::collections::BTreeSet::new();
        if as_subject {
            let low = Key {
                predicate,
                ..Key::lowest(entity)
            };
            let high = Key {
                predicate,
                ..Key::highest(entity)
            };
            for key in self.edges.range(low..=high).map(|(key, _)| key) {
                if earlier(key, key.object) {
                    others.insert(key.object);
                }
            }
        } else {
            let all = (entity, Key::lowest(0))..=(entity, Key::highest(u32::MAX));
            for (_, key) in self.into.range(all) {
                if key.predicate == predicate && earlier(key, key.subject) {
                    others.insert(key.subject);
                }
            }
        }
        others.len() as u32
    }

    /// Whether a subject did a thing, to anything, from a time to before
    /// another.
    fn did_between(&self, subject: u32, predicate: Predicate, from: i64, before: i64) -> bool {
        let low = Key {
            predicate,
            ..Key::lowest(subject)
        };
        let high = Key {
            predicate,
            ..Key::highest(subject)
        };
        self.edges.range(low..=high).any(|(_, stretches)| {
            stretches
                .iter()
                .any(|stretch| stretch.first >= from && stretch.first < before)
        })
    }

    /// The key a row has or would have, where every name in it is known.
    fn key_of(&self, row: &Row) -> Option<Key> {
        let named = |was: &Option<Entity>| match was {
            None => Some(crate::graph::AS_ITSELF),
            Some(name) => self.id(name),
        };
        Some(Key {
            subject: self.id(&row.subject)?,
            predicate: row.predicate,
            object: self.id(&row.object)?,
            outcome: row.outcome,
            said_by: *self
                .sayer_ids
                .get(&(row.derivation.clone(), row.version.clone()))?,
            subject_as: named(&row.subject_was)?,
            object_as: named(&row.object_was)?,
        })
    }

    /// What the baselines find of rows of the table of edges that are
    /// about to be kept, or were: the answer is the same either way. Of the
    /// rows of one subject, predicate and object, the earliest is judged
    /// for being new; of those of one subject, predicate and hour, the
    /// earliest is judged for the hour.
    pub fn judge(&self, rows: &[Row], settings: &Settings) -> Vec<Finding> {
        type Earliest<'a> = (i64, &'a str, Outcome, usize);
        let order = |at: usize| -> Earliest<'_> {
            let row = &rows[at];
            (row.first, row.uid.as_str(), row.outcome, at)
        };
        let mut pairs: BTreeMap<(&Entity, Predicate, &Entity), usize> = BTreeMap::new();
        let mut hours: BTreeMap<(&Entity, Predicate, i64), usize> = BTreeMap::new();
        for (at, row) in rows.iter().enumerate() {
            let pair = pairs
                .entry((&row.subject, row.predicate, &row.object))
                .or_insert(at);
            if order(at) < order(*pair) {
                *pair = at;
            }
            let hour = hours
                .entry((&row.subject, row.predicate, row.first.div_euclid(HOUR)))
                .or_insert(at);
            if order(at) < order(*hour) {
                *hour = at;
            }
        }
        // The edges among these rows that the graph does not hold: they
        // count as others to each other, each from when it was first.
        let mut fresh: Fresh<'_> = BTreeMap::new();
        for ((subject, predicate, object), at) in &pairs {
            let held = match (self.id(subject), self.id(object)) {
                (Some(subject), Some(object)) => {
                    self.earliest(subject, *predicate, object).is_some()
                }
                _ => false,
            };
            if !held {
                let first = rows[*at].first;
                for (entity, as_subject, other) in
                    [(subject, true, object), (object, false, subject)]
                {
                    fresh
                        .entry((entity, *predicate, as_subject, other.kind))
                        .or_default()
                        .push(first);
                }
            }
        }
        for firsts in fresh.values_mut() {
            firsts.sort_unstable();
        }
        let mut findings = Vec::new();
        for at in pairs.into_values() {
            if let Some(found) = self.new_edge(&rows[at], &fresh, settings) {
                findings.push(Finding { row: at, found });
            }
        }
        for at in hours.into_values() {
            if let Some(found) = self.unusual_hour(&rows[at], settings) {
                findings.push(Finding { row: at, found });
            }
        }
        findings.sort_by_key(|finding| (finding.row, finding.found.detection()));
        findings
    }

    fn new_edge(&self, row: &Row, fresh: &Fresh<'_>, settings: &Settings) -> Option<Found> {
        let subject = self.id(&row.subject);
        let object = self.id(&row.object);
        // Whether the graph has the pair already, and if it does whether
        // this row is the first of it: then it has taken this row, and is
        // asked again.
        let held = match (subject, object) {
            (Some(subject), Some(object)) => self.earliest(subject, row.predicate, object),
            _ => None,
        };
        let is_this = match held {
            None => false,
            Some((first, _)) if first < row.first => return None,
            Some((first, key)) => {
                if first > row.first || self.key_of(row) != Some(key) {
                    // Earlier than anything held, or as early by another
                    // key: an event that came late, or another telling of
                    // the same moment. It was new when what is held was.
                    return None;
                }
                true
            }
        };
        let degree = |entity: Option<u32>, named: &Entity, other: Option<u32>, as_subject| {
            let kind = match as_subject {
                true => row.object.kind,
                false => row.subject.kind,
            };
            let held = entity
                .and_then(|entity| self.degrees.get(&(entity, row.predicate, as_subject, kind)));
            let (others, since) = match is_this {
                // The graph has this row, and may have what came after it:
                // those that were there before it are counted out.
                true => {
                    let before = self.others_before(
                        entity?,
                        row.predicate,
                        as_subject,
                        kind,
                        other?,
                        row.first,
                    );
                    (before, held?.first)
                }
                // Every other the graph holds was told of before this row,
                // and those told of with it count from when they began.
                false => {
                    let fresh = fresh.get(&(named, row.predicate, as_subject, kind));
                    let with = fresh.map_or(0, |firsts| {
                        firsts.partition_point(|first| *first < row.first) as u32
                    });
                    let since = held
                        .map(|held| held.first)
                        .into_iter()
                        .chain(fresh.and_then(|firsts| firsts.first().copied()))
                        .min()?;
                    (
                        held.map_or(0, |held| held.others).saturating_add(with),
                        since,
                    )
                }
            };
            (others > 0 && since < row.first).then_some((others, since))
        };
        let of_object = degree(object, &row.object, subject, false);
        let of_subject = degree(subject, &row.subject, object, true);
        let rare = |known: Option<(u32, i64)>| {
            known.is_some_and(|(others, since)| {
                others <= settings.few && row.first.saturating_sub(since) >= settings.learning
            })
        };
        let (new_to_object, new_for_subject) = (rare(of_object), rare(of_subject));
        if !new_to_object && !new_for_subject {
            return None;
        }
        Some(Found::NewEdge {
            new_to_object,
            new_for_subject,
            subjects_of_object: of_object.map_or(0, |(others, _)| others),
            object_since: of_object.map(|(_, since)| since),
            objects_of_subject: of_subject.map_or(0, |(others, _)| others),
            subject_since: of_subject.map(|(_, since)| since),
        })
    }

    fn unusual_hour(&self, row: &Row, settings: &Settings) -> Option<Found> {
        let subject = self.id(&row.subject)?;
        let profile = self.profiles.get(&(subject, row.predicate))?;
        let (days_seen, usual) = profile.before(day_of(row.first));
        if days_seen < settings.days {
            return None;
        }
        let hour = hour_of(row.first);
        let near = [(hour + 23) % 24, hour, (hour + 1) % 24];
        if near.iter().any(|hour| usual & (1 << hour) != 0) {
            return None;
        }
        // Said once for the hour: not if the subject had done this
        // already in it.
        let began = row.first.div_euclid(HOUR) * HOUR;
        if self.did_between(subject, row.predicate, began, row.first) {
            return None;
        }
        Some(Found::UnusualHour {
            hour,
            usual_hours: (0..24).filter(|hour| usual & (1 << hour) != 0).collect(),
            days_seen,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: i64 = 60_000_000;
    /// A Monday, at midnight.
    const START: i64 = 1_767_571_200_000_000;

    fn row(subject: &str, object: &str, outcome: Outcome, at: i64) -> Row {
        let time = at.div_euclid(MINUTE) * MINUTE;
        Row {
            time,
            within: MINUTE,
            subject: Entity::parse(subject).unwrap(),
            predicate: Predicate::AuthenticatedTo,
            object: Entity::parse(object).unwrap(),
            outcome,
            count: 1,
            first: at,
            last: at,
            derivation: "sshd/logins".to_string(),
            version: "0011223344556677".to_string(),
            reads: "[\"sshd\"]".to_string(),
            uid: format!("{subject}{object}{outcome:?}{time}"),
            subject_was: None,
            object_was: None,
        }
    }

    fn login(subject: &str, object: &str, at: i64) -> Row {
        row(subject, object, Outcome::Succeeded, at)
    }

    /// What is found of rows, asked before the graph takes them and again
    /// after: the same, or it fails.
    fn judged(graph: &mut Graph, rows: &[Row]) -> Vec<Found> {
        let settings = Settings::default();
        let before = graph.judge(rows, &settings);
        for row in rows {
            assert!(graph.add(row));
        }
        assert_eq!(graph.judge(rows, &settings), before, "asked again");
        before.into_iter().map(|finding| finding.found).collect()
    }

    #[test]
    fn a_new_subject_is_said_where_few_have_done_it_and_for_long_enough() {
        let mut graph = Graph::default();
        // The first to do anything is new to nothing.
        assert_eq!(
            judged(&mut graph, &[login("user:ann", "host:db-1", START)]),
            []
        );
        // Three days on nothing has been seen for long enough.
        let early = login("user:bob", "host:db-1", START + 3 * DAY);
        assert_eq!(judged(&mut graph, &[early]), []);
        // Eight days on, a third is new to a host two have logged in to.
        let found = judged(
            &mut graph,
            &[login("user:cy", "host:db-1", START + 8 * DAY)],
        );
        assert_eq!(
            found,
            [Found::NewEdge {
                new_to_object: true,
                new_for_subject: false,
                subjects_of_object: 2,
                object_since: Some(START),
                objects_of_subject: 0,
                subject_since: None,
            }]
        );
        // And is not new the next day, nor when it fails.
        assert_eq!(
            judged(
                &mut graph,
                &[login("user:cy", "host:db-1", START + 9 * DAY)]
            ),
            []
        );
        let failed = row(
            "user:cy",
            "host:db-1",
            Outcome::Failed,
            START + 9 * DAY + HOUR,
        );
        assert_eq!(judged(&mut graph, &[failed]), []);

        // Asked again of the third once others have come after it, it is
        // still the third.
        judged(
            &mut graph,
            &[login("user:di", "host:db-1", START + 10 * DAY)],
        );
        let again = graph.judge(
            &[login("user:cy", "host:db-1", START + 8 * DAY)],
            &Settings::default(),
        );
        assert_eq!(again.len(), 1);
        assert!(matches!(
            again[0].found,
            Found::NewEdge {
                subjects_of_object: 2,
                ..
            }
        ));
    }

    #[test]
    fn peers_are_of_one_kind() {
        let mut graph = Graph::default();
        // Twenty addresses and one account log in to a host.
        for n in 0..20 {
            let who = format!("address:10.0.0.{n}");
            judged(&mut graph, &[login(&who, "host:www", START + n * MINUTE)]);
        }
        judged(&mut graph, &[login("user:ann", "host:www", START)]);
        // One more address is usual. A second account is not.
        let at = START + 8 * DAY;
        assert_eq!(
            judged(&mut graph, &[login("address:10.0.0.99", "host:www", at)]),
            []
        );
        let found = judged(&mut graph, &[login("user:bob", "host:www", at)]);
        assert!(
            matches!(
                found[..],
                [Found::NewEdge {
                    new_to_object: true,
                    subjects_of_object: 1,
                    ..
                }]
            ),
            "{found:?}"
        );
    }

    #[test]
    fn one_more_where_there_are_many_is_not_said() {
        let mut graph = Graph::default();
        for n in 0..11 {
            let who = format!("address:10.0.0.{n}");
            judged(&mut graph, &[login(&who, "host:www", START + n * HOUR)]);
        }
        let late = login("address:10.0.0.99", "host:www", START + 20 * DAY);
        assert_eq!(judged(&mut graph, &[late]), []);
    }

    #[test]
    fn a_subject_that_goes_to_few_going_somewhere_new_is_said() {
        let mut graph = Graph::default();
        judged(&mut graph, &[login("user:ann", "host:db-1", START)]);
        // A host nothing has been seen to log in to: new for the subject,
        // and the host is new itself.
        let found = judged(
            &mut graph,
            &[login("user:ann", "host:db-2", START + 10 * DAY)],
        );
        assert_eq!(
            found,
            [Found::NewEdge {
                new_to_object: false,
                new_for_subject: true,
                subjects_of_object: 0,
                object_since: None,
                objects_of_subject: 1,
                subject_since: Some(START),
            }]
        );
        // A host another logs in to: new both ways.
        judged(&mut graph, &[login("user:bob", "host:db-3", START)]);
        let found = judged(
            &mut graph,
            &[login("user:ann", "host:db-3", START + 11 * DAY)],
        );
        assert!(found[0].both(), "{found:?}");
    }

    #[test]
    fn rows_of_one_edge_told_together_are_one_finding_on_the_earliest() {
        let mut graph = Graph::default();
        judged(&mut graph, &[login("user:ann", "host:db-1", START)]);
        let at = START + 8 * DAY;
        let rows = [
            row(
                "user:bob",
                "host:db-1",
                Outcome::Succeeded,
                at + 30 * MINUTE,
            ),
            row("user:bob", "host:db-1", Outcome::Failed, at),
            login("user:bob", "host:db-1", at + HOUR),
        ];
        let settings = Settings::default();
        let found = graph.judge(&rows, &settings);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].row, 1, "the failure came first");
        for row in &rows {
            graph.add(row);
        }
        assert_eq!(graph.judge(&rows, &settings), found);
        // A later row alone is of an edge that is not new.
        assert_eq!(graph.judge(&rows[2..], &settings), []);
    }

    #[test]
    fn edges_told_of_together_are_others_to_each_other_by_when_they_began() {
        let mut graph = Graph::default();
        judged(&mut graph, &[login("user:ann", "host:db-1", START)]);
        // Eight days on, two more log in to it within one minute's rows:
        // the later of them is the third, not the second.
        let at = START + 8 * DAY;
        let rows = [
            login("user:cy", "host:db-1", at + 30_000_000),
            login("user:bob", "host:db-1", at),
        ];
        let found = judged(&mut graph, &rows);
        let counted: Vec<u32> = found
            .iter()
            .map(|found| match found {
                Found::NewEdge {
                    subjects_of_object, ..
                } => *subjects_of_object,
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(counted, [2, 1]);
    }

    #[test]
    fn an_hour_a_subject_is_never_seen_near_is_said_once() {
        let mut graph = Graph::default();
        // Fifteen days of logging in at nine and at ten.
        for day in 0..15 {
            for hour in [9, 10] {
                let at = START + day * DAY + hour * HOUR + 5 * MINUTE;
                judged(&mut graph, &[login("user:ann", "host:db-1", at)]);
            }
        }
        let day = START + 15 * DAY;
        // Eight and eleven are beside hours it is seen in.
        assert_eq!(
            judged(
                &mut graph,
                &[login("user:ann", "host:db-1", day + 8 * HOUR)]
            ),
            []
        );
        assert_eq!(
            judged(
                &mut graph,
                &[login("user:ann", "host:db-1", day + 11 * HOUR)]
            ),
            []
        );
        // Three in the morning is not.
        let found = judged(
            &mut graph,
            &[login("user:ann", "host:db-1", day + 3 * HOUR + MINUTE)],
        );
        assert_eq!(
            found,
            [Found::UnusualHour {
                hour: 3,
                usual_hours: vec![9, 10],
                days_seen: 15,
            }]
        );
        // Said once for the hour, and not of the next day's three, which
        // by then is an hour it has been seen in.
        let later = login("user:ann", "host:db-1", day + 3 * HOUR + 40 * MINUTE);
        assert_eq!(judged(&mut graph, &[later]), []);
        let next = login("user:ann", "host:db-1", day + DAY + 3 * HOUR);
        assert_eq!(judged(&mut graph, &[next]), []);

        // Another, seen for ten days, has not been seen for long enough.
        for day in 0..10 {
            let at = START + day * DAY + 9 * HOUR;
            judged(&mut graph, &[login("user:bob", "host:db-1", at)]);
        }
        let odd = login("user:bob", "host:db-1", START + 10 * DAY + 3 * HOUR);
        assert_eq!(judged(&mut graph, &[odd]), []);
    }

    #[test]
    fn hours_are_the_same_in_any_order_and_however_often() {
        let times: Vec<i64> = (0..40)
            .flat_map(|day| [day * DAY + 9 * HOUR, day * DAY + 17 * HOUR + 7])
            .collect();
        let mut forward = Profile::default();
        for time in &times {
            forward.saw(*time);
        }
        let mut backward = Profile::default();
        for time in times.iter().rev().chain(&times) {
            backward.saw(*time);
        }
        assert_eq!(forward, backward);
        // The four weeks before the fortieth day, and no further back.
        assert_eq!(forward.before(40), (28, (1 << 9) | (1 << 17)));
        assert_eq!(forward.before(12), (0, 0), "its place was taken");
        // Before time began, and long after.
        let mut odd = Profile::default();
        odd.saw(i64::MIN);
        odd.saw(i64::MAX);
        odd.saw(-1);
        assert_eq!(odd.before(0), (1, 1 << 23));
    }

    #[test]
    fn no_more_profiles_are_held_than_the_most() {
        let mut graph = Graph::default().with_profiles(1);
        graph.add(&login("user:ann", "host:db-1", START));
        graph.add(&login("user:bob", "host:db-1", START));
        graph.add(&login("user:ann", "host:db-2", START + HOUR));
        let stats = graph.stats();
        assert_eq!((stats.profiles, stats.profiles_not_held), (1, 1));
    }
}
