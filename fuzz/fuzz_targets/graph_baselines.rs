//! The counting baselines against counting by hand: whatever edges are
//! told of as time goes forward, what is found of each is what going
//! through every row that began before it finds; and it is found the same when
//! asked again, once the graph has the row, has everything that came
//! after it, and has widened its stretches.
#![no_main]

use std::collections::{BTreeMap, BTreeSet};

use arbitrary::Arbitrary;
use helios_graph::baseline::{Finding, Found, Settings};
use helios_graph::{Entity, Graph, Kind, Outcome, Predicate, Row};
use libfuzzer_sys::fuzz_target;

const MINUTE: i64 = 60_000_000;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
/// Less than the four weeks a subject's hours are kept for, so that what
/// was found is still to be found at the end.
const AT_MOST: i64 = 27 * DAY;

#[derive(Arbitrary, Debug)]
struct Told {
    subject: u8,
    object: u8,
    failed: bool,
    /// How far into its minute the first of it was, in seconds.
    into: u8,
}

#[derive(Arbitrary, Debug)]
struct Step {
    /// The rows told of together, of one minute.
    told: Vec<Told>,
    /// How far the clock then goes forward: minutes, and whole days.
    minutes: u16,
    days: u8,
}

fn settings() -> Settings {
    Settings {
        learning: DAY,
        few: 2,
        days: 3,
    }
}

/// A subject is an account or an address, so that there are two kinds.
fn subject(at: u8) -> Entity {
    let kind = if at % 2 == 0 {
        Kind::User
    } else {
        Kind::Address
    };
    Entity::new(kind, &format!("s{}", at % 6)).unwrap()
}

fn object(at: u8) -> Entity {
    Entity::new(Kind::Host, &format!("h{}", at % 3)).unwrap()
}

/// What going through every row told before finds of the rows of a batch.
fn by_hand(before: &[Row], rows: &[Row], settings: &Settings) -> Vec<Finding> {
    let order = |at: usize| (rows[at].first, rows[at].uid.clone(), rows[at].outcome, at);
    let mut pairs: BTreeMap<(Entity, Entity), usize> = BTreeMap::new();
    let mut hours: BTreeMap<(Entity, i64), usize> = BTreeMap::new();
    for (at, row) in rows.iter().enumerate() {
        let pair = pairs
            .entry((row.subject.clone(), row.object.clone()))
            .or_insert(at);
        if order(at) < order(*pair) {
            *pair = at;
        }
        let hour = hours
            .entry((row.subject.clone(), row.first.div_euclid(HOUR)))
            .or_insert(at);
        if order(at) < order(*hour) {
            *hour = at;
        }
    }
    let mut findings = Vec::new();
    for at in pairs.into_values() {
        let row = &rows[at];
        if before
            .iter()
            .any(|told| told.subject == row.subject && told.object == row.object)
        {
            continue;
        }
        // The others of the kind that were there before it, among what was
        // told before and what is told with it, and since when.
        let others = |mine: fn(&Row) -> &Entity, theirs: fn(&Row) -> &Entity| {
            let of_kind: Vec<&Row> = before
                .iter()
                .chain(rows)
                .filter(|told| {
                    mine(told) == mine(row)
                        && theirs(told).kind == theirs(row).kind
                        && told.first < row.first
                })
                .collect();
            let others: BTreeSet<&Entity> = of_kind.iter().map(|told| theirs(told)).collect();
            let since = of_kind.iter().map(|told| told.first).min()?;
            Some((others.len() as u32, since))
        };
        let of_object = others(|row| &row.object, |row| &row.subject);
        let of_subject = others(|row| &row.subject, |row| &row.object);
        let rare = |known: Option<(u32, i64)>| {
            known.is_some_and(|(others, since)| {
                others <= settings.few && row.first - since >= settings.learning
            })
        };
        if rare(of_object) || rare(of_subject) {
            findings.push(Finding {
                row: at,
                found: Found::NewEdge {
                    new_to_object: rare(of_object),
                    new_for_subject: rare(of_subject),
                    subjects_of_object: of_object.map_or(0, |(others, _)| others),
                    object_since: of_object.map(|(_, since)| since),
                    objects_of_subject: of_subject.map_or(0, |(others, _)| others),
                    subject_since: of_subject.map(|(_, since)| since),
                },
            });
        }
    }
    for at in hours.into_values() {
        let row = &rows[at];
        let day = row.first.div_euclid(DAY);
        let mine = || before.iter().filter(|told| told.subject == row.subject);
        let earlier: Vec<&Row> = mine()
            .filter(|told| {
                let told = told.first.div_euclid(DAY);
                told < day && told >= day - 28
            })
            .collect();
        let days: BTreeSet<i64> = earlier
            .iter()
            .map(|told| told.first.div_euclid(DAY))
            .collect();
        let usual: BTreeSet<u32> = earlier
            .iter()
            .map(|told| told.first.rem_euclid(DAY).div_euclid(HOUR) as u32)
            .collect();
        let hour = row.first.rem_euclid(DAY).div_euclid(HOUR) as u32;
        let near = [(hour + 23) % 24, hour, (hour + 1) % 24];
        let began = row.first.div_euclid(HOUR) * HOUR;
        if (days.len() as u32) < settings.days
            || near.iter().any(|hour| usual.contains(hour))
            || mine().any(|told| told.first >= began && told.first < row.first)
        {
            continue;
        }
        findings.push(Finding {
            row: at,
            found: Found::UnusualHour {
                hour,
                usual_hours: usual.into_iter().collect(),
                days_seen: days.len() as u32,
            },
        });
    }
    findings.sort_by_key(|finding| (finding.row, finding.found.detection()));
    findings
}

fuzz_target!(|steps: Vec<Step>| {
    if steps.len() > 200 {
        return;
    }
    let settings = settings();
    let mut graph = Graph::default();
    let start = 500 * DAY;
    let mut clock = start;
    let mut told: Vec<Row> = Vec::new();
    let mut judged: Vec<(Vec<Row>, Vec<Finding>)> = Vec::new();
    for step in &steps {
        // One row for each edge and how it went, as an interaction tells.
        let mut rows: BTreeMap<(u8, u8, bool), Row> = BTreeMap::new();
        for one in step.told.iter().take(6) {
            let (from, to) = (one.subject % 6, one.object % 3);
            let first = clock + (one.into as i64 % 60) * 1_000_000;
            rows.entry((from, to, one.failed)).or_insert(Row {
                time: clock,
                within: MINUTE,
                subject: subject(from),
                predicate: Predicate::AuthenticatedTo,
                object: object(to),
                outcome: if one.failed {
                    Outcome::Failed
                } else {
                    Outcome::Succeeded
                },
                count: 1,
                first,
                last: first,
                derivation: "pack/logins".to_string(),
                version: "v".to_string(),
                reads: "[]".to_string(),
                uid: format!("{from}-{to}-{}-{clock}", one.failed),
                subject_was: None,
                object_was: None,
            });
        }
        let rows: Vec<Row> = rows.into_values().collect();
        let found = graph.judge(&rows, &settings);
        assert_eq!(found, by_hand(&told, &rows, &settings), "of {rows:?}");
        for row in &rows {
            assert!(graph.add(row));
        }
        assert_eq!(
            graph.judge(&rows, &settings),
            found,
            "asked again of {rows:?}"
        );
        told.extend(rows.iter().cloned());
        judged.push((rows, found));

        clock += MINUTE * (1 + step.minutes as i64 % (3 * 60)) + DAY * (step.days as i64 % 3);
        if clock - start > AT_MOST {
            break;
        }
    }
    // With everything that came after, and with its stretches widened.
    for widened in [false, true] {
        if widened {
            graph.tidy(clock + 3 * DAY);
        }
        for (rows, found) in &judged {
            assert_eq!(
                &graph.judge(rows, &settings),
                found,
                "at the end, of {rows:?}"
            );
        }
    }
});
