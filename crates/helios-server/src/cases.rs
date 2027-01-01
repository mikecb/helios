//! Alerts and cases (DESIGN 9.5).
//!
//! A signal lands on the entities it names. What the signals on an entity
//! add up to ([`helios_detect::score`]) is raised by how critical Nomos
//! says its systems are, and where that crosses a line a person set, an
//! alert is opened on the entity. An alert whose entity was named with
//! another alert's by one signal, or did something to it or had something
//! done by it in the graph, joins that alert's case; one tied to none
//! opens a case of its own.
//!
//! A person disposes of a case: it was true, benign, or expected. That
//! closes it and its alerts, is recorded against every detection that had
//! a part in them, and spends the signals: what happened to those
//! entities before then does not count again. It goes by when the event
//! happened and not by when the signal was found, because a signal not
//! yet written down when Helios stops is found again from the log at the
//! next start, at a new time.
//!
//! What signals add up to is held in memory and is what the table of
//! signals says, read again at start. Alerts and cases are kept in
//! `cases.sqlite` beside the tables, since they are changed by people and
//! are not rows that only arrive.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result};
use arrow::array::{
    Array, Int32Array, ListArray, RecordBatch, StringArray, TimestampMicrosecondArray,
};
use futures::StreamExt;
use helios_detect::score::{self, Part, Scores, Signal, Standing};
use serde_json::{Value, json};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous};
use sqlx::{ConnectOptions, Connection, Row, SqliteConnection};

use crate::feeds::{DETECTIONS, Line, REFERRALS, REQUESTS, time};

const FILE: &str = "cases.sqlite";
const DAY: i64 = 86_400_000_000;
const HOUR: i64 = DAY / 24;
/// The most alerts or cases one answer lists.
pub const MOST_LISTED: usize = 1000;
/// The most neighbours of an entity looked through for alerts to join.
const MOST_LINKED: usize = 5000;

/// What a case can be said to have been.
pub const DISPOSITIONS: [&str; 3] = ["true", "benign", "expected"];

/// What a case can ask to have done about something, and the kinds of
/// thing each can be asked of (DESIGN 13.4). Helios does none of them: it
/// asks whoever owns the thing.
pub const ACTIONS: [(&str, &[&str], &str); 4] = [
    (
        "end_sessions",
        &["user", "key", "service"],
        "end what it has open now",
    ),
    (
        "suspend",
        &["user", "key", "service"],
        "stop it being used until someone says otherwise",
    ),
    (
        "isolate",
        &["host", "interface", "address"],
        "hold it off the network",
    ),
    ("block", &["address", "domain"], "refuse it at the edge"),
];
/// The most requests a case has standing at once.
const MOST_REQUESTS: i64 = 20;
/// The most a note with a request holds.
const MOST_NOTE_BYTES: usize = 2_000;

/// A request to have something contained, as it was asked.
pub struct Contain<'a> {
    pub action: &'a str,
    /// The thing, as kind:name.
    pub target: &'a str,
    pub by: &'a str,
    pub note: &'a str,
    /// What Nomos says the thing is, where it says anything.
    pub nomos: Option<Value>,
    /// What the name means now, where that is something else: the
    /// interface an address is bound to.
    pub meant: Option<String>,
}

/// What alerts are judged by.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Settings {
    /// What the signals on an entity add up to before it is an alert.
    pub alert_at: f64,
    /// The most cases Horae is asked about at once (DESIGN 13.3). None,
    /// and nothing is referred.
    pub most_referrals: usize,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            alert_at: 100.0,
            most_referrals: 20,
        }
    }
}

/// Who refers a case that nobody asked about.
pub const HELIOS: &str = "helios";
/// The most a question asked with a referral may be.
pub const MOST_QUESTION_BYTES: usize = 2 << 10;
/// Why a case is referred: every signal in it says a condition and none
/// says what anybody did, or somebody asked.
const ONLY_CONDITIONS: &str = "only_conditions";
const ASKED: &str = "asked";

/// Says of a detection, by its id, whether what it finds is a condition
/// (a departure, a silence, a rate) and not something an actor did.
type Conditions = Box<dyn Fn(&str) -> bool + Send + Sync>;
/// Says which rings an entity is in, by their names.
type InRings = Box<dyn Fn(&str) -> Vec<String> + Send + Sync>;

/// What a case may be proposed to have been: what it may be disposed of
/// as, or that what was read does not settle it.
pub const PROPOSED: [&str; 4] = ["true", "benign", "expected", "undecided"];
/// The most each part of an assessment may be.
pub const MOST_ASSESSED_BYTES: usize = 8 << 10;
/// The most assessments a case is shown with, the newest.
const ASSESSMENTS_SHOWN: i64 = 10;

/// What someone who read a case says of it (DESIGN 12.1). It is kept
/// with the case for whoever disposes of it, and decides nothing.
#[derive(Debug, Clone, Copy)]
pub struct Assessed<'a> {
    /// What happened, in order.
    pub summary: &'a str,
    /// What is usual for the entities in it, and how this differs.
    pub usual: &'a str,
    /// One of [`PROPOSED`].
    pub proposed_disposition: &'a str,
    /// The evidence for that.
    pub why: &'a str,
}

/// Which cases are asked for.
#[derive(Debug, Clone, Copy, Default)]
pub struct Which<'a> {
    pub state: Option<&'a str>,
    /// Those a detection had a part in.
    pub detection: Option<&'a str>,
    /// Those with an alert on an entity.
    pub entity: Option<&'a str>,
}

/// An open case that nobody has assessed as it now is: never, or not
/// since an entity joined it.
#[derive(Debug, Clone, PartialEq)]
pub struct Unassessed {
    pub case: i64,
    /// The highest score of its alerts.
    pub score: f64,
    pub entities: usize,
    /// How many of them no assessment has seen.
    pub unseen: usize,
    /// Whether it has been assessed at all.
    pub assessed: bool,
}

/// What became of the cases one detection had a part in.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Tally {
    pub detection: String,
    pub was_true: u64,
    pub benign: u64,
    pub expected: u64,
}

/// Why something asked for was not done.
#[derive(Debug)]
pub enum Refused {
    Unknown,
    Cannot(String),
    Failed(anyhow::Error),
}

impl From<sqlx::Error> for Refused {
    fn from(e: sqlx::Error) -> Refused {
        Refused::Failed(e.into())
    }
}

impl From<serde_json::Error> for Refused {
    fn from(e: serde_json::Error) -> Refused {
        Refused::Failed(e.into())
    }
}

/// An alert that is open, as far as joining and refreshing it needs.
#[derive(Debug, Clone, PartialEq)]
struct Open {
    alert: i64,
    case: i64,
    /// The first of the signals it is of.
    first: i64,
    /// What was last written of it, to write again only what changed.
    written: String,
}

struct Inner {
    db: SqliteConnection,
    scores: Scores,
    /// For each entity whose alert was answered: when. What happened to
    /// it by then is spent.
    spent: HashMap<String, i64>,
    open: HashMap<String, Open>,
    forgot: i64,
}

pub struct Cases {
    settings: Settings,
    inner: tokio::sync::Mutex<Inner>,
    alerts_opened: std::sync::atomic::AtomicU64,
    /// Until it is said, no detection is known to find conditions.
    conditions: std::sync::OnceLock<Conditions>,
    /// Until it is said, nothing is known to be in a ring.
    rings: std::sync::OnceLock<InRings>,
}

/// What Nomos says of an entity that bears on an alert: how much it
/// raises the score, and the systems it is in.
fn standing_in_nomos(nomos: &crate::nomos::Nomos, entity: &str) -> (f64, Value) {
    let Some(found) = nomos.of(entity).filter(|found| !found.is_null()) else {
        return (1.0, Value::Null);
    };
    let systems = found["systems"].clone();
    let raise = systems
        .as_array()
        .into_iter()
        .flatten()
        .map(|system| match system["criticality"].as_str() {
            Some("tier_1") => 2.0,
            Some("tier_2") => 1.5,
            _ => 1.0,
        })
        .fold(1.0, f64::max);
    (raise, systems)
}

fn rounded(score: f64) -> f64 {
    (score * 10.0).round() / 10.0
}

/// The parts of an alert as they are kept and shown: times as text.
fn parts_shown(parts: &[Part]) -> Value {
    parts
        .iter()
        .map(|part| {
            json!({
                "detection": part.detection,
                "title": part.title,
                "severity_id": part.severity_id,
                "severity": helios_detect::signal::severity_name(part.severity_id),
                "signals": part.signals,
                "first": time(part.first),
                "last": time(part.last),
                "techniques": part.techniques,
                "adds": part.adds,
            })
        })
        .collect()
}

impl Cases {
    pub async fn open(dir: &Path, settings: Settings) -> Result<Cases> {
        let path = dir.join(FILE);
        let mut db = SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .connect()
            .await
            .with_context(|| format!("opening {}", path.display()))?;
        for statement in [
            "CREATE TABLE IF NOT EXISTS cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                state TEXT NOT NULL,
                opened_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                closed_at INTEGER,
                merged_into INTEGER,
                disposition TEXT,
                disposed_by TEXT,
                note TEXT)",
            "CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER NOT NULL,
                entity TEXT NOT NULL,
                state TEXT NOT NULL,
                opened_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                closed_at INTEGER,
                score REAL NOT NULL,
                raised_by REAL NOT NULL,
                first_signal INTEGER NOT NULL,
                last_signal INTEGER NOT NULL,
                parts TEXT NOT NULL,
                systems TEXT NOT NULL,
                joined TEXT NOT NULL)",
            "CREATE UNIQUE INDEX IF NOT EXISTS one_open_alert ON alerts (entity) \
             WHERE state = 'open'",
            "CREATE INDEX IF NOT EXISTS alerts_of_case ON alerts (case_id)",
            "CREATE TABLE IF NOT EXISTS dispositions (
                case_id INTEGER NOT NULL,
                detection TEXT NOT NULL,
                disposition TEXT NOT NULL,
                signals INTEGER NOT NULL,
                at INTEGER NOT NULL,
                PRIMARY KEY (case_id, detection))",
            "CREATE TABLE IF NOT EXISTS assessments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER NOT NULL,
                at INTEGER NOT NULL,
                said_by TEXT NOT NULL,
                proposed_disposition TEXT NOT NULL,
                summary TEXT NOT NULL,
                usual TEXT NOT NULL,
                why TEXT NOT NULL,
                entities TEXT NOT NULL)",
            "CREATE INDEX IF NOT EXISTS assessments_of_case ON assessments (case_id)",
            "CREATE TABLE IF NOT EXISTS tuned (
                detection TEXT PRIMARY KEY,
                at INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS referrals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER NOT NULL,
                state TEXT NOT NULL,
                opened_at INTEGER NOT NULL,
                asked_by TEXT NOT NULL,
                why TEXT NOT NULL,
                question TEXT,
                closed_at INTEGER,
                closed_because TEXT,
                published TEXT)",
            "CREATE INDEX IF NOT EXISTS referrals_of_case ON referrals (case_id)",
            "CREATE TABLE IF NOT EXISTS requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER NOT NULL,
                state TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                nomos TEXT,
                asked_at INTEGER NOT NULL,
                asked_by TEXT NOT NULL,
                note TEXT NOT NULL,
                withdrawn_at INTEGER,
                withdrawn_by TEXT,
                withdrawn_because TEXT,
                published TEXT,
                meant TEXT)",
            "CREATE INDEX IF NOT EXISTS requests_of_case ON requests (case_id)",
            "CREATE TABLE IF NOT EXISTS assigned (
                case_id INTEGER NOT NULL,
                person TEXT NOT NULL,
                assigned_by TEXT NOT NULL,
                at INTEGER NOT NULL,
                PRIMARY KEY (case_id, person))",
            "CREATE TABLE IF NOT EXISTS reads (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER NOT NULL,
                who TEXT NOT NULL,
                at INTEGER NOT NULL)",
            "CREATE INDEX IF NOT EXISTS reads_of_case ON reads (case_id)",
        ] {
            sqlx::query(statement)
                .execute(&mut db)
                .await
                .with_context(|| format!("preparing {}", path.display()))?;
        }
        let mut open = HashMap::new();
        for row in sqlx::query(
            "SELECT entity, id, case_id, first_signal, score, parts FROM alerts \
             WHERE state = 'open'",
        )
        .fetch_all(&mut db)
        .await?
        {
            let written = written(row.get(4), &row.get::<String, _>(5));
            open.insert(
                row.get(0),
                Open {
                    alert: row.get(1),
                    case: row.get(2),
                    first: row.get(3),
                    written,
                },
            );
        }
        let mut spent = HashMap::new();
        for row in sqlx::query(
            "SELECT entity, max(closed_at) FROM alerts WHERE state = 'closed' GROUP BY entity",
        )
        .fetch_all(&mut db)
        .await?
        {
            spent.insert(row.get(0), row.get(1));
        }
        Ok(Cases {
            settings,
            inner: tokio::sync::Mutex::new(Inner {
                db,
                scores: Scores::default(),
                spent,
                open,
                forgot: 0,
            }),
            alerts_opened: Default::default(),
            conditions: Default::default(),
            rings: Default::default(),
        })
    }

    /// Says how a detection is known to find a condition. Said once, at
    /// start.
    pub fn conditions_are(&self, conditions: impl Fn(&str) -> bool + Send + Sync + 'static) {
        let _ = self.conditions.set(Box::new(conditions));
    }

    /// Says how the rings an entity is in are known (DESIGN 7.3). Said
    /// once, at start.
    pub fn rings_are(&self, rings: impl Fn(&str) -> Vec<String> + Send + Sync + 'static) {
        let _ = self.rings.set(Box::new(rings));
    }

    fn rings_of(&self, entity: &str) -> Vec<String> {
        self.rings
            .get()
            .map(|rings| rings(entity))
            .unwrap_or_default()
    }

    fn is_condition(&self, detection: &str) -> bool {
        self.conditions
            .get()
            .is_some_and(|conditions| conditions(detection))
    }

    /// Reads the signals recent enough to count from the table of them,
    /// as at start: what they add up to is then what it was. Returns how
    /// many were read and what there is to publish.
    pub async fn load(
        &self,
        store: &helios_store::Store,
        events: &arrow::datatypes::Fields,
        graph: &crate::graph::Edges,
        nomos: &crate::nomos::Nomos,
        now: i64,
    ) -> Result<(u64, Vec<Line>)> {
        let batches = recent(store, events, now).await?;
        let read = batches.iter().map(|batch| batch.num_rows() as u64).sum();
        let lines = self.take(&batches, graph, nomos, now).await?;
        Ok((read, lines))
    }

    /// Adds up again what the signals on some rings come to, after who
    /// is in them changed: a ring's signals are its members', those from
    /// before they were known to be its members too. Reads the signals
    /// recent enough to count, as at start. Returns what there is to
    /// publish.
    pub async fn rings_changed(
        &self,
        rings: &[String],
        store: &helios_store::Store,
        events: &arrow::datatypes::Fields,
        graph: &crate::graph::Edges,
        nomos: &crate::nomos::Nomos,
        now: i64,
    ) -> Result<Vec<Line>> {
        if rings.is_empty() {
            return Ok(Vec::new());
        }
        let batches = recent(store, events, now).await?;
        let only: BTreeSet<String> = rings.iter().cloned().collect();
        let mut inner = self.inner.lock().await;
        let inner = &mut *inner;
        for ring in &only {
            inner.scores.clear(ring);
        }
        let mut touched = BTreeSet::new();
        let rings = |entity: &str| self.rings_of(entity);
        for batch in &batches {
            let scores = &mut inner.scores;
            add(
                batch,
                scores,
                &inner.spent,
                &mut touched,
                &rings,
                Some(&only),
            )?;
        }
        self.settle(inner, &touched, graph, nomos, now).await
    }

    /// Takes signals that have been kept: adds them to what their
    /// entities' signals come to, opens and refreshes alerts, and joins
    /// them into cases. Returns what there is to publish of the cases
    /// that changed.
    pub async fn take(
        &self,
        signals: &[RecordBatch],
        graph: &crate::graph::Edges,
        nomos: &crate::nomos::Nomos,
        now: i64,
    ) -> Result<Vec<Line>> {
        if signals.iter().all(|batch| batch.num_rows() == 0) {
            return Ok(Vec::new());
        }
        let mut inner = self.inner.lock().await;
        let inner = &mut *inner;
        let mut touched = BTreeSet::new();
        let rings = |entity: &str| self.rings_of(entity);
        for batch in signals {
            let scores = &mut inner.scores;
            add(batch, scores, &inner.spent, &mut touched, &rings, None)?;
        }
        self.settle(inner, &touched, graph, nomos, now).await
    }

    /// Opens and refreshes the alerts of the entities whose signals
    /// changed, and joins them into cases. Returns what there is to
    /// publish of the cases that changed.
    async fn settle(
        &self,
        inner: &mut Inner,
        touched: &BTreeSet<String>,
        graph: &crate::graph::Edges,
        nomos: &crate::nomos::Nomos,
        now: i64,
    ) -> Result<Vec<Line>> {
        let mut changed = BTreeSet::new();
        let mut merged = Vec::new();
        for entity in touched {
            let Some(standing) = inner.scores.of(entity) else {
                continue;
            };
            let (raise, systems) = standing_in_nomos(nomos, entity);
            let score = rounded(standing.score * raise);
            let parts = parts_shown(&standing.parts).to_string();
            if let Some(open) = inner.open.get_mut(entity) {
                let now_written = written(score, &parts);
                if open.written == now_written {
                    continue;
                }
                sqlx::query(
                    "UPDATE alerts SET score = ?, raised_by = ?, parts = ?, systems = ?, \
                     first_signal = ?, last_signal = ?, updated_at = ? WHERE id = ?",
                )
                .bind(score)
                .bind(raise)
                .bind(&parts)
                .bind(systems.to_string())
                .bind(standing.first)
                .bind(standing.as_of)
                .bind(now)
                .bind(open.alert)
                .execute(&mut inner.db)
                .await?;
                open.written = now_written;
                open.first = standing.first;
                changed.insert(open.case);
                continue;
            }
            if score < self.settings.alert_at {
                continue;
            }
            let (case, joined) = self
                .case_for(inner, entity, &standing, graph, now, &mut merged)
                .await?;
            let alert = sqlx::query(
                "INSERT INTO alerts (case_id, entity, state, opened_at, updated_at, score, \
                 raised_by, first_signal, last_signal, parts, systems, joined) \
                 VALUES (?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(case)
            .bind(entity)
            .bind(now)
            .bind(now)
            .bind(score)
            .bind(raise)
            .bind(standing.first)
            .bind(standing.as_of)
            .bind(&parts)
            .bind(systems.to_string())
            .bind(Value::Array(joined).to_string())
            .execute(&mut inner.db)
            .await?
            .last_insert_rowid();
            inner.open.insert(
                entity.clone(),
                Open {
                    alert,
                    case,
                    first: standing.first,
                    written: written(score, &parts),
                },
            );
            self.alerts_opened
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            changed.insert(case);
        }
        let mut lines = Vec::new();
        for (case, record) in merged {
            changed.remove(&case);
            lines.push(retired(case, record));
            lines.extend(no_longer_referred(&mut inner.db, case, "case_merged", now).await?);
        }
        for case in changed {
            sqlx::query("UPDATE cases SET updated_at = ? WHERE id = ?")
                .bind(now)
                .bind(case)
                .execute(&mut inner.db)
                .await?;
            lines.extend(case_line(&mut inner.db, case).await?);
            lines.extend(self.referred_again(&mut inner.db, case, now).await?);
            lines.extend(requested_again(&mut inner.db, case).await?);
        }
        if now - inner.forgot >= HOUR {
            inner.forgot = now;
            inner.scores.forget_before(now - score::WINDOW);
        }
        Ok(lines)
    }

    /// The case a new alert on an entity belongs to: that of an open
    /// alert it is tied to, or a new one. Where it is tied to alerts of
    /// several cases, they become one: the oldest. Returns the case and
    /// what tied it.
    async fn case_for(
        &self,
        inner: &mut Inner,
        entity: &str,
        standing: &Standing,
        graph: &crate::graph::Edges,
        now: i64,
        merged: &mut Vec<(i64, Value)>,
    ) -> Result<(i64, Vec<Value>)> {
        let linked = graph.linked(entity, standing.first - DAY, MOST_LINKED);
        let mut cases = BTreeSet::new();
        let mut joined = Vec::new();
        let mut others: Vec<(&String, &Open)> = inner.open.iter().collect();
        others.sort_by_key(|(_, open)| open.alert);
        for (other, open) in others {
            let since = standing.first.min(open.first) - DAY;
            let because = if inner.scores.named_together(entity, other, since) {
                "one signal named both"
            } else if linked.contains(other) {
                "one did something to the other"
            } else {
                continue;
            };
            cases.insert(open.case);
            joined.push(json!({ "entity": other, "alert": open.alert, "because": because }));
        }
        let mut cases = cases.into_iter();
        let Some(case) = cases.next() else {
            let case = sqlx::query(
                "INSERT INTO cases (state, opened_at, updated_at) VALUES ('open', ?, ?)",
            )
            .bind(now)
            .bind(now)
            .execute(&mut inner.db)
            .await?
            .last_insert_rowid();
            return Ok((case, joined));
        };
        for other in cases {
            // What was published of it, to retire it by.
            let record = published(&mut inner.db, other)
                .await?
                .map_or(Value::Null, |(_, record)| record);
            sqlx::query("UPDATE alerts SET case_id = ? WHERE case_id = ?")
                .bind(case)
                .bind(other)
                .execute(&mut inner.db)
                .await?;
            // Whoever had the one has the whole: it is one thing to look
            // into now. Who may not read it still may not (DESIGN 14).
            sqlx::query(
                "INSERT OR IGNORE INTO assigned (case_id, person, assigned_by, at) \
                 SELECT ?, person, assigned_by, at FROM assigned WHERE case_id = ?",
            )
            .bind(case)
            .bind(other)
            .execute(&mut inner.db)
            .await?;
            // What was asked for the one is asked for by the other.
            sqlx::query("UPDATE requests SET case_id = ? WHERE case_id = ?")
                .bind(case)
                .bind(other)
                .execute(&mut inner.db)
                .await?;
            sqlx::query(
                "UPDATE cases SET state = 'merged', merged_into = ?, closed_at = ?, \
                 updated_at = ? WHERE id = ?",
            )
            .bind(case)
            .bind(now)
            .bind(now)
            .bind(other)
            .execute(&mut inner.db)
            .await?;
            for open in inner.open.values_mut() {
                if open.case == other {
                    open.case = case;
                }
            }
            merged.push((other, record));
        }
        Ok((case, joined))
    }

    /// What there is to say to Horae of a case that has changed: what is
    /// now so of a referral that is open, or, of a case never referred
    /// whose every signal says a condition and none what anybody did,
    /// that Helios cannot explain it (DESIGN 13.3).
    async fn referred_again(
        &self,
        db: &mut SqliteConnection,
        case: i64,
        now: i64,
    ) -> Result<Vec<Line>> {
        let referral: Option<(i64, String)> =
            sqlx::query("SELECT id, state FROM referrals WHERE case_id = ? ORDER BY id DESC")
                .bind(case)
                .fetch_optional(&mut *db)
                .await?
                .map(|row| (row.get(0), row.get(1)));
        match referral {
            Some((referral, state)) if state == "open" => Ok(self
                .referral_line(db, referral)
                .await?
                .into_iter()
                .collect()),
            // It was asked once, and what was asked was given up or is
            // over: it is not asked again by itself.
            Some(_) => Ok(Vec::new()),
            None => {
                let detections = detections_of(db, case).await?;
                let only_conditions =
                    !detections.is_empty() && detections.iter().all(|one| self.is_condition(one));
                if !only_conditions || self.settings.most_referrals == 0 {
                    return Ok(Vec::new());
                }
                self.refer_in(db, case, HELIOS, ONLY_CONDITIONS, None, now)
                    .await
            }
        }
    }

    /// Refers a case, and gives up the oldest referrals past as many as
    /// may be open at once. Returns what there is to publish.
    async fn refer_in(
        &self,
        db: &mut SqliteConnection,
        case: i64,
        by: &str,
        why: &str,
        question: Option<&str>,
        now: i64,
    ) -> Result<Vec<Line>> {
        let referral = sqlx::query(
            "INSERT INTO referrals (case_id, state, opened_at, asked_by, why, question) \
             VALUES (?, 'open', ?, ?, ?, ?)",
        )
        .bind(case)
        .bind(now)
        .bind(by)
        .bind(why)
        .bind(question)
        .execute(&mut *db)
        .await?
        .last_insert_rowid();
        let mut lines = Vec::new();
        // None has been answered, since no answer is read yet: the
        // oldest is the oldest unanswered.
        let open: Vec<i64> =
            sqlx::query("SELECT id FROM referrals WHERE state = 'open' ORDER BY id DESC")
                .fetch_all(&mut *db)
                .await?
                .iter()
                .map(|row| row.get(0))
                .collect();
        for given_up in open.iter().skip(self.settings.most_referrals) {
            lines.extend(close_referral(db, *given_up, "budget", now).await?);
        }
        lines.extend(self.referral_line(db, referral).await?);
        Ok(lines)
    }

    /// What is published of a referral that is open, as it now is
    /// (DESIGN 13.3): the case's entities and systems, the time its
    /// signals span, the conditions to be explained, and what in it says
    /// somebody did something. It is kept, to retire the referral by.
    async fn referral_line(
        &self,
        db: &mut SqliteConnection,
        referral: i64,
    ) -> Result<Option<Line>> {
        let Some(row) = sqlx::query(
            "SELECT case_id, opened_at, asked_by, why, question FROM referrals \
             WHERE id = ? AND state = 'open'",
        )
        .bind(referral)
        .fetch_optional(&mut *db)
        .await?
        else {
            return Ok(None);
        };
        let case: i64 = row.get(0);
        let opened_at: i64 = row.get(1);
        let Some((_, of_case)) = published(&mut *db, case).await? else {
            return Ok(None);
        };
        // What each detection came to, over the case's alerts. One signal
        // lands on every entity it names, so they are not added across
        // alerts: the most on any one.
        let mut found: BTreeMap<String, Value> = BTreeMap::new();
        let (mut from, mut to) = (i64::MAX, i64::MIN);
        for alert in
            sqlx::query("SELECT parts, first_signal, last_signal FROM alerts WHERE case_id = ?")
                .bind(case)
                .fetch_all(&mut *db)
                .await?
        {
            from = from.min(alert.get(1));
            to = to.max(alert.get(2));
            let parts: Value = serde_json::from_str(&alert.get::<String, _>(0))?;
            for part in parts.as_array().into_iter().flatten() {
                let Some(detection) = part["detection"].as_str() else {
                    continue;
                };
                let one = found.entry(detection.to_string()).or_insert_with(|| {
                    json!({
                        "detection": detection,
                        "title": part["title"],
                        "severity_id": part["severity_id"],
                        "severity": part["severity"],
                        "signals": 0,
                        "first": part["first"],
                        "last": part["last"],
                    })
                });
                one["signals"] = one["signals"].as_u64().max(part["signals"].as_u64()).into();
                // Times as text in one form sort as times.
                if part["first"].as_str() < one["first"].as_str() {
                    one["first"] = part["first"].clone();
                }
                if part["last"].as_str() > one["last"].as_str() {
                    one["last"] = part["last"].clone();
                }
            }
        }
        let (conditions, actions): (Vec<_>, Vec<_>) = found
            .into_iter()
            .partition(|(detection, _)| self.is_condition(detection));
        let record = json!({
            "referral": referral,
            "case": case,
            "opened_at": time(opened_at),
            "asked_by": row.get::<String, _>(2),
            "why": row.get::<String, _>(3),
            "question": row.get::<Option<String>, _>(4),
            "entities": of_case["entities"],
            "systems": of_case["systems"],
            "from": (from <= to).then(|| time(from)),
            "to": (from <= to).then(|| time(to)),
            "conditions": conditions.into_iter().map(|(_, one)| one).collect::<Vec<_>>(),
            "actions": actions.into_iter().map(|(_, one)| one).collect::<Vec<_>>(),
            // Filled in as it is published, from what is published.
            "candidates": [],
        });
        sqlx::query("UPDATE referrals SET published = ? WHERE id = ?")
            .bind(record.to_string())
            .bind(referral)
            .execute(&mut *db)
            .await?;
        Ok(Some(Line {
            feed: REFERRALS,
            key: json!({ "referral": referral }),
            effective_at: opened_at,
            record,
            revision: None,
            retired: false,
        }))
    }

    /// Somebody asks that Horae be asked about a case (DESIGN 13.3): a
    /// person, or whoever read it. Only of a case that is open, and that
    /// is not being asked about already. Returns the case and what there
    /// is to publish.
    pub async fn refer(
        &self,
        case: i64,
        by: &str,
        question: &str,
        now: i64,
    ) -> Result<(Value, Vec<Line>), Refused> {
        if question.len() > MOST_QUESTION_BYTES {
            return Err(Refused::Cannot(format!(
                "a question is at most {MOST_QUESTION_BYTES} bytes"
            )));
        }
        if self.settings.most_referrals == 0 {
            return Err(Refused::Cannot(
                "nothing is referred here: it was started with no referrals allowed".to_string(),
            ));
        }
        let mut inner = self.inner.lock().await;
        let inner = &mut *inner;
        let state: Option<(String, Option<i64>)> =
            sqlx::query("SELECT state, merged_into FROM cases WHERE id = ?")
                .bind(case)
                .fetch_optional(&mut inner.db)
                .await?
                .map(|row| (row.get(0), row.get(1)));
        match state {
            None => return Err(Refused::Unknown),
            Some((state, _)) if state == "open" => {}
            Some((_, Some(into))) => {
                return Err(Refused::Cannot(format!(
                    "case {case} became part of case {into}, which is the one to ask about"
                )));
            }
            Some(_) => {
                return Err(Refused::Cannot(format!(
                    "case {case} has been disposed of, and there is nothing left to ask"
                )));
            }
        }
        let already: Option<i64> =
            sqlx::query("SELECT id FROM referrals WHERE case_id = ? AND state = 'open'")
                .bind(case)
                .fetch_optional(&mut inner.db)
                .await?
                .map(|row| row.get(0));
        if let Some(referral) = already {
            return Err(Refused::Cannot(format!(
                "case {case} is being asked about already, as referral {referral}"
            )));
        }
        let question = (!question.trim().is_empty()).then_some(question);
        let lines = self
            .refer_in(&mut inner.db, case, by, ASKED, question, now)
            .await
            .map_err(Refused::Failed)?;
        let shown = one(&mut inner.db, case)
            .await
            .map_err(Refused::Failed)?
            .ok_or(Refused::Unknown)?;
        Ok((shown, lines))
    }

    /// A person asks, with a case as the reason, that something be
    /// contained (DESIGN 13.4). Helios does not do it: the request is kept
    /// with the case and published for whoever owns the thing. Returns
    /// the case and what there is to publish.
    pub async fn contain(
        &self,
        case: i64,
        asked: Contain<'_>,
        now: i64,
    ) -> Result<(Value, Vec<Line>), Refused> {
        let Some((_, kinds, _)) = ACTIONS
            .iter()
            .find(|(action, _, _)| *action == asked.action)
        else {
            let all: Vec<&str> = ACTIONS.iter().map(|(action, _, _)| *action).collect();
            return Err(Refused::Cannot(format!(
                "what can be asked for is one of {}",
                all.join(", ")
            )));
        };
        let target = helios_graph::Entity::parse(asked.target).map_err(Refused::Cannot)?;
        if !kinds.contains(&target.kind.as_str()) {
            return Err(Refused::Cannot(format!(
                "{} is asked of {}, and {target} is a {}",
                asked.action,
                kinds.join(", "),
                target.kind.as_str()
            )));
        }
        if asked.note.len() > MOST_NOTE_BYTES {
            return Err(Refused::Cannot(format!(
                "a note is at most {MOST_NOTE_BYTES} bytes"
            )));
        }
        let target = target.to_string();
        let mut inner = self.inner.lock().await;
        let inner = &mut *inner;
        let state: Option<(String, Option<i64>)> =
            sqlx::query("SELECT state, merged_into FROM cases WHERE id = ?")
                .bind(case)
                .fetch_optional(&mut inner.db)
                .await?
                .map(|row| (row.get(0), row.get(1)));
        match state {
            None => return Err(Refused::Unknown),
            Some((state, _)) if state == "open" => {}
            Some((_, Some(into))) => {
                return Err(Refused::Cannot(format!(
                    "case {case} became part of case {into}, which is the one to ask with"
                )));
            }
            Some(_) => {
                return Err(Refused::Cannot(format!(
                    "case {case} has been disposed of, and is no reason to ask for anything"
                )));
            }
        }
        let standing: Vec<(i64, String, String)> = sqlx::query(
            "SELECT id, action, target FROM requests WHERE case_id = ? AND state = 'open'",
        )
        .bind(case)
        .fetch_all(&mut inner.db)
        .await?
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();
        if let Some((request, _, _)) = standing
            .iter()
            .find(|(_, action, of)| action == asked.action && *of == target)
        {
            return Err(Refused::Cannot(format!(
                "that is asked for already, as request {request}"
            )));
        }
        if standing.len() as i64 >= MOST_REQUESTS {
            return Err(Refused::Cannot(format!(
                "case {case} has {MOST_REQUESTS} requests standing, which is as many as one may"
            )));
        }
        let request = sqlx::query(
            "INSERT INTO requests (case_id, state, action, target, nomos, asked_at, asked_by, \
             note, meant) VALUES (?, 'open', ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(case)
        .bind(asked.action)
        .bind(&target)
        .bind(asked.nomos.as_ref().map(Value::to_string))
        .bind(now)
        .bind(asked.by)
        .bind(asked.note)
        .bind(asked.meant.filter(|meant| *meant != target))
        .execute(&mut inner.db)
        .await?
        .last_insert_rowid();
        let mut lines: Vec<Line> = request_line(&mut inner.db, request)
            .await
            .map_err(Refused::Failed)?
            .into_iter()
            .collect();
        // The case says what is asked for because of it.
        lines.extend(
            case_line(&mut inner.db, case)
                .await
                .map_err(Refused::Failed)?,
        );
        let shown = one(&mut inner.db, case)
            .await
            .map_err(Refused::Failed)?
            .ok_or(Refused::Unknown)?;
        Ok((shown, lines))
    }

    /// A person takes a request back: what was asked for is asked for no
    /// longer, and whoever did it is told so. Returns the request's case
    /// and what there is to publish.
    pub async fn withdraw(
        &self,
        request: i64,
        by: &str,
        note: &str,
        now: i64,
    ) -> Result<(Value, Vec<Line>), Refused> {
        if note.len() > MOST_NOTE_BYTES {
            return Err(Refused::Cannot(format!(
                "a note is at most {MOST_NOTE_BYTES} bytes"
            )));
        }
        let mut inner = self.inner.lock().await;
        let inner = &mut *inner;
        let of: Option<(i64, String)> =
            sqlx::query("SELECT case_id, state FROM requests WHERE id = ?")
                .bind(request)
                .fetch_optional(&mut inner.db)
                .await?
                .map(|row| (row.get(0), row.get(1)));
        let case = match of {
            None => return Err(Refused::Unknown),
            Some((case, state)) if state == "open" => case,
            Some(_) => {
                return Err(Refused::Cannot(format!(
                    "request {request} was withdrawn already"
                )));
            }
        };
        let because = match note.trim() {
            "" => "withdrawn".to_string(),
            note => note.to_string(),
        };
        let mut lines: Vec<Line> = close_request(&mut inner.db, request, by, &because, now)
            .await
            .map_err(Refused::Failed)?
            .into_iter()
            .collect();
        // A case that is over is published no longer, and says nothing new.
        let open: Option<String> = sqlx::query("SELECT state FROM cases WHERE id = ?")
            .bind(case)
            .fetch_optional(&mut inner.db)
            .await?
            .map(|row| row.get(0));
        if open.as_deref() == Some("open") {
            lines.extend(
                case_line(&mut inner.db, case)
                    .await
                    .map_err(Refused::Failed)?,
            );
        }
        let shown = one(&mut inner.db, case)
            .await
            .map_err(Refused::Failed)?
            .ok_or(Refused::Unknown)?;
        Ok((shown, lines))
    }

    /// The requests there are, the newest first: all, or those standing.
    pub async fn requests(&self, standing: bool, limit: usize) -> Result<Vec<Value>> {
        let mut inner = self.inner.lock().await;
        let rows = sqlx::query(&format!(
            "{REQUEST} WHERE (?1 = 0 OR state = 'open') ORDER BY id DESC LIMIT ?2"
        ))
        .bind(standing as i64)
        .bind(limit.min(MOST_LISTED) as i64)
        .fetch_all(&mut inner.db)
        .await?;
        Ok(rows.iter().map(request).collect())
    }

    /// A person says what a case was. It and its alerts are closed, what
    /// was said is recorded against each detection that had a part, and
    /// what happened to its entities by now is spent. Returns the case
    /// and what there is to publish.
    pub async fn dispose(
        &self,
        case: i64,
        disposition: &str,
        by: &str,
        note: &str,
        now: i64,
    ) -> Result<(Value, Vec<Line>), Refused> {
        if !DISPOSITIONS.contains(&disposition) {
            return Err(Refused::Cannot(format!(
                "a case was one of {}",
                DISPOSITIONS.join(", ")
            )));
        }
        let mut inner = self.inner.lock().await;
        let inner = &mut *inner;
        let state: Option<(String, Option<i64>)> =
            sqlx::query("SELECT state, merged_into FROM cases WHERE id = ?")
                .bind(case)
                .fetch_optional(&mut inner.db)
                .await?
                .map(|row| (row.get(0), row.get(1)));
        match state {
            None => return Err(Refused::Unknown),
            Some((state, _)) if state == "open" => {}
            Some((_, Some(into))) => {
                return Err(Refused::Cannot(format!(
                    "case {case} became part of case {into}"
                )));
            }
            Some(_) => {
                return Err(Refused::Cannot(format!(
                    "case {case} has been disposed of already"
                )));
            }
        }
        let record = published(&mut inner.db, case)
            .await
            .map_err(Refused::Failed)?
            .map_or(Value::Null, |(_, record)| record);
        let mut all = inner.db.begin().await?;
        let alerts =
            sqlx::query("SELECT entity, parts FROM alerts WHERE case_id = ? AND state = 'open'")
                .bind(case)
                .fetch_all(&mut *all)
                .await?;
        let mut signals: BTreeMap<String, u64> = BTreeMap::new();
        let mut entities = Vec::new();
        for row in &alerts {
            entities.push(row.get::<String, _>(0));
            let parts: Value = serde_json::from_str(&row.get::<String, _>(1))?;
            for part in parts.as_array().into_iter().flatten() {
                if let Some(detection) = part["detection"].as_str() {
                    // One signal lands on every entity it names, so they
                    // are not added across alerts: the most on any one.
                    let of = signals.entry(detection.to_string()).or_default();
                    *of = (*of).max(part["signals"].as_u64().unwrap_or(0));
                }
            }
        }
        for (detection, signals) in &signals {
            sqlx::query(
                "INSERT OR REPLACE INTO dispositions (case_id, detection, disposition, \
                 signals, at) VALUES (?, ?, ?, ?, ?)",
            )
            .bind(case)
            .bind(detection)
            .bind(disposition)
            .bind(*signals as i64)
            .bind(now)
            .execute(&mut *all)
            .await?;
        }
        sqlx::query(
            "UPDATE alerts SET state = 'closed', closed_at = ?, updated_at = ? \
             WHERE case_id = ? AND state = 'open'",
        )
        .bind(now)
        .bind(now)
        .bind(case)
        .execute(&mut *all)
        .await?;
        sqlx::query(
            "UPDATE cases SET state = 'closed', closed_at = ?, updated_at = ?, \
             disposition = ?, disposed_by = ?, note = ? WHERE id = ?",
        )
        .bind(now)
        .bind(now)
        .bind(disposition)
        .bind(by)
        .bind(note)
        .bind(case)
        .execute(&mut *all)
        .await?;
        all.commit().await?;
        for entity in &entities {
            inner.open.remove(entity);
            inner.scores.clear(entity);
            inner.spent.insert(entity.clone(), now);
        }
        let mut lines = vec![retired(case, record)];
        lines.extend(
            no_longer_referred(&mut inner.db, case, "case_closed", now)
                .await
                .map_err(Refused::Failed)?,
        );
        // What was asked for because of a case that was not what it looked
        // like is asked for no longer. Of a true one it stands, until a
        // person withdraws it: the thing is still what it was.
        if disposition != "true" {
            let because = format!("case_{disposition}");
            lines.extend(
                no_longer_requested(&mut inner.db, case, by, &because, now)
                    .await
                    .map_err(Refused::Failed)?,
            );
        }
        let shown = one(&mut inner.db, case)
            .await
            .map_err(Refused::Failed)?
            .ok_or(Refused::Unknown)?;
        Ok((shown, lines))
    }

    /// What someone who read a case says of it, kept with the case. Only
    /// an open case is assessed: a closed one has been answered.
    pub async fn assess(
        &self,
        case: i64,
        by: &str,
        said: Assessed<'_>,
        now: i64,
    ) -> Result<Value, Refused> {
        if !PROPOSED.contains(&said.proposed_disposition) {
            return Err(Refused::Cannot(format!(
                "proposed_disposition is one of {}",
                PROPOSED.join(", ")
            )));
        }
        for (name, text) in [
            ("summary", said.summary),
            ("usual", said.usual),
            ("why", said.why),
        ] {
            if text.trim().is_empty() {
                return Err(Refused::Cannot(format!("{name} must say something")));
            }
            if text.len() > MOST_ASSESSED_BYTES {
                return Err(Refused::Cannot(format!(
                    "{name} is at most {MOST_ASSESSED_BYTES} bytes"
                )));
            }
        }
        let mut inner = self.inner.lock().await;
        let state: Option<(String, Option<i64>)> =
            sqlx::query("SELECT state, merged_into FROM cases WHERE id = ?")
                .bind(case)
                .fetch_optional(&mut inner.db)
                .await?
                .map(|row| (row.get(0), row.get(1)));
        match state {
            None => return Err(Refused::Unknown),
            Some((state, _)) if state == "open" => {}
            Some((_, Some(into))) => {
                return Err(Refused::Cannot(format!(
                    "case {case} became part of case {into}, which is the one to assess"
                )));
            }
            Some(_) => {
                return Err(Refused::Cannot(format!(
                    "case {case} has been disposed of already"
                )));
            }
        }
        // What it was an assessment of: an entity that joins later is one
        // it did not see.
        let entities: Vec<String> = sqlx::query(
            "SELECT entity FROM alerts WHERE case_id = ? AND state = 'open' ORDER BY entity",
        )
        .bind(case)
        .fetch_all(&mut inner.db)
        .await?
        .iter()
        .map(|row| row.get(0))
        .collect();
        let id = sqlx::query(
            "INSERT INTO assessments (case_id, at, said_by, proposed_disposition, summary, \
             usual, why, entities) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(case)
        .bind(now)
        .bind(by)
        .bind(said.proposed_disposition)
        .bind(said.summary)
        .bind(said.usual)
        .bind(said.why)
        .bind(serde_json::to_string(&entities)?)
        .execute(&mut inner.db)
        .await?
        .last_insert_rowid();
        Ok(json!({
            "assessment": id,
            "case": case,
            "at": time(now),
            "by": by,
            "proposed_disposition": said.proposed_disposition,
            "entities": entities,
        }))
    }

    /// The open cases nobody has assessed as they now are, the highest
    /// score first.
    pub async fn unassessed(&self) -> Result<Vec<Unassessed>> {
        let mut inner = self.inner.lock().await;
        let mut cases: BTreeMap<i64, (f64, BTreeSet<String>)> = BTreeMap::new();
        for row in sqlx::query("SELECT case_id, entity, score FROM alerts WHERE state = 'open'")
            .fetch_all(&mut inner.db)
            .await?
        {
            let (score, entities) = cases.entry(row.get(0)).or_default();
            *score = score.max(row.get(2));
            entities.insert(row.get(1));
        }
        let mut seen: HashMap<i64, BTreeSet<String>> = HashMap::new();
        for row in sqlx::query(
            "SELECT case_id, entities FROM assessments \
             WHERE id IN (SELECT max(id) FROM assessments GROUP BY case_id)",
        )
        .fetch_all(&mut inner.db)
        .await?
        {
            let entities = serde_json::from_str(&row.get::<String, _>(1)).unwrap_or_default();
            seen.insert(row.get(0), entities);
        }
        let mut found: Vec<Unassessed> = cases
            .into_iter()
            .filter_map(|(case, (score, entities))| {
                let assessed = seen.get(&case);
                let unseen = match assessed {
                    Some(seen) => entities.difference(seen).count(),
                    None => entities.len(),
                };
                (unseen > 0).then_some(Unassessed {
                    case,
                    score,
                    entities: entities.len(),
                    unseen,
                    assessed: assessed.is_some(),
                })
            })
            .collect();
        found.sort_by(|a, b| b.score.total_cmp(&a.score).then(a.case.cmp(&b.case)));
        Ok(found)
    }

    /// Of signals a detection made, or would have: the cases a person
    /// said were true that any of them is part of. A signal is part of a
    /// case the detection had a part in where it names an entity the case
    /// has an alert on, and happened between the first and the last of
    /// the signals that alert is of.
    pub async fn true_cases_with(
        &self,
        detection: &str,
        signals: &[RecordBatch],
    ) -> Result<Vec<i64>> {
        let mut windows: HashMap<String, Vec<(i64, i64, i64)>> = HashMap::new();
        {
            let mut inner = self.inner.lock().await;
            for row in sqlx::query(
                "SELECT a.case_id, a.entity, a.first_signal, a.last_signal FROM alerts a \
                 JOIN cases c ON c.id = a.case_id WHERE c.disposition = 'true' \
                 AND EXISTS (SELECT 1 FROM dispositions d \
                   WHERE d.case_id = a.case_id AND d.detection = ?)",
            )
            .bind(detection)
            .fetch_all(&mut inner.db)
            .await?
            {
                windows
                    .entry(row.get(1))
                    .or_default()
                    .push((row.get(0), row.get(2), row.get(3)));
            }
        }
        let mut found = BTreeSet::new();
        if windows.is_empty() {
            return Ok(Vec::new());
        }
        for batch in signals {
            let times: &TimestampMicrosecondArray = column(batch, "time")?;
            let entities: &ListArray = column(batch, "entities")?;
            for row in 0..batch.num_rows() {
                let at = times.value(row);
                for entity in strings(entities, row) {
                    for (case, first, last) in windows.get(&entity).into_iter().flatten() {
                        if (*first..=*last).contains(&at) {
                            found.insert(*case);
                        }
                    }
                }
            }
        }
        Ok(found.into_iter().collect())
    }

    /// Records that a detection's cases were read to see whether it
    /// should be narrowed: the cases disposed of by then are not a reason
    /// to read them again.
    pub async fn tuned(&self, detection: &str, now: i64) -> Result<()> {
        let mut inner = self.inner.lock().await;
        sqlx::query("INSERT OR REPLACE INTO tuned (detection, at) VALUES (?, ?)")
            .bind(detection)
            .bind(now)
            .execute(&mut inner.db)
            .await?;
        Ok(())
    }

    /// What became of the cases each detection had a part in, of those
    /// disposed of since its cases were last read for tuning.
    pub async fn since_tuned(&self) -> Result<Vec<Tally>> {
        let mut inner = self.inner.lock().await;
        let rows = sqlx::query(
            "SELECT d.detection, d.disposition, count(*) FROM dispositions d \
             LEFT JOIN tuned t ON t.detection = d.detection \
             WHERE t.at IS NULL OR d.at > t.at \
             GROUP BY d.detection, d.disposition ORDER BY d.detection",
        )
        .fetch_all(&mut inner.db)
        .await?;
        let mut found: Vec<Tally> = Vec::new();
        for row in &rows {
            let detection: String = row.get(0);
            if found.last().is_none_or(|last| last.detection != detection) {
                found.push(Tally {
                    detection,
                    ..Tally::default()
                });
            }
            let tally = found.last_mut().expect("one was pushed");
            let cases = row.get::<i64, _>(2) as u64;
            match row.get::<String, _>(1).as_str() {
                "true" => tally.was_true += cases,
                "benign" => tally.benign += cases,
                "expected" => tally.expected += cases,
                _ => {}
            }
        }
        Ok(found)
    }

    /// The cases, the newest first: all, or those asked for.
    pub async fn list(&self, which: &Which<'_>, limit: usize) -> Result<Vec<Value>> {
        let mut inner = self.inner.lock().await;
        let ids: Vec<i64> = sqlx::query(
            "SELECT id FROM cases c WHERE (?1 IS NULL OR c.state = ?1) \
             AND (?2 IS NULL \
               OR EXISTS (SELECT 1 FROM dispositions d \
                 WHERE d.case_id = c.id AND d.detection = ?2) \
               OR EXISTS (SELECT 1 FROM alerts a, json_each(a.parts) p \
                 WHERE a.case_id = c.id AND json_extract(p.value, '$.detection') = ?2)) \
             AND (?3 IS NULL \
               OR EXISTS (SELECT 1 FROM alerts a WHERE a.case_id = c.id AND a.entity = ?3)) \
             ORDER BY c.id DESC LIMIT ?4",
        )
        .bind(which.state)
        .bind(which.detection)
        .bind(which.entity)
        .bind(limit.min(MOST_LISTED) as i64)
        .fetch_all(&mut inner.db)
        .await?
        .iter()
        .map(|row| row.get(0))
        .collect();
        let mut cases = Vec::new();
        for id in ids {
            cases.extend(one(&mut inner.db, id).await?);
        }
        Ok(cases)
    }

    /// One case, with its alerts.
    pub async fn one(&self, case: i64) -> Result<Option<Value>> {
        one(&mut self.inner.lock().await.db, case).await
    }

    /// Assigns a case to somebody, or takes it from them: who may read
    /// it, where it is about people (DESIGN 14). Whether they may is the
    /// caller's to have checked. Returns the case.
    pub async fn assign(
        &self,
        case: i64,
        person: &str,
        assign: bool,
        by: &str,
        now: i64,
    ) -> std::result::Result<Value, Refused> {
        let mut inner = self.inner.lock().await;
        let state: Option<String> = sqlx::query("SELECT state FROM cases WHERE id = ?")
            .bind(case)
            .fetch_optional(&mut inner.db)
            .await?
            .map(|row| row.get(0));
        match state.as_deref() {
            None => return Err(Refused::Unknown),
            Some("merged") => {
                return Err(Refused::Cannot(format!(
                    "case {case} became part of another, which is the one to assign"
                )));
            }
            Some(_) => {}
        }
        if assign {
            sqlx::query(
                "INSERT OR IGNORE INTO assigned (case_id, person, assigned_by, at) \
                 VALUES (?, ?, ?, ?)",
            )
            .bind(case)
            .bind(person)
            .bind(by)
            .bind(now)
            .execute(&mut inner.db)
            .await?;
        } else {
            sqlx::query("DELETE FROM assigned WHERE case_id = ? AND person = ?")
                .bind(case)
                .bind(person)
                .execute(&mut inner.db)
                .await?;
        }
        one(&mut inner.db, case)
            .await
            .map_err(Refused::Failed)?
            .ok_or(Refused::Unknown)
    }

    /// Records that somebody read a case about people.
    pub async fn read_by(&self, case: i64, who: &str, now: i64) -> Result<()> {
        let mut inner = self.inner.lock().await;
        sqlx::query("INSERT INTO reads (case_id, who, at) VALUES (?, ?, ?)")
            .bind(case)
            .bind(who)
            .bind(now)
            .execute(&mut inner.db)
            .await?;
        Ok(())
    }

    /// The alerts, the newest first: all, or those in one state.
    pub async fn alerts(&self, state: Option<&str>, limit: usize) -> Result<Vec<Value>> {
        let mut inner = self.inner.lock().await;
        let rows = sqlx::query(&format!(
            "{ALERT} WHERE (? IS NULL OR state = ?) ORDER BY id DESC LIMIT ?"
        ))
        .bind(state)
        .bind(state)
        .bind(limit.min(MOST_LISTED) as i64)
        .fetch_all(&mut inner.db)
        .await?;
        Ok(rows.iter().map(alert).collect())
    }

    /// What became of the cases each detection had a part in.
    pub async fn disposed(&self) -> Result<Value> {
        let mut inner = self.inner.lock().await;
        let rows = sqlx::query(
            "SELECT detection, disposition, count(*), sum(signals) FROM dispositions \
             GROUP BY detection, disposition ORDER BY detection, disposition",
        )
        .fetch_all(&mut inner.db)
        .await?;
        let mut found: BTreeMap<String, Value> = BTreeMap::new();
        for row in &rows {
            let of = found
                .entry(row.get(0))
                .or_insert_with(|| json!({"cases": 0, "signals": 0}));
            let cases: i64 = row.get(2);
            let signals: i64 = row.get(3);
            of[row.get::<String, _>(1)] = json!(cases);
            of["cases"] = json!(of["cases"].as_i64().unwrap_or(0) + cases);
            of["signals"] = json!(of["signals"].as_i64().unwrap_or(0) + signals);
        }
        Ok(json!(found))
    }

    pub async fn stats(&self) -> Value {
        let mut inner = self.inner.lock().await;
        let cases: HashSet<i64> = inner.open.values().map(|open| open.case).collect();
        let referred: i64 = sqlx::query("SELECT count(*) FROM referrals WHERE state = 'open'")
            .fetch_one(&mut inner.db)
            .await
            .map_or(0, |row| row.get(0));
        let requested: i64 = sqlx::query("SELECT count(*) FROM requests WHERE state = 'open'")
            .fetch_one(&mut inner.db)
            .await
            .map_or(0, |row| row.get(0));
        json!({
            "alert_at": self.settings.alert_at,
            "most_referrals": self.settings.most_referrals,
            "open_referrals": referred,
            "open_requests": requested,
            "open_alerts": inner.open.len(),
            "open_cases": cases.len(),
            "alerts_opened": self.alerts_opened.load(std::sync::atomic::Ordering::Relaxed),
            "entities_with_signals": inner.scores.len(),
        })
    }
}

/// The detections that have a part in a case's alerts.
async fn detections_of(db: &mut SqliteConnection, case: i64) -> Result<BTreeSet<String>> {
    let mut all = BTreeSet::new();
    for row in sqlx::query("SELECT parts FROM alerts WHERE case_id = ?")
        .bind(case)
        .fetch_all(&mut *db)
        .await?
    {
        let parts: Value = serde_json::from_str(&row.get::<String, _>(0))?;
        for part in parts.as_array().into_iter().flatten() {
            all.extend(part["detection"].as_str().map(str::to_string));
        }
    }
    Ok(all)
}

/// The line that says what is so of a case, for `detections`.
async fn case_line(db: &mut SqliteConnection, case: i64) -> Result<Option<Line>> {
    Ok(published(db, case).await?.map(|(opened_at, record)| Line {
        feed: DETECTIONS,
        key: json!({ "case": case }),
        effective_at: opened_at,
        record,
        revision: None,
        retired: false,
    }))
}

const REQUEST: &str = "SELECT id, case_id, state, action, target, nomos, asked_at, asked_by, \
    note, withdrawn_at, withdrawn_by, withdrawn_because, meant FROM requests";

/// A request, as it is shown.
fn request(row: &sqlx::sqlite::SqliteRow) -> Value {
    let nomos: Option<Value> = row
        .get::<Option<String>, _>(5)
        .and_then(|text| serde_json::from_str(&text).ok());
    json!({
        "request": row.get::<i64, _>(0),
        "case": row.get::<i64, _>(1),
        "state": row.get::<String, _>(2),
        "action": row.get::<String, _>(3),
        "target": row.get::<String, _>(4),
        "meant": row.get::<Option<String>, _>(12),
        "nomos": nomos,
        "at": time(row.get(6)),
        "by": row.get::<String, _>(7),
        "note": row.get::<String, _>(8),
        "withdrawn_at": row.get::<Option<i64>, _>(9).map(time),
        "withdrawn_by": row.get::<Option<String>, _>(10),
        "withdrawn_because": row.get::<Option<String>, _>(11),
    })
}

/// What is published of a request that stands, as it now is (DESIGN
/// 13.4): what is asked for and of what, who asked, and the case that is
/// the reason, with what found it, so that whoever owns the thing can
/// judge whether this is something it has been told to do at once. It is
/// kept, to tell whether it has changed and to retire the request by.
/// `None` where it says what it last said.
async fn request_line(db: &mut SqliteConnection, id: i64) -> Result<Option<Line>> {
    let Some(row) = sqlx::query(&format!("{REQUEST} WHERE id = ? AND state = 'open'"))
        .bind(id)
        .fetch_optional(&mut *db)
        .await?
    else {
        return Ok(None);
    };
    let shown = request(&row);
    let case: i64 = row.get(1);
    let asked_at: i64 = row.get(6);
    let Some((_, mut of_case)) = published(&mut *db, case).await? else {
        return Ok(None);
    };
    // The case's line lists its requests, and a request is not told of
    // again for what is asked beside it.
    if let Some(of_case) = of_case.as_object_mut() {
        of_case.remove("requests");
    }
    let target = shown["target"].as_str().unwrap_or_default();
    let in_case = of_case["entities"]
        .as_array()
        .is_some_and(|all| all.iter().any(|entity| entity == target));
    let (kind, name) = target.split_once(':').unwrap_or((target, ""));
    let record = json!({
        "request": id,
        "action": shown["action"],
        "target": {
            "entity": target,
            "kind": kind,
            "name": name,
            "meant": shown["meant"],
            "nomos": shown["nomos"],
            // Whether the case is about the thing, or only near it.
            "in_case": in_case,
        },
        "asked_at": shown["at"],
        "asked_by": shown["by"],
        "note": shown["note"],
        "case": of_case,
    });
    let text = record.to_string();
    let before: Option<String> = sqlx::query("SELECT published FROM requests WHERE id = ?")
        .bind(id)
        .fetch_one(&mut *db)
        .await?
        .get(0);
    if before.as_deref() == Some(text.as_str()) {
        return Ok(None);
    }
    sqlx::query("UPDATE requests SET published = ? WHERE id = ?")
        .bind(text)
        .bind(id)
        .execute(&mut *db)
        .await?;
    Ok(Some(Line {
        feed: REQUESTS,
        key: json!({ "request": id }),
        effective_at: asked_at,
        record,
        revision: None,
        retired: false,
    }))
}

/// What there is to say of the requests of a case that has changed: a
/// case that has grown may now be one its requests are done at once for.
async fn requested_again(db: &mut SqliteConnection, case: i64) -> Result<Vec<Line>> {
    let standing: Vec<i64> =
        sqlx::query("SELECT id FROM requests WHERE case_id = ? AND state = 'open' ORDER BY id")
            .bind(case)
            .fetch_all(&mut *db)
            .await?
            .iter()
            .map(|row| row.get(0))
            .collect();
    let mut lines = Vec::new();
    for request in standing {
        lines.extend(request_line(db, request).await?);
    }
    Ok(lines)
}

/// Withdraws every request of a case that stands.
async fn no_longer_requested(
    db: &mut SqliteConnection,
    case: i64,
    by: &str,
    because: &str,
    now: i64,
) -> Result<Vec<Line>> {
    let standing: Vec<i64> =
        sqlx::query("SELECT id FROM requests WHERE case_id = ? AND state = 'open' ORDER BY id")
            .bind(case)
            .fetch_all(&mut *db)
            .await?
            .iter()
            .map(|row| row.get(0))
            .collect();
    let mut lines = Vec::new();
    for request in standing {
        lines.extend(close_request(db, request, by, because, now).await?);
    }
    Ok(lines)
}

/// Withdraws a request, and gives the line that retires it: the record as
/// it was last published, with who withdrew it and why.
async fn close_request(
    db: &mut SqliteConnection,
    request: i64,
    by: &str,
    because: &str,
    now: i64,
) -> Result<Option<Line>> {
    let published: Option<Option<String>> =
        sqlx::query("SELECT published FROM requests WHERE id = ? AND state = 'open'")
            .bind(request)
            .fetch_optional(&mut *db)
            .await?
            .map(|row| row.get(0));
    let Some(published) = published else {
        return Ok(None);
    };
    sqlx::query(
        "UPDATE requests SET state = 'withdrawn', withdrawn_at = ?, withdrawn_by = ?, \
         withdrawn_because = ? WHERE id = ?",
    )
    .bind(now)
    .bind(by)
    .bind(because)
    .bind(request)
    .execute(&mut *db)
    .await?;
    let mut record: Value = match published {
        Some(record) => serde_json::from_str(&record)?,
        None => Value::Null,
    };
    if record.is_object() {
        record["withdrawn_at"] = time(now).into();
        record["withdrawn_by"] = by.into();
        record["withdrawn_because"] = because.into();
    }
    Ok(Some(Line {
        feed: REQUESTS,
        key: json!({ "request": request }),
        effective_at: now,
        record,
        revision: None,
        retired: true,
    }))
}

/// Ends the referral of a case that is open, where there is one.
async fn no_longer_referred(
    db: &mut SqliteConnection,
    case: i64,
    because: &str,
    now: i64,
) -> Result<Vec<Line>> {
    let open: Vec<i64> =
        sqlx::query("SELECT id FROM referrals WHERE case_id = ? AND state = 'open'")
            .bind(case)
            .fetch_all(&mut *db)
            .await?
            .iter()
            .map(|row| row.get(0))
            .collect();
    let mut lines = Vec::new();
    for referral in open {
        lines.extend(close_referral(db, referral, because, now).await?);
    }
    Ok(lines)
}

/// Ends a referral, and gives the line that retires it: the record as it
/// was last published.
async fn close_referral(
    db: &mut SqliteConnection,
    referral: i64,
    because: &str,
    now: i64,
) -> Result<Option<Line>> {
    let published: Option<Option<String>> =
        sqlx::query("SELECT published FROM referrals WHERE id = ? AND state = 'open'")
            .bind(referral)
            .fetch_optional(&mut *db)
            .await?
            .map(|row| row.get(0));
    let Some(published) = published else {
        return Ok(None);
    };
    sqlx::query(
        "UPDATE referrals SET state = 'closed', closed_at = ?, closed_because = ? WHERE id = ?",
    )
    .bind(now)
    .bind(because)
    .bind(referral)
    .execute(&mut *db)
    .await?;
    let record = match published {
        Some(record) => serde_json::from_str(&record)?,
        None => Value::Null,
    };
    Ok(Some(Line {
        feed: REFERRALS,
        key: json!({ "referral": referral }),
        effective_at: 0,
        record,
        revision: None,
        retired: true,
    }))
}

/// What is compared to see whether an alert has changed.
fn written(score: f64, parts: &str) -> String {
    format!("{score:.1} {parts}")
}

/// Adds a batch of signals to what their entities' signals come to.
fn column<'a, T: 'static>(batch: &'a RecordBatch, name: &str) -> Result<&'a T> {
    batch
        .column_by_name(name)
        .and_then(|column| column.as_any().downcast_ref::<T>())
        .with_context(|| format!("signals have no column {name} of the kind expected"))
}

/// The texts of one row of a column of lists of them.
fn strings(list: &ListArray, row: usize) -> Vec<String> {
    if list.is_null(row) {
        return Vec::new();
    }
    let values = list.value(row);
    match values.as_any().downcast_ref::<StringArray>() {
        Some(values) => values.iter().flatten().map(str::to_string).collect(),
        None => Vec::new(),
    }
}

/// The signals recent enough to count, from the table of them.
async fn recent(
    store: &helios_store::Store,
    events: &arrow::datatypes::Fields,
    now: i64,
) -> Result<Vec<RecordBatch>> {
    let sql = format!(
        "SELECT * FROM {} WHERE time >= to_timestamp_micros({})",
        helios_store::SIGNALS,
        now - score::WINDOW
    );
    let mut stream = helios_query::query(store, events, &sql, &Default::default())
        .await
        .context("reading the table of signals")?;
    let mut batches = Vec::new();
    while let Some(batch) = stream.next().await {
        batches.push(batch.context("reading the table of signals")?);
    }
    Ok(batches)
}

/// Adds the signals of a batch to what their entities' signals come to.
/// A signal on a member of a ring is a signal on the ring (DESIGN 7.3):
/// once, however many of its members it names. With `only`, nothing is
/// added but to those: rings being added up again, whose members have
/// the signal already.
fn add(
    batch: &RecordBatch,
    scores: &mut Scores,
    spent: &HashMap<String, i64>,
    touched: &mut BTreeSet<String>,
    rings: &dyn Fn(&str) -> Vec<String>,
    only: Option<&BTreeSet<String>>,
) -> Result<()> {
    let times: &TimestampMicrosecondArray = column(batch, "time")?;
    let detections: &StringArray = column(batch, "detection")?;
    let titles: &StringArray = column(batch, "title")?;
    let severities: &Int32Array = column(batch, "severity_id")?;
    let techniques: &ListArray = column(batch, "techniques")?;
    let entities: &ListArray = column(batch, "entities")?;
    for row in 0..batch.num_rows() {
        let mut named = strings(entities, row);
        let mut of: Vec<String> = Vec::new();
        for entity in &named {
            for ring in rings(entity) {
                if !of.contains(&ring) && !named.contains(&ring) {
                    of.push(ring);
                }
            }
        }
        named.extend(of);
        named.retain(|entity| {
            spent
                .get(entity)
                .is_none_or(|spent| times.value(row) > *spent)
        });
        if named.is_empty() {
            continue;
        }
        let techniques = strings(techniques, row);
        let signal = Signal {
            time: times.value(row),
            detection: detections.value(row),
            title: titles.value(row),
            severity_id: severities.value(row),
            techniques: &techniques,
        };
        for entity in &named {
            if only.is_some_and(|only| !only.contains(entity)) {
                continue;
            }
            scores.add(entity, &signal);
            for other in &named {
                if other != entity {
                    scores.together(entity, other, signal.time);
                }
            }
            touched.insert(entity.clone());
        }
    }
    Ok(())
}

const ALERT: &str = "SELECT id, case_id, entity, state, opened_at, updated_at, closed_at, \
                     score, raised_by, first_signal, last_signal, parts, systems, joined FROM alerts";

fn alert(row: &sqlx::sqlite::SqliteRow) -> Value {
    let parsed =
        |at: usize| serde_json::from_str::<Value>(&row.get::<String, _>(at)).unwrap_or(Value::Null);
    json!({
        "alert": row.get::<i64, _>(0),
        "case": row.get::<i64, _>(1),
        "entity": row.get::<String, _>(2),
        "state": row.get::<String, _>(3),
        "opened_at": time(row.get(4)),
        "updated_at": time(row.get(5)),
        "closed_at": row.get::<Option<i64>, _>(6).map(time),
        "score": row.get::<f64, _>(7),
        "raised_by": row.get::<f64, _>(8),
        "first_signal": time(row.get(9)),
        "last_signal": time(row.get(10)),
        "detections": parsed(11),
        "systems": parsed(12),
        "joined": parsed(13),
    })
}

/// One case as it is shown, with its alerts, the highest first.
async fn one(db: &mut SqliteConnection, case: i64) -> Result<Option<Value>> {
    let Some(row) = sqlx::query(
        "SELECT state, opened_at, updated_at, closed_at, merged_into, disposition, \
         disposed_by, note FROM cases WHERE id = ?",
    )
    .bind(case)
    .fetch_optional(&mut *db)
    .await?
    else {
        return Ok(None);
    };
    let alerts: Vec<Value> = sqlx::query(&format!(
        "{ALERT} WHERE case_id = ? ORDER BY score DESC, id"
    ))
    .bind(case)
    .fetch_all(&mut *db)
    .await?
    .iter()
    .map(alert)
    .collect();
    let entities: Vec<&str> = alerts
        .iter()
        .filter_map(|alert| alert["entity"].as_str())
        .collect();
    let score = alerts
        .iter()
        .filter_map(|alert| alert["score"].as_f64())
        .fold(0.0, f64::max);
    // Times as text in one form sort as times.
    let first_signal = alerts
        .iter()
        .filter_map(|alert| alert["first_signal"].as_str())
        .min();
    let last_signal = alerts
        .iter()
        .filter_map(|alert| alert["last_signal"].as_str())
        .max();
    let assessments: Vec<Value> = sqlx::query(
        "SELECT id, at, said_by, proposed_disposition, summary, usual, why, entities \
         FROM assessments WHERE case_id = ? ORDER BY id DESC LIMIT ?",
    )
    .bind(case)
    .bind(ASSESSMENTS_SHOWN)
    .fetch_all(&mut *db)
    .await?
    .iter()
    .map(|row| {
        let entities: Value = serde_json::from_str(&row.get::<String, _>(7)).unwrap_or(Value::Null);
        json!({
            "assessment": row.get::<i64, _>(0),
            "at": time(row.get(1)),
            "by": row.get::<String, _>(2),
            "proposed_disposition": row.get::<String, _>(3),
            "summary": row.get::<String, _>(4),
            "usual": row.get::<String, _>(5),
            "why": row.get::<String, _>(6),
            "entities": entities,
        })
    })
    .collect();
    let referrals: Vec<Value> = sqlx::query(
        "SELECT id, state, opened_at, asked_by, why, question, closed_at, closed_because \
         FROM referrals WHERE case_id = ? ORDER BY id DESC",
    )
    .bind(case)
    .fetch_all(&mut *db)
    .await?
    .iter()
    .map(|row| {
        json!({
            "referral": row.get::<i64, _>(0),
            "state": row.get::<String, _>(1),
            "at": time(row.get(2)),
            "by": row.get::<String, _>(3),
            "why": row.get::<String, _>(4),
            "question": row.get::<Option<String>, _>(5),
            "closed_at": row.get::<Option<i64>, _>(6).map(time),
            "closed_because": row.get::<Option<String>, _>(7),
        })
    })
    .collect();
    let requests: Vec<Value> =
        sqlx::query(&format!("{REQUEST} WHERE case_id = ? ORDER BY id DESC"))
            .bind(case)
            .fetch_all(&mut *db)
            .await?
            .iter()
            .map(request)
            .collect();
    let assigned: Vec<Value> = sqlx::query(
        "SELECT person, assigned_by, at FROM assigned WHERE case_id = ? ORDER BY person",
    )
    .bind(case)
    .fetch_all(&mut *db)
    .await?
    .iter()
    .map(|row| {
        json!({
            "person": row.get::<String, _>(0),
            "by": row.get::<String, _>(1),
            "at": time(row.get(2)),
        })
    })
    .collect();
    // Who read it, the latest first: each reader's latest reading.
    let read_by: Vec<Value> = sqlx::query(
        "SELECT who, max(at), count(*) FROM reads WHERE case_id = ? GROUP BY who \
         ORDER BY max(at) DESC LIMIT 50",
    )
    .bind(case)
    .fetch_all(&mut *db)
    .await?
    .iter()
    .map(|row| {
        json!({
            "who": row.get::<String, _>(0),
            "last": time(row.get(1)),
            "times": row.get::<i64, _>(2),
        })
    })
    .collect();
    // About people where an alert of it is on an account or on a ring:
    // read then by those it is assigned to, where Helios knows people.
    let restricted = entities
        .iter()
        .any(|entity| entity.starts_with("user:") || crate::rings::named(entity).is_some());
    Ok(Some(json!({
        "case": case,
        "restricted": restricted,
        "assigned": assigned,
        "read_by": read_by,
        "state": row.get::<String, _>(0),
        "opened_at": time(row.get(1)),
        "updated_at": time(row.get(2)),
        "closed_at": row.get::<Option<i64>, _>(3).map(time),
        "merged_into": row.get::<Option<i64>, _>(4),
        "disposition": row.get::<Option<String>, _>(5),
        "disposed_by": row.get::<Option<String>, _>(6),
        "note": row.get::<Option<String>, _>(7),
        "score": score,
        "first_signal": first_signal,
        "last_signal": last_signal,
        "entities": entities,
        "alerts": alerts,
        "assessments": assessments,
        "referrals": referrals,
        "requests": requests,
    })))
}

/// What is published of a case (DESIGN 13.2): what it is about and what
/// found it, and none of what changes with every signal. With when it
/// was opened.
async fn published(db: &mut SqliteConnection, case: i64) -> Result<Option<(i64, Value)>> {
    let Some(opened_at) = sqlx::query("SELECT opened_at FROM cases WHERE id = ?")
        .bind(case)
        .fetch_optional(&mut *db)
        .await?
        .map(|row| row.get::<i64, _>(0))
    else {
        return Ok(None);
    };
    let rows = sqlx::query("SELECT entity, parts, systems FROM alerts WHERE case_id = ?")
        .bind(case)
        .fetch_all(&mut *db)
        .await?;
    let mut entities = BTreeSet::new();
    let mut detections = BTreeSet::new();
    let mut techniques = BTreeSet::new();
    let mut systems = BTreeSet::new();
    let mut severity_id = 0;
    for row in &rows {
        entities.insert(row.get::<String, _>(0));
        let parts: Value = serde_json::from_str(&row.get::<String, _>(1))?;
        for part in parts.as_array().into_iter().flatten() {
            detections.extend(part["detection"].as_str().map(str::to_string));
            for technique in part["techniques"].as_array().into_iter().flatten() {
                techniques.extend(technique.as_str().map(str::to_string));
            }
            let severity = part["severity_id"].as_i64().unwrap_or(0) as i32;
            if score::weight(severity) > score::weight(severity_id) || severity_id == 0 {
                severity_id = severity;
            }
        }
        let of: Value = serde_json::from_str(&row.get::<String, _>(2))?;
        for system in of.as_array().into_iter().flatten() {
            systems.extend(system["system"].as_str().map(str::to_string));
        }
    }
    // What is asked for because of it (DESIGN 13.4), for a system that
    // reads cases and owns what Nomos does not: a product's own accounts.
    let requests: Vec<Value> = sqlx::query(
        "SELECT id, action, target FROM requests WHERE case_id = ? AND state = 'open' ORDER BY id",
    )
    .bind(case)
    .fetch_all(&mut *db)
    .await?
    .iter()
    .map(|row| {
        json!({
            "request": row.get::<i64, _>(0),
            "action": row.get::<String, _>(1),
            "target": row.get::<String, _>(2),
        })
    })
    .collect();
    Ok(Some((
        opened_at,
        json!({
            "case": case,
            "opened_at": time(opened_at),
            "entities": entities,
            "systems": systems,
            "detections": detections,
            "techniques": techniques,
            "severity_id": severity_id,
            "severity": helios_detect::signal::severity_name(severity_id),
            "requests": requests,
        }),
    )))
}

fn retired(case: i64, record: Value) -> Line {
    Line {
        feed: DETECTIONS,
        key: json!({ "case": case }),
        effective_at: 0,
        record,
        revision: None,
        retired: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use helios_detect::signal::{self, Made};
    use std::sync::Arc;

    const T: i64 = 1_800_000_000_000_000;

    fn in_state(state: &'static str) -> Which<'static> {
        Which {
            state: Some(state),
            ..Which::default()
        }
    }

    fn signals(found: &[(i64, &str, i32, &[&str])]) -> RecordBatch {
        use helios_detect::sigma::Level;
        let detections: Vec<signal::Detection> = found
            .iter()
            .map(|(_, detection, severity_id, _)| signal::Detection {
                id: detection.to_string(),
                title: format!("The detection {detection}"),
                version: "v1".to_string(),
                level: match severity_id {
                    2 => Level::Low,
                    3 => Level::Medium,
                    4 => Level::High,
                    5 => Level::Critical,
                    _ => Level::Informational,
                },
                techniques: vec!["T1078".to_string()],
            })
            .collect();
        let made: Vec<Made<'_>> = found
            .iter()
            .zip(&detections)
            .map(|((time, _, _, entities), detection)| Made {
                time: *time,
                detection,
                kind: signal::KIND_RULE,
                dataset: "sshd",
                event: "{}".to_string(),
                entities: entities.iter().map(|e| e.to_string()).collect(),
            })
            .collect();
        let schema = Arc::new(arrow::datatypes::Schema::new(signal::fields()));
        RecordBatch::try_new(schema, signal::made(&made, T)).unwrap()
    }

    struct Tried {
        _dir: tempfile::TempDir,
        cases: Cases,
        graph: crate::graph::Edges,
        nomos: crate::nomos::Nomos,
    }

    async fn tried() -> Tried {
        let dir = tempfile::tempdir().unwrap();
        Tried {
            cases: Cases::open(dir.path(), Settings::default()).await.unwrap(),
            graph: crate::graph::Edges::new(None),
            nomos: crate::nomos::Nomos::open(dir.path()).unwrap(),
            _dir: dir,
        }
    }

    impl Tried {
        async fn take(&self, found: &[(i64, &str, i32, &[&str])], now: i64) -> Vec<Line> {
            self.cases
                .take(&[signals(found)], &self.graph, &self.nomos, now)
                .await
                .unwrap()
        }
    }

    fn contain<'a>(action: &'a str, target: &'a str) -> Contain<'a> {
        Contain {
            action,
            target,
            by: "kim",
            note: "seen leaving with the key",
            nomos: None,
            meant: None,
        }
    }

    fn on(feed: &str, lines: &[Line]) -> Vec<Line> {
        lines
            .iter()
            .filter(|line| line.feed == feed)
            .cloned()
            .collect()
    }

    #[tokio::test]
    async fn a_request_is_kept_with_its_case_and_published_until_it_is_taken_back() {
        let tried = tried().await;
        let ann: &[&str] = &["user:ann"];
        tried.take(&[(T, "a/critical", 5, ann)], T + 1).await;
        // What cannot be asked, and of what.
        for (action, target, why) in [
            ("delete", "user:ann", "one of end_sessions, suspend"),
            ("isolate", "user:ann", "asked of host, interface, address"),
            ("suspend", "ann", "kind:name"),
        ] {
            let Err(Refused::Cannot(said)) =
                tried.cases.contain(1, contain(action, target), T + 2).await
            else {
                panic!("{action} {target} was taken");
            };
            assert!(said.contains(why), "{said}");
        }
        assert!(matches!(
            tried
                .cases
                .contain(7, contain("suspend", "user:ann"), T + 2)
                .await,
            Err(Refused::Unknown)
        ));
        let (case, lines) = tried
            .cases
            .contain(1, contain("suspend", "user:ann"), T + 2)
            .await
            .unwrap();
        assert_eq!(case["requests"][0]["request"], 1);
        assert_eq!(case["requests"][0]["state"], "open");
        assert_eq!(case["requests"][0]["by"], "kim");
        let asked = on(REQUESTS, &lines);
        assert_eq!(asked.len(), 1, "{lines:?}");
        assert_eq!(asked[0].key, json!({"request": 1}));
        assert!(!asked[0].retired);
        assert_eq!(asked[0].effective_at, T + 2);
        let record = &asked[0].record;
        assert_eq!(record["action"], "suspend");
        assert_eq!(
            record["target"],
            json!({"entity": "user:ann", "kind": "user", "name": "ann", "meant": null,
                "nomos": null, "in_case": true})
        );
        assert_eq!(record["asked_by"], "kim");
        assert_eq!(record["note"], "seen leaving with the key");
        // The reason goes with it, for whoever decides whether to do it.
        assert_eq!(record["case"]["case"], 1);
        assert_eq!(record["case"]["severity"], "Critical");
        assert_eq!(record["case"]["detections"], json!(["a/critical"]));
        assert_eq!(record["case"]["requests"], Value::Null);
        // And the case says what is asked for because of it.
        let of_case = on(DETECTIONS, &lines);
        assert_eq!(of_case.len(), 1);
        assert_eq!(
            of_case[0].record["requests"],
            json!([{"request": 1, "action": "suspend", "target": "user:ann"}])
        );
        // The same is not asked twice; something else of the same thing,
        // or the same of something the case is not about, is.
        let Err(Refused::Cannot(said)) = tried
            .cases
            .contain(1, contain("suspend", "user:ann"), T + 3)
            .await
        else {
            panic!("asked twice");
        };
        assert!(said.contains("as request 1"), "{said}");
        let (_, lines) = tried
            .cases
            .contain(1, contain("isolate", "host:Web-1"), T + 3)
            .await
            .unwrap();
        let record = &on(REQUESTS, &lines)[0].record;
        assert_eq!(record["target"]["entity"], "host:web-1");
        assert_eq!(record["target"]["in_case"], false);
        assert_eq!(tried.cases.stats().await["open_requests"], 2);
        // A case that grows tells of its requests again, once: it may now
        // be one they are done at once for.
        let lines = tried
            .take(&[(T + 4, "b/high", 4, &["user:ann", "host:db-1"])], T + 5)
            .await;
        let again = on(REQUESTS, &lines);
        assert_eq!(again.len(), 2, "{lines:?}");
        assert_eq!(
            again[0].record["case"]["detections"],
            json!(["a/critical", "b/high"])
        );
        let lines = tried.take(&[(T + 6, "b/high", 4, ann)], T + 7).await;
        assert!(on(REQUESTS, &lines).is_empty(), "{lines:?}");
        // Taken back: it is retired, with who said so, and not twice.
        let (case, lines) = tried
            .cases
            .withdraw(2, "lee", "the wrong host", T + 8)
            .await
            .unwrap();
        let over = on(REQUESTS, &lines);
        assert_eq!(over.len(), 1);
        assert!(over[0].retired);
        assert_eq!(over[0].key, json!({"request": 2}));
        assert_eq!(over[0].record["withdrawn_by"], "lee");
        assert_eq!(over[0].record["withdrawn_because"], "the wrong host");
        assert_eq!(over[0].record["target"]["entity"], "host:web-1");
        assert_eq!(
            on(DETECTIONS, &lines)[0].record["requests"][0]["request"],
            1
        );
        let shown = case["requests"].as_array().unwrap();
        assert_eq!(shown[0]["state"], "withdrawn");
        assert_eq!(shown[0]["withdrawn_by"], "lee");
        assert_eq!(shown[1]["state"], "open");
        assert!(matches!(
            tried.cases.withdraw(2, "lee", "", T + 9).await,
            Err(Refused::Cannot(_))
        ));
        assert!(matches!(
            tried.cases.withdraw(9, "lee", "", T + 9).await,
            Err(Refused::Unknown)
        ));
        let standing = tried.cases.requests(true, 10).await.unwrap();
        assert_eq!(standing.len(), 1);
        assert_eq!(standing[0]["request"], 1);
        assert_eq!(tried.cases.requests(false, 10).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn what_a_case_was_decides_whether_its_requests_stand() {
        let tried = tried().await;
        let ann: &[&str] = &["user:ann"];
        let bob: &[&str] = &["user:bob"];
        tried.take(&[(T, "a/critical", 5, ann)], T + 1).await;
        tried.take(&[(T, "a/critical", 5, bob)], T + 1).await;
        tried
            .cases
            .contain(1, contain("suspend", "user:ann"), T + 2)
            .await
            .unwrap();
        tried
            .cases
            .contain(2, contain("end_sessions", "user:bob"), T + 2)
            .await
            .unwrap();
        // It was harmless: what was asked because of it is asked no more.
        let (case, lines) = tried
            .cases
            .dispose(1, "benign", "kim", "a drill", T + 3)
            .await
            .unwrap();
        let over = on(REQUESTS, &lines);
        assert_eq!(over.len(), 1, "{lines:?}");
        assert!(over[0].retired);
        assert_eq!(over[0].record["withdrawn_because"], "case_benign");
        assert_eq!(case["requests"][0]["state"], "withdrawn");
        // It was what it looked like: the request stands, though the case
        // is closed, until somebody takes it back.
        let (case, lines) = tried
            .cases
            .dispose(2, "true", "kim", "", T + 3)
            .await
            .unwrap();
        assert!(on(REQUESTS, &lines).is_empty(), "{lines:?}");
        assert_eq!(case["requests"][0]["state"], "open");
        let (_, lines) = tried.cases.withdraw(2, "kim", "", T + 4).await.unwrap();
        assert_eq!(on(REQUESTS, &lines).len(), 1);
        // A closed case is published no longer, and is not told of again.
        assert!(on(DETECTIONS, &lines).is_empty(), "{lines:?}");
        // Nothing is asked with a case that is over.
        let Err(Refused::Cannot(said)) = tried
            .cases
            .contain(2, contain("suspend", "user:bob"), T + 5)
            .await
        else {
            panic!("asked with a closed case");
        };
        assert!(said.contains("disposed of"), "{said}");
    }

    #[tokio::test]
    async fn signals_that_agree_on_an_entity_open_an_alert_and_a_case() {
        let tried = tried().await;
        let ann: &[&str] = &["user:ann"];
        // One high is not enough, and nor is the same again.
        let lines = tried
            .take(&[(T, "a/high", 4, ann), (T, "a/high", 4, ann)], T)
            .await;
        assert!(lines.is_empty());
        assert!(tried.cases.alerts(None, 10).await.unwrap().is_empty());
        // Another detection agreeing is.
        let lines = tried.take(&[(T + 1, "b/medium", 3, ann)], T + 5).await;
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].feed, DETECTIONS);
        assert!(!lines[0].retired);
        assert_eq!(lines[0].record["entities"], json!(["user:ann"]));
        assert_eq!(lines[0].record["detections"], json!(["a/high", "b/medium"]));
        assert_eq!(lines[0].record["severity"], "High");
        let alerts = tried.cases.alerts(Some("open"), 10).await.unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0]["entity"], "user:ann");
        assert_eq!(alerts[0]["score"], 110.0);
        assert_eq!(alerts[0]["detections"][0]["detection"], "a/high");
        assert_eq!(alerts[0]["detections"][0]["signals"], 2);
        // More of the same refreshes it and publishes nothing new.
        let lines = tried.take(&[(T + 2, "a/high", 4, ann)], T + 9).await;
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].record["detections"], json!(["a/high", "b/medium"]));
        let cases = tried.cases.list(&in_state("open"), 10).await.unwrap();
        assert_eq!(cases.len(), 1);
        assert_eq!(cases[0]["alerts"].as_array().unwrap().len(), 1);
        assert!(cases[0]["score"].as_f64().unwrap() > 110.0);
        let stats = tried.cases.stats().await;
        assert_eq!(stats["open_alerts"], 1);
        assert_eq!(stats["open_cases"], 1);
    }

    #[tokio::test]
    async fn signals_on_the_members_of_a_ring_add_up_on_the_ring() {
        let tried = tried().await;
        tried.cases.rings_are(|entity| match entity {
            "user:ann" | "user:bob" => vec!["ring:7".to_string()],
            _ => Vec::new(),
        });
        let (ann, bob): (&[&str], &[&str]) = (&["user:ann"], &["user:bob"]);
        // A high on one member is not enough for anybody.
        assert!(tried.take(&[(T, "a/high", 4, ann)], T).await.is_empty());
        // A high of another detection on another member is enough for
        // the ring, and for neither of them.
        let lines = tried.take(&[(T + 1, "b/high", 4, bob)], T + 5).await;
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].record["entities"], json!(["ring:7"]));
        assert_eq!(lines[0].record["detections"], json!(["a/high", "b/high"]));
        let alerts = tried.cases.alerts(Some("open"), 10).await.unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0]["entity"], "ring:7");
        assert_eq!(alerts[0]["score"], 120.0);
        // One signal that names both members is one signal on the ring.
        let both: &[&str] = &["user:ann", "user:bob"];
        tried.take(&[(T + 2, "c/medium", 3, both)], T + 6).await;
        let alerts = tried.cases.alerts(Some("open"), 10).await.unwrap();
        assert_eq!(alerts[0]["score"], 140.0);
        assert_eq!(alerts[0]["detections"][2]["signals"], 1);
        // A member that then has enough of its own is of the ring's case:
        // its signals named them together.
        let lines = tried.take(&[(T + 3, "d/high", 4, ann)], T + 7).await;
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].record["entities"], json!(["ring:7", "user:ann"]));
        let cases = tried.cases.list(&in_state("open"), 10).await.unwrap();
        assert_eq!(cases.len(), 1);
        // Answered, the ring's signals are spent as anybody's are.
        let case = cases[0]["case"].as_i64().unwrap();
        tried
            .cases
            .dispose(
                case,
                "benign",
                "kim",
                "the two of them are one person",
                T + 8,
            )
            .await
            .unwrap();
        // What happened by then counts no more on the ring. It does on
        // bob, who had no alert that was answered.
        tried.take(&[(T + 4, "e/high", 4, bob)], T + 9).await;
        let alerts = tried.cases.alerts(Some("open"), 10).await.unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0]["entity"], "user:bob");
    }

    #[tokio::test]
    async fn alerts_named_together_are_one_case_and_others_are_not() {
        let tried = tried().await;
        let both: &[&str] = &["user:ann", "address:10.0.0.5"];
        let bob: &[&str] = &["user:bob"];
        tried
            .take(
                &[
                    (T, "a/critical", 5, both),
                    (T, "a/critical", 5, bob),
                    (T, "b/critical", 5, &["user:cy", "user:bob"]),
                ],
                T,
            )
            .await;
        let cases = tried.cases.list(&in_state("open"), 10).await.unwrap();
        // Ann and her address; Bob and Cy.
        assert_eq!(cases.len(), 2);
        let entities = |case: &Value| -> BTreeSet<String> {
            case["entities"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e.as_str().unwrap().to_string())
                .collect()
        };
        let all: Vec<BTreeSet<String>> = cases.iter().map(entities).collect();
        let set = |of: &[&str]| of.iter().map(|e| e.to_string()).collect::<BTreeSet<_>>();
        assert!(all.contains(&set(&["address:10.0.0.5", "user:ann"])));
        assert!(all.contains(&set(&["user:bob", "user:cy"])));
        // A signal that names one of each makes them one case: the older.
        let lines = tried
            .take(
                &[(T + 1, "c/critical", 5, &["user:dee", "user:ann", "user:cy"])],
                T + 1,
            )
            .await;
        let open = tried.cases.list(&in_state("open"), 10).await.unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(entities(&open[0]).len(), 5);
        let merged = tried.cases.list(&in_state("merged"), 10).await.unwrap();
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0]["merged_into"], open[0]["case"]);
        let retired: Vec<&Line> = lines.iter().filter(|line| line.retired).collect();
        assert_eq!(retired.len(), 1);
        assert_eq!(retired[0].key, json!({"case": merged[0]["case"]}));
        let joined = &open[0]["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|alert| alert["entity"] == "user:dee")
            .unwrap()["joined"];
        assert_eq!(joined.as_array().unwrap().len(), 2);
        assert_eq!(joined[0]["because"], "one signal named both");
    }

    #[tokio::test]
    async fn a_case_is_assigned_and_whoever_had_a_case_has_what_it_became_part_of() {
        let tried = tried().await;
        tried
            .take(
                &[
                    (T, "a/critical", 5, &["user:ann"]),
                    (T, "a/critical", 5, &["host:web-1"]),
                    (T, "a/critical", 5, &["user:bob"]),
                ],
                T,
            )
            .await;
        let of = |cases: &[Value], entity: &str| -> i64 {
            cases
                .iter()
                .find(|case| case["entities"] == json!([entity]))
                .unwrap()["case"]
                .as_i64()
                .unwrap()
        };
        let open = tried.cases.list(&in_state("open"), 10).await.unwrap();
        let (ann, web, bob) = (
            of(&open, "user:ann"),
            of(&open, "host:web-1"),
            of(&open, "user:bob"),
        );
        // A case on an account is about people, and one on a machine is not.
        let about = |case: i64| {
            let found = open.iter().find(|one| one["case"] == case).unwrap();
            found["restricted"] == true
        };
        assert!(about(ann) && about(bob) && !about(web));

        let shown = tried
            .cases
            .assign(ann, "cy", true, "lead", T + 1)
            .await
            .unwrap();
        assert_eq!(
            shown["assigned"],
            json!([{"person": "cy", "by": "lead", "at": time(T + 1)}])
        );
        // Twice is once, and who gave it first stands.
        tried
            .cases
            .assign(ann, "cy", true, "other", T + 2)
            .await
            .unwrap();
        let shown = tried
            .cases
            .assign(ann, "dee", true, "lead", T + 2)
            .await
            .unwrap();
        let people: Vec<&str> = shown["assigned"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|one| one["person"].as_str())
            .collect();
        assert_eq!(people, ["cy", "dee"]);
        assert_eq!(shown["assigned"][0]["by"], "lead");
        let shown = tried
            .cases
            .assign(ann, "dee", false, "lead", T + 3)
            .await
            .unwrap();
        assert_eq!(shown["assigned"].as_array().unwrap().len(), 1);
        assert!(matches!(
            tried.cases.assign(99, "cy", true, "lead", T).await,
            Err(Refused::Unknown)
        ));

        // Who read it is kept: each reader's count and latest.
        for (who, at) in [("cy", T + 4), ("cy", T + 6), ("operator", T + 5)] {
            tried.cases.read_by(ann, who, at).await.unwrap();
        }
        let shown = tried.cases.one(ann).await.unwrap().unwrap();
        assert_eq!(
            shown["read_by"],
            json!([
                {"who": "cy", "last": time(T + 6), "times": 2},
                {"who": "operator", "last": time(T + 5), "times": 1},
            ])
        );

        // Bob's case, which is eve's to read, becomes part of ann's: the
        // older. Both who had either have the whole.
        tried
            .cases
            .assign(bob, "eve", true, "lead", T + 7)
            .await
            .unwrap();
        tried
            .take(
                &[(
                    T + 8,
                    "c/critical",
                    5,
                    &["user:dee", "user:ann", "user:bob"],
                )],
                T + 8,
            )
            .await;
        let (kept, gone) = (ann.min(bob), ann.max(bob));
        let shown = tried.cases.one(kept).await.unwrap().unwrap();
        let people: Vec<&str> = shown["assigned"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|one| one["person"].as_str())
            .collect();
        assert_eq!(people, ["cy", "eve"]);
        // What it became part of is the one to assign.
        assert!(matches!(
            tried.cases.assign(gone, "fay", true, "lead", T + 9).await,
            Err(Refused::Cannot(_))
        ));
    }

    #[tokio::test]
    async fn alerts_whose_entities_did_something_to_each_other_are_one_case() {
        let tried = tried().await;
        // The address logged in to the host an hour before, and another
        // did so two days before the first signal on either.
        let edge = |subject: &str, time: i64| helios_graph::Row {
            time,
            within: 60_000_000,
            subject: helios_graph::Entity::parse(subject).unwrap(),
            predicate: helios_graph::Predicate::AuthenticatedTo,
            object: helios_graph::Entity::parse("host:web-1").unwrap(),
            outcome: helios_graph::Outcome::Succeeded,
            count: 1,
            first: time,
            last: time,
            derivation: "sshd/address_to_host".to_string(),
            version: "0".repeat(16),
            reads: "[\"sshd\"]".to_string(),
            uid: format!("{subject}{time}"),
            subject_was: None,
            object_was: None,
        };
        let edges = [
            edge("address:10.0.0.5", T - HOUR),
            edge("address:10.0.0.9", T - 2 * DAY - HOUR),
        ];
        tried.graph.take(&helios_graph::batch(&edges).unwrap());
        tried
            .take(
                &[
                    (T, "a/critical", 5, &["host:web-1"]),
                    (T, "b/critical", 5, &["address:10.0.0.9"]),
                    (T, "c/critical", 5, &["address:10.0.0.5"]),
                    (T, "d/critical", 5, &["user:ann"]),
                ],
                T,
            )
            .await;
        let cases = tried.cases.list(&in_state("open"), 10).await.unwrap();
        assert_eq!(cases.len(), 3);
        let together = cases
            .iter()
            .find(|case| case["alerts"].as_array().unwrap().len() == 2)
            .unwrap();
        assert_eq!(
            together["entities"],
            json!(["address:10.0.0.5", "host:web-1"])
        );
        let joined: Vec<&Value> = together["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|alert| alert["joined"].as_array().unwrap())
            .collect();
        assert_eq!(joined.len(), 1);
        assert_eq!(joined[0]["because"], "one did something to the other");
    }

    #[tokio::test]
    async fn a_case_disposed_of_is_closed_and_its_signals_are_spent() {
        let dir = tempfile::tempdir().unwrap();
        let graph = crate::graph::Edges::new(None);
        let nomos = crate::nomos::Nomos::open(dir.path()).unwrap();
        let ann: &[&str] = &["user:ann"];
        let found = [(T, "a/critical", 5, ann), (T, "b/low", 2, ann)];
        let case = {
            let cases = Cases::open(dir.path(), Settings::default()).await.unwrap();
            cases
                .take(&[signals(&found)], &graph, &nomos, T)
                .await
                .unwrap();
            let case = cases.list(&Which::default(), 10).await.unwrap()[0]["case"]
                .as_i64()
                .unwrap();
            assert!(matches!(
                cases.dispose(case, "wrong", "sam", "", T + 10).await,
                Err(Refused::Cannot(_))
            ));
            assert!(matches!(
                cases.dispose(case + 1, "benign", "sam", "", T + 10).await,
                Err(Refused::Unknown)
            ));
            let (shown, lines) = cases
                .dispose(case, "benign", "sam", "a test of the door", T + 10)
                .await
                .unwrap();
            assert_eq!(shown["state"], "closed");
            assert_eq!(shown["disposition"], "benign");
            assert_eq!(shown["alerts"][0]["state"], "closed");
            assert_eq!(lines.len(), 1);
            assert!(lines[0].retired);
            assert_eq!(lines[0].record["entities"], json!(["user:ann"]));
            assert!(matches!(
                cases.dispose(case, "true", "sam", "", T + 11).await,
                Err(Refused::Cannot(_))
            ));
            let disposed = cases.disposed().await.unwrap();
            assert_eq!(
                disposed["a/critical"],
                json!({"cases": 1, "signals": 1, "benign": 1})
            );
            assert_eq!(disposed["b/low"]["benign"], 1);
            case
        };
        // At the next start the same signals are read from the table, or
        // found again from the log, and open nothing: they were answered.
        let cases = Cases::open(dir.path(), Settings::default()).await.unwrap();
        let lines = cases
            .take(&[signals(&found)], &graph, &nomos, T + 20)
            .await
            .unwrap();
        assert!(lines.is_empty());
        assert!(cases.alerts(Some("open"), 10).await.unwrap().is_empty());
        // What is found afterwards counts from nothing.
        let later = signals(&[(T + 30, "a/critical", 5, ann)]);
        cases.take(&[later], &graph, &nomos, T + 30).await.unwrap();
        let open = cases.list(&in_state("open"), 10).await.unwrap();
        assert_eq!(open.len(), 1);
        assert_ne!(open[0]["case"], case);
        assert_eq!(open[0]["score"], 100.0);
    }

    #[tokio::test]
    async fn an_alert_that_is_open_is_not_opened_again_at_the_next_start() {
        let dir = tempfile::tempdir().unwrap();
        let graph = crate::graph::Edges::new(None);
        let nomos = crate::nomos::Nomos::open(dir.path()).unwrap();
        let found = [(T, "a/critical", 5, &["user:ann"][..])];
        for start in 0..3 {
            let cases = Cases::open(dir.path(), Settings::default()).await.unwrap();
            let lines = cases
                .take(&[signals(&found)], &graph, &nomos, T + start)
                .await
                .unwrap();
            assert_eq!(lines.len(), usize::from(start == 0));
            let alerts = cases.alerts(None, 10).await.unwrap();
            assert_eq!(alerts.len(), 1);
            assert_eq!(alerts[0]["updated_at"], time(T));
        }
    }

    #[tokio::test]
    async fn an_assessment_is_kept_with_an_open_case_and_decides_nothing() {
        let tried = tried().await;
        let cases = &tried.cases;
        tried
            .take(&[(T, "a/critical", 5, &["user:ann", "host:web-1"])], T)
            .await;
        assert_eq!(
            cases.unassessed().await.unwrap(),
            [Unassessed {
                case: 1,
                score: 100.0,
                entities: 2,
                unseen: 2,
                assessed: false
            }]
        );
        let said = Assessed {
            summary: "Ann logged in to web-1.",
            usual: "She does every day.",
            proposed_disposition: "benign",
            why: "From the address she has used for a month.",
        };
        let wrong = Assessed {
            proposed_disposition: "closed",
            ..said
        };
        let empty = Assessed { why: " ", ..said };
        for refused in [wrong, empty] {
            assert!(matches!(
                cases.assess(1, "agent:triage", refused, T + 1).await,
                Err(Refused::Cannot(_))
            ));
        }
        assert!(matches!(
            cases.assess(2, "agent:triage", said, T + 1).await,
            Err(Refused::Unknown)
        ));
        let kept = cases.assess(1, "agent:triage", said, T + 1).await.unwrap();
        assert_eq!(kept["entities"], json!(["host:web-1", "user:ann"]));
        // It is with the case, which is as open as it was.
        let case = cases.one(1).await.unwrap().unwrap();
        assert_eq!(case["state"], "open");
        assert_eq!(case["assessments"][0]["by"], "agent:triage");
        assert_eq!(case["assessments"][0]["proposed_disposition"], "benign");
        assert_eq!(case["assessments"][0]["summary"], "Ann logged in to web-1.");
        assert!(cases.unassessed().await.unwrap().is_empty());

        // An entity joins: no assessment has seen it.
        let joined: &[&str] = &["user:ann", "address:203.0.113.9"];
        tried.take(&[(T + 2, "a/critical", 5, joined)], T + 2).await;
        let waiting = cases.unassessed().await.unwrap();
        assert_eq!(waiting.len(), 1);
        assert_eq!(
            (waiting[0].case, waiting[0].entities, waiting[0].unseen),
            (1, 3, 1)
        );
        assert!(waiting[0].assessed);

        // Once a person has answered there is nothing to assess, and what
        // was said of it stays with it.
        cases.dispose(1, "benign", "sam", "", T + 3).await.unwrap();
        assert!(cases.unassessed().await.unwrap().is_empty());
        assert!(matches!(
            cases.assess(1, "agent:triage", said, T + 4).await,
            Err(Refused::Cannot(_))
        ));
        let case = cases.one(1).await.unwrap().unwrap();
        assert_eq!(case["assessments"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn what_became_of_a_detections_cases_is_counted_from_when_they_were_last_read() {
        let tried = tried().await;
        let cases = &tried.cases;
        let ann: &[&str] = &["user:ann"];
        for (n, disposition) in ["benign", "expected", "true"].into_iter().enumerate() {
            let at = T + 100 * n as i64;
            tried
                .take(&[(at, "a/critical", 5, ann), (at, "b/low", 2, ann)], at)
                .await;
            let case = cases.list(&in_state("open"), 10).await.unwrap()[0]["case"]
                .as_i64()
                .unwrap();
            cases
                .dispose(case, disposition, "sam", "", at + 10)
                .await
                .unwrap();
        }
        let all = |detection: &str| Tally {
            detection: detection.to_string(),
            was_true: 1,
            benign: 1,
            expected: 1,
        };
        assert_eq!(
            cases.since_tuned().await.unwrap(),
            [all("a/critical"), all("b/low")]
        );

        // The cases a detection had a part in, closed and open, and those
        // on an entity.
        tried
            .take(&[(T + 1000, "a/critical", 5, ann)], T + 1000)
            .await;
        let of = |state, detection, entity| Which {
            state,
            detection,
            entity,
        };
        for (which, found) in [
            (of(None, Some("b/low"), None), 3),
            (of(None, Some("a/critical"), None), 4),
            (of(Some("open"), Some("a/critical"), None), 1),
            (of(None, Some("c/none"), None), 0),
            (of(Some("closed"), None, Some("user:ann")), 3),
            (of(None, None, Some("user:bob")), 0),
        ] {
            assert_eq!(
                cases.list(&which, 10).await.unwrap().len(),
                found,
                "{which:?}"
            );
        }

        // Once its cases have been read, only those disposed of since
        // are counted.
        cases.tuned("a/critical", T + 150).await.unwrap();
        let since = cases.since_tuned().await.unwrap();
        assert_eq!(
            since[0],
            Tally {
                detection: "a/critical".to_string(),
                was_true: 1,
                benign: 0,
                expected: 0
            }
        );
        assert_eq!(since[1], all("b/low"));
    }

    #[tokio::test]
    async fn a_case_of_conditions_alone_is_referred_and_others_when_somebody_asks() {
        let dir = tempfile::tempdir().unwrap();
        let graph = crate::graph::Edges::new(None);
        let nomos = crate::nomos::Nomos::open(dir.path()).unwrap();
        let settings = Settings {
            most_referrals: 2,
            ..Settings::default()
        };
        let cases = Cases::open(dir.path(), settings).await.unwrap();
        cases.conditions_are(|detection| detection.starts_with("rate/"));
        let referrals = |lines: &[Line]| -> Vec<Line> {
            lines
                .iter()
                .filter(|line| line.feed == REFERRALS)
                .cloned()
                .collect()
        };
        // A rate that left what is usual, and nothing that says who did
        // what: Helios cannot explain it, and says so.
        let web: &[&str] = &["host:web-1"];
        let lines = cases
            .take(
                &[signals(&[(T, "rate/departed", 5, web)])],
                &graph,
                &nomos,
                T + 1,
            )
            .await
            .unwrap();
        let referred = referrals(&lines);
        assert_eq!(referred.len(), 1, "{lines:?}");
        assert_eq!(referred[0].key, json!({"referral": 1}));
        assert!(!referred[0].retired);
        let record = &referred[0].record;
        assert_eq!(record["case"], 1);
        assert_eq!(record["asked_by"], "helios");
        assert_eq!(record["why"], "only_conditions");
        assert_eq!(record["question"], Value::Null);
        assert_eq!(record["entities"], json!(["host:web-1"]));
        assert_eq!(record["from"], time(T));
        assert_eq!(record["to"], time(T));
        assert_eq!(record["conditions"][0]["detection"], "rate/departed");
        assert_eq!(record["conditions"][0]["signals"], 1);
        assert_eq!(record["actions"], json!([]));
        // One that says who did what is not referred by itself.
        let ann: &[&str] = &["user:ann"];
        let lines = cases
            .take(
                &[signals(&[(T, "a/critical", 5, ann)])],
                &graph,
                &nomos,
                T + 2,
            )
            .await
            .unwrap();
        assert!(referrals(&lines).is_empty(), "{lines:?}");
        // Something an actor did joins the first: the referral stays, and
        // says so.
        let lines = cases
            .take(
                &[signals(&[(T + 3, "a/critical", 5, web)])],
                &graph,
                &nomos,
                T + 3,
            )
            .await
            .unwrap();
        let referred = referrals(&lines);
        assert_eq!(referred.len(), 1);
        assert_eq!(referred[0].record["actions"][0]["detection"], "a/critical");
        assert_eq!(referred[0].record["to"], time(T + 3));

        // Somebody asks about the other.
        assert!(matches!(
            cases.refer(9, "sam", "", T + 4).await,
            Err(Refused::Unknown)
        ));
        let long = "?".repeat(MOST_QUESTION_BYTES + 1);
        assert!(matches!(
            cases.refer(2, "sam", &long, T + 4).await,
            Err(Refused::Cannot(_))
        ));
        let (shown, lines) = cases.refer(2, "sam", "why now?", T + 4).await.unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].record["why"], "asked");
        assert_eq!(lines[0].record["question"], "why now?");
        assert_eq!(lines[0].record["asked_by"], "sam");
        assert_eq!(shown["referrals"][0]["state"], "open");
        assert_eq!(shown["referrals"][0]["question"], "why now?");
        match cases.refer(2, "sam", "and again?", T + 5).await {
            Err(Refused::Cannot(why)) => assert!(why.contains("already, as referral 2"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(cases.stats().await["open_referrals"], 2);

        // Two may be open at once. A third takes the place of the oldest,
        // which is not asked again by itself.
        let db: &[&str] = &["host:db-1"];
        let lines = cases
            .take(
                &[signals(&[(T + 6, "rate/departed", 5, db)])],
                &graph,
                &nomos,
                T + 6,
            )
            .await
            .unwrap();
        let referred = referrals(&lines);
        assert_eq!(referred.len(), 2, "{referred:?}");
        assert!(referred[0].retired);
        assert_eq!(referred[0].key, json!({"referral": 1}));
        assert_eq!(referred[0].record["actions"][0]["detection"], "a/critical");
        assert_eq!(referred[1].key, json!({"referral": 3}));
        let first = cases.one(1).await.unwrap().unwrap();
        assert_eq!(first["referrals"][0]["closed_because"], "budget");
        let lines = cases
            .take(
                &[signals(&[(T + 7, "rate/departed", 5, web)])],
                &graph,
                &nomos,
                T + 7,
            )
            .await
            .unwrap();
        assert!(referrals(&lines).is_empty(), "{lines:?}");

        // A case that is disposed of is no longer asked about.
        let (shown, lines) = cases.dispose(2, "benign", "sam", "", T + 8).await.unwrap();
        let referred = referrals(&lines);
        assert_eq!(referred.len(), 1);
        assert!(referred[0].retired);
        assert_eq!(referred[0].record["question"], "why now?");
        assert_eq!(shown["referrals"][0]["closed_because"], "case_closed");
        assert!(matches!(
            cases.refer(2, "sam", "", T + 9).await,
            Err(Refused::Cannot(_))
        ));
        assert_eq!(cases.stats().await["open_referrals"], 1);
    }

    #[tokio::test]
    async fn nothing_is_referred_where_no_referrals_are_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let graph = crate::graph::Edges::new(None);
        let nomos = crate::nomos::Nomos::open(dir.path()).unwrap();
        let settings = Settings {
            most_referrals: 0,
            ..Settings::default()
        };
        let cases = Cases::open(dir.path(), settings).await.unwrap();
        cases.conditions_are(|_| true);
        let web: &[&str] = &["host:web-1"];
        let lines = cases
            .take(
                &[signals(&[(T, "rate/departed", 5, web)])],
                &graph,
                &nomos,
                T,
            )
            .await
            .unwrap();
        assert!(
            lines.iter().all(|line| line.feed == DETECTIONS),
            "{lines:?}"
        );
        assert!(matches!(
            cases.refer(1, "sam", "", T).await,
            Err(Refused::Cannot(_))
        ));
    }
}
