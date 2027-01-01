//! The rings that stand (DESIGN 7.3): what a search for rings found, kept
//! between searches.
//!
//! A search says what rings there are now. This says which of them are
//! the rings there were: a ring found again is the one it shares the most
//! members with, and keeps its number, so a ring that gains a member is
//! still that ring. One that none of what was found shares a member with
//! is **gone**; where two that stood are found as one, the one with fewer
//! members in it is gone *into* the other.
//!
//! Each member is kept over the time it was one, with a row for each time
//! it joined, and each ring with the ties between its members as last
//! found and the marks it is known by. Nothing is deleted: a ring that is
//! gone can still be read, with who was in it and when.
//!
//! A ring is named `ring:7` where an entity is named: it is an entity of
//! a kind of its own, that the graph has no edges of.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::RwLock;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use anyhow::{Context, Result};
use arrow::array::RecordBatch;
use arrow::datatypes::SchemaRef;
use helios_detect::sigma::Level;
use helios_detect::signal::{self, Detection};
use helios_graph::rings::{Finding, Found};
use helios_graph::{Outcome, Predicate};
use serde_json::{Value, json};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous};
use sqlx::{ConnectOptions, Connection, Row, SqliteConnection};

use crate::feeds::time;

const FILE: &str = "rings.sqlite";
/// What a ring's name begins with.
pub const PREFIX: &str = "ring:";
/// The most rings listed in one answer.
pub const MOST_LISTED: usize = 1000;
/// What the signals are named that say somebody new used a ring's mark.
pub const RING_MARK: &str = "ring/mark_used";
/// How many such are remembered as said, so as not to be said again.
const MOST_SAID: usize = 100_000;

/// The name of a ring, as an entity is named.
pub fn name(ring: i64) -> String {
    format!("{PREFIX}{ring}")
}

/// The ring a name is of, where it is the name of one.
pub fn named(entity: &str) -> Option<i64> {
    entity.strip_prefix(PREFIX)?.parse().ok()
}

/// The rings that stand, as looked up for every signal and every edge.
#[derive(Default)]
struct Standing {
    /// For each ring, its members.
    members: BTreeMap<i64, BTreeSet<String>>,
    /// For each entity, the rings it is in.
    of: HashMap<String, Vec<i64>>,
    /// For each mark, the rings it is a mark of.
    marks: HashMap<String, Vec<i64>>,
}

impl Standing {
    fn new(members: BTreeMap<i64, BTreeSet<String>>, marks: &[(i64, String)]) -> Standing {
        let mut standing = Standing {
            members,
            ..Standing::default()
        };
        for (ring, members) in &standing.members {
            for member in members {
                standing.of.entry(member.clone()).or_default().push(*ring);
            }
        }
        for (ring, mark) in marks {
            standing.marks.entry(mark.clone()).or_default().push(*ring);
        }
        standing
    }
}

/// What keeping a search's findings changed.
#[derive(Debug, Default, PartialEq)]
pub struct Kept {
    /// The rings that stand now.
    pub standing: usize,
    /// Those not known before, those that gained a member, those that
    /// lost one and those that are gone.
    pub new: Vec<i64>,
    pub grew: Vec<i64>,
    pub shrank: Vec<i64>,
    pub gone: Vec<i64>,
}

impl Kept {
    /// The rings with members they did not have: what those members'
    /// signals add up to is now the ring's too.
    pub fn joined(&self) -> Vec<String> {
        let rings: BTreeSet<i64> = self.new.iter().chain(&self.grew).copied().collect();
        rings.into_iter().map(name).collect()
    }
}

pub struct Rings {
    db: tokio::sync::Mutex<SqliteConnection>,
    standing: RwLock<Standing>,
    /// When rings were last looked for, and how many times.
    pub searched_at: AtomicI64,
    pub searches: AtomicU64,
    /// The signal that says somebody new used a ring's mark, who it has
    /// been said of since start, and how many times.
    mark_used: Detection,
    said: std::sync::Mutex<HashSet<(i64, String, String)>>,
    pub marks_used: AtomicU64,
}

impl Rings {
    pub async fn open(dir: &Path) -> Result<Rings> {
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
            "CREATE TABLE IF NOT EXISTS rings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                state TEXT NOT NULL,
                found_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                gone_at INTEGER,
                gone_into INTEGER)",
            "CREATE TABLE IF NOT EXISTS members (
                ring_id INTEGER NOT NULL,
                entity TEXT NOT NULL,
                since INTEGER NOT NULL,
                until INTEGER)",
            "CREATE INDEX IF NOT EXISTS members_of ON members (ring_id)",
            "CREATE INDEX IF NOT EXISTS members_by ON members (entity)",
            "CREATE TABLE IF NOT EXISTS bonds (
                ring_id INTEGER NOT NULL,
                a TEXT NOT NULL,
                b TEXT NOT NULL,
                weight REAL NOT NULL,
                why TEXT NOT NULL)",
            "CREATE INDEX IF NOT EXISTS bonds_of ON bonds (ring_id)",
            "CREATE TABLE IF NOT EXISTS marks (
                ring_id INTEGER NOT NULL,
                observable TEXT NOT NULL,
                since INTEGER NOT NULL,
                until INTEGER)",
            "CREATE INDEX IF NOT EXISTS marks_of ON marks (ring_id)",
        ] {
            sqlx::query(statement)
                .execute(&mut db)
                .await
                .with_context(|| format!("preparing {}", path.display()))?;
        }
        let standing = read_standing(&mut db).await?;
        Ok(Rings {
            db: tokio::sync::Mutex::new(db),
            standing: RwLock::new(standing),
            searched_at: AtomicI64::new(0),
            searches: AtomicU64::new(0),
            mark_used: Detection {
                id: RING_MARK.to_string(),
                title: "Somebody new used a thing that marks a ring".to_string(),
                version: signal::version(&format!("{RING_MARK} 1")),
                level: Level::Medium,
                techniques: Vec::new(),
            },
            said: Default::default(),
            marks_used: AtomicU64::new(0),
        })
    }

    /// The rings an entity is in, by their names.
    pub fn of(&self, entity: &str) -> Vec<String> {
        let standing = self.standing.read().unwrap();
        standing
            .of
            .get(entity)
            .map(|rings| rings.iter().copied().map(name).collect())
            .unwrap_or_default()
    }

    /// Whether two entities are in one ring that stands.
    pub fn together(&self, a: &str, b: &str) -> bool {
        let standing = self.standing.read().unwrap();
        match (standing.of.get(a), standing.of.get(b)) {
            (Some(a), Some(b)) => a.iter().any(|ring| b.contains(ring)),
            _ => false,
        }
    }

    /// The rings a thing is a mark of that an entity is not in.
    pub fn marked(&self, observable: &str, entity: &str) -> Vec<i64> {
        let standing = self.standing.read().unwrap();
        let Some(rings) = standing.marks.get(observable) else {
            return Vec::new();
        };
        rings
            .iter()
            .filter(|ring| {
                standing
                    .members
                    .get(ring)
                    .is_none_or(|members| !members.contains(entity))
            })
            .copied()
            .collect()
    }

    /// Whether anything is a mark of any ring: asked before every edge
    /// is looked at.
    pub fn any_marks(&self) -> bool {
        !self.standing.read().unwrap().marks.is_empty()
    }

    /// What the marks of rings say of edges about to be stored (DESIGN
    /// 7.3, 9.4): an entity that used, with success, a thing that marks a
    /// ring it is not in. The signal names the entity, the thing and the
    /// ring, and is made once for the three of them from start to stop:
    /// after a crash an edge told of again is said again. `None` where
    /// there is nothing to say.
    pub fn judge(&self, batch: &RecordBatch, schema: &SchemaRef, now: i64) -> Option<RecordBatch> {
        if !self.any_marks() {
            return None;
        }
        let (rows, _) = helios_graph::rows(batch).ok()?;
        let mut found = Vec::new();
        for row in &rows {
            if row.predicate != Predicate::Used || row.outcome != Outcome::Succeeded {
                continue;
            }
            let (subject, object) = (row.subject.to_string(), row.object.to_string());
            for ring in self.marked(&object, &subject) {
                let mut said = self.said.lock().unwrap();
                if said.len() >= MOST_SAID {
                    said.clear();
                }
                if said.insert((ring, subject.clone(), object.clone())) {
                    found.push((row, ring, subject.clone(), object.clone()));
                }
            }
        }
        if found.is_empty() {
            return None;
        }
        let made: Vec<signal::Made<'_>> = found
            .iter()
            .map(|(row, ring, subject, object)| {
                let event = json!({
                    "subject": subject,
                    "predicate": row.predicate.as_str(),
                    "object": object,
                    "outcome": row.outcome.as_str(),
                    "count": row.count,
                    "first": time(row.first),
                    "last": time(row.last),
                    "said_by": row.derivation,
                    "ring": ring,
                    "members": self.members(*ring),
                });
                signal::Made {
                    time: row.first,
                    detection: &self.mark_used,
                    kind: signal::KIND_INDICATOR,
                    dataset: helios_graph::EDGES,
                    event: event.to_string(),
                    entities: vec![subject.clone(), object.clone(), name(*ring)],
                }
            })
            .collect();
        match helios_store::conform(&signal::fields(), &signal::made(&made, now), schema) {
            Ok(signals) => {
                self.marks_used
                    .fetch_add(made.len() as u64, Ordering::Relaxed);
                Some(signals)
            }
            Err(e) => {
                tracing::error!("what the marks of rings found could not be made signals: {e:#}");
                None
            }
        }
    }

    /// The members of a ring that stands.
    pub fn members(&self, ring: i64) -> Vec<String> {
        let standing = self.standing.read().unwrap();
        standing
            .members
            .get(&ring)
            .map(|members| members.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Keeps what a search found: which rings stand now, who joined and
    /// who left, and which are gone.
    pub async fn keep(&self, finding: &Finding, now: i64) -> Result<Kept> {
        let mut db = self.db.lock().await;
        let before = self.standing.read().unwrap().members.clone();
        let found: Vec<BTreeSet<String>> = finding
            .rings
            .iter()
            .map(|ring| ring.members.iter().cloned().collect())
            .collect();
        // Each found ring and each that stood, by how many members they
        // share: the most first, then the older ring.
        let mut overlaps = Vec::new();
        for (at, members) in found.iter().enumerate() {
            for (ring, stood) in &before {
                let shared = members.intersection(stood).count();
                if shared > 0 {
                    overlaps.push((std::cmp::Reverse(shared), *ring, at));
                }
            }
        }
        overlaps.sort();
        let mut is: BTreeMap<usize, i64> = BTreeMap::new();
        let mut taken: BTreeMap<i64, usize> = BTreeMap::new();
        for (_, ring, at) in &overlaps {
            if !is.contains_key(at) && !taken.contains_key(ring) {
                is.insert(*at, *ring);
                taken.insert(*ring, *at);
            }
        }
        let mut kept = Kept::default();
        let mut all = db.begin().await?;
        // A ring that stood and is nobody's now is gone: into the one
        // that has most of it, where one has any.
        let mut gone_into: BTreeMap<i64, Option<usize>> = BTreeMap::new();
        for ring in before.keys() {
            if !taken.contains_key(ring) {
                let into = overlaps
                    .iter()
                    .find(|(_, stood, _)| stood == ring)
                    .map(|(_, _, at)| *at);
                gone_into.insert(*ring, into);
            }
        }
        let mut numbers = Vec::new();
        for (at, ring) in finding.rings.iter().enumerate() {
            let number = match is.get(&at) {
                Some(number) => *number,
                None => {
                    let number = sqlx::query(
                        "INSERT INTO rings (state, found_at, updated_at) VALUES ('standing', ?, ?)",
                    )
                    .bind(now)
                    .bind(now)
                    .execute(&mut *all)
                    .await?
                    .last_insert_rowid();
                    kept.new.push(number);
                    number
                }
            };
            numbers.push(number);
            let empty = BTreeSet::new();
            let stood = before.get(&number).unwrap_or(&empty);
            let mut changed = false;
            for member in found[at].difference(stood) {
                sqlx::query("INSERT INTO members (ring_id, entity, since) VALUES (?, ?, ?)")
                    .bind(number)
                    .bind(member)
                    .bind(now)
                    .execute(&mut *all)
                    .await?;
                changed = true;
                if is.contains_key(&at) && !kept.grew.contains(&number) {
                    kept.grew.push(number);
                }
            }
            for member in stood.difference(&found[at]) {
                sqlx::query(
                    "UPDATE members SET until = ? WHERE ring_id = ? AND entity = ? \
                     AND until IS NULL",
                )
                .bind(now)
                .bind(number)
                .bind(member)
                .execute(&mut *all)
                .await?;
                changed = true;
                if !kept.shrank.contains(&number) {
                    kept.shrank.push(number);
                }
            }
            changed |= keep_marks(&mut all, number, ring, now).await?;
            // The ties are as last found, whether or not who is in it
            // changed.
            sqlx::query("DELETE FROM bonds WHERE ring_id = ?")
                .bind(number)
                .execute(&mut *all)
                .await?;
            for bond in &ring.bonds {
                sqlx::query(
                    "INSERT INTO bonds (ring_id, a, b, weight, why) VALUES (?, ?, ?, ?, ?)",
                )
                .bind(number)
                .bind(&bond.a)
                .bind(&bond.b)
                .bind(bond.weight)
                .bind(serde_json::to_string(&bond.why)?)
                .execute(&mut *all)
                .await?;
            }
            if changed {
                sqlx::query("UPDATE rings SET updated_at = ? WHERE id = ?")
                    .bind(now)
                    .bind(number)
                    .execute(&mut *all)
                    .await?;
            }
        }
        for (ring, into) in gone_into {
            sqlx::query(
                "UPDATE rings SET state = 'gone', gone_at = ?, gone_into = ?, updated_at = ? \
                 WHERE id = ?",
            )
            .bind(now)
            .bind(into.map(|at| numbers[at]))
            .bind(now)
            .bind(ring)
            .execute(&mut *all)
            .await?;
            for table in ["members", "marks"] {
                sqlx::query(&format!(
                    "UPDATE {table} SET until = ? WHERE ring_id = ? AND until IS NULL"
                ))
                .bind(now)
                .bind(ring)
                .execute(&mut *all)
                .await?;
            }
            kept.gone.push(ring);
        }
        all.commit().await?;
        let standing = read_standing(&mut db).await?;
        kept.standing = standing.members.len();
        *self.standing.write().unwrap() = standing;
        self.searched_at.store(now, Ordering::Relaxed);
        self.searches.fetch_add(1, Ordering::Relaxed);
        Ok(kept)
    }

    /// The rings, the latest changed first: those that stand, or all
    /// there have been.
    pub async fn list(&self, standing: bool, limit: usize) -> Result<Vec<Value>> {
        let mut db = self.db.lock().await;
        let which = if standing {
            "WHERE state = 'standing'"
        } else {
            ""
        };
        let rows = sqlx::query(&format!(
            "SELECT id FROM rings {which} ORDER BY updated_at DESC, id DESC LIMIT ?"
        ))
        .bind(limit.min(MOST_LISTED) as i64)
        .fetch_all(&mut *db)
        .await?;
        let mut rings = Vec::new();
        for row in rows {
            rings.extend(one(&mut db, row.get(0)).await?);
        }
        Ok(rings)
    }

    /// One ring: who is and was in it and when, what ties its members,
    /// and its marks.
    pub async fn one(&self, ring: i64) -> Result<Option<Value>> {
        one(&mut *self.db.lock().await, ring).await
    }

    /// The rings that stand, as a pattern on a schedule is told of them.
    pub async fn told(&self) -> Result<Vec<helios_graph::pattern::Ring>> {
        let mut db = self.db.lock().await;
        let ids: Vec<i64> =
            sqlx::query("SELECT id FROM rings WHERE state = 'standing' ORDER BY id")
                .fetch_all(&mut *db)
                .await?
                .iter()
                .map(|row| row.get(0))
                .collect();
        let mut told = Vec::new();
        for ring in ids {
            let Some(shown) = one(&mut db, ring).await? else {
                continue;
            };
            let members = sqlx::query(
                "SELECT entity, since FROM members WHERE ring_id = ? AND until IS NULL \
                 ORDER BY entity",
            )
            .bind(ring)
            .fetch_all(&mut *db)
            .await?
            .iter()
            .filter_map(|row| {
                let entity = helios_graph::Entity::parse(&row.get::<String, _>(0)).ok()?;
                Some((entity, Some(row.get::<i64, _>(1))))
            })
            .collect();
            let marks = shown["marks"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|mark| mark["until"].is_null())
                .filter_map(|mark| mark["observable"].as_str().map(str::to_string))
                .collect();
            told.push(helios_graph::pattern::Ring {
                name: name(ring),
                members,
                bonds: shown["bonds"].clone(),
                marks,
            });
        }
        Ok(told)
    }

    /// The rings an entity is or was in, the latest changed first.
    pub async fn with(&self, entity: &str) -> Result<Vec<Value>> {
        let mut db = self.db.lock().await;
        let rows = sqlx::query(
            "SELECT DISTINCT rings.id, rings.updated_at FROM rings JOIN members \
             ON members.ring_id = rings.id WHERE members.entity = ? \
             ORDER BY rings.updated_at DESC, rings.id DESC LIMIT 50",
        )
        .bind(entity)
        .fetch_all(&mut *db)
        .await?;
        let mut rings = Vec::new();
        for row in rows {
            rings.extend(one(&mut db, row.get(0)).await?);
        }
        Ok(rings)
    }

    pub fn stats(&self) -> Value {
        let standing = self.standing.read().unwrap();
        let searched = self.searched_at.load(Ordering::Relaxed);
        json!({
            "standing": standing.members.len(),
            "members": standing.of.len(),
            "marks": standing.marks.len(),
            "searches": self.searches.load(Ordering::Relaxed),
            "searched_at": (searched > 0).then(|| time(searched)),
            "marks_used": self.marks_used.load(Ordering::Relaxed),
        })
    }
}

/// Keeps a ring's marks as found: those new to it from now, those no
/// longer its until now. Returns whether any changed.
async fn keep_marks(db: &mut SqliteConnection, ring: i64, found: &Found, now: i64) -> Result<bool> {
    let had: BTreeSet<String> =
        sqlx::query("SELECT observable FROM marks WHERE ring_id = ? AND until IS NULL")
            .bind(ring)
            .fetch_all(&mut *db)
            .await?
            .iter()
            .map(|row| row.get(0))
            .collect();
    let has: BTreeSet<String> = found.marks.iter().cloned().collect();
    for mark in has.difference(&had) {
        sqlx::query("INSERT INTO marks (ring_id, observable, since) VALUES (?, ?, ?)")
            .bind(ring)
            .bind(mark)
            .bind(now)
            .execute(&mut *db)
            .await?;
    }
    for mark in had.difference(&has) {
        sqlx::query(
            "UPDATE marks SET until = ? WHERE ring_id = ? AND observable = ? AND until IS NULL",
        )
        .bind(now)
        .bind(ring)
        .bind(mark)
        .execute(&mut *db)
        .await?;
    }
    Ok(had != has)
}

async fn read_standing(db: &mut SqliteConnection) -> Result<Standing> {
    let mut members: BTreeMap<i64, BTreeSet<String>> = BTreeMap::new();
    for row in sqlx::query(
        "SELECT members.ring_id, members.entity FROM members JOIN rings \
         ON rings.id = members.ring_id WHERE rings.state = 'standing' AND members.until IS NULL",
    )
    .fetch_all(&mut *db)
    .await?
    {
        members.entry(row.get(0)).or_default().insert(row.get(1));
    }
    let marks: Vec<(i64, String)> = sqlx::query(
        "SELECT marks.ring_id, marks.observable FROM marks JOIN rings \
         ON rings.id = marks.ring_id WHERE rings.state = 'standing' AND marks.until IS NULL",
    )
    .fetch_all(&mut *db)
    .await?
    .iter()
    .map(|row| (row.get(0), row.get(1)))
    .collect();
    Ok(Standing::new(members, &marks))
}

async fn one(db: &mut SqliteConnection, ring: i64) -> Result<Option<Value>> {
    let Some(row) = sqlx::query(
        "SELECT state, found_at, updated_at, gone_at, gone_into FROM rings WHERE id = ?",
    )
    .bind(ring)
    .fetch_optional(&mut *db)
    .await?
    else {
        return Ok(None);
    };
    let during = |row: &sqlx::sqlite::SqliteRow, what: &str| {
        json!({
            what: row.get::<String, _>(0),
            "since": time(row.get(1)),
            "until": row.get::<Option<i64>, _>(2).map(time),
        })
    };
    let members: Vec<Value> = sqlx::query(
        "SELECT entity, since, until FROM members WHERE ring_id = ? \
         ORDER BY until IS NOT NULL, entity, since",
    )
    .bind(ring)
    .fetch_all(&mut *db)
    .await?
    .iter()
    .map(|row| during(row, "entity"))
    .collect();
    let marks: Vec<Value> = sqlx::query(
        "SELECT observable, since, until FROM marks WHERE ring_id = ? \
         ORDER BY until IS NOT NULL, observable, since",
    )
    .bind(ring)
    .fetch_all(&mut *db)
    .await?
    .iter()
    .map(|row| during(row, "observable"))
    .collect();
    let bonds: Vec<Value> =
        sqlx::query("SELECT a, b, weight, why FROM bonds WHERE ring_id = ? ORDER BY a, b")
            .bind(ring)
            .fetch_all(&mut *db)
            .await?
            .iter()
            .map(|row| {
                let why: Value =
                    serde_json::from_str(&row.get::<String, _>(3)).unwrap_or(Value::Null);
                json!({
                    "a": row.get::<String, _>(0),
                    "b": row.get::<String, _>(1),
                    "weight": row.get::<f64, _>(2),
                    "why": why,
                })
            })
            .collect();
    let now: Vec<&Value> = members
        .iter()
        .filter(|member| member["until"].is_null())
        .map(|member| &member["entity"])
        .collect();
    Ok(Some(json!({
        "ring": ring,
        "name": name(ring),
        "state": row.get::<String, _>(0),
        "found_at": time(row.get(1)),
        "updated_at": time(row.get(2)),
        "gone_at": row.get::<Option<i64>, _>(3).map(time),
        "gone_into": row.get::<Option<i64>, _>(4),
        "entities": now,
        "members": members,
        "bonds": bonds,
        "marks": marks,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(members: &[&str], marks: &[&str]) -> Found {
        Found {
            members: members.iter().map(|member| member.to_string()).collect(),
            bonds: Vec::new(),
            marks: marks.iter().map(|mark| mark.to_string()).collect(),
        }
    }

    fn finding(rings: Vec<Found>) -> Finding {
        Finding {
            rings,
            ..Finding::default()
        }
    }

    #[tokio::test]
    async fn a_ring_found_again_is_the_ring_it_was_and_one_not_found_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let rings = Rings::open(dir.path()).await.unwrap();
        assert!(rings.of("user:ann").is_empty());
        assert!(!rings.any_marks());

        let first = finding(vec![
            found(&["user:ann", "user:bob"], &["address:10.0.0.5"]),
            found(&["user:cy", "user:dee"], &[]),
        ]);
        let kept = rings.keep(&first, 100).await.unwrap();
        assert_eq!((kept.standing, &kept.new), (2, &vec![1, 2]));
        assert_eq!(kept.joined(), ["ring:1", "ring:2"]);
        assert_eq!(rings.of("user:ann"), ["ring:1"]);
        assert!(rings.together("user:ann", "user:bob"));
        assert!(!rings.together("user:ann", "user:cy"));
        // Somebody new at the ring's mark, and not one of its own.
        assert_eq!(rings.marked("address:10.0.0.5", "user:eve"), [1]);
        assert!(rings.marked("address:10.0.0.5", "user:ann").is_empty());
        assert!(rings.marked("address:10.0.0.9", "user:eve").is_empty());

        // Found again with one more: the same ring. The other is not
        // found, and is gone.
        let second = finding(vec![found(
            &["user:ann", "user:bob", "user:eve"],
            &["address:10.0.0.5", "key:k1"],
        )]);
        let kept = rings.keep(&second, 200).await.unwrap();
        assert_eq!(kept.new, Vec::<i64>::new());
        assert_eq!((kept.grew, kept.gone, kept.standing), (vec![1], vec![2], 1));
        assert_eq!(rings.of("user:eve"), ["ring:1"]);
        assert!(rings.of("user:cy").is_empty());
        let one = rings.one(1).await.unwrap().unwrap();
        assert_eq!(one["state"], "standing");
        assert_eq!(one["entities"], json!(["user:ann", "user:bob", "user:eve"]));
        assert_eq!(one["members"][2]["since"], time(200));
        assert_eq!(one["marks"].as_array().unwrap().len(), 2);
        let gone = rings.one(2).await.unwrap().unwrap();
        assert_eq!(gone["state"], "gone");
        assert_eq!(gone["gone_at"], time(200));
        assert_eq!(gone["gone_into"], Value::Null);
        assert_eq!(gone["entities"], json!([]));
        assert_eq!(gone["members"][0]["until"], time(200));
        assert_eq!(rings.list(true, 10).await.unwrap().len(), 1);
        assert_eq!(rings.list(false, 10).await.unwrap().len(), 2);
        assert_eq!(rings.with("user:cy").await.unwrap()[0]["ring"], 2);

        // A member leaves, and is kept as having been one.
        let third = finding(vec![found(&["user:ann", "user:eve"], &["key:k1"])]);
        let kept = rings.keep(&third, 300).await.unwrap();
        assert!(kept.joined().is_empty());
        assert_eq!((kept.shrank, kept.standing), (vec![1], 1));
        let one = rings.one(1).await.unwrap().unwrap();
        assert_eq!(one["entities"], json!(["user:ann", "user:eve"]));
        assert_eq!(one["members"][2]["entity"], "user:bob");
        assert_eq!(one["members"][2]["until"], time(300));
        assert!(rings.marked("address:10.0.0.5", "user:zed").is_empty());

        // And it is all there when opened again.
        drop(rings);
        let rings = Rings::open(dir.path()).await.unwrap();
        assert_eq!(rings.of("user:ann"), ["ring:1"]);
        assert_eq!(rings.marked("key:k1", "user:zed"), [1]);
        assert_eq!(rings.members(1), ["user:ann", "user:eve"]);
    }

    #[tokio::test]
    async fn two_rings_found_as_one_are_the_one_with_more_of_it() {
        let dir = tempfile::tempdir().unwrap();
        let rings = Rings::open(dir.path()).await.unwrap();
        let first = finding(vec![
            found(&["user:a", "user:b"], &[]),
            found(&["user:c", "user:d", "user:e"], &[]),
        ]);
        rings.keep(&first, 100).await.unwrap();
        let second = finding(vec![found(
            &["user:a", "user:b", "user:c", "user:d", "user:e"],
            &[],
        )]);
        let kept = rings.keep(&second, 200).await.unwrap();
        assert_eq!((kept.grew, kept.gone, kept.standing), (vec![2], vec![1], 1));
        let gone = rings.one(1).await.unwrap().unwrap();
        assert_eq!(gone["gone_into"], 2);
        assert_eq!(rings.of("user:a"), ["ring:2"]);
        // One ring found as two: the larger part keeps the number.
        let third = finding(vec![
            found(&["user:a", "user:b"], &[]),
            found(&["user:c", "user:d", "user:e"], &[]),
        ]);
        let kept = rings.keep(&third, 300).await.unwrap();
        assert_eq!(
            (kept.new, kept.shrank, kept.standing),
            (vec![3], vec![2], 2)
        );
        assert_eq!(rings.of("user:a"), ["ring:3"]);
        assert_eq!(rings.of("user:c"), ["ring:2"]);
        assert_eq!(name(3), "ring:3");
        assert_eq!(named("ring:3"), Some(3));
        assert_eq!(named("user:ring"), None);
    }
}
