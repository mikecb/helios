//! Indicators from outside (DESIGN 9.4): what somebody says is bad, kept,
//! looked for in events as they arrive, and offered to queries as a table.
//!
//! An indicator is known by its kind, its value and who says so. Learning
//! of one again changes what is said of it and keeps when Helios first
//! learned of it. Nothing is deleted: one its source no longer holds bad is
//! given an end, and an event from before that end still names it.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, bail};
use arrow::array::{ArrayRef, RecordBatch, StringArray, TimestampMicrosecondArray};
use arrow::datatypes::{DataType, Field, Schema, SchemaRef, TimeUnit};
use helios_detect::indicator::{self, Indicator, Kind};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous};
use sqlx::{ConnectOptions, Connection, Row, SqliteConnection};

const FILE: &str = "indicators.sqlite";
/// The name of the table queries read them as.
pub const TABLE: &str = "indicators";
/// The most indicators held.
pub const MOST: usize = 1_000_000;
/// The most given back by a listing.
pub const MOST_LISTED: usize = 1_000;

type Key = (Kind, String, String);

fn key(one: &Indicator) -> Key {
    (one.kind, one.value.clone(), one.source.clone())
}

/// What became of indicators that were learned of.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Learned {
    /// Not known before.
    pub new: usize,
    /// Known, and what is said of them is different now.
    pub changed: usize,
    /// Known, and as they were.
    pub same: usize,
}

pub struct Indicators {
    db: tokio::sync::Mutex<SqliteConnection>,
    all: RwLock<BTreeMap<Key, Indicator>>,
    /// The same, made ready to be looked for.
    held: RwLock<Arc<indicator::Indicators>>,
    /// How many signals they have made since start.
    pub named: AtomicU64,
    /// How often they have changed since start.
    changes: AtomicU64,
}

impl Indicators {
    pub async fn open(dir: &Path) -> Result<Indicators> {
        let path = dir.join(FILE);
        let mut db = SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .connect()
            .await
            .with_context(|| format!("opening {}", path.display()))?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS indicators (
                kind TEXT NOT NULL,
                value TEXT NOT NULL,
                source TEXT NOT NULL,
                since INTEGER NOT NULL,
                until INTEGER,
                learned_at INTEGER NOT NULL,
                level TEXT NOT NULL,
                note TEXT NOT NULL,
                PRIMARY KEY (kind, value, source))",
        )
        .execute(&mut db)
        .await
        .with_context(|| format!("preparing {}", path.display()))?;
        let mut all = BTreeMap::new();
        let rows = sqlx::query(
            "SELECT kind, value, source, since, until, learned_at, level, note FROM indicators",
        )
        .fetch_all(&mut db)
        .await
        .with_context(|| format!("reading {}", path.display()))?;
        for row in rows {
            let (kind, level): (String, String) = (row.get(0), row.get(6));
            // One written by a Helios that knew a kind or a level this one
            // does not is passed over, and not a reason not to start.
            let (Some(kind), Some(level)) = (Kind::parse(&kind), indicator::level(&level)) else {
                tracing::warn!(
                    kind,
                    level,
                    "an indicator kept is not one this Helios knows"
                );
                continue;
            };
            let one = Indicator {
                kind,
                value: row.get(1),
                source: row.get(2),
                since: row.get(3),
                until: row.get(4),
                learned_at: row.get(5),
                level,
                note: row.get(7),
            };
            all.insert(key(&one), one);
        }
        let held = Arc::new(indicator::Indicators::new(all.values().cloned().collect()));
        Ok(Indicators {
            db: tokio::sync::Mutex::new(db),
            all: RwLock::new(all),
            held: RwLock::new(held),
            named: AtomicU64::new(0),
            changes: AtomicU64::new(0),
        })
    }

    /// The indicators as they are looked for. Asked once for each log
    /// segment, so that every event of one is judged by the same.
    pub fn held(&self) -> Arc<indicator::Indicators> {
        self.held.read().unwrap().clone()
    }

    pub fn len(&self) -> usize {
        self.all.read().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Takes up indicators: those new are kept from now, and those known
    /// are said as they now are, with when Helios first learned of them
    /// left as it was. All or none.
    pub async fn learn(&self, given: Vec<Indicator>) -> Result<Learned> {
        let mut db = self.db.lock().await;
        let mut all = self.all.read().unwrap().clone();
        let mut learned = Learned::default();
        let mut write = Vec::new();
        for mut one in given {
            match all.get(&key(&one)) {
                Some(known) => {
                    one.learned_at = known.learned_at;
                    if *known == one {
                        learned.same += 1;
                        continue;
                    }
                    learned.changed += 1;
                }
                None => learned.new += 1,
            }
            all.insert(key(&one), one.clone());
            write.push(one);
        }
        if all.len() > MOST {
            bail!(
                "that would be {} indicators, and {MOST} is the most held",
                all.len()
            );
        }
        if write.is_empty() {
            return Ok(learned);
        }
        let mut tx = db.begin().await?;
        for one in &write {
            sqlx::query(
                "INSERT INTO indicators (kind, value, source, since, until, learned_at, level, note)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT (kind, value, source) DO UPDATE SET
                 since = excluded.since, until = excluded.until, level = excluded.level,
                 note = excluded.note",
            )
            .bind(one.kind.as_str())
            .bind(&one.value)
            .bind(&one.source)
            .bind(one.since)
            .bind(one.until)
            .bind(one.learned_at)
            .bind(one.level.as_str())
            .bind(&one.note)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        self.swap(all);
        Ok(learned)
    }

    /// Says that a value is no longer held bad from `at`: by one source,
    /// or by every source that held it. Returns how many indicators that
    /// ended. One that had ended before is left as it was.
    pub async fn withdraw(
        &self,
        kind: Kind,
        value: &str,
        source: Option<&str>,
        at: i64,
    ) -> Result<usize> {
        let mut db = self.db.lock().await;
        let mut all = self.all.read().unwrap().clone();
        let mut ended = Vec::new();
        for one in all.values_mut() {
            let is_it = one.kind == kind
                && one.value == value
                && source.is_none_or(|source| one.source == source);
            if is_it && one.until.is_none_or(|until| until > at) {
                // One that had not begun by then never was.
                one.until = Some(at.max(one.since + 1));
                ended.push(one.clone());
            }
        }
        if ended.is_empty() {
            return Ok(0);
        }
        let mut tx = db.begin().await?;
        for one in &ended {
            sqlx::query(
                "UPDATE indicators SET until = ? WHERE kind = ? AND value = ? AND source = ?",
            )
            .bind(one.until)
            .bind(one.kind.as_str())
            .bind(&one.value)
            .bind(&one.source)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        self.swap(all);
        Ok(ended.len())
    }

    fn swap(&self, all: BTreeMap<Key, Indicator>) {
        let held = Arc::new(indicator::Indicators::new(all.values().cloned().collect()));
        *self.all.write().unwrap() = all;
        *self.held.write().unwrap() = held;
        self.changes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// How often they have changed since start.
    pub fn changes(&self) -> u64 {
        self.changes.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Every one of them.
    pub fn all(&self) -> Vec<Indicator> {
        self.all.read().unwrap().values().cloned().collect()
    }

    /// Goes by these and no others from now on, and keeps none of them:
    /// for a node that is told what is held bad by the node that learns
    /// of it (DESIGN 15), and is told again whenever it starts.
    pub fn given(&self, all: Vec<Indicator>) {
        self.swap(all.into_iter().map(|one| (key(&one), one)).collect());
    }

    /// The indicators that mark a value, whenever they were held: for an
    /// address those of each network it is in, for a domain those of each
    /// name it is under.
    pub fn of(&self, kind: Kind, value: &str) -> Vec<Indicator> {
        let held = self.held();
        held.of(kind, value)
            .into_iter()
            .map(|at| held.all()[at as usize].clone())
            .collect()
    }

    /// Indicators, the most lately learned of first: of a kind, from a
    /// source, or all. At most [`MOST_LISTED`], and whether there are more.
    pub fn list(
        &self,
        kind: Option<Kind>,
        source: Option<&str>,
        most: usize,
    ) -> (Vec<Indicator>, bool) {
        let all = self.all.read().unwrap();
        let mut found: Vec<&Indicator> = all
            .values()
            .filter(|one| kind.is_none_or(|kind| one.kind == kind))
            .filter(|one| source.is_none_or(|source| one.source == source))
            .collect();
        found.sort_by(|a, b| {
            b.learned_at
                .cmp(&a.learned_at)
                .then_with(|| key(a).cmp(&key(b)))
        });
        let most = most.min(MOST_LISTED);
        let more = found.len() > most;
        (found.into_iter().take(most).cloned().collect(), more)
    }

    /// How many are held, by kind and by source, and how many are held
    /// bad now.
    pub fn stats(&self, now: i64) -> Value {
        let all = self.all.read().unwrap();
        let mut kinds: BTreeMap<&str, u64> = BTreeMap::new();
        let mut sources: BTreeMap<&str, u64> = BTreeMap::new();
        let mut held_now = 0u64;
        for one in all.values() {
            *kinds.entry(one.kind.as_str()).or_default() += 1;
            *sources.entry(one.source.as_str()).or_default() += 1;
            held_now += one.held_at(now) as u64;
        }
        json!({
            "indicators": all.len(),
            "held_now": held_now,
            "most": MOST,
            "by_kind": kinds,
            "by_source": sources,
            "signals": self.named.load(Ordering::Relaxed),
        })
    }

    /// The indicators as rows of the table `indicators`.
    pub fn table(&self) -> Result<RecordBatch> {
        let all = self.all.read().unwrap();
        let text = |of: fn(&Indicator) -> &str| -> ArrayRef {
            Arc::new(StringArray::from_iter_values(all.values().map(of)))
        };
        let time = |values: Vec<Option<i64>>| -> ArrayRef {
            Arc::new(TimestampMicrosecondArray::from(values).with_timezone("UTC"))
        };
        let columns: Vec<ArrayRef> = vec![
            text(|one| one.kind.as_str()),
            text(|one| &one.value),
            text(|one| &one.source),
            time(all.values().map(|one| Some(one.since)).collect()),
            time(all.values().map(|one| one.until).collect()),
            time(all.values().map(|one| Some(one.learned_at)).collect()),
            text(|one| one.level.as_str()),
            text(|one| &one.note),
        ];
        Ok(RecordBatch::try_new(schema(), columns)?)
    }
}

/// The columns of the table `indicators`. `since` and `until` are the
/// interval its source held it bad over, `until` null while it still is.
pub fn schema() -> SchemaRef {
    let text = |name: &str| Field::new(name, DataType::Utf8, false);
    let time = |name: &str, nullable: bool| {
        Field::new(
            name,
            DataType::Timestamp(TimeUnit::Microsecond, Some("UTC".into())),
            nullable,
        )
    };
    Arc::new(Schema::new(vec![
        text("kind"),
        text("value"),
        text("source"),
        time("since", false),
        time("until", true),
        time("learned_at", false),
        text("level"),
        text("note"),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use helios_detect::sigma::Level;

    fn one(value: &str, source: &str, at: i64) -> Indicator {
        Indicator {
            kind: Kind::Address,
            value: value.to_string(),
            source: source.to_string(),
            since: at,
            until: None,
            learned_at: at,
            level: Level::Medium,
            note: String::new(),
        }
    }

    #[tokio::test]
    async fn what_is_learned_is_kept_and_one_learned_again_keeps_when_it_was_first() {
        let dir = tempfile::tempdir().unwrap();
        let held = Indicators::open(dir.path()).await.unwrap();
        assert!(held.is_empty());
        let learned = held
            .learn(vec![
                one("203.0.113.9", "a", 10),
                one("203.0.113.9", "b", 10),
            ])
            .await
            .unwrap();
        assert_eq!((learned.new, learned.changed, learned.same), (2, 0, 0));

        // Again, one as it was and one said otherwise.
        let mut louder = one("203.0.113.9", "b", 50);
        louder.level = Level::High;
        let learned = held
            .learn(vec![one("203.0.113.9", "a", 10), louder])
            .await
            .unwrap();
        assert_eq!((learned.new, learned.changed, learned.same), (0, 1, 1));

        // One source lets go of it, and the other still holds it.
        assert_eq!(
            held.withdraw(Kind::Address, "203.0.113.9", Some("a"), 100)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            held.withdraw(Kind::Address, "203.0.113.9", Some("a"), 200)
                .await
                .unwrap(),
            0
        );
        drop(held);

        let held = Indicators::open(dir.path()).await.unwrap();
        let of = held.of(Kind::Address, "203.0.113.9");
        assert_eq!(of.len(), 2);
        let (a, b) = (&of[0], &of[1]);
        assert_eq!((a.source.as_str(), a.until), ("a", Some(100)));
        assert_eq!(
            (b.source.as_str(), b.until, b.level),
            ("b", None, Level::High)
        );
        // When Helios first learned of it, and not when it was said again.
        assert_eq!((b.since, b.learned_at), (50, 10));
        assert!(a.held_at(99) && !a.held_at(100));
        let stats = held.stats(150);
        assert_eq!(stats["indicators"], 2);
        assert_eq!(stats["held_now"], 1);
        assert_eq!(held.table().unwrap().num_rows(), 2);
        let (listed, more) = held.list(None, Some("b"), 10);
        assert_eq!((listed.len(), more), (1, false));
    }
}
