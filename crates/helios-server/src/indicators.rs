//! Indicators from outside (DESIGN 9.4): what somebody says is bad, kept,
//! looked for in events as they arrive, and offered to queries as a table.
//!
//! An indicator is known by its kind, its value and who says so. Learning
//! of one again changes what is said of it and keeps when Helios first
//! learned of it. Nothing is deleted: one its source no longer holds bad is
//! given an end, and an event from before that end still names it.
//!
//! What was stored before one was learned of is searched for it once
//! (`lookback`): which are still to be searched is kept here with them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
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
/// How many are written to the file in one statement: twelve values
/// each, and SQLite takes some thirty thousand in one.
const WRITTEN_AT_ONCE: usize = 2_000;
/// The most given back by a listing.
pub const MOST_LISTED: usize = 1_000;
/// How long after it is written down an indicator begins to be looked
/// for in what arrives, on one node: long enough that it is held before
/// then. What is received sooner is the search backwards' to find.
pub const TAKES_EFFECT: i64 = 50_000;
/// How far back an indicator is taken to have been bad where its source
/// does not say since when, unless told otherwise: thirty days.
pub const LOOK_BACK: i64 = 30 * 86_400 * 1_000_000;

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
    /// New, or covering more than they did: what is stored is to be
    /// searched for them.
    pub to_search_for: usize,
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
    /// Those that what is stored has not been searched for yet.
    pending: RwLock<BTreeSet<Key>>,
    /// How long after it is learned of one takes effect on what arrives,
    /// in microseconds.
    takes_effect: AtomicI64,
    /// How far back one is taken to have been bad where its source does
    /// not say, in microseconds.
    look_back: AtomicI64,
    /// How many signals the search backwards has made since start.
    pub found_later: AtomicU64,
    /// The latest moment any indicator was said to take effect at.
    last_effect: AtomicI64,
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
        // What the search backwards needs, added to a file from before
        // there was one. Those it already holds are not searched for:
        // they are looked for in everything that arrives, as they were.
        let has: Vec<String> = sqlx::query("SELECT name FROM pragma_table_info('indicators')")
            .fetch_all(&mut db)
            .await
            .with_context(|| format!("reading {}", path.display()))?
            .iter()
            .map(|row| row.get(0))
            .collect();
        for (name, kind) in [
            ("arrives_after", "INTEGER"),
            ("before_since", "INTEGER"),
            ("before_until", "INTEGER"),
            ("searched", "INTEGER NOT NULL DEFAULT 1"),
        ] {
            if !has.iter().any(|had| had == name) {
                sqlx::query(&format!("ALTER TABLE indicators ADD COLUMN {name} {kind}"))
                    .execute(&mut db)
                    .await
                    .with_context(|| format!("preparing {}", path.display()))?;
            }
        }
        let mut all = BTreeMap::new();
        let mut pending = BTreeSet::new();
        let mut last_effect = 0;
        let rows = sqlx::query(
            "SELECT kind, value, source, since, until, learned_at, level, note,
                    arrives_after, before_since, before_until, searched FROM indicators",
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
                arrives_after: row.get(8),
                before: row
                    .get::<Option<i64>, _>(9)
                    .map(|since| (since, row.get::<Option<i64>, _>(10))),
            };
            if row.get::<i64, _>(11) == 0 {
                pending.insert(key(&one));
            }
            last_effect = last_effect.max(one.arrives_after.unwrap_or(0));
            all.insert(key(&one), one);
        }
        let held = Arc::new(indicator::Indicators::new(all.values().cloned().collect()));
        Ok(Indicators {
            db: tokio::sync::Mutex::new(db),
            all: RwLock::new(all),
            held: RwLock::new(held),
            named: AtomicU64::new(0),
            changes: AtomicU64::new(0),
            pending: RwLock::new(pending),
            takes_effect: AtomicI64::new(TAKES_EFFECT),
            look_back: AtomicI64::new(LOOK_BACK),
            found_later: AtomicU64::new(0),
            last_effect: AtomicI64::new(last_effect),
        })
    }

    /// Says how long after it is learned of an indicator takes effect on
    /// what arrives, and how far back one is taken to have been bad where
    /// its source does not say.
    pub fn timing(&self, takes_effect: i64, look_back: i64) {
        self.takes_effect
            .store(takes_effect.max(1), Ordering::Relaxed);
        self.look_back.store(look_back.max(0), Ordering::Relaxed);
    }

    /// Those that what is stored has not been searched for yet.
    pub fn pending(&self) -> Vec<Indicator> {
        let (all, pending) = (self.all.read().unwrap(), self.pending.read().unwrap());
        pending
            .iter()
            .filter_map(|key| all.get(key).cloned())
            .collect()
    }

    /// Records that what is stored has been searched for some of them,
    /// as they were when the search began. One that has been made wider
    /// since is still to be searched for.
    pub async fn searched(&self, done: &[Indicator]) -> Result<()> {
        let mut db = self.db.lock().await;
        let still: Vec<&Indicator> = {
            let all = self.all.read().unwrap();
            done.iter()
                .filter(|one| {
                    all.get(&key(one))
                        .is_some_and(|now| now.arrives_after == one.arrives_after)
                })
                .collect()
        };
        // Those told of together took effect at one moment, which is no
        // other's. Where all of them were searched for, which is as the
        // search goes, they are marked by it; and one by one where not.
        let mut of_moment: BTreeMap<i64, (usize, usize)> = BTreeMap::new();
        {
            let (all, pending) = (self.all.read().unwrap(), self.pending.read().unwrap());
            for one in pending.iter().filter_map(|key| all.get(key)) {
                of_moment
                    .entry(one.arrives_after.unwrap_or(0))
                    .or_default()
                    .0 += 1;
            }
        }
        for one in &still {
            of_moment
                .entry(one.arrives_after.unwrap_or(0))
                .or_default()
                .1 += 1;
        }
        let whole = |one: &Indicator| {
            of_moment
                .get(&one.arrives_after.unwrap_or(0))
                .is_some_and(|(waiting, searched)| waiting == searched)
        };
        let mut tx = db.begin().await?;
        for (moment, (waiting, searched)) in &of_moment {
            if waiting == searched {
                sqlx::query("UPDATE indicators SET searched = 1 WHERE arrives_after = ?")
                    .bind(moment)
                    .execute(&mut *tx)
                    .await?;
            }
        }
        for one in still.iter().filter(|one| !whole(one)) {
            sqlx::query(
                "UPDATE indicators SET searched = 1 WHERE kind = ? AND value = ? AND source = ?",
            )
            .bind(one.kind.as_str())
            .bind(&one.value)
            .bind(&one.source)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        let mut pending = self.pending.write().unwrap();
        for one in still {
            pending.remove(&key(one));
        }
        Ok(())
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
    ///
    /// One that is new, or covers more than it did, is looked for in what
    /// is received from a moment after this, and is to be searched for in
    /// what was received before (`pending`). One that does not say since
    /// when it was bad is taken to have been for as long as Helios looks
    /// back, and told again it keeps since when it was.
    pub async fn learn(&self, given: Vec<Indicator>) -> Result<Learned> {
        let mut db = self.db.lock().await;
        let look_back = self.look_back.load(Ordering::Relaxed);
        let mut all = self.all.read().unwrap().clone();
        let was_pending = self.pending.read().unwrap().clone();
        let mut learned = Learned::default();
        // When those to be searched for take effect is said last, once
        // they are ready to be held: until then, a time that is no
        // indicator's stands for it.
        let mut after = i64::MAX;
        let (mut write, mut to_search) = (Vec::new(), BTreeSet::new());
        for mut one in given {
            // It does not say since when: its line gave no `from`.
            let unsaid = one.since == one.learned_at;
            match all.get(&key(&one)) {
                Some(known) => {
                    one.learned_at = known.learned_at;
                    one.arrives_after = known.arrives_after;
                    one.before = known.before;
                    if unsaid {
                        one.since = known.since;
                    }
                    if known.says_what(&one) {
                        learned.same += 1;
                        continue;
                    }
                    learned.changed += 1;
                    if one.covers_more_than(known) {
                        // What it held before is what has been looked
                        // for all along; unless that search is still to
                        // do, and then what it held before that.
                        if !was_pending.contains(&key(&one)) {
                            one.before = Some((known.since, known.until));
                        }
                        one.arrives_after = Some(after);
                        to_search.insert(key(&one));
                    }
                }
                None => {
                    learned.new += 1;
                    if unsaid {
                        one.since = one.learned_at - look_back;
                    }
                    one.arrives_after = Some(after);
                    one.before = None;
                    to_search.insert(key(&one));
                }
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
        let mut held = indicator::Indicators::new(all.values().cloned().collect());
        let mut tx = db.begin().await?;
        for some in write.chunks(WRITTEN_AT_ONCE) {
            let mut insert = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
                "INSERT INTO indicators (kind, value, source, since, until, learned_at, level, \
                 note, arrives_after, before_since, before_until, searched) ",
            );
            insert.push_values(some, |mut row, one| {
                let searched = !to_search.contains(&key(one)) && !was_pending.contains(&key(one));
                row.push_bind(one.kind.as_str())
                    .push_bind(&one.value)
                    .push_bind(&one.source)
                    .push_bind(one.since)
                    .push_bind(one.until)
                    .push_bind(one.learned_at)
                    .push_bind(one.level.as_str())
                    .push_bind(&one.note)
                    .push_bind(one.arrives_after)
                    .push_bind(one.before.map(|(since, _)| since))
                    .push_bind(one.before.and_then(|(_, until)| until))
                    .push_bind(searched as i64);
            });
            insert.push(
                " ON CONFLICT (kind, value, source) DO UPDATE SET \
                 since = excluded.since, until = excluded.until, level = excluded.level, \
                 note = excluded.note, arrives_after = excluded.arrives_after, \
                 before_since = excluded.before_since, before_until = excluded.before_until, \
                 searched = excluded.searched",
            );
            insert.build().execute(&mut *tx).await?;
        }
        // Whatever is taken before they are held must have been received
        // before they take effect, so that the search finds it: the
        // moment is one that has not come when they are written down. If
        // it has, writing took longer than it was given, and a later one
        // is said.
        let mut takes_effect = self.takes_effect.load(Ordering::Relaxed);
        if !to_search.is_empty() {
            after = self
                .say_when(&mut tx, &mut all, &mut held, after, takes_effect)
                .await?;
        }
        tx.commit().await?;
        while !to_search.is_empty() && helios_types::now_micros() >= after {
            takes_effect = takes_effect.saturating_mul(4);
            let mut tx = db.begin().await?;
            after = self
                .say_when(&mut tx, &mut all, &mut held, after, takes_effect)
                .await?;
            tx.commit().await?;
        }
        learned.to_search_for = to_search.len();
        self.pending.write().unwrap().extend(to_search);
        self.swap_held(all, Arc::new(held));
        Ok(learned)
    }

    /// Says when the indicators that a time stood for take effect: a
    /// moment from now that no other indicator has, so that these can be
    /// told from the rest by it.
    async fn say_when(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        all: &mut BTreeMap<Key, Indicator>,
        held: &mut indicator::Indicators,
        stood_for: i64,
        takes_effect: i64,
    ) -> Result<i64> {
        let after = (helios_types::now_micros() + takes_effect)
            .max(self.last_effect.load(Ordering::Relaxed) + 1);
        sqlx::query("UPDATE indicators SET arrives_after = ? WHERE arrives_after = ?")
            .bind(after)
            .bind(stood_for)
            .execute(&mut **tx)
            .await?;
        for one in all.values_mut() {
            if one.arrives_after == Some(stood_for) {
                one.arrives_after = Some(after);
            }
        }
        held.take_effect(stood_for, after);
        self.last_effect.fetch_max(after, Ordering::Relaxed);
        Ok(after)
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
        self.swap_held(all, held);
    }

    fn swap_held(&self, all: BTreeMap<Key, Indicator>, held: Arc<indicator::Indicators>) {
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
            "to_search_for": self.pending.read().unwrap().len(),
            "found_later": self.found_later.load(Ordering::Relaxed),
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
            arrives_after: None,
            before: None,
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
        // When Helios first learned of it, and not when it was said
        // again; and bad since as far back as it looks, neither time
        // having said since when.
        assert_eq!((b.since, b.learned_at), (10 - LOOK_BACK, 10));
        assert!(a.held_at(99) && !a.held_at(100));
        let stats = held.stats(150);
        assert_eq!(stats["indicators"], 2);
        assert_eq!(stats["held_now"], 1);
        assert_eq!(held.table().unwrap().num_rows(), 2);
        let (listed, more) = held.list(None, Some("b"), 10);
        assert_eq!((listed.len(), more), (1, false));
    }

    #[tokio::test]
    async fn what_is_new_or_covers_more_is_to_be_searched_for_and_that_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let held = Indicators::open(dir.path()).await.unwrap();
        held.timing(TAKES_EFFECT, 1_000);
        let before = helios_types::now_micros();
        let mut said = one("203.0.113.9", "a", 5_000);
        said.since = 4_000;
        held.learn(vec![said.clone(), one("203.0.113.99", "a", 5_000)])
            .await
            .unwrap();
        let pending = held.pending();
        assert_eq!(pending.len(), 2);
        // Each takes effect a moment from now, and nothing was held before.
        for one in &pending {
            let after = one.arrives_after.unwrap();
            assert!(after > before && after < before + 5_000_000, "{after}");
            assert_eq!(one.before, None);
        }
        // Since when its source said, or as far back as Helios looks.
        assert_eq!((pending[0].since, pending[1].since), (4_000, 4_000));

        // Kept across a stop, searched or not.
        drop(held);
        let held = Indicators::open(dir.path()).await.unwrap();
        assert_eq!(held.pending(), pending);
        held.searched(&pending[..1]).await.unwrap();
        assert_eq!(held.pending(), pending[1..]);
        assert_eq!(held.stats(0)["to_search_for"], 1);
        drop(held);
        let held = Indicators::open(dir.path()).await.unwrap();
        assert_eq!(held.pending(), pending[1..]);

        // Said louder, or let go of: nothing more to search for.
        let mut louder = said.clone();
        louder.level = Level::High;
        held.learn(vec![louder]).await.unwrap();
        held.withdraw(Kind::Address, "203.0.113.9", Some("a"), 9_000)
            .await
            .unwrap();
        assert_eq!(held.pending().len(), 1);
        assert_eq!(
            held.of(Kind::Address, "203.0.113.9")[0].arrives_after,
            pending[0].arrives_after
        );

        // Held again with no end, and from sooner: what it held before is
        // remembered, and the rest is to be searched for from now.
        let mut wider = said.clone();
        wider.since = 2_000;
        let learned = held.learn(vec![wider]).await.unwrap();
        assert_eq!((learned.new, learned.changed), (0, 1));
        let now = held.of(Kind::Address, "203.0.113.9").remove(0);
        assert_eq!(now.before, Some((4_000, Some(9_000))));
        assert!(now.arrives_after > pending[0].arrives_after);
        assert_eq!(held.pending().len(), 2);
        // Made wider again before that search: what it held before is
        // still what was searched for.
        let mut widest = said.clone();
        widest.since = 1_000;
        held.learn(vec![widest]).await.unwrap();
        let widest = held.of(Kind::Address, "203.0.113.9").remove(0);
        assert_eq!(widest.before, Some((4_000, Some(9_000))));
        // A search that began before it was made wider does not count
        // for what it is now.
        held.searched(&[now]).await.unwrap();
        assert_eq!(held.pending().len(), 2);
        held.searched(&[widest]).await.unwrap();
        assert_eq!(held.pending().len(), 1);

        // One from before there was a search is as it was: looked for in
        // everything that arrives, and not searched for.
        drop(held);
        let path = dir.path().join(FILE);
        let mut db = SqliteConnectOptions::new()
            .filename(&path)
            .connect()
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO indicators (kind, value, source, since, until, learned_at, level, note)
             VALUES ('address', '198.51.100.1', 'old', 1, NULL, 1, 'medium', '')",
        )
        .execute(&mut db)
        .await
        .unwrap();
        drop(db);
        let held = Indicators::open(dir.path()).await.unwrap();
        let old = held.of(Kind::Address, "198.51.100.1").remove(0);
        assert_eq!((old.arrives_after, old.before), (None, None));
        assert_eq!(held.pending().len(), 1);
    }
}
