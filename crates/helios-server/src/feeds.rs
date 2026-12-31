//! What Helios publishes for the systems beside it (DESIGN 13.2), in the
//! one shape they all publish in: Pallas's FEED-CONVENTION.
//!
//! A feed is a list of lines that is only ever added to. A line says that
//! a record, named by its key, is now this. Each has a cursor, a number
//! given in order through every feed, so a reader keeps the last it read
//! and asks for what came after. A snapshot is the newest line of each
//! key. Nothing is accepted here: the endpoints only answer.
//!
//! The lines are kept in `feeds.sqlite` beside the tables. Publishing a
//! record that is what its key's newest line already says writes nothing,
//! so what is told of twice after a crash (DESIGN 6.6) is published once.

use std::path::Path;

use anyhow::{Context, Result};
use arrow::array::RecordBatch;
use serde_json::{Value, json};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous};
use sqlx::{ConnectOptions, Connection, Row, SqliteConnection};

/// Derived events of the derivations that say `publish: true`.
pub const EVENTS: &str = "events";
/// How many records each dataset received an hour, and what each key of a
/// published rate did.
pub const SERIES: &str = "series";
/// One line for each case that is open, retired when it is closed.
pub const DETECTIONS: &str = "detections";
/// The feeds there are.
pub const FEEDS: [&str; 3] = [EVENTS, SERIES, DETECTIONS];

/// The convention's version of a line.
const VERSION: u32 = 1;
/// The most lines a page of changes holds, and the most that may be asked.
pub const MOST_LINES: usize = 10_000;
/// A record whose newest line is older than this has left the snapshot.
/// Its lines stay in the changes for ever.
pub const SNAPSHOT_DAYS: i64 = 30;
const DAY: i64 = 86_400_000_000;

const FILE: &str = "feeds.sqlite";

/// A record to publish.
#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    pub feed: &'static str,
    /// What names the record: an object.
    pub key: Value,
    /// When what the record says became so, in microseconds.
    pub effective_at: i64,
    pub record: Value,
    /// Which telling of its key this is, where tellings are numbered. One
    /// that is not after the newest published is not published: the log,
    /// given again after a crash, tells of what is over from its beginning.
    pub revision: Option<i64>,
    /// The record is over, and a reader that held it lets it go. The line
    /// carries the record as it last was.
    pub retired: bool,
}

/// The derivation whose events a dataset's are.
#[derive(Debug, Clone)]
pub struct Publisher {
    pub name: String,
    pub title: String,
    pub dataset: String,
}

/// Derived events as lines of the `events` feed: one for each row, named
/// by the event's id. A telling of an event that is still open and the
/// telling of its end are two lines of one key.
pub fn event_lines(batch: &RecordBatch, by: &Publisher) -> Result<Vec<Line>> {
    let mut text = Vec::new();
    let mut writer = arrow::json::LineDelimitedWriter::new(&mut text);
    writer.write(batch)?;
    writer.finish()?;
    let mut lines = Vec::new();
    for row in text
        .split(|byte| *byte == b'\n')
        .filter(|row| !row.is_empty())
    {
        let event: Value = serde_json::from_slice(row)?;
        let at = |path: &[&str]| -> Value {
            let mut value = &event;
            for name in path {
                value = &value[*name];
            }
            value.clone()
        };
        // Times are given as every line gives them, whatever Arrow wrote.
        let when = |path: &[&str]| -> Option<i64> { parse_time(at(path).as_str()?) };
        let said = |micros: Option<i64>| micros.map(time).map_or(Value::Null, Value::from);
        let uid = at(&["metadata", "uid"]);
        if !uid.is_string() {
            continue;
        }
        let helios = helios_ocsf::EXTENSION;
        let open = at(&[helios, "is_open"]).as_bool().unwrap_or(false);
        // The key, and what the event was derived from, are kept as JSON
        // in text.
        let kept = |name: &str| match at(&[helios, name]) {
            Value::String(text) => serde_json::from_str(&text).unwrap_or(Value::String(text)),
            other => other,
        };
        let key = kept("key");
        let outcome = kept("derived_from")["outcome"].clone();
        let began = when(&["start_time"]).or(when(&["time"]));
        lines.push(Line {
            feed: EVENTS,
            key: json!({ "uid": uid }),
            effective_at: began.unwrap_or(0),
            revision: at(&[helios, "revision"]).as_i64(),
            retired: false,
            record: json!({
                "uid": uid,
                "derivation": by.name,
                "version": at(&["metadata", "product", "feature", "version"]),
                "title": by.title,
                "dataset": by.dataset,
                "kind": at(&[helios, "kind"]),
                "outcome": outcome,
                "class_uid": at(&["class_uid"]),
                "activity_id": at(&["activity_id"]),
                "severity_id": at(&["severity_id"]),
                "status_id": at(&["status_id"]),
                "message": at(&["message"]),
                "start": said(began),
                // Something still open has not ended, whatever its latest
                // event's time is.
                "end": if open { Value::Null } else { said(when(&["end_time"])) },
                "count": at(&["count"]),
                "open": open,
                "revision": at(&[helios, "revision"]),
                "key": key,
                // Nothing names entities or systems until Helios binds
                // identifiers to them (DESIGN 7).
                "entities": null,
                "system": null,
            }),
        });
    }
    Ok(lines)
}

/// One stretch of a published rate, as a line of the `series` feed.
pub fn rate_line<'a>(
    derivation: &str,
    names: impl Iterator<Item = &'a String>,
    point: &helios_derive::rate::Point,
) -> Line {
    let of: serde_json::Map<String, Value> = names
        .zip(&point.key)
        .map(|(name, value)| (name.clone(), Value::from(value.as_str())))
        .collect();
    let named: Vec<String> = of
        .iter()
        .map(|(name, value)| format!("{name}={}", value.as_str().unwrap_or_default()))
        .collect();
    series_line(
        format!("rate:{derivation}:{}", named.join(",")),
        "rate",
        derivation,
        Value::Object(of),
        (point.start, point.end),
        point.events,
        point.usual.zip(point.spread),
    )
}

/// One hour of what a dataset received, as a line of the `series` feed.
pub fn dataset_line(dataset: &str, start: i64, records: u64) -> Line {
    series_line(
        format!("dataset:{dataset}"),
        "dataset",
        dataset,
        Value::Null,
        (start, start + 3_600_000_000),
        records,
        None,
    )
}

fn series_line(
    series: String,
    kind: &str,
    name: &str,
    of: Value,
    (start, end): (i64, i64),
    count: u64,
    expected: Option<(f64, f64)>,
) -> Line {
    // Numbers a reader can hold: not more digits than were measured.
    let rounded = |value: f64| (value * 1000.0).round() / 1000.0;
    Line {
        feed: SERIES,
        key: json!({ "series": series, "start": time(start) }),
        effective_at: start,
        revision: None,
        retired: false,
        record: json!({
            "series": series,
            "kind": kind,
            "name": name,
            "of": of,
            "start": time(start),
            "end": time(end),
            "count": count,
            "usual": expected.map(|(usual, _)| rounded(usual)),
            "spread": expected.map(|(_, spread)| rounded(spread)),
        }),
    }
}

/// A line as it was published.
#[derive(Debug, Clone, PartialEq)]
pub struct Stored {
    pub cursor: i64,
    pub feed: String,
    pub op: String,
    pub recorded_at: i64,
    pub effective_at: i64,
    /// The key and the record, as JSON.
    pub key: String,
    pub record: String,
}

/// A page of lines and what its trailer says.
#[derive(Debug, Clone, PartialEq)]
pub struct Page {
    pub feed: String,
    pub lines: Vec<Stored>,
    /// For a snapshot, the cursor it is consistent with; for changes, the
    /// last line's, or the one asked after where there were none.
    pub cursor: i64,
    pub more: bool,
}

pub struct Feeds {
    db: tokio::sync::Mutex<SqliteConnection>,
}

impl Feeds {
    pub async fn open(dir: &Path) -> Result<Feeds> {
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
            "CREATE TABLE IF NOT EXISTS lines (
                cursor INTEGER PRIMARY KEY AUTOINCREMENT,
                feed TEXT NOT NULL,
                key TEXT NOT NULL,
                op TEXT NOT NULL,
                recorded_at INTEGER NOT NULL,
                effective_at INTEGER NOT NULL,
                record TEXT NOT NULL,
                revision INTEGER)",
            "CREATE INDEX IF NOT EXISTS lines_by_key ON lines (feed, key, cursor)",
            "CREATE INDEX IF NOT EXISTS lines_by_feed ON lines (feed, cursor)",
        ] {
            sqlx::query(statement)
                .execute(&mut db)
                .await
                .with_context(|| format!("preparing {}", path.display()))?;
        }
        Ok(Feeds {
            db: tokio::sync::Mutex::new(db),
        })
    }

    /// Publishes records, in the order given and all or none. One that is
    /// what its key's newest line says, or an earlier telling than that
    /// line is, is left out. Returns how many lines were written.
    pub async fn publish(&self, lines: &[Line], now: i64) -> Result<u64> {
        if lines.is_empty() {
            return Ok(0);
        }
        let mut db = self.db.lock().await;
        let mut all = db.begin().await?;
        // Recorded time goes forward with the cursor, whatever the clock
        // does, so that "as of" cuts the lines at one place.
        let latest: Option<i64> = sqlx::query("SELECT max(recorded_at) FROM lines")
            .fetch_one(&mut *all)
            .await?
            .get(0);
        let recorded_at = now.max(latest.unwrap_or(i64::MIN));
        let mut written = 0;
        for line in lines {
            let key = serde_json::to_string(&line.key)?;
            let record = serde_json::to_string(&line.record)?;
            let before = sqlx::query(
                "SELECT op, record, revision FROM lines WHERE feed = ? AND key = ? \
                 ORDER BY cursor DESC LIMIT 1",
            )
            .bind(line.feed)
            .bind(&key)
            .fetch_optional(&mut *all)
            .await?;
            let op = if line.retired { "retire" } else { "upsert" };
            if before.is_none() && line.retired {
                // Nothing was said of it, so there is nothing to let go.
                continue;
            }
            if let Some(before) = before {
                let same = before.get::<String, _>(0) == op
                    && (line.retired || before.get::<String, _>(1) == record);
                let earlier = before
                    .get::<Option<i64>, _>(2)
                    .zip(line.revision)
                    .is_some_and(|(newest, this)| this <= newest);
                if same || earlier {
                    continue;
                }
            }
            sqlx::query(
                "INSERT INTO lines (feed, key, op, recorded_at, effective_at, record, revision) \
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(line.feed)
            .bind(&key)
            .bind(op)
            .bind(recorded_at)
            .bind(line.effective_at)
            .bind(&record)
            .bind(line.revision)
            .execute(&mut *all)
            .await?;
            written += 1;
        }
        all.commit().await?;
        Ok(written)
    }

    /// The lines of a feed after a cursor, in order, `limit` at most.
    pub async fn changes(&self, feed: &str, after: i64, limit: usize) -> Result<Page> {
        let mut db = self.db.lock().await;
        let rows = sqlx::query(
            "SELECT cursor, feed, op, recorded_at, effective_at, key, record FROM lines \
             WHERE feed = ? AND cursor > ? ORDER BY cursor LIMIT ?",
        )
        .bind(feed)
        .bind(after)
        .bind(limit as i64 + 1)
        .fetch_all(&mut *db)
        .await?;
        let mut lines: Vec<Stored> = rows.iter().map(stored).collect();
        let more = lines.len() > limit;
        lines.truncate(limit);
        Ok(Page {
            feed: feed.to_string(),
            cursor: lines.last().map_or(after, |line| line.cursor),
            lines,
            more,
        })
    }

    /// The newest line of each key of a feed, as it was at `as_of` where
    /// that is given, leaving out what had not been published for
    /// [`SNAPSHOT_DAYS`] by then.
    pub async fn snapshot(&self, feed: &str, as_of: Option<i64>, now: i64) -> Result<Page> {
        let mut db = self.db.lock().await;
        // One sequence runs through every feed, so the cursor a snapshot
        // is consistent with is the newest of any of them.
        let cursor: Option<i64> = match as_of {
            Some(as_of) => sqlx::query("SELECT max(cursor) FROM lines WHERE recorded_at <= ?")
                .bind(as_of)
                .fetch_one(&mut *db)
                .await?
                .get(0),
            None => sqlx::query("SELECT max(cursor) FROM lines")
                .fetch_one(&mut *db)
                .await?
                .get(0),
        };
        let cursor = cursor.unwrap_or(0);
        let since = as_of.unwrap_or(now).saturating_sub(SNAPSHOT_DAYS * DAY);
        let rows = sqlx::query(
            "SELECT l.cursor, l.feed, l.op, l.recorded_at, l.effective_at, l.key, l.record \
             FROM lines l JOIN (\
                SELECT max(cursor) AS newest FROM lines \
                WHERE feed = ? AND cursor <= ? GROUP BY key\
             ) n ON l.cursor = n.newest \
             WHERE l.recorded_at > ? ORDER BY l.cursor",
        )
        .bind(feed)
        .bind(cursor)
        .bind(since)
        .fetch_all(&mut *db)
        .await?;
        Ok(Page {
            feed: feed.to_string(),
            lines: rows.iter().map(stored).collect(),
            cursor,
            more: false,
        })
    }
}

fn stored(row: &sqlx::sqlite::SqliteRow) -> Stored {
    Stored {
        cursor: row.get(0),
        feed: row.get(1),
        op: row.get(2),
        recorded_at: row.get(3),
        effective_at: row.get(4),
        key: row.get(5),
        record: row.get(6),
    }
}

/// A time as every line gives it: `2026-12-09T12:01:00.000000Z`.
pub fn time(micros: i64) -> String {
    match chrono::DateTime::from_timestamp_micros(micros) {
        Some(time) => time.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
        None => String::new(),
    }
}

/// A date or a time from a query, in microseconds. A time without a zone
/// is UTC, and a date alone is its first instant.
pub fn parse_time(text: &str) -> Option<i64> {
    use chrono::{DateTime, NaiveDate, NaiveDateTime};
    if let Ok(time) = DateTime::parse_from_rfc3339(text) {
        return Some(time.timestamp_micros());
    }
    for form in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"] {
        if let Ok(time) = NaiveDateTime::parse_from_str(text, form) {
            return Some(time.and_utc().timestamp_micros());
        }
    }
    let date = NaiveDate::parse_from_str(text, "%Y-%m-%d").ok()?;
    Some(date.and_hms_opt(0, 0, 0)?.and_utc().timestamp_micros())
}

impl Page {
    /// The page as JSON Lines: each line, then the trailer. A response
    /// without its trailer was cut short.
    pub fn body(&self) -> String {
        let mut body = String::new();
        let feed = Value::from(self.feed.as_str());
        for line in &self.lines {
            body.push_str(&format!(
                "{{\"feed\":{feed},\"v\":{VERSION},\"cursor\":\"{}\",\"op\":\"{}\",\
                 \"recorded_at\":\"{}\",\"effective_at\":\"{}\",\"key\":{},\"record\":{}}}\n",
                line.cursor,
                line.op,
                time(line.recorded_at),
                time(line.effective_at),
                line.key,
                line.record,
            ));
        }
        body.push_str(&format!(
            "{{\"feed\":{feed},\"v\":{VERSION},\"trailer\":true,\"cursor\":\"{}\",\
             \"count\":{},\"more\":{}}}\n",
            self.cursor,
            self.lines.len(),
            self.more,
        ));
        body
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const T: i64 = 1_800_000_000_000_000;

    fn line(feed: &'static str, key: &str, value: i64) -> Line {
        Line {
            feed,
            key: json!({ "uid": key }),
            effective_at: T - 5,
            record: json!({ "uid": key, "value": value, "other": null }),
            revision: None,
            retired: false,
        }
    }

    /// What a reader holds after applying lines to what it held.
    fn apply(held: &mut std::collections::BTreeMap<String, String>, lines: &[Stored]) {
        for line in lines {
            held.insert(line.key.clone(), line.record.clone());
        }
    }

    #[tokio::test]
    async fn a_snapshot_and_the_changes_after_it_are_the_later_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let feeds = Feeds::open(dir.path()).await.unwrap();
        let empty = feeds.snapshot(EVENTS, None, T).await.unwrap();
        assert_eq!((empty.lines.len(), empty.cursor, empty.more), (0, 0, false));

        let first = [
            line(EVENTS, "a", 1),
            line(SERIES, "s", 7),
            line(EVENTS, "b", 1),
        ];
        assert_eq!(feeds.publish(&first, T).await.unwrap(), 3);
        let snapshot = feeds.snapshot(EVENTS, None, T).await.unwrap();
        // The cursor is the newest of any feed's, and the lines are this
        // feed's alone.
        assert_eq!(snapshot.cursor, 3);
        assert_eq!(
            snapshot.lines.iter().map(|l| l.cursor).collect::<Vec<_>>(),
            [1, 3]
        );

        // The same again is nothing; a record that changed is a line.
        let second = [
            line(EVENTS, "a", 1),
            line(EVENTS, "a", 2),
            line(EVENTS, "c", 1),
        ];
        assert_eq!(feeds.publish(&second, T + 10).await.unwrap(), 2);
        let changes = feeds
            .changes(EVENTS, snapshot.cursor, MOST_LINES)
            .await
            .unwrap();
        assert_eq!(
            (changes.lines.len(), changes.cursor, changes.more),
            (2, 5, false)
        );

        let mut held = Default::default();
        apply(&mut held, &snapshot.lines);
        apply(&mut held, &changes.lines);
        let later = feeds.snapshot(EVENTS, None, T + 10).await.unwrap();
        let mut wanted = Default::default();
        apply(&mut wanted, &later.lines);
        assert_eq!(held, wanted);
        assert_eq!(held.len(), 3);

        // As it was: before the second publishing, and before anything.
        let then = feeds.snapshot(EVENTS, Some(T + 5), T + 10).await.unwrap();
        assert_eq!(then.lines, snapshot.lines);
        assert_eq!(then.cursor, 3);
        let never = feeds.snapshot(EVENTS, Some(T - 1), T + 10).await.unwrap();
        assert_eq!((never.lines.len(), never.cursor), (0, 0));

        // Asked again from an old cursor, the same lines; and by pages.
        let again = feeds
            .changes(EVENTS, snapshot.cursor, MOST_LINES)
            .await
            .unwrap();
        assert_eq!(again, changes);
        let page = feeds.changes(EVENTS, 0, 2).await.unwrap();
        assert_eq!((page.lines.len(), page.cursor, page.more), (2, 3, true));
        let rest = feeds.changes(EVENTS, page.cursor, 2).await.unwrap();
        assert_eq!((rest.lines.len(), rest.cursor, rest.more), (2, 5, false));
        let none = feeds.changes(EVENTS, 99, 2).await.unwrap();
        assert_eq!((none.lines.len(), none.cursor, none.more), (0, 99, false));
    }

    #[tokio::test]
    async fn a_record_that_is_over_is_retired_once() {
        let dir = tempfile::tempdir().unwrap();
        let feeds = Feeds::open(dir.path()).await.unwrap();
        // A record that is over is retired once, and one never told of is
        // not retired at all. Told of again after, it is there again.
        let over = |key: &str| Line {
            retired: true,
            ..line(DETECTIONS, key, 1)
        };
        assert_eq!(feeds.publish(&[over("never")], T + 2).await.unwrap(), 0);
        let case = [line(DETECTIONS, "c", 1), over("c"), over("c")];
        assert_eq!(feeds.publish(&case, T + 2).await.unwrap(), 2);
        let said = feeds.changes(DETECTIONS, 0, 10).await.unwrap();
        let ops: Vec<&str> = said.lines.iter().map(|line| line.op.as_str()).collect();
        assert_eq!(ops, ["upsert", "retire"]);
        let held = feeds.snapshot(DETECTIONS, None, T + 2).await.unwrap();
        assert_eq!(held.lines.len(), 1);
        assert_eq!(held.lines[0].op, "retire");
        assert_eq!(
            feeds
                .publish(&[line(DETECTIONS, "c", 1)], T + 2)
                .await
                .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn lines_are_kept_across_a_restart_and_old_records_leave_the_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        {
            let feeds = Feeds::open(dir.path()).await.unwrap();
            feeds.publish(&[line(EVENTS, "a", 1)], T).await.unwrap();
        }
        let feeds = Feeds::open(dir.path()).await.unwrap();
        // The clock went back: recorded time does not.
        feeds
            .publish(&[line(EVENTS, "b", 1)], T - 100)
            .await
            .unwrap();
        let all = feeds.changes(EVENTS, 0, MOST_LINES).await.unwrap();
        assert_eq!(all.lines.len(), 2);
        assert_eq!(all.lines[1].recorded_at, T);
        // Told of twice after a crash, published once.
        assert_eq!(
            feeds.publish(&[line(EVENTS, "a", 1)], T + 1).await.unwrap(),
            0
        );
        // And where tellings are numbered, an earlier one than the newest
        // published is not published after it.
        let telling = |revision: i64| Line {
            revision: Some(revision),
            ..line(EVENTS, "t", revision)
        };
        let told = [telling(1), telling(2), telling(1), telling(2), telling(3)];
        assert_eq!(feeds.publish(&told, T + 2).await.unwrap(), 3);
        feeds.publish(&[line(EVENTS, "b", 1)], T + 3).await.unwrap();

        let late = T + (SNAPSHOT_DAYS + 1) * DAY;
        feeds.publish(&[line(EVENTS, "c", 1)], late).await.unwrap();
        let snapshot = feeds.snapshot(EVENTS, None, late).await.unwrap();
        assert_eq!(snapshot.lines.len(), 1);
        assert_eq!(snapshot.cursor, 6);
        // And are still in the changes.
        let all = feeds.changes(EVENTS, 0, MOST_LINES).await.unwrap();
        assert_eq!(all.lines.len(), 6);
    }

    #[tokio::test]
    async fn a_page_is_lines_and_a_trailer() {
        let dir = tempfile::tempdir().unwrap();
        let feeds = Feeds::open(dir.path()).await.unwrap();
        feeds.publish(&[line(EVENTS, "a\"b", 1)], T).await.unwrap();
        let body = feeds.snapshot(EVENTS, None, T).await.unwrap().body();
        let lines: Vec<Value> = body
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(
            lines,
            [
                json!({
                    "feed": "events", "v": 1, "cursor": "1", "op": "upsert",
                    "recorded_at": "2027-01-15T08:00:00.000000Z",
                    "effective_at": "2027-01-15T07:59:59.999995Z",
                    "key": {"uid": "a\"b"},
                    "record": {"uid": "a\"b", "value": 1, "other": null},
                }),
                json!({"feed": "events", "v": 1, "trailer": true, "cursor": "1", "count": 1, "more": false}),
            ]
        );
        assert!(body.ends_with('\n'));
    }

    #[test]
    fn a_series_line_is_one_stretch_of_one_series() {
        let hour = 3_600_000_000;
        let start = 1_798_675_200_000_000;
        let dataset = dataset_line("sshd", start, 412);
        assert_eq!(dataset.feed, SERIES);
        assert_eq!(
            dataset.key,
            json!({"series": "dataset:sshd", "start": "2026-12-31T00:00:00.000000Z"})
        );
        assert_eq!(
            dataset.record,
            json!({
                "series": "dataset:sshd", "kind": "dataset", "name": "sshd", "of": null,
                "start": "2026-12-31T00:00:00.000000Z", "end": "2026-12-31T01:00:00.000000Z",
                "count": 412, "usual": null, "spread": null,
            })
        );
        let names = ["host".to_string()];
        let point = helios_derive::rate::Point {
            key: vec!["web-1".to_string()],
            start,
            end: start + hour,
            events: 9,
            usual: Some(1.04166),
            spread: Some(1.0206207),
        };
        let rate = rate_line("sshd/failures_departed", names.iter(), &point);
        assert_eq!(rate.effective_at, start);
        assert_eq!(
            rate.record,
            json!({
                "series": "rate:sshd/failures_departed:host=web-1", "kind": "rate",
                "name": "sshd/failures_departed", "of": {"host": "web-1"},
                "start": "2026-12-31T00:00:00.000000Z", "end": "2026-12-31T01:00:00.000000Z",
                "count": 9, "usual": 1.042, "spread": 1.021,
            })
        );
        // The same fields on both, absent or not.
        let fields = |line: &Line| {
            line.record
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(fields(&dataset), fields(&rate));
    }

    #[test]
    fn a_time_asked_for_is_a_date_or_a_time() {
        let midnight = 1_798_675_200_000_000;
        assert_eq!(parse_time("2026-12-31"), Some(midnight));
        assert_eq!(parse_time("2026-12-31T00:00:00Z"), Some(midnight));
        assert_eq!(parse_time("2026-12-31T00:00:00"), Some(midnight));
        assert_eq!(parse_time("2026-12-31T01:00:00+01:00"), Some(midnight));
        assert_eq!(
            parse_time("2026-12-31T00:00:00.5"),
            Some(midnight + 500_000)
        );
        assert_eq!(parse_time("yesterday"), None);
        assert_eq!(time(midnight), "2026-12-31T00:00:00.000000Z");
    }
}
