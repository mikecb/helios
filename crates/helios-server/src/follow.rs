//! Following what the other nodes of a store commit (DESIGN 15).
//!
//! Where several nodes write one store, the one that keeps it decides for
//! all: its rules, its indicators, its derivations and its graph are the
//! store's. The others take records, make them events and commit them. The
//! keeper learns of those events from the tables, a commit at a time, and
//! writes each commit it is about to take into its own log as a record of
//! a kind nobody can send. From there a followed commit is a segment's
//! worth of events like any other: taken once, made up for after a crash
//! by the log, and never kept a second time.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};
use helios_store::follow::{Added, Commit, Through};
use helios_types::{Format, Record};
use serde::{Deserialize, Serialize};

/// The source a record of a followed commit is said to be from.
const SOURCE: &str = "helios";

/// What a record of the log says of a commit to be taken.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Told {
    pub table: String,
    /// The node that made the commit.
    pub node: String,
    /// Whether that node ran the rules over these rows as it took them.
    #[serde(default)]
    pub decided: bool,
    pub files: Vec<Added>,
    /// How far the table is followed once this is in the log.
    pub through: Through,
}

impl Told {
    pub fn of(table: &str, commit: Commit) -> Self {
        Told {
            table: table.to_string(),
            node: commit.node,
            decided: commit.decided,
            files: commit.files,
            through: commit.through,
        }
    }

    /// The record that says so, for the dataset whose table it is.
    pub fn record(&self, dataset: &str, now: i64) -> Record {
        Record {
            dataset: dataset.to_string(),
            source: SOURCE.to_string(),
            received_at: now,
            format: Format::Follow,
            body: serde_json::to_vec(self)
                .expect("names and numbers are JSON")
                .into(),
        }
    }

    pub fn read(record: &Record) -> Result<Self> {
        serde_json::from_slice(&record.body).context("a record of a followed commit")
    }
}

/// How far each table has been followed, kept in the data directory.
///
/// The file is behind the log by at most the commits written to the log
/// since it was saved, and the log says of each how far it reaches: what
/// is replayed at start brings this up to date before anything is
/// followed again.
pub struct Followed {
    path: PathBuf,
    held: Mutex<Held>,
    /// One look at a time: two at once would each take the same commits.
    turn: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct Held {
    through: HashMap<String, Through>,
    /// Nothing was kept here before: this node has not followed this
    /// store, and starts from where each table is.
    new: bool,
    changed: bool,
}

impl Followed {
    pub fn open(dir: &Path) -> Result<Self> {
        let path = dir.join("followed.json");
        let held = match std::fs::read(&path) {
            Ok(bytes) => Held {
                through: serde_json::from_slice(&bytes)
                    .with_context(|| format!("reading {}", path.display()))?,
                ..Held::default()
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Held {
                new: true,
                ..Held::default()
            },
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        Ok(Followed {
            path,
            held: Mutex::new(held),
            turn: tokio::sync::Mutex::new(()),
        })
    }

    /// How far a table has been followed: nothing, if it never was.
    pub fn through(&self, table: &str) -> Option<Through> {
        self.held.lock().unwrap().through.get(table).copied()
    }

    /// Whether this node has never followed this store.
    pub fn is_new(&self) -> bool {
        self.held.lock().unwrap().new
    }

    pub fn reached(&self, table: &str, through: Through) {
        let mut held = self.held.lock().unwrap();
        if held.through.insert(table.to_string(), through) != Some(through) {
            held.changed = true;
        }
    }

    /// Writes down how far each table is followed, if that has changed.
    pub fn save(&self) -> Result<()> {
        let bytes = {
            let mut held = self.held.lock().unwrap();
            if !held.changed && !held.new {
                return Ok(());
            }
            held.changed = false;
            held.new = false;
            serde_json::to_vec(&held.through).expect("names and numbers are JSON")
        };
        let new = self.path.with_extension("new");
        std::fs::write(&new, bytes).with_context(|| format!("writing {}", new.display()))?;
        std::fs::rename(&new, &self.path)
            .with_context(|| format!("writing {}", self.path.display()))
    }
}

impl crate::process::Core {
    /// Where a node that has not followed this store before begins: at
    /// each table as it is now, at start. What the others committed before
    /// was decided on by whoever decided then, or by nobody.
    ///
    /// Where the deciding is shared there is more to follow than events,
    /// and it begins at start too. What a node makes of derived events
    /// others made is not made of those from before it read them. And the
    /// leading node has just read the graph and what signals add up to
    /// from their tables, whole: it follows both from there, every time
    /// it starts. So the edges and the signals other nodes kept while it
    /// was stopped are in the graph and the cases, and were never asked
    /// about by its baselines and patterns.
    pub fn begin_following(&self) -> Result<()> {
        if !self.decides || !self.store.shared() {
            return Ok(());
        }
        let now = |table: &str| self.store.followed_to(table).unwrap_or(FROM_THE_FIRST);
        let new = self.followed.is_new();
        let routes = self.routes.read().unwrap().clone();
        for (table, _) in self.to_follow() {
            let of_events = routes.targets.iter().any(|t| t.table == table);
            let read_at_start = table == helios_store::SIGNALS || table == helios_graph::EDGES;
            let begin = match of_events {
                true => new,
                false => read_at_start || self.followed.through(&table).is_none(),
            };
            if begin {
                self.followed.reached(&table, now(&table));
            }
        }
        self.followed.save()
    }

    /// The tables this node follows, each with the dataset its rows are
    /// of: those of events, always; and, where the deciding is shared,
    /// those of derived events that something here reads or that this
    /// node publishes, and at the node that leads those of signals and of
    /// edges.
    fn to_follow(&self) -> Vec<(String, String)> {
        let routes = self.routes.read().unwrap().clone();
        let mut all: Vec<(String, String)> = routes
            .targets
            .iter()
            .map(|target| (target.table.clone(), target.dataset.clone()))
            .collect();
        if self.share.is_whole() {
            return all;
        }
        let published = self.derivations.published();
        for place in self.derivations.places() {
            let wanted = self.derivations.reads(&place.dataset)
                || (self.leads && published.contains_key(&place.dataset));
            if wanted && !all.iter().any(|(table, _)| *table == place.table) {
                all.push((place.table, place.dataset));
            }
        }
        if self.leads {
            for table in [helios_store::SIGNALS, helios_graph::EDGES] {
                all.push((table.to_string(), table.to_string()));
            }
        }
        all
    }

    /// Writes into this node's log the commits other nodes have made since
    /// it last looked, for it to decide on their events. Returns how many.
    ///
    /// Only the node that decides does, and only where there can be other
    /// nodes. A commit is in the log before the table is said to be
    /// followed through it, and the log says so again at the next start,
    /// so a commit is taken once whenever Helios stops.
    pub async fn follow(&self, ingest: &helios_ingest::Ingest) -> Result<usize> {
        if !self.decides || !self.store.shared() {
            return Ok(0);
        }
        let _turn = self.followed.turn.lock().await;
        self.others.store(
            self.store.written_by_others(),
            std::sync::atomic::Ordering::Relaxed,
        );
        let mut taken = 0;
        let mut failed = None;
        for (table, dataset) in self.to_follow() {
            let table = table.as_str();
            let through = match self.followed.through(table) {
                Some(through) => through,
                // A table that has come to be since this node began.
                None => FROM_THE_FIRST,
            };
            if self
                .store
                .followed_to(table)
                .is_none_or(|now| now == through)
            {
                continue;
            }
            let (commits, now) = match self.store.others_since(table, through).await {
                Ok(found) => found,
                Err(e) => {
                    failed.get_or_insert(e.context(format!(
                        "reading what other nodes committed to the table {table}"
                    )));
                    continue;
                }
            };
            let mut all = true;
            for commit in commits.into_iter().filter(|c| !c.files.is_empty()) {
                let told = Told::of(table, commit);
                let record = told.record(&dataset, helios_types::now_micros());
                if let Err(e) = ingest.submit(vec![record]).await {
                    failed.get_or_insert(anyhow::anyhow!(
                        "writing a commit to the table {table} into the log: {e:?}"
                    ));
                    all = false;
                    break;
                }
                self.followed.reached(table, told.through);
                taken += 1;
                // A long way behind, not all at the end.
                if taken % 16 == 0 {
                    self.followed.save()?;
                }
            }
            if all && let Some(now) = now {
                self.followed.reached(table, now);
            }
        }
        self.followed.save()?;
        match failed {
            Some(e) => Err(e),
            None => Ok(taken),
        }
    }
}

/// From before anything: a table followed through this is followed from
/// its first commit.
pub const FROM_THE_FIRST: Through = Through {
    snapshot: i64::MIN,
    at_ms: i64::MIN,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_followed_is_kept_and_a_record_says_what_it_was_made_to() {
        let dir = tempfile::tempdir().unwrap();
        let followed = Followed::open(dir.path()).unwrap();
        assert!(followed.is_new() && followed.through("sshd").is_none());
        let through = Through {
            snapshot: 7,
            at_ms: 1_000,
        };
        followed.reached("sshd", through);
        followed.save().unwrap();
        let again = Followed::open(dir.path()).unwrap();
        assert!(!again.is_new());
        assert_eq!(again.through("sshd"), Some(through));

        let told = Told {
            table: "sshd".into(),
            node: "another".into(),
            decided: true,
            files: vec![Added {
                file: "s3://bucket/sshd/data/a.parquet".into(),
                rows: 3,
            }],
            through,
        };
        let record = told.record("sshd", 5);
        assert_eq!(record.format, Format::Follow);
        assert_eq!(Told::read(&record).unwrap(), told);
    }
}
