//! Processing: log segments to rows in the store's tables, and flushing.
//!
//! Each record is parsed, sent to its table (see `route`), and there made a
//! row: an event, by its dataset's mapping, or a plain record where its
//! dataset has none.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, anyhow, bail};
use arrow::array::RecordBatch;
use futures::{FutureExt, StreamExt};
use helios_ingest::Segment;
use helios_map::{Mapper, STACK_BYTES};
use helios_parse::{Parsed, parse};
use helios_store::{
    Compacted, Compaction, RECORDS, Retention, SIGNALS, Store, Tidied, TimeBounds, build_batch,
    conform,
};
use helios_types::{Format, Record, now_micros};
use helios_wal::{Wal, WalError};
use tokio::sync::{Notify, mpsc, watch};

use crate::coverage::{self, Coverage};
use crate::derive::Derivations;
use crate::detect::Detections;
use crate::route::{self, Routes, Target};

#[derive(Default)]
pub struct ServerStats {
    pub processed_records: AtomicU64,
    pub parse_errors: AtomicU64,
    pub replayed_segments: AtomicU64,
    pub damaged_segments: AtomicU64,
    /// Tables stepped back at start to a commit that is all on the disk.
    pub stepped_back: AtomicU64,
    /// Tables found at start with files missing, and left as they were.
    pub damaged_tables: AtomicU64,
    pub flushes: AtomicU64,
    pub flush_failures: AtomicU64,
    pub flushed_rows: AtomicU64,
    pub flushed_files: AtomicU64,
    pub flushed_bytes: AtomicU64,
    pub last_flush_millis: AtomicU64,
    pub expired_snapshots: AtomicU64,
    pub removed_files: AtomicU64,
    pub removed_bytes: AtomicU64,
    pub tidy_failures: AtomicU64,
    /// Tables found, on asking the catalog, to have been made or moved on
    /// by another node; and times the asking failed.
    pub refreshed_tables: AtomicU64,
    pub refresh_failures: AtomicU64,
    /// Commits of other nodes taken from the tables for this one to decide
    /// on, the rows they brought, and what of them could not be read.
    pub followed_commits: AtomicU64,
    pub followed_rows: AtomicU64,
    /// Of those, the rows this node read: all of a file it decides the
    /// rules over, and otherwise those marked as wanted by its share.
    pub followed_rows_read: AtomicU64,
    pub follow_failures: AtomicU64,
    /// Hours of tables whose small files were merged, the files read and
    /// written, and their sizes.
    pub compacted_hours: AtomicU64,
    pub compacted_files_in: AtomicU64,
    pub compacted_files_out: AtomicU64,
    pub compacted_bytes_in: AtomicU64,
    pub compacted_bytes_out: AtomicU64,
    pub compaction_failures: AtomicU64,
    /// From a record's receipt to its being visible to queries, for the oldest
    /// record of the last segment processed, and the most seen since start.
    pub receipt_to_queryable_micros: AtomicU64,
    pub max_receipt_to_queryable_micros: AtomicU64,
    /// The same, summed over every segment processed, for a mean.
    pub sum_receipt_to_queryable_micros: AtomicU64,
    pub processed_segments: AtomicU64,
    /// The sources known, and those of them that have gone silent, as of
    /// the last look.
    pub coverage_sources: AtomicU64,
    pub silent_sources: AtomicU64,
    /// Signals made, and batches of events whose signals could not be.
    pub signals: AtomicU64,
    pub signal_failures: AtomicU64,
    /// Events the derivations made.
    pub derived_events: AtomicU64,
    /// Lines published in the feeds, and times publishing failed.
    pub feed_lines: AtomicU64,
    pub feed_failures: AtomicU64,
}

pub struct Core {
    pub store: Arc<Store>,
    /// Where records go. Changed only when nothing in the log was sent by
    /// the routes there were: at start, and by `take_up_packs`.
    pub routes: RwLock<Arc<Routes>>,
    /// The directory of packs, if there is one.
    pub packs: Option<std::path::PathBuf>,
    /// Held while a segment is made rows, and while the routes are changed,
    /// so that no segment is routed by some of each.
    pub gate: tokio::sync::Mutex<()>,
    /// Held for the whole of a flush, so that what the derivations hold is
    /// written in the order it was taken. Taken before `gate`, never after.
    pub flushing: tokio::sync::Mutex<()>,
    /// The newest log segment made rows.
    pub routed: std::sync::Mutex<Option<u64>>,
    /// The columns every event has, for queries over all of them.
    pub every_event: arrow::datatypes::Fields,
    pub wal: Wal,
    /// Who is being heard from.
    pub coverage: Coverage,
    /// The detections, and which of them are on.
    pub detections: Detections,
    /// The graph patterns, and which of them are on.
    pub patterns: crate::patterns::Patterns,
    /// The models the packs hold, and which are on.
    pub models: crate::models::Models,
    /// What turns texts into numbers for those that weigh texts.
    pub embedder: crate::embedder::Embedder,
    /// The most memory the query that reads a model's events may use.
    pub model_memory_bytes: usize,
    /// The derivations, and what each holds.
    pub derivations: Arc<Derivations>,
    /// What history has been taken in, after it happened.
    pub history: crate::history::History,
    /// What is published for the systems beside Helios.
    pub feeds: Arc<crate::feeds::Feeds>,
    /// The table of edges, in memory.
    pub graph: crate::graph::Edges,
    /// What Nomos says the estate is, as last read.
    pub nomos: Arc<crate::nomos::Nomos>,
    /// Alerts and cases, and what the signals on each entity add up to.
    pub cases: crate::cases::Cases,
    /// Where to say that a feed has something to read now.
    pub nudges: Arc<crate::nudge::Nudges>,
    /// The rings that stand, as last found.
    pub rings: Arc<crate::rings::Rings>,
    /// What somebody says is bad, to be looked for in every event.
    pub indicators: Arc<crate::indicators::Indicators>,
    /// The people Helios knows: nobody, where it was told of none.
    pub people: Arc<crate::people::People>,
    pub stats: ServerStats,
    pub time_bounds: TimeBounds,
    pub flush_bytes: usize,
    pub flush_now: Notify,
    /// What this node does of all that Helios does.
    pub roles: crate::Roles,
    /// Whether this node decides: runs the rules and the indicators over
    /// events, and the derivations. The node that keeps a store does, and
    /// so does any that was given a share of the deciding (DESIGN 15).
    pub decides: bool,
    /// Whether it leads: is the node that decides and keeps the store.
    /// The graph, the rings, the patterns, the cases and the feeds are
    /// its, whoever made the edges and the signals they are of, and
    /// people turn detections on at it.
    pub leads: bool,
    /// This node's part of the deciding: all of it, unless it was given
    /// a share.
    pub share: helios_types::Share,
    /// What was last said or heard of what is on.
    pub said: crate::said::Said,
    /// In how many parts the deciding is shared, as this node knows it:
    /// by its own share if it has one, and otherwise as the leading node
    /// says. One, where it is not shared or this node has not heard.
    pub parts: std::sync::atomic::AtomicU32,
    /// Which of those parts the leading node has, the first being 1, and
    /// 0 while that is not known.
    pub leader: std::sync::atomic::AtomicU32,
    /// How far each table has been followed for what others commit.
    pub followed: crate::follow::Followed,
    /// How long after it happened another node's event may reach this
    /// one, in microseconds: the derivations' clock is held back by it
    /// while other nodes write the store.
    pub follow_slack: i64,
    /// Whether other nodes write the store, as last looked.
    pub others: std::sync::atomic::AtomicBool,
    /// A time everything this node received by has been taken: made
    /// events of, and looked through. The search backwards for an
    /// indicator waits for it to pass when the indicator took effect.
    pub taken_through: std::sync::atomic::AtomicI64,
}

impl Core {
    /// Replays log segments the table does not cover. Returns the number the
    /// next new segment should take.
    pub async fn recover(&self) -> Result<u64> {
        // What each table has committed of the log. A crash between a commit
        // and the removal of the segments it covered leaves them behind, and
        // a segment may be in one table and not yet in another, so a table is
        // given a segment's records only if it does not have them.
        let committed: HashMap<String, Option<u64>> = self
            .store
            .tables()
            .into_iter()
            .map(|t| (t.name, t.wal_seq))
            .collect();
        let wal = self.wal.clone();
        let pending = tokio::task::spawn_blocking(move || wal.segments()).await??;

        // Numbers are never used twice, even where every segment is gone.
        let mut last = committed.values().flatten().copied().max().unwrap_or(0);
        // The segments at the front of the log that gave no table anything:
        // every record of theirs was already committed.
        let mut held_through = None;
        let mut all_held_so_far = true;
        for seq in pending {
            let wal = self.wal.clone();
            match tokio::task::spawn_blocking(move || wal.read(seq)).await? {
                Ok(records) => {
                    let (rows, taken) = self
                        .append(Segment { seq, records }, Some(&committed))
                        .await?;
                    // A segment the tables hold and the derivations have
                    // not taken stays in the log until what they now hold
                    // of it is kept.
                    if rows == 0 && !taken && all_held_so_far {
                        held_through = Some(seq);
                        last = last.max(seq);
                        continue;
                    }
                    all_held_so_far = false;
                    self.stats.replayed_segments.fetch_add(1, Ordering::Relaxed);
                    // A long log must not be held in memory whole.
                    if self.store.buffered().bytes >= self.flush_bytes {
                        self.flush().await?;
                    }
                }
                Err(WalError::Damaged { reason, .. }) => {
                    // Its records were acknowledged and cannot be read back.
                    // Set it aside and say so, so the rest are not held up.
                    let wal = self.wal.clone();
                    let kept = tokio::task::spawn_blocking(move || wal.quarantine(seq)).await??;
                    tracing::error!(seq, reason, kept = %kept.display(), "a log segment is damaged; its records are lost");
                    self.stats.damaged_segments.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => return Err(e.into()),
            }
            last = last.max(seq);
        }
        if let Some(seq) = held_through {
            let wal = self.wal.clone();
            tokio::task::spawn_blocking(move || wal.remove_through(seq))
                .await?
                .context("removing log segments the tables already hold")?;
        }
        // Every segment there was has now been routed.
        *self.routed.lock().unwrap() = Some(last);
        Ok(last + 1)
    }

    /// Takes segments as they become durable until the log writer stops.
    pub async fn process(self: Arc<Self>, mut segments: mpsc::Receiver<Segment>) {
        let mut idle = tokio::time::interval(IDLE_LOOK);
        idle.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            // A segment that is waiting is taken before the clock is
            // looked at: while there are any, the time that has passed for
            // the derivations is the time of the records they have seen.
            let segment = tokio::select! {
                biased;
                segment = segments.recv() => segment,
                _ = idle.tick() => {
                    // Nothing waits, and a record received is in a
                    // segment within the log writer's linger of that.
                    self.taken_through.fetch_max(
                        now_micros() - IDLE_SLACK.as_micros() as i64,
                        Ordering::Relaxed,
                    );
                    self.close_windows().await;
                    continue;
                }
            };
            let Some(segment) = segment else {
                return;
            };
            let seq = segment.seq;
            let oldest = segment.records.iter().map(|r| r.received_at).min();
            let held = self.gate.lock().await;
            if let Err(e) = self.append(segment, None).await {
                // Going on would let a later commit cover this segment and
                // remove it from the log. Stopping leaves it there to replay.
                tracing::error!(seq, error = %e, "could not process a log segment; stopping");
                return;
            }
            *self.routed.lock().unwrap() = Some(seq);
            drop(held);
            // Segments are taken in the order they were written, so what
            // was received a while before this one's oldest is in it or
            // in one before.
            if let Some(oldest) = oldest {
                self.taken_through
                    .fetch_max(oldest - IDLE_SLACK.as_micros() as i64, Ordering::Relaxed);
            }
            let buffered = self.store.buffered().bytes;
            if buffered >= self.flush_bytes.saturating_mul(2) {
                let _ = self.flush().await;
            } else if buffered >= self.flush_bytes {
                self.flush_now.notify_one();
            }
        }
    }

    /// Closes the windows of the derivations that are over by the clock,
    /// when no segment is waiting to say what time it is. A record received
    /// is in a segment within the log writer's linger of that, so the clock
    /// less [`IDLE_SLACK`] is a time everything received by has been taken.
    async fn close_windows(&self) {
        if self.derivations.is_empty() || !self.decides {
            return;
        }
        let _held = self.gate.lock().await;
        let derive = self.derivations.clone();
        let bounds = self.time_bounds;
        let now = now_micros() - IDLE_SLACK.as_micros() as i64 - self.slack();
        let running = self.detections.running();
        let Some(signals_schema) = self.store.schema(SIGNALS) else {
            tracing::error!("the table of signals is always there, and is not");
            return;
        };
        let published = derive.published();
        let schema = signals_schema.clone();
        let made = tokio::task::spawn_blocking(move || {
            let signals_schema = schema;
            let (mut batches, mut found) = (Vec::new(), Found::default());
            let mut lines = Vec::new();
            for told in derive.close(now, bounds) {
                publish_events(&published, &told, &mut lines);
                if let Some(set) = running.set(&told.dataset) {
                    match set.signals(&told.batch, &signals_schema, now_micros()) {
                        Ok(Some(signals)) => {
                            let signals = derive.name_entities(&told.dataset, signals);
                            found.signals += signals.num_rows() as u64;
                            batches.push((SIGNALS.to_string(), signals));
                        }
                        Ok(None) => {}
                        Err(e) => {
                            found.failures += 1;
                            tracing::error!(
                                dataset = told.dataset,
                                "the signals of a batch of derived events could not be made: {e:#}"
                            );
                        }
                    }
                }
                found.derived += told.batch.num_rows() as u64;
                batches.push((told.table, told.batch));
            }
            lines.extend(derive.series());
            (batches, found, lines)
        })
        .await;
        match made {
            Ok((mut made, mut found, lines)) => {
                // The graph is the leading node's. Another that decides
                // keeps the edges it makes, for that one to read.
                let edges = match self.leads {
                    true => edges_among(&made),
                    false => Vec::new(),
                };
                // What the baselines find of the edges, before the graph
                // has them.
                for batch in &edges {
                    if let Some(signals) = self.graph.judge(batch, &signals_schema, now_micros()) {
                        found.signals += signals.num_rows() as u64;
                        made.push((SIGNALS.to_string(), signals));
                    }
                    if let Some(signals) = self.rings.judge(batch, &signals_schema, now_micros()) {
                        found.signals += signals.num_rows() as u64;
                        made.push((SIGNALS.to_string(), signals));
                    }
                }
                let taken = self.judge_patterns(&edges, &signals_schema, &mut made, &mut found);
                let signals = signals_among(&made);
                if let Err(e) = self.store.append(None, made) {
                    tracing::error!("derived events could not be kept: {e:#}");
                } else {
                    for batch in edges.iter().filter(|_| !taken) {
                        self.graph.take(batch);
                    }
                    if self.leads {
                        self.used(&edges).await;
                        self.alert(&signals).await;
                        self.publish(&lines).await;
                    }
                    self.stats
                        .derived_events
                        .fetch_add(found.derived, Ordering::Relaxed);
                    self.stats
                        .signals
                        .fetch_add(found.signals, Ordering::Relaxed);
                    self.stats
                        .signal_failures
                        .fetch_add(found.failures, Ordering::Relaxed);
                }
            }
            Err(e) => tracing::error!("closing the derivations' windows: {e}"),
        }
    }

    /// How far the derivations' clock is held back just now.
    pub(crate) fn slack(&self) -> i64 {
        if self.others.load(Ordering::Relaxed) {
            self.follow_slack
        } else {
            0
        }
    }

    /// Makes a segment's records rows and appends them, all at once.
    /// `committed`, when replaying, is what each table already has of the
    /// log: a table is not given a segment it has. Returns the rows made,
    /// and whether the derivations took the segment.
    async fn append(
        &self,
        segment: Segment,
        committed: Option<&HashMap<String, Option<u64>>>,
    ) -> Result<(usize, bool)> {
        let Segment { seq, records } = segment;
        // What this node wrote in its own log of other nodes' commits, for
        // it to decide on, is not a record anybody sent.
        let (told, records): (Vec<Record>, Vec<Record>) = records
            .into_iter()
            .partition(|record| record.format == Format::Follow);
        let routes = self.routes.read().unwrap().clone();
        let has =
            |table: &str| committed.is_some_and(|c| c.get(table).copied().flatten() >= Some(seq));
        let skip_records = has(RECORDS);
        let skip: Vec<bool> = routes.targets.iter().map(|t| has(&t.table)).collect();
        // Signals are rows of the segment their events came in, in a table
        // of their own. Where that table has a segment its signals are not
        // made again; where it has not and a table of events has, the events
        // are made again for the detections alone and not kept twice.
        // And nothing is decided at a node that does not decide.
        let skip_signals = !self.decides || has(SIGNALS);
        // What the derivations hold says which segment it has taken
        // everything through, and a segment is given to them once. What
        // they make of it is rows of that segment in their own tables,
        // which are not given it again where they have it.
        let derive = self.derivations.clone();
        let skip_derived = !self.decides
            || derive.is_empty()
            || (committed.is_some() && derive.through() >= Some(seq));
        let read: Vec<bool> = routes
            .targets
            .iter()
            .map(|t| !skip_derived && derive.reads(&t.dataset))
            .collect();
        let have: std::collections::HashSet<String> = committed
            .into_iter()
            .flatten()
            .filter(|(_, through)| **through >= Some(seq))
            .map(|(table, _)| table.clone())
            .collect();
        // The clock the derivations go by is held back by how late another
        // node's events are in reaching this one.
        let newest = records
            .iter()
            .chain(&told)
            .map(|r| r.received_at)
            .max()
            .map(|at| at - self.slack());
        let published = derive.published();
        let running = self.detections.running();
        // The indicators as they are now, for every event of the segment.
        let indicators = self.indicators.held();
        let named = self.indicators.clone();
        let signals_schema = self
            .store
            .schema(SIGNALS)
            .context("the table of signals is always there")?;
        let judged_schema = signals_schema.clone();
        let now = now_micros();
        let schema = self
            .store
            .schema(RECORDS)
            .context("the table of records is always there")?;
        let bounds = self.time_bounds;
        let oldest = records.iter().map(|r| r.received_at).min();
        let count = records.len() as u64;

        // What other nodes committed that this segment says to take: the
        // events of a dataset, each batch with whether this node runs the
        // rules over it; derived events for what here reads them or
        // publishes them; and, at the node that leads, signals and edges.
        enum Theirs {
            Events(usize, bool),
            Made,
            Signals,
            Edges,
        }
        let mut theirs: HashMap<usize, Vec<(RecordBatch, bool)>> = HashMap::new();
        let mut made_elsewhere: Vec<(String, Vec<RecordBatch>)> = Vec::new();
        let (mut their_signals, mut their_edges) = (Vec::new(), Vec::new());
        for record in &told {
            let told = match crate::follow::Told::read(record) {
                Ok(told) => told,
                Err(e) => {
                    self.stats.follow_failures.fetch_add(1, Ordering::Relaxed);
                    tracing::error!(seq, "{e:#}");
                    continue;
                }
            };
            // The log may be ahead of the file that says how far each
            // table is followed.
            if committed.is_some() {
                self.followed.reached(&told.table, told.through);
            }
            let what = if let Some(at) = routes.targets.iter().position(|t| t.table == told.table) {
                // The rules are run over a file by one node: the one
                // that took its events, if it decides, and otherwise
                // the one whose share the file's name falls in.
                let dataset = &routes.targets[at].dataset;
                let judged = !skip_signals
                    && !told.decided
                    && (!indicators.is_empty() || running.set(dataset).is_some());
                if !judged && !read[at] {
                    continue;
                }
                Theirs::Events(at, judged)
            } else if told.table == SIGNALS {
                // What signals add up to was read from the table at
                // start, with these in it, where the log gives them again.
                if !self.leads || committed.is_some() {
                    continue;
                }
                Theirs::Signals
            } else if told.table == helios_graph::EDGES {
                // And so was the graph.
                if !self.leads || committed.is_some() {
                    continue;
                }
                Theirs::Edges
            } else {
                let wanted = (!skip_derived && derive.reads(&record.dataset))
                    || (self.leads && published.contains_key(&record.dataset));
                if !wanted {
                    continue;
                }
                Theirs::Made
            };
            // Which of its files are wanted here, and of those of events
            // whether the rules over them fall to this node.
            let wanted: Vec<(&helios_store::follow::Added, bool)> = told
                .files
                .iter()
                .filter_map(|file| match what {
                    Theirs::Events(at, judged) => {
                        let judge = judged
                            && self
                                .share
                                .holds(helios_types::Share::hash([file.file.as_str()]));
                        (judge || read[at]).then_some((file, judge))
                    }
                    _ => Some((file, false)),
                })
                .collect();
            // Read several at a time: most of the wait is for the storage.
            // Of a file this node does not decide the rules over, only the
            // rows the node that took them marked for its share.
            let digest = derive.router().digest();
            let mut reading = Vec::with_capacity(wanted.len());
            for (file, judge) in &wanted {
                let only_wanted =
                    matches!(what, Theirs::Events(..)) && !judge && !self.share.is_whole();
                reading.push(match only_wanted {
                    true => self
                        .store
                        .rows_wanted(&told.table, &file.file, self.share, digest)
                        .boxed(),
                    false => self.store.rows_of(&told.table, &file.file).boxed(),
                });
            }
            let rows: Vec<_> = futures::stream::iter(reading)
                .buffered(FOLLOWED_AT_ONCE)
                .collect()
                .await;
            let mut made = Vec::new();
            for ((file, judge), rows) in wanted.into_iter().zip(rows) {
                match rows {
                    Ok(rows) => {
                        self.stats
                            .followed_rows
                            .fetch_add(file.rows, Ordering::Relaxed);
                        let read: usize = rows.iter().map(RecordBatch::num_rows).sum();
                        self.stats
                            .followed_rows_read
                            .fetch_add(read as u64, Ordering::Relaxed);
                        match what {
                            Theirs::Events(at, _) => theirs
                                .entry(at)
                                .or_default()
                                .extend(rows.into_iter().map(|batch| (batch, judge))),
                            Theirs::Made => made.extend(rows),
                            Theirs::Signals => their_signals.extend(rows),
                            Theirs::Edges => their_edges.extend(rows),
                        }
                    }
                    // Long after, it may be gone: merged into another file
                    // and removed.
                    Err(e) => {
                        self.stats.follow_failures.fetch_add(1, Ordering::Relaxed);
                        tracing::error!(
                            seq,
                            table = told.table,
                            node = told.node,
                            "a file another node committed could not be read, and nothing is decided on its events: {e:#}"
                        );
                    }
                }
            }
            if !made.is_empty() {
                made_elsewhere.push((record.dataset.clone(), made));
            }
            self.stats.followed_commits.fetch_add(1, Ordering::Relaxed);
        }
        let leads = self.leads;
        // Where the deciding is shared, each event this node takes says
        // which of the nodes want it, so that the others need not read it.
        let parts = self.parts.load(Ordering::Relaxed);
        let leader = self.leader.load(Ordering::Relaxed);
        let leader: Option<helios_types::Share> = (leader > 0)
            .then(|| format!("{leader}/{parts}").parse().ok())
            .flatten();
        let router = (parts > 1).then(|| derive.router());

        let (mut batches, errors, heard, mut found, lines) = tokio::task::spawn_blocking(move || -> Result<_> {
            let parsed = parse_all(&routes, records);
            let errors = parsed.iter().filter(|(_, p, _)| p.error.is_some()).count() as u64;

            // Each record to its table, keeping the order they came in.
            let mut plain: (Vec<Record>, Vec<Parsed>) = Default::default();
            let mut mapped: Vec<Vec<(Record, Parsed)>> =
                routes.targets.iter().map(|_| Vec::new()).collect();
            for (record, parsed, target) in parsed {
                match target.or_else(|| routes.for_syslog(&record, &parsed)) {
                    Some(at)
                        if skip[at]
                            && !read[at]
                            && (skip_signals
                                || (indicators.is_empty()
                                    && running.set(&routes.targets[at].dataset).is_none())) => {}
                    Some(at) => mapped[at].push((record, parsed)),
                    None if skip_records => {}
                    None => {
                        plain.0.push(record);
                        plain.1.push(parsed);
                    }
                }
            }

            // Who each row came from is counted as the rows are made.
            let mut heard = HashMap::new();
            let mut batches = Vec::new();
            if !plain.0.is_empty() {
                let batch = build_batch(&schema, &plain.0, &plain.1, bounds)?;
                let made = std::slice::from_ref(&batch);
                coverage::gather(&mut heard, None, plain.0.iter(), made)?;
                batches.push((RECORDS.to_string(), batch));
            }
            let mut found = Found::default();
            let mut lines = Vec::new();
            let mut taken: Vec<(String, Vec<RecordBatch>)> = Vec::new();
            for (at, (target, rows)) in routes.targets.iter().zip(mapped).enumerate() {
                let theirs = theirs.remove(&at).unwrap_or_default();
                if rows.is_empty() && theirs.is_empty() {
                    continue;
                }
                let mine = if rows.is_empty() {
                    Vec::new()
                } else {
                    map_all(target, &rows, bounds, router.as_deref().map(|router| (router, parts, leader)))
                        .with_context(|| format!("mapping the dataset {}", target.dataset))?
                };
                // Decided on alike: the events this node made and those
                // another did, where the rules over them fall to this
                // one. Only its own are kept by it.
                let judged: Vec<&RecordBatch> = mine
                    .iter()
                    .chain(theirs.iter().filter(|(_, judge)| *judge).map(|(b, _)| b))
                    .collect();
                let made: Vec<RecordBatch> = mine
                    .iter()
                    .chain(theirs.iter().map(|(batch, _)| batch))
                    .cloned()
                    .collect();
                if !skip_signals && let Some(set) = running.set(&target.dataset) {
                    for events in &judged {
                        // Signals that cannot be made must not stop the
                        // events they are about from being kept.
                        match set.signals(events, &signals_schema, now) {
                            Ok(Some(signals)) => {
                                let signals = derive.name_entities(&target.dataset, signals);
                                found.signals += signals.num_rows() as u64;
                                batches.push((SIGNALS.to_string(), signals));
                            }
                            Ok(None) => {}
                            Err(e) => {
                                found.failures += 1;
                                tracing::error!(
                                    dataset = target.dataset,
                                    "the signals of a batch of events could not be made: {e:#}"
                                );
                            }
                        }
                    }
                }
                // And what an event names that an indicator marks, in
                // whichever column holds such a thing (DESIGN 9.4).
                if !skip_signals && !indicators.is_empty() {
                    let places = helios_detect::indicator::places(
                        target.mapping.schema(),
                        target.schema.fields(),
                    );
                    for events in &judged {
                        let signals = indicators
                            .signals(events, &target.dataset, &places, now)
                            .map_err(|why| anyhow!(why))
                            .and_then(|columns| {
                                columns
                                    .map(|columns| {
                                        helios_store::conform(
                                            &helios_detect::signal::fields(),
                                            &columns,
                                            &signals_schema,
                                        )
                                    })
                                    .transpose()
                            });
                        match signals {
                            Ok(Some(signals)) => {
                                let signals = derive.name_entities(&target.dataset, signals);
                                found.signals += signals.num_rows() as u64;
                                named
                                    .named
                                    .fetch_add(signals.num_rows() as u64, Ordering::Relaxed);
                                batches.push((SIGNALS.to_string(), signals));
                            }
                            Ok(None) => {}
                            Err(e) => {
                                found.failures += 1;
                                tracing::error!(
                                    dataset = target.dataset,
                                    "what the events of a batch name that an indicator marks could not be said: {e:#}"
                                );
                            }
                        }
                    }
                }
                if read[at] {
                    taken.push((target.dataset.clone(), made));
                }
                if !skip[at] {
                    let of = rows.iter().map(|(record, _)| record);
                    coverage::gather(&mut heard, Some(&target.dataset), of, &mine)?;
                    batches.extend(mine.into_iter().map(|b| (target.table.clone(), b)));
                }
            }
            if !skip_derived {
                let events: Vec<(&str, &[RecordBatch])> = taken
                    .iter()
                    .map(|(dataset, batches)| (dataset.as_str(), batches.as_slice()))
                    .collect();
                for told in derive.segment(seq, &events, &made_elsewhere, newest, bounds) {
                    publish_events(&published, &told, &mut lines);
                    // A rule on what a derivation makes is asked of each
                    // telling of it, as it is made.
                    if !skip_signals && let Some(set) = running.set(&told.dataset) {
                        match set.signals(&told.batch, &signals_schema, now) {
                            Ok(Some(signals)) => {
                                let signals = derive.name_entities(&told.dataset, signals);
                                found.signals += signals.num_rows() as u64;
                                batches.push((SIGNALS.to_string(), signals));
                            }
                            Ok(None) => {}
                            Err(e) => {
                                found.failures += 1;
                                tracing::error!(
                                    dataset = told.dataset,
                                    "the signals of a batch of derived events could not be made: {e:#}"
                                );
                            }
                        }
                    }
                    if !have.contains(&told.table) {
                        found.derived += told.batch.num_rows() as u64;
                        batches.push((told.table, told.batch));
                    }
                }
                lines.extend(derive.series());
            }
            // What other nodes made of what is published, the leading
            // node publishes: the feeds are read at it.
            if leads {
                for (dataset, made) in &made_elsewhere {
                    let Some(by) = published.get(dataset) else {
                        continue;
                    };
                    for batch in made {
                        match crate::feeds::event_lines(batch, by) {
                            Ok(made) => lines.extend(made),
                            Err(e) => tracing::error!(
                                dataset,
                                "derived events another node made could not be made lines of the events feed: {e:#}"
                            ),
                        }
                    }
                }
            }
            Ok((batches, errors, heard, found, lines))
        })
        .await?
        .with_context(|| format!("building rows from log segment {seq}"))?;
        // The graph is the leading node's: the edges it made itself, which
        // it is about to keep, and those other nodes made and kept.
        let mut edges = match self.leads {
            true => edges_among(&batches),
            false => Vec::new(),
        };
        edges.extend(their_edges);
        if !skip_signals && self.leads {
            for batch in &edges {
                if let Some(signals) = self.graph.judge(batch, &judged_schema, now) {
                    found.signals += signals.num_rows() as u64;
                    batches.push((SIGNALS.to_string(), signals));
                }
                if let Some(signals) = self.rings.judge(batch, &judged_schema, now) {
                    found.signals += signals.num_rows() as u64;
                    batches.push((SIGNALS.to_string(), signals));
                }
            }
        }
        let taken = !skip_signals
            && self.leads
            && self.judge_patterns(&edges, &judged_schema, &mut batches, &mut found);
        let rows = batches.iter().map(|(_, b)| b.num_rows()).sum();
        let mut signals = signals_among(&batches);
        signals.extend(their_signals);
        self.store.append(Some(seq), batches)?;
        for batch in edges.iter().filter(|_| !taken) {
            self.graph.take(batch);
        }
        if self.leads {
            self.used(&edges).await;
            self.alert(&signals).await;
            // While the gate is held, so before what the derivations hold
            // can be written down: what is lost here by a crash is told of
            // again from the log, and what is told of twice is published
            // once.
            self.publish(&lines).await;
        }
        // A segment replayed after a crash may have been counted before it.
        if committed.is_none() || self.coverage.through() < Some(seq) {
            self.coverage.hear(seq, heard);
        }

        self.stats
            .processed_records
            .fetch_add(count, Ordering::Relaxed);
        self.stats.parse_errors.fetch_add(errors, Ordering::Relaxed);
        self.stats
            .signals
            .fetch_add(found.signals, Ordering::Relaxed);
        self.stats
            .signal_failures
            .fetch_add(found.failures, Ordering::Relaxed);
        self.stats
            .derived_events
            .fetch_add(found.derived, Ordering::Relaxed);
        if let Some(oldest) = oldest {
            let lag = (now_micros() - oldest).max(0) as u64;
            self.stats
                .receipt_to_queryable_micros
                .store(lag, Ordering::Relaxed);
            self.stats
                .max_receipt_to_queryable_micros
                .fetch_max(lag, Ordering::Relaxed);
            self.stats
                .sum_receipt_to_queryable_micros
                .fetch_add(lag, Ordering::Relaxed);
            self.stats
                .processed_segments
                .fetch_add(1, Ordering::Relaxed);
        }
        Ok((rows, !skip_derived))
    }

    /// Flushes on a timer and whenever the buffer fills, until told to stop.
    pub async fn flush_periodically(
        self: Arc<Self>,
        every: Duration,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = self.flush_now.notified() => {}
                _ = stop.changed() => return,
            }
            let _ = self.flush().await;
        }
    }

    /// Merges the small files of settled hours, expires old snapshots and
    /// removes the files nothing refers to, now and then. The first time is
    /// soon after start, since a store may have been left a long while.
    pub async fn tidy_periodically(
        self: Arc<Self>,
        every: Duration,
        compaction: Compaction,
        retention: Retention,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = stop.changed() => return,
            }
            // Compaction may be cut off at any point: what it has written
            // and not committed is removed later as files nothing refers to.
            tokio::select! {
                _ = self.compact(&compaction) => {}
                _ = stop.changed() => return,
            }
            // Finished once begun, even if Helios is told to stop meanwhile:
            // it is short, and half of it is not a state to leave.
            let _ = self.tidy(&retention).await;
        }
    }

    /// Asks the catalog what other nodes have written, so that it can be
    /// queried here.
    pub async fn refresh(&self) -> Result<usize> {
        match self.store.refresh().await {
            Ok(moved) => {
                self.stats
                    .refreshed_tables
                    .fetch_add(moved as u64, Ordering::Relaxed);
                Ok(moved)
            }
            Err(e) => {
                self.stats.refresh_failures.fetch_add(1, Ordering::Relaxed);
                tracing::warn!("what other nodes have written could not be learned: {e:#}");
                Err(e)
            }
        }
    }

    /// Says what is on to the nodes that share the deciding, or hears it
    /// said, whichever this node does. A failure is said and tried again
    /// at the next look: until then a node goes by what it last heard.
    pub async fn agree(&self) {
        if let Err(e) = self.say_what_is_on().await {
            tracing::warn!("{e:#}");
        }
        if let Err(e) = self.hear_what_is_on().await {
            tracing::warn!("{e:#}");
        }
    }

    /// Does so now and then, until told to stop; and takes what they
    /// have committed, where this node decides for them.
    pub async fn refresh_periodically(
        self: Arc<Self>,
        every: Duration,
        ingest: helios_ingest::Ingest,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = stop.changed() => return,
            }
            if self.refresh().await.is_err() {
                continue;
            }
            self.agree().await;
            if let Err(e) = self.follow(&ingest).await {
                tracing::warn!("what other nodes committed could not all be taken: {e:#}");
            }
        }
    }

    /// Looks at who is being heard from, says who has gone silent, and
    /// writes down what is known, now and then until told to stop.
    pub async fn watch_sources(self: Arc<Self>, every: Duration, mut stop: watch::Receiver<bool>) {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = stop.changed() => return,
            }
            self.check_sources(now_micros()).await;
        }
    }

    /// Looks for rings in what the graph holds of the last ninety days
    /// (DESIGN 7.3), keeps what is found, and adds up again the signals
    /// of rings that have members they had not. Returns what changed.
    ///
    /// The search reads the whole graph and compares every two of a kind,
    /// off the threads that serve requests. While it reads, edges wait to
    /// be added to the graph.
    pub async fn find_rings(self: &Arc<Self>, now: i64) -> Result<serde_json::Value> {
        let started = Instant::now();
        let window = helios_graph::Window {
            from: Some(now - crate::graph::SHARE_BACK),
            to: None,
        };
        let core = self.clone();
        let finding = tokio::task::spawn_blocking(move || {
            let together = |a: &str, b: &str| core.rings.together(a, b);
            core.graph
                .with(|graph| helios_graph::rings::find(graph, window, &together))
        })
        .await
        .context("looking for rings")?;
        let searched = started.elapsed();
        // While no signal is being taken: what a ring's signals come to
        // is then added up from all of them, each once.
        let held = self.gate.lock().await;
        let kept = self.rings.keep(&finding, now).await?;
        let joined = kept.joined();
        let mut not_added_up = None;
        if !joined.is_empty() {
            let (store, events) = (&self.store, &self.every_event);
            let added = self
                .cases
                .rings_changed(&joined, store, events, &self.graph, &self.nomos, now)
                .await;
            match added {
                Ok(lines) => self.publish(&lines).await,
                // They are added up from the table at the next start.
                Err(e) => {
                    tracing::error!("the signals of rings could not be added up: {e:#}");
                    not_added_up = Some(format!("{e:#}"));
                }
            }
        }
        drop(held);
        tracing::info!(
            standing = kept.standing,
            new = kept.new.len(),
            gone = kept.gone.len(),
            millis = searched.as_millis() as u64,
            "rings were looked for"
        );
        Ok(serde_json::json!({
            "standing": kept.standing,
            "new": kept.new,
            "grew": kept.grew,
            "shrank": kept.shrank,
            "gone": kept.gone,
            "pairs_tied": finding.tied,
            "pairs_joined": finding.joined,
            "too_large": finding.too_large,
            "search_millis": searched.as_millis() as u64,
            "signals_not_added_up": not_added_up,
        }))
    }

    /// Asks a pattern on a schedule about every ring, or every entity of
    /// its kind, as things are now. Nothing is kept of it.
    pub async fn ask_about_all(
        self: &Arc<Self>,
        one: Arc<crate::patterns::One>,
        now: i64,
        counted: bool,
    ) -> Result<crate::patterns::Asking> {
        use helios_graph::pattern::About;
        let rings = match one.pattern.schedule.map(|schedule| schedule.about) {
            Some(About::Ring) => self.rings.told().await?,
            _ => Vec::new(),
        };
        let core = self.clone();
        tokio::task::spawn_blocking(move || {
            let of = |entity: &str| core.rings.of(entity);
            one.ask_all(&core.graph, &rings, &of, now, counted)
        })
        .await
        .context("asking a pattern on a schedule")
    }

    /// Asks a pattern on a schedule, as its schedule would: what it finds
    /// that it did not find the last time is signals, and what it found is
    /// kept for the next time.
    pub async fn run_scheduled(
        self: &Arc<Self>,
        one: Arc<crate::patterns::One>,
        now: i64,
    ) -> Result<serde_json::Value> {
        let asking = self.ask_about_all(one.clone(), now, true).await?;
        let stood = self.patterns.standing(&one);
        let new: Vec<&helios_graph::pattern::Said> = asking
            .said
            .iter()
            .filter(|said| !stood.contains(&crate::patterns::standing_as(said)))
            .collect();
        let mut signals = 0;
        if !new.is_empty() {
            let schema = self
                .store
                .schema(SIGNALS)
                .context("the table of signals is always there, and is not")?;
            // As every signal is taken: one at a time.
            let _held = self.gate.lock().await;
            if let Some(batch) = crate::patterns::said_signals(&one, &new, &schema, now) {
                signals = batch.num_rows() as u64;
                self.store
                    .append(None, vec![(SIGNALS.to_string(), batch.clone())])?;
                self.alert(&[batch]).await;
                self.stats.signals.fetch_add(signals, Ordering::Relaxed);
            }
        }
        // After the signals: stopped between the two, it says them again.
        let standing: std::collections::BTreeSet<String> = asking
            .said
            .iter()
            .map(crate::patterns::standing_as)
            .collect();
        self.patterns.ran(
            &one.detection.id,
            crate::patterns::Ran {
                version: one.detection.version.clone(),
                at: now,
                asked: asking.asked,
                found: asking.said.len() as u64,
                failed: asking.failed,
                standing,
            },
        )?;
        tracing::info!(
            pattern = one.detection.id,
            asked = asking.asked,
            found = asking.said.len(),
            new = signals,
            failed = asking.failed,
            "a pattern on a schedule was asked"
        );
        Ok(serde_json::json!({
            "pattern": one.detection.id,
            "version": one.detection.version,
            "asked": asking.asked,
            "found": asking.said.len(),
            "new": signals,
            "failed": asking.failed,
            "failure": asking.failure,
            "more_than": asking.more.then_some(helios_graph::pattern::MOST_ABOUT),
        }))
    }

    /// Asks the patterns on a schedule that are due, now and then, until
    /// told to stop.
    pub async fn run_scheduled_periodically(
        self: Arc<Self>,
        every: Duration,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = stop.changed() => return,
            }
            let now = now_micros();
            for one in self.patterns.due(now) {
                let id = one.detection.id.clone();
                if let Err(e) = self.run_scheduled(one, now).await {
                    tracing::error!(
                        pattern = id,
                        "a pattern on a schedule could not be asked: {e:#}"
                    );
                }
            }
        }
    }

    /// Looks for rings now and then, until told to stop. Not at once:
    /// at start the log is still being given again.
    pub async fn find_rings_periodically(
        self: Arc<Self>,
        every: Duration,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = stop.changed() => return,
            }
            if let Err(e) = self.find_rings(now_micros()).await {
                tracing::error!("rings could not be looked for: {e:#}");
            }
        }
    }

    /// Publishes lines in the feeds. A failure is said and counted, and
    /// stops nothing: the events the lines are of are kept all the same.
    /// Hands signals that have been kept to the alerts: after the graph
    /// has the edges kept with them, which is what joins alerts.
    pub(crate) async fn alert(&self, signals: &[RecordBatch]) {
        if signals.is_empty() {
            return;
        }
        let taken = self
            .cases
            .take(signals, &self.graph, &self.nomos, now_micros())
            .await;
        match taken {
            Ok(lines) => self.publish(&lines).await,
            // They are in the table, and are added up from it at the next
            // start.
            Err(e) => tracing::error!("signals could not be added up into alerts: {e:#}"),
        }
    }

    /// Publishes what the edges say accounts did, in the `usage` feed.
    /// Edges given again after a crash say what was said, and change
    /// nothing.
    /// What the graph patterns that are on find of edges about to be
    /// stored, added to what is stored with them. A pattern asks what led
    /// to an edge, and the edges told of beside it are part of that: so
    /// the graph takes the edges first, and `true` says it has. Where no
    /// pattern is on, nothing is taken and nothing asked.
    ///
    /// The graph then holds the edges a moment before the table does. If
    /// the table cannot be written, it holds what the table does not until
    /// the rows are given again, or until Helios starts again.
    fn judge_patterns(
        &self,
        edges: &[RecordBatch],
        schema: &arrow::datatypes::SchemaRef,
        made: &mut Vec<(String, RecordBatch)>,
        found: &mut Found,
    ) -> bool {
        if edges.is_empty() || self.patterns.running().is_empty() {
            return false;
        }
        for batch in edges {
            self.graph.take(batch);
        }
        let now = now_micros();
        for batch in edges {
            let signals = self.nomos.with_estate(|estate| {
                self.graph
                    .with(|graph| self.patterns.judge(batch, graph, estate, schema, now))
            });
            if let Some(signals) = signals {
                found.signals += signals.num_rows() as u64;
                made.push((SIGNALS.to_string(), signals));
            }
        }
        true
    }

    async fn used(&self, edges: &[RecordBatch]) {
        let mut all = Vec::new();
        for batch in edges {
            match crate::feeds::used(batch) {
                Ok(used) => all.extend(used),
                Err(e) => {
                    self.stats.feed_failures.fetch_add(1, Ordering::Relaxed);
                    tracing::error!("edges could not be read for what accounts did: {e:#}");
                }
            }
        }
        match self.feeds.usage(&all, now_micros()).await {
            Ok(written) => {
                self.stats.feed_lines.fetch_add(written, Ordering::Relaxed);
            }
            Err(e) => {
                self.stats.feed_failures.fetch_add(1, Ordering::Relaxed);
                tracing::error!("what accounts did could not be published: {e:#}");
            }
        }
    }

    async fn publish(&self, lines: &[crate::feeds::Line]) {
        match self.feeds.publish(lines, now_micros()).await {
            Ok(written) => {
                self.stats.feed_lines.fetch_add(written, Ordering::Relaxed);
                // A case that grew may have changed what is asked for.
                self.nudges.of(lines);
            }
            Err(e) => {
                self.stats.feed_failures.fetch_add(1, Ordering::Relaxed);
                tracing::error!(
                    lines = lines.len(),
                    "lines could not be published in the feeds: {e:#}"
                );
            }
        }
    }

    /// One look, as of `now`.
    pub async fn check_sources(self: &Arc<Self>, now: i64) -> coverage::Checked {
        let found = self.coverage.check(now);
        self.graph.tidy_if_due(now);
        // What each dataset received in each hour that is over. An hour
        // published before and counted the same since is not a line.
        let hours: Vec<_> = self
            .coverage
            .hourly(now)
            .iter()
            .map(|(dataset, start, records)| crate::feeds::dataset_line(dataset, *start, *records))
            .collect();
        self.publish(&hours).await;
        self.stats
            .coverage_sources
            .store(found.sources, Ordering::Relaxed);
        self.stats
            .silent_sources
            .store(found.silent, Ordering::Relaxed);
        for (dataset, source, quiet_seconds) in &found.went_silent {
            tracing::warn!(dataset, source, quiet_seconds, "a source has gone silent");
        }
        let core = self.clone();
        match tokio::task::spawn_blocking(move || core.coverage.save()).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::error!("what is known of sources was not written: {e:#}"),
            Err(e) => tracing::error!("what is known of sources was not written: {e}"),
        }
        found
    }

    pub async fn compact(&self, compaction: &Compaction) -> Result<Compacted> {
        let stats = &self.stats;
        match self.store.compact(compaction, SystemTime::now()).await {
            Ok(done) => {
                let add = |to: &AtomicU64, n: u64| to.fetch_add(n, Ordering::Relaxed);
                add(&stats.compacted_hours, done.hours as u64);
                add(&stats.compacted_files_in, done.files_in as u64);
                add(&stats.compacted_files_out, done.files_out as u64);
                add(&stats.compacted_bytes_in, done.bytes_in);
                add(&stats.compacted_bytes_out, done.bytes_out);
                if done.hours > 0 {
                    tracing::info!(
                        hours = done.hours,
                        files_in = done.files_in,
                        files_out = done.files_out,
                        bytes_in = done.bytes_in,
                        bytes_out = done.bytes_out,
                        rows = done.rows,
                        "merged the small files of settled hours"
                    );
                }
                Ok(done)
            }
            Err(e) => {
                stats.compaction_failures.fetch_add(1, Ordering::Relaxed);
                tracing::error!(error = %format!("{e:#}"), "compaction failed; no row is changed by that, and it is tried again");
                Err(e)
            }
        }
    }

    pub async fn tidy(&self, retention: &Retention) -> Result<Tidied> {
        let stats = &self.stats;
        match self.store.tidy(retention, SystemTime::now()).await {
            Ok(tidied) => {
                stats
                    .expired_snapshots
                    .fetch_add(tidied.snapshots as u64, Ordering::Relaxed);
                stats
                    .removed_files
                    .fetch_add(tidied.files as u64, Ordering::Relaxed);
                stats
                    .removed_bytes
                    .fetch_add(tidied.bytes, Ordering::Relaxed);
                if tidied != Tidied::default() {
                    tracing::info!(
                        snapshots = tidied.snapshots,
                        files = tidied.files,
                        bytes = tidied.bytes,
                        "expired snapshots and removed what nothing refers to"
                    );
                }
                Ok(tidied)
            }
            Err(e) => {
                stats.tidy_failures.fetch_add(1, Ordering::Relaxed);
                tracing::error!(error = %format!("{e:#}"), "tidying failed; nothing is lost, and it is tried again");
                Err(e)
            }
        }
    }

    /// Reads the packs again and goes by them from the next segment on: a
    /// new mapping for a dataset that has one, a table for a dataset that
    /// newly has one, and the programs each table takes.
    ///
    /// Where a record goes must not change while the log holds records sent
    /// by the routes there were (see `route`). So the taking of segments is
    /// held, everything taken is written to its tables, and only then are
    /// the routes changed. Segments that arrive meanwhile wait in the log,
    /// sent nowhere yet, and are the first to go by the new routes.
    pub async fn take_up_packs(&self) -> Result<()> {
        let Some(dir) = self.packs.clone() else {
            bail!("Helios was started without a directory of packs");
        };
        let route::Packs {
            wanted,
            rules,
            attacks,
            derivations,
            patterns,
            models,
        } = tokio::task::spawn_blocking(move || route::load_packs(&dir))
            .await?
            .context("loading the packs")?;
        let _one = self.flushing.lock().await;
        let _held = self.gate.lock().await;
        let kept = (!self.derivations.is_empty()).then(|| self.derivations.keep());
        self.flush_keeping(kept).await?;
        let routed = *self.routed.lock().unwrap();
        let wal = self.wal.clone();
        let left = tokio::task::spawn_blocking(move || wal.segments()).await??;
        let waiting = left.iter().filter(|seq| Some(**seq) <= routed).count();
        if waiting > 0 || self.store.buffered().rows > 0 {
            bail!("{waiting} log segments could not be written to their tables");
        }
        let before = self.routes.read().unwrap().clone();
        // As at start: the tables there are with the mappings there now
        // are, then what the packs ask for beyond them.
        let renewed = route::of_tables(&self.store, &wanted).await?;
        let mut renewed = route::of_packs(&self.store, &renewed, &wanted).await?;
        // What a dataset's records have come to since start is not begun again.
        for target in &mut renewed.targets {
            if let Some(at) = before.for_dataset(&target.dataset)
                && let Some(target) = Arc::get_mut(target)
            {
                target.counts = before.targets[at].counts.clone();
            }
        }
        self.derivations
            .take_up(&self.store, &derivations, &renewed)
            .await?;
        let made = self.derivations.places();
        self.detections.take_up(&rules, &attacks, &renewed, &made);
        self.patterns.take_up(patterns)?;
        self.models.take_up(models);
        *self.routes.write().unwrap() = Arc::new(renewed);
        Ok(())
    }

    /// Writes everything the log holds to its tables, so that none of it is
    /// left to be replayed. Fails if anything remains.
    pub async fn empty_the_log(&self) -> Result<()> {
        self.flush().await?;
        let wal = self.wal.clone();
        let left = tokio::task::spawn_blocking(move || wal.segments()).await??;
        if !left.is_empty() {
            bail!(
                "{} log segments could not be written to their tables",
                left.len()
            );
        }
        Ok(())
    }

    /// Commits what is buffered to the tables, then removes the log it covers.
    pub async fn flush(&self) -> Result<()> {
        // What the derivations hold is taken while no segment is half
        // made: everything it rests on has then been handed to the tables,
        // and the commit below holds it.
        let _one = self.flushing.lock().await;
        let kept = if self.derivations.is_empty() || !self.decides {
            None
        } else {
            let _held = self.gate.lock().await;
            Some(self.derivations.keep())
        };
        self.flush_keeping(kept).await
    }

    /// The flush itself, for what holds `flushing`. `kept` is what the
    /// derivations held at a moment no segment was half made, since which
    /// nothing has been flushed.
    async fn flush_keeping(&self, kept: Option<helios_derive::Snapshot>) -> Result<()> {
        let started = Instant::now();
        let flushed = match self.store.flush().await {
            Ok(Some(flushed)) => flushed,
            Ok(None) => {
                // Nothing was waiting, so the tables hold every segment the
                // derivations had taken. Where those are segments the log
                // gave again, which made no new rows, they are kept and
                // dropped here: no flush with rows may follow for a while.
                if let Some(kept) = kept
                    && let Some(taken) = kept.through
                    && self.derivations.saved_through() != Some(taken)
                {
                    let derive = self.derivations.clone();
                    tokio::task::spawn_blocking(move || derive.save(&kept))
                        .await?
                        .context("keeping what the derivations hold")?;
                    let wal = self.wal.clone();
                    tokio::task::spawn_blocking(move || wal.remove_through(taken))
                        .await?
                        .context("removing committed log segments")?;
                }
                return Ok(());
            }
            Err(e) => {
                self.stats.flush_failures.fetch_add(1, Ordering::Relaxed);
                tracing::error!(error = %format!("{e:#}"), "flush failed; the events stay buffered and in the log");
                return Err(e);
            }
        };
        // The log is dropped only as far as the derivations have kept what
        // they hold of it: a segment the tables have and that file does not
        // is given to the derivations again at the next start.
        let mut through = flushed.wal_seq;
        if let Some(kept) = kept {
            let derive = self.derivations.clone();
            let taken = kept.through;
            tokio::task::spawn_blocking(move || derive.save(&kept))
                .await?
                .context("keeping what the derivations hold")?;
            if let Some(taken) = taken {
                through = through.map(|seq| seq.min(taken));
            }
        }
        if let Some(seq) = through {
            let wal = self.wal.clone();
            tokio::task::spawn_blocking(move || wal.remove_through(seq))
                .await?
                .context("removing committed log segments")?;
        }
        let stats = &self.stats;
        stats.flushes.fetch_add(1, Ordering::Relaxed);
        stats
            .flushed_rows
            .fetch_add(flushed.rows as u64, Ordering::Relaxed);
        stats
            .flushed_files
            .fetch_add(flushed.files as u64, Ordering::Relaxed);
        stats
            .flushed_bytes
            .fetch_add(flushed.bytes, Ordering::Relaxed);
        stats
            .last_flush_millis
            .store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
        tracing::info!(
            rows = flushed.rows,
            files = flushed.files,
            bytes = flushed.bytes,
            "flushed"
        );
        Ok(())
    }
}

/// How often, with no segment to take, the derivations' windows are looked
/// at for any that are over.
/// How many of the files other nodes committed are read at a time.
const FOLLOWED_AT_ONCE: usize = 8;

const IDLE_LOOK: Duration = Duration::from_secs(1);
/// How far behind the clock that look is, so that a record received is in
/// a segment taken before the clock is believed past it.
const IDLE_SLACK: Duration = Duration::from_secs(2);

/// How many records are worth a thread of their own.
const WORTH_A_THREAD: usize = 1024;

/// The batches that are rows of the table of edges, for the graph.
fn signals_among(batches: &[(String, RecordBatch)]) -> Vec<RecordBatch> {
    batches
        .iter()
        .filter(|(table, _)| table == SIGNALS)
        .map(|(_, batch)| batch.clone())
        .collect()
}

fn edges_among(batches: &[(String, RecordBatch)]) -> Vec<RecordBatch> {
    batches
        .iter()
        .filter(|(table, _)| table == helios_graph::EDGES)
        .map(|(_, batch)| batch.clone())
        .collect()
}

/// Adds the lines of the `events` feed that a batch of derived events is,
/// where its derivation is published.
fn publish_events(
    published: &HashMap<String, crate::feeds::Publisher>,
    told: &crate::derive::Told,
    lines: &mut Vec<crate::feeds::Line>,
) {
    let Some(by) = published.get(&told.dataset) else {
        return;
    };
    match crate::feeds::event_lines(&told.batch, by) {
        Ok(made) => lines.extend(made),
        Err(e) => tracing::error!(
            dataset = told.dataset,
            "derived events could not be made lines of the events feed: {e:#}"
        ),
    }
}

fn threads_for(records: usize) -> usize {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    cores.min(records.div_ceil(WORTH_A_THREAD)).max(1)
}

/// Parses a segment's records, across the machine's cores when there are
/// enough of them to be worth it. With each comes the target its dataset
/// has, if it has one: a dataset's pack may say how its records are read,
/// whatever they arrived as.
fn parse_all(routes: &Routes, records: Vec<Record>) -> Vec<(Record, Parsed, Option<usize>)> {
    let one = |mut record: Record| {
        let target = routes.for_dataset(&record.dataset);
        if let Some(format) = target.and_then(|at| routes.targets[at].format) {
            record.format = format;
        }
        let mut parsed = parse(record.format, &record.body, record.received_at);
        // A JSON record bound for the table of records is kept as its text,
        // and nothing reads its fields again. Let go of them here, on the
        // thread that made them, and not a segment's worth at a time later.
        if target.is_none() && record.format == Format::Json {
            parsed.fields = None;
        }
        (record, parsed, target)
    };
    let threads = threads_for(records.len() / 4);
    if threads < 2 {
        return records.into_iter().map(one).collect();
    }
    let chunk = records.len().div_ceil(threads);
    let mut parts = Vec::new();
    let mut rest = records;
    while rest.len() > chunk {
        let tail = rest.split_off(chunk);
        parts.push(std::mem::replace(&mut rest, tail));
    }
    parts.push(rest);
    std::thread::scope(|scope| {
        let handles: Vec<_> = parts
            .into_iter()
            .map(|part| scope.spawn(move || part.into_iter().map(one).collect::<Vec<_>>()))
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("a parser panicked"))
            .collect()
    })
}

/// Maps one dataset's records to events in its table's shape, across the
/// machine's cores, and counts what became of them.
///
/// Always on threads of its own: a mapping needs more stack than a thread
/// ordinarily has (see [`STACK_BYTES`]).
/// What the detections made of a segment.
#[derive(Default)]
struct Found {
    signals: u64,
    failures: u64,
    derived: u64,
}

/// Writes on each event which of the nodes that share the deciding want
/// it. A batch with no place for that is left as it is.
fn marked(batch: RecordBatch, marks: Vec<i64>) -> RecordBatch {
    use arrow::array::{Array, ArrayRef, Int64Array, StructArray};
    let (object, attribute) = helios_types::WANTED_BY;
    let Ok(at) = batch.schema().index_of(object) else {
        return batch;
    };
    let Some(old) = batch.column(at).as_any().downcast_ref::<StructArray>() else {
        return batch;
    };
    let Some(within) = old.fields().iter().position(|f| f.name() == attribute) else {
        return batch;
    };
    if old.column(within).data_type() != &arrow::datatypes::DataType::Int64 {
        return batch;
    }
    let mut attributes: Vec<ArrayRef> = old.columns().to_vec();
    attributes[within] = Arc::new(Int64Array::from(marks));
    // The object is there on every event now, whatever else of it is.
    let Ok(object) = StructArray::try_new(old.fields().clone(), attributes, None) else {
        return batch;
    };
    let mut columns = batch.columns().to_vec();
    columns[at] = Arc::new(object);
    RecordBatch::try_new(batch.schema(), columns).unwrap_or(batch)
}

fn map_all(
    target: &Target,
    rows: &[(Record, Parsed)],
    bounds: TimeBounds,
    router: Option<(&helios_derive::Router, u32, Option<helios_types::Share>)>,
) -> Result<Vec<RecordBatch>> {
    let one = |part: &[(Record, Parsed)]| -> Result<RecordBatch> {
        let mut mapper = Mapper::new(&target.mapping, &target.columns, bounds);
        let (mut mapped, mut noted, mut unplaced) = (0, 0, 0);
        for (record, parsed) in part {
            let said = mapper.map(record, parsed);
            mapped += said.mapped as u64;
            noted += said.error.is_some() as u64;
            unplaced += said.unplaced as u64;
        }
        let counts = &target.counts;
        counts.mapped.fetch_add(mapped, Ordering::Relaxed);
        counts
            .base_events
            .fetch_add(part.len() as u64 - mapped, Ordering::Relaxed);
        counts.with_notes.fetch_add(noted, Ordering::Relaxed);
        counts.unplaced.fetch_add(unplaced, Ordering::Relaxed);
        let fields = mapper.fields().clone();
        let batch = conform(&fields, &mapper.finish(), &target.schema)?;
        Ok(match router {
            Some((router, parts, leader)) => {
                let marks = router.wanted_by(&target.dataset, &batch, parts, leader);
                marked(batch, marks)
            }
            None => batch,
        })
    };
    let chunk = rows.len().div_ceil(threads_for(rows.len()));
    std::thread::scope(|scope| {
        let handles = rows
            .chunks(chunk)
            .map(|part| {
                std::thread::Builder::new()
                    .stack_size(STACK_BYTES)
                    .spawn_scoped(scope, move || one(part))
            })
            .collect::<std::io::Result<Vec<_>>>()
            .context("starting a thread to map on")?;
        handles
            .into_iter()
            .map(|h| h.join().map_err(|_| anyhow!("a mapping thread panicked"))?)
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use helios_types::Format;

    use super::*;

    #[test]
    fn parallel_parsing_keeps_order() {
        let records: Vec<Record> = (0..10_000)
            .map(|n| Record {
                dataset: "t".into(),
                source: "s".into(),
                received_at: 1_798_632_000_000_000,
                format: Format::Json,
                body: format!(r#"{{"ts":{}}}"#, 1_798_632_000 + n).into(),
            })
            .collect();
        let parsed = parse_all(&Routes::default(), records);
        assert_eq!(parsed.len(), 10_000);
        for (n, (_, p, _)) in parsed.iter().enumerate() {
            assert_eq!(p.time, Some((1_798_632_000 + n as i64) * 1_000_000));
        }
    }
}
