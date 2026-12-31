//! Processing: log segments to parsed events in the store, and flushing.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use helios_ingest::Segment;
use helios_parse::{Parsed, parse};
use helios_store::{Store, TimeBounds, build_batch};
use helios_types::{Record, now_micros};
use helios_wal::{Wal, WalError};
use tokio::sync::{Notify, mpsc, watch};

#[derive(Default)]
pub struct ServerStats {
    pub processed_records: AtomicU64,
    pub parse_errors: AtomicU64,
    pub replayed_segments: AtomicU64,
    pub damaged_segments: AtomicU64,
    pub flushes: AtomicU64,
    pub flush_failures: AtomicU64,
    pub flushed_rows: AtomicU64,
    pub flushed_files: AtomicU64,
    pub flushed_bytes: AtomicU64,
    pub last_flush_millis: AtomicU64,
    /// From a record's receipt to its being visible to queries, for the oldest
    /// record of the last segment processed, and the most seen since start.
    pub receipt_to_queryable_micros: AtomicU64,
    pub max_receipt_to_queryable_micros: AtomicU64,
    /// The same, summed over every segment processed, for a mean.
    pub sum_receipt_to_queryable_micros: AtomicU64,
    pub processed_segments: AtomicU64,
}

pub struct Core {
    pub store: Arc<Store>,
    pub wal: Wal,
    pub stats: ServerStats,
    pub time_bounds: TimeBounds,
    pub flush_bytes: usize,
    pub flush_now: Notify,
}

impl Core {
    /// Replays log segments the table does not cover. Returns the number the
    /// next new segment should take.
    pub async fn recover(&self) -> Result<u64> {
        let committed = self.store.committed_wal_seq();
        let wal = self.wal.clone();
        let pending = tokio::task::spawn_blocking(move || -> Result<Vec<u64>, WalError> {
            // A crash between a commit and the removal of the segments it
            // covered leaves them behind. They are already in the table.
            if let Some(seq) = committed {
                wal.remove_through(seq)?;
            }
            wal.segments()
        })
        .await??;

        let mut last = committed.unwrap_or(0);
        for seq in pending {
            let wal = self.wal.clone();
            match tokio::task::spawn_blocking(move || wal.read(seq)).await? {
                Ok(records) => {
                    self.append(Segment { seq, records }).await?;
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
        Ok(last + 1)
    }

    /// Takes segments as they become durable until the log writer stops.
    pub async fn process(self: Arc<Self>, mut segments: mpsc::Receiver<Segment>) {
        while let Some(segment) = segments.recv().await {
            let seq = segment.seq;
            if let Err(e) = self.append(segment).await {
                // Going on would let a later commit cover this segment and
                // remove it from the log. Stopping leaves it there to replay.
                tracing::error!(seq, error = %e, "could not process a log segment; stopping");
                return;
            }
            let buffered = self.store.buffered().bytes;
            if buffered >= self.flush_bytes.saturating_mul(2) {
                let _ = self.flush().await;
            } else if buffered >= self.flush_bytes {
                self.flush_now.notify_one();
            }
        }
    }

    async fn append(&self, segment: Segment) -> Result<()> {
        let Segment { seq, records } = segment;
        let (schema, bounds) = (self.store.schema(), self.time_bounds);
        let oldest = records.iter().map(|r| r.received_at).min();
        let count = records.len() as u64;
        let (batch, errors) = tokio::task::spawn_blocking(move || {
            let parsed = parse_all(&records);
            let errors = parsed.iter().filter(|p| p.error.is_some()).count() as u64;
            build_batch(&schema, &records, &parsed, bounds).map(|b| (b, errors))
        })
        .await?
        .with_context(|| format!("building events from log segment {seq}"))?;
        self.store.append(batch, Some(seq));

        self.stats
            .processed_records
            .fetch_add(count, Ordering::Relaxed);
        self.stats.parse_errors.fetch_add(errors, Ordering::Relaxed);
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
        Ok(())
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

    /// Commits the buffer to the table, then removes the log it covers.
    pub async fn flush(&self) -> Result<()> {
        let started = Instant::now();
        let flushed = match self.store.flush().await {
            Ok(Some(flushed)) => flushed,
            Ok(None) => return Ok(()),
            Err(e) => {
                self.stats.flush_failures.fetch_add(1, Ordering::Relaxed);
                tracing::error!(error = %format!("{e:#}"), "flush failed; the events stay buffered and in the log");
                return Err(e);
            }
        };
        if let Some(seq) = flushed.wal_seq {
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

/// Parses a segment's records, across the machine's cores when there are
/// enough of them to be worth it.
fn parse_all(records: &[Record]) -> Vec<Parsed> {
    let one = |r: &Record| parse(r.format, &r.body, r.received_at);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    if threads < 2 || records.len() < 4096 {
        return records.iter().map(one).collect();
    }
    let chunk = records.len().div_ceil(threads);
    std::thread::scope(|scope| {
        let handles: Vec<_> = records
            .chunks(chunk)
            .map(|part| scope.spawn(move || part.iter().map(one).collect::<Vec<_>>()))
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("a parser panicked"))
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
        let parsed = parse_all(&records);
        assert_eq!(parsed.len(), records.len());
        for (n, p) in parsed.iter().enumerate() {
            assert_eq!(p.time, Some((1_798_632_000 + n as i64) * 1_000_000));
        }
    }
}
