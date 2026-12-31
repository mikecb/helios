//! From a receiver to the write-ahead log.
//!
//! Receivers hand in batches of records and wait. One task gathers what has
//! been handed in over a short interval, writes it as a single log segment,
//! and only then tells each receiver its records are safe. The segment is
//! passed on for processing afterwards.
//!
//! Every stage is bounded. If processing falls behind, the writer waits to
//! pass a segment on, the queue of waiting receivers fills, and new arrivals
//! are told to come back later. Nothing is dropped without the sender knowing.

use std::sync::Arc;
use std::time::Duration;

use helios_types::Record;
use helios_wal::Wal;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};

use crate::stats::IngestStats;

#[derive(Debug, Clone)]
pub struct IngestConfig {
    /// How long the writer waits for more records before writing a segment.
    /// This is the most a lone record waits to be acknowledged.
    pub linger: Duration,
    /// A segment is written at once when it reaches this size.
    pub segment_bytes: usize,
    /// How many batches may wait for the writer before arrivals are refused.
    pub queue: usize,
}

impl Default for IngestConfig {
    fn default() -> Self {
        Self {
            linger: Duration::from_millis(50),
            segment_bytes: 8 << 20,
            queue: 256,
        }
    }
}

/// One durable log segment, on its way to be processed.
#[derive(Debug)]
pub struct Segment {
    pub seq: u64,
    pub records: Vec<Record>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitError {
    /// Too much is already waiting. The sender should try again shortly.
    Busy,
    /// Helios is shutting down.
    Closed,
    /// The log could not be written. Nothing was kept.
    Failed(String),
}

struct Submission {
    records: Vec<Record>,
    done: oneshot::Sender<Result<(), String>>,
}

/// The handle receivers hold.
#[derive(Clone)]
pub struct Ingest {
    tx: mpsc::Sender<Submission>,
    stats: Arc<IngestStats>,
}

impl Ingest {
    /// Hands in records and waits until they are durable. On any error none of
    /// them were kept.
    pub async fn submit(&self, records: Vec<Record>) -> Result<(), SubmitError> {
        if records.is_empty() {
            return Ok(());
        }
        let (done, wait) = oneshot::channel();
        self.tx
            .try_send(Submission { records, done })
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => SubmitError::Busy,
                mpsc::error::TrySendError::Closed(_) => SubmitError::Closed,
            })?;
        match wait.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(why)) => Err(SubmitError::Failed(why)),
            Err(_) => Err(SubmitError::Closed),
        }
    }

    pub fn stats(&self) -> &Arc<IngestStats> {
        &self.stats
    }
}

/// Starts the log writer. Segments are numbered from `next_seq` and sent to
/// `out` once durable. The task ends when every [`Ingest`] handle is dropped,
/// after writing what was still waiting, or when `out` is closed.
pub fn start(
    wal: Wal,
    next_seq: u64,
    config: IngestConfig,
    out: mpsc::Sender<Segment>,
) -> (Ingest, JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(config.queue.max(1));
    let stats = Arc::new(IngestStats::default());
    let task = tokio::spawn(write_loop(wal, next_seq, config, rx, out, stats.clone()));
    (Ingest { tx, stats }, task)
}

async fn write_loop(
    wal: Wal,
    mut seq: u64,
    config: IngestConfig,
    mut rx: mpsc::Receiver<Submission>,
    out: mpsc::Sender<Segment>,
    stats: Arc<IngestStats>,
) {
    while let Some(first) = rx.recv().await {
        let mut bytes: usize = first.records.iter().map(Record::size).sum();
        let mut records = first.records;
        let mut waiting = vec![first.done];
        let deadline = Instant::now() + config.linger;
        while bytes < config.segment_bytes {
            match timeout_at(deadline, rx.recv()).await {
                Ok(Some(more)) => {
                    bytes += more.records.iter().map(Record::size).sum::<usize>();
                    records.extend(more.records);
                    waiting.push(more.done);
                }
                Ok(None) | Err(_) => break,
            }
        }

        let this = seq;
        let log = wal.clone();
        let written = tokio::task::spawn_blocking(move || {
            let result = log.write(this, &records);
            (records, result)
        })
        .await;
        let records = match written {
            Ok((records, Ok(_))) => records,
            Ok((_, Err(e))) => {
                tracing::error!(seq = this, error = %e, "could not write a log segment");
                stats.failed_write();
                for done in waiting {
                    let _ = done.send(Err(e.to_string()));
                }
                continue;
            }
            Err(e) => {
                tracing::error!(error = %e, "the log writer's thread failed");
                stats.failed_write();
                for done in waiting {
                    let _ = done.send(Err("log writer failed".to_string()));
                }
                continue;
            }
        };
        seq += 1;
        stats.accepted(records.len() as u64, bytes as u64);
        for done in waiting {
            let _ = done.send(Ok(()));
        }
        if out.send(Segment { seq: this, records }).await.is_err() {
            // Nothing is processing any more. What was written is safe in the
            // log and will be replayed at the next start.
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::{Future, poll_fn};
    use std::pin::{Pin, pin};
    use std::task::Poll;

    use bytes::Bytes;
    use helios_types::Format;

    use super::*;

    fn rec(n: usize) -> Record {
        Record {
            dataset: "t".into(),
            source: "s".into(),
            received_at: n as i64,
            format: Format::Text,
            body: Bytes::from(format!("record {n}")),
        }
    }

    #[tokio::test]
    async fn acknowledged_means_on_disk_and_lingering_batches_share_a_segment() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(dir.path()).unwrap();
        let (out, mut segments) = mpsc::channel(8);
        let config = IngestConfig {
            linger: Duration::from_millis(100),
            ..Default::default()
        };
        let (ingest, task) = start(wal.clone(), 5, config, out);

        let (a, b) = tokio::join!(
            ingest.submit(vec![rec(1), rec(2)]),
            ingest.submit(vec![rec(3)])
        );
        assert_eq!((a, b), (Ok(()), Ok(())));
        // Both were acknowledged, so both are already readable from the log.
        assert_eq!(wal.segments().unwrap(), vec![5]);
        assert_eq!(wal.read(5).unwrap().len(), 3);

        let segment = segments.recv().await.unwrap();
        assert_eq!(segment.seq, 5);
        assert_eq!(segment.records.len(), 3);

        assert_eq!(ingest.submit(vec![]).await, Ok(()));
        ingest.submit(vec![rec(4)]).await.unwrap();
        assert_eq!(segments.recv().await.unwrap().seq, 6);

        let snap = ingest.stats().snapshot();
        assert_eq!((snap.records, snap.segments), (4, 2));
        drop(ingest);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn a_full_segment_is_written_without_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(dir.path()).unwrap();
        let (out, mut segments) = mpsc::channel(8);
        let config = IngestConfig {
            linger: Duration::from_secs(3600),
            segment_bytes: 1,
            queue: 8,
        };
        let (ingest, _task) = start(wal, 1, config, out);
        tokio::time::timeout(Duration::from_secs(5), ingest.submit(vec![rec(1)]))
            .await
            .expect("did not wait out the linger")
            .unwrap();
        assert_eq!(segments.recv().await.unwrap().records.len(), 1);
    }

    /// Polls a submission once: true if it was taken and is waiting for the
    /// writer. Handing in happens on that first poll, so nothing here waits on
    /// a clock.
    async fn waits<F: Future>(mut submission: Pin<&mut F>) -> bool {
        poll_fn(|cx| Poll::Ready(submission.as_mut().poll(cx).is_pending())).await
    }

    #[tokio::test]
    async fn arrivals_are_refused_when_processing_is_stuck() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(dir.path()).unwrap();
        // Room for one segment downstream, and nobody reading it yet.
        let (out, mut segments) = mpsc::channel(1);
        let config = IngestConfig {
            linger: Duration::ZERO,
            segment_bytes: 1,
            queue: 2,
        };
        let (ingest, _task) = start(wal.clone(), 1, config, out);

        // The first is written and fills the slot downstream. The second is
        // written and acknowledged too, and then the writer is stuck holding it.
        assert_eq!(ingest.submit(vec![rec(1)]).await, Ok(()));
        assert_eq!(ingest.submit(vec![rec(2)]).await, Ok(()));

        // The next two fill the queue and wait.
        let mut third = pin!(ingest.submit(vec![rec(3)]));
        let mut fourth = pin!(ingest.submit(vec![rec(4)]));
        assert!(waits(third.as_mut()).await);
        assert!(waits(fourth.as_mut()).await);

        // Every arrival after that is told so at once, however many there are.
        for n in 5..25 {
            assert_eq!(ingest.submit(vec![rec(n)]).await, Err(SubmitError::Busy));
        }
        // Whatever was acknowledged is in the log even though nothing processed
        // it, and nothing else is.
        assert_eq!(wal.segments().unwrap(), vec![1, 2]);
        assert_eq!(ingest.stats().snapshot().records, 2);

        // When processing moves again, what waited is written in order and
        // what was refused is nowhere.
        assert_eq!(segments.recv().await.unwrap().seq, 1);
        assert_eq!(third.await, Ok(()));
        assert_eq!(segments.recv().await.unwrap().seq, 2);
        assert_eq!(fourth.await, Ok(()));
        assert_eq!(wal.segments().unwrap(), vec![1, 2, 3, 4]);
        assert_eq!(wal.read(3).unwrap()[0].received_at, 3);
        assert_eq!(wal.read(4).unwrap()[0].received_at, 4);
    }

    #[tokio::test]
    async fn a_failed_write_is_reported_and_nothing_is_passed_on() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(dir.path().join("wal")).unwrap();
        let (out, mut segments) = mpsc::channel(8);
        let (ingest, _task) = start(wal, 1, IngestConfig::default(), out);
        std::fs::remove_dir_all(dir.path().join("wal")).unwrap();

        let result = ingest.submit(vec![rec(1)]).await;
        assert!(matches!(result, Err(SubmitError::Failed(_))), "{result:?}");
        assert!(segments.try_recv().is_err());
        assert_eq!(ingest.stats().snapshot().failed_writes, 1);
        assert_eq!(ingest.stats().snapshot().records, 0);
    }
}
