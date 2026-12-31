use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

/// Counters kept by the receivers. What was refused is counted for each source,
/// since a refusal is never silent (DESIGN 5.1).
#[derive(Default)]
pub struct IngestStats {
    records: AtomicU64,
    bytes: AtomicU64,
    segments: AtomicU64,
    failed_writes: AtomicU64,
    refused: Mutex<HashMap<String, u64>>,
}

/// How many sources are counted by name before the rest are counted together.
/// A source's name comes from the sender, so the table must not grow without end.
const MAX_SOURCES: usize = 1024;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct StatsSnapshot {
    pub records: u64,
    pub bytes: u64,
    pub segments: u64,
    pub failed_writes: u64,
    pub refused_records: u64,
    pub refused_by_source: HashMap<String, u64>,
}

impl IngestStats {
    pub(crate) fn accepted(&self, records: u64, bytes: u64) {
        self.records.fetch_add(records, Ordering::Relaxed);
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
        self.segments.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn failed_write(&self) {
        self.failed_writes.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts records that were turned away, or dropped where the protocol
    /// gives no way to turn them away (syslog over UDP).
    pub fn refused(&self, source: &str, records: u64) {
        let mut map = self.refused.lock().unwrap();
        let key = if map.contains_key(source) || map.len() < MAX_SOURCES {
            source
        } else {
            "(other)"
        };
        *map.entry(key.to_string()).or_default() += records;
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        let refused_by_source = self.refused.lock().unwrap().clone();
        StatsSnapshot {
            records: self.records.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            segments: self.segments.load(Ordering::Relaxed),
            failed_writes: self.failed_writes.load(Ordering::Relaxed),
            refused_records: refused_by_source.values().sum(),
            refused_by_source,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_by_source_are_bounded() {
        let stats = IngestStats::default();
        for i in 0..MAX_SOURCES + 50 {
            stats.refused(&format!("s{i}"), 1);
        }
        stats.refused("s0", 2);
        let snap = stats.snapshot();
        assert_eq!(snap.refused_by_source.len(), MAX_SOURCES + 1);
        assert_eq!(snap.refused_by_source["s0"], 3);
        assert_eq!(snap.refused_by_source["(other)"], 50);
        assert_eq!(snap.refused_records, MAX_SOURCES as u64 + 52);
    }
}
