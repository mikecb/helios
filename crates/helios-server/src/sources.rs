//! The sources somebody has described (DESIGN 12.1, onboarding).
//!
//! Coverage knows who is being heard from, by the name each sender gives
//! itself. It does not know what any of them is. A description says: what
//! the source is, the format it writes, the dataset its records belong in
//! and how many to expect of it in a day. One is proposed, by an agent or by
//! anyone, and kept here once it is accepted. A source with none is one
//! nobody has named, which is what the onboarding agent is sent to.
//!
//! The descriptions are a file of their own beside the data, read whole at
//! start and written whole on each change: there are as many as there are
//! sources, and they change when a person decides something.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use arrow::array::{ArrayRef, RecordBatch, StringArray, TimestampMicrosecondArray, UInt64Array};
use arrow::datatypes::{DataType, Field, Schema, SchemaRef, TimeUnit};
use serde::{Deserialize, Serialize};

/// One source, described.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Named {
    /// The dataset its records arrive in.
    pub dataset: String,
    /// The name it sends under.
    pub source: String,
    /// What it is, in a line. Written by whoever proposed it.
    pub what: String,
    pub format: Option<String>,
    /// The dataset its records belong in, where that is another.
    pub belongs_in: Option<String>,
    pub expected_per_day: Option<u64>,
    /// Microseconds since 1970.
    pub named_at: i64,
    pub proposed_by: String,
    pub decided_by: String,
    /// The proposal that was accepted.
    pub proposal: String,
}

#[derive(Default, Serialize, Deserialize)]
struct Kept {
    sources: Vec<Named>,
}

pub struct Sources {
    path: PathBuf,
    named: Mutex<BTreeMap<(String, String), Named>>,
}

impl Sources {
    /// Reads `<dir>/sources.json`. A file that is there and cannot be read
    /// is an error: it holds what people decided, and starting without it
    /// would have every source looked at again as if nobody had.
    pub fn open(dir: &Path) -> Result<Self> {
        let path = dir.join("sources.json");
        let kept: Kept = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("reading {}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Kept::default(),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let named = kept
            .sources
            .into_iter()
            .map(|one| ((one.dataset.clone(), one.source.clone()), one))
            .collect();
        Ok(Self {
            path,
            named: Mutex::new(named),
        })
    }

    pub fn get(&self, dataset: &str, source: &str) -> Option<Named> {
        let named = self.named.lock().unwrap();
        named
            .get(&(dataset.to_string(), source.to_string()))
            .cloned()
    }

    /// Every description, in order of dataset and source.
    pub fn all(&self) -> Vec<Named> {
        self.named.lock().unwrap().values().cloned().collect()
    }

    /// Keeps a description, in place of the one there was for that source.
    /// It is on disk before this returns.
    pub fn put(&self, one: Named) -> Result<()> {
        let mut named = self.named.lock().unwrap();
        let mut next = named.clone();
        next.insert((one.dataset.clone(), one.source.clone()), one);
        let kept = Kept {
            sources: next.values().cloned().collect(),
        };
        let mut text = serde_json::to_vec_pretty(&kept)?;
        text.push(b'\n');
        let coming = self.path.with_extension("json.coming");
        std::fs::write(&coming, &text).with_context(|| format!("writing {}", coming.display()))?;
        std::fs::File::open(&coming)?.sync_all()?;
        std::fs::rename(&coming, &self.path)
            .with_context(|| format!("writing {}", self.path.display()))?;
        *named = next;
        Ok(())
    }
}

/// The columns of the table `sources`.
pub fn schema() -> SchemaRef {
    let text = |name: &str, nullable: bool| Field::new(name, DataType::Utf8, nullable);
    Arc::new(Schema::new(vec![
        text("dataset", false),
        text("source", false),
        text("what", false),
        text("format", true),
        text("belongs_in", true),
        Field::new("expected_per_day", DataType::UInt64, true),
        Field::new(
            "named_at",
            DataType::Timestamp(TimeUnit::Microsecond, Some("UTC".into())),
            false,
        ),
        text("proposed_by", false),
        text("decided_by", false),
        text("proposal", false),
    ]))
}

/// The descriptions as the table `sources`.
pub fn table(named: &[Named]) -> Result<RecordBatch> {
    let text = |of: fn(&Named) -> &str| -> ArrayRef {
        Arc::new(StringArray::from_iter_values(named.iter().map(of)))
    };
    let maybe = |of: fn(&Named) -> Option<&str>| -> ArrayRef {
        Arc::new(named.iter().map(of).collect::<StringArray>())
    };
    let columns: Vec<ArrayRef> = vec![
        text(|n| &n.dataset),
        text(|n| &n.source),
        text(|n| &n.what),
        maybe(|n| n.format.as_deref()),
        maybe(|n| n.belongs_in.as_deref()),
        Arc::new(
            named
                .iter()
                .map(|n| n.expected_per_day)
                .collect::<UInt64Array>(),
        ),
        Arc::new(
            TimestampMicrosecondArray::from_iter_values(named.iter().map(|n| n.named_at))
                .with_timezone("UTC"),
        ),
        text(|n| &n.proposed_by),
        text(|n| &n.decided_by),
        text(|n| &n.proposal),
    ];
    Ok(RecordBatch::try_new(schema(), columns)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(source: &str, what: &str) -> Named {
        Named {
            dataset: "syslog".into(),
            source: source.into(),
            what: what.into(),
            format: Some("syslog".into()),
            belongs_in: None,
            expected_per_day: Some(1200),
            named_at: 1_800_000_000_000_000,
            proposed_by: "agent:onboarding".into(),
            decided_by: "jo".into(),
            proposal: "p000001".into(),
        }
    }

    #[test]
    fn a_description_is_kept_across_a_start_and_replaced_by_a_later_one() {
        let dir = tempfile::tempdir().unwrap();
        let sources = Sources::open(dir.path()).unwrap();
        assert!(sources.all().is_empty());
        sources.put(one("gw", "a gateway")).unwrap();
        sources.put(one("nas", "a file server")).unwrap();
        sources.put(one("gw", "a UniFi gateway")).unwrap();

        let again = Sources::open(dir.path()).unwrap();
        assert_eq!(again.all().len(), 2);
        assert_eq!(again.get("syslog", "gw").unwrap().what, "a UniFi gateway");
        // A source is one of a dataset: the same name elsewhere is another.
        assert!(again.get("sshd", "gw").is_none());

        let batch = table(&again.all()).unwrap();
        assert_eq!(batch.num_rows(), 2);
        assert_eq!(batch.schema(), schema());
    }

    #[test]
    fn a_file_that_cannot_be_read_stops_the_start() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("sources.json"), "{ not json").unwrap();
        let error = Sources::open(dir.path()).err().unwrap();
        assert!(format!("{error:#}").contains("sources.json"));
    }
}
