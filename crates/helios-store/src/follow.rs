//! What other nodes have added to a table, for the node that decides.
//!
//! Where several nodes write one store, one of them runs the detections
//! and the derivations for all (DESIGN 15). It takes its own records as
//! they come, and learns of the others' from the table: every commit says
//! which node made it, and a commit that brought rows names the files it
//! added. Those are read here, commit by commit, from where the table was
//! last followed to.

use anyhow::{Context, Result};
use iceberg::spec::{Manifest, ManifestStatus, Operation};
use iceberg::table::Table;
use serde::{Deserialize, Serialize};

use crate::{DECIDED_PROPERTY, NODE_PROPERTY};

/// How far a table has been followed: the commit it was at, and when that
/// commit was made, by which to go on if the commit has since been expired.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Through {
    pub snapshot: i64,
    pub at_ms: i64,
}

/// A data file a commit added.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Added {
    /// Its location, as the table names it.
    pub file: String,
    pub rows: u64,
}

/// One commit of another node's that brought rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commit {
    /// The node that made it.
    pub node: String,
    /// Whether that node decided on these rows as it took them: ran the
    /// rules and the indicators over them. Where it did, nobody does again.
    pub decided: bool,
    pub files: Vec<Added>,
    /// The table is followed through this once these files are taken.
    pub through: Through,
}

/// Where the table is now, which is as far as there is to follow it.
pub fn now(table: &Table) -> Option<Through> {
    let snapshot = table.metadata().current_snapshot()?;
    Some(Through {
        snapshot: snapshot.snapshot_id(),
        at_ms: snapshot.timestamp_ms(),
    })
}

/// The commits that nodes other than `node` have made since the table was
/// followed `through`, oldest first, each with the files it added.
///
/// A commit that merged files added no rows, and is not one of them; nor
/// is one from before commits said whose they were. Where the commit the
/// table was followed through is no longer in its history, everything made
/// after that one was made is taken.
pub async fn since(table: &Table, node: &str, through: Through) -> Result<Vec<Commit>> {
    let metadata = table.metadata();
    let mut newer = Vec::new();
    let mut found = false;
    let mut at = metadata.current_snapshot().cloned();
    while let Some(snapshot) = at {
        if snapshot.snapshot_id() == through.snapshot {
            found = true;
            break;
        }
        at = snapshot
            .parent_snapshot_id()
            .and_then(|id| metadata.snapshot_by_id(id))
            .cloned();
        newer.push(snapshot);
    }
    if !found {
        newer.retain(|snapshot| snapshot.timestamp_ms() > through.at_ms);
    }

    let mut commits = Vec::new();
    for snapshot in newer.iter().rev() {
        let summary = snapshot.summary();
        if summary.operation != Operation::Append {
            continue;
        }
        let Some(by) = summary.additional_properties.get(NODE_PROPERTY) else {
            continue;
        };
        if by == node {
            continue;
        }
        let list = table
            .manifest_list_reader(snapshot)
            .load()
            .await
            .context("reading the list of a commit's manifests")?;
        let mut files = Vec::new();
        for manifest in list.entries() {
            if manifest.added_snapshot_id != snapshot.snapshot_id() {
                continue;
            }
            let bytes = table
                .file_io()
                .new_input(&manifest.manifest_path)?
                .read()
                .await
                .context("reading a manifest")?;
            let read = Manifest::parse_avro(&bytes)?;
            files.extend(
                read.entries()
                    .iter()
                    .filter(|entry| entry.status() == ManifestStatus::Added)
                    .map(|entry| Added {
                        file: entry.file_path().to_string(),
                        rows: entry.record_count(),
                    }),
            );
        }
        commits.push(Commit {
            node: by.clone(),
            decided: summary
                .additional_properties
                .get(DECIDED_PROPERTY)
                .map(String::as_str)
                == Some("true"),
            files,
            through: Through {
                snapshot: snapshot.snapshot_id(),
                at_ms: snapshot.timestamp_ms(),
            },
        });
    }
    Ok(commits)
}
