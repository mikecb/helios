//! Keeping a table from growing in ways that are not data.
//!
//! Every flush is a commit, every commit a snapshot, and a table's metadata
//! file lists every snapshot it has: left alone, a table that takes a commit
//! a minute writes a larger file every minute, for ever. So snapshots are
//! expired once they are old, and then the files nothing refers to any longer
//! are removed: superseded metadata, the manifest lists of expired snapshots,
//! and data files left by a flush that failed.
//!
//! Removing files is the one thing here that cannot be taken back, so it is
//! done only on certain knowledge. A file is removed if it is of a kind
//! Helios writes, lies in the table's own directory, was last written long
//! enough ago, and is named by nothing that is kept; and nothing is removed
//! at all unless every manifest could be read and every file they name is
//! where it is said to be.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use iceberg::Catalog;
use iceberg::spec::Manifest;
use iceberg::table::Table;
use iceberg::transaction::{ApplyTransactionAction, Transaction};

use crate::table::local_path;

/// What is kept that a table no longer needs to answer a query.
#[derive(Clone, Debug)]
pub struct Retention {
    /// How long a snapshot is kept after a newer one has replaced it. A
    /// reader that began on a snapshot, in Helios or in another engine, can
    /// go on reading it for this long.
    pub snapshots: Duration,
    /// The newest snapshots, kept however old they are.
    pub keep_snapshots: usize,
    /// How long a file nothing refers to is left before it is removed.
    pub unreferenced: Duration,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            snapshots: Duration::from_secs(6 * 3600),
            keep_snapshots: 2,
            unreferenced: Duration::from_secs(3600),
        }
    }
}

/// What a tidying did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tidied {
    /// Snapshots expired.
    pub snapshots: usize,
    /// Files removed, and what they came to.
    pub files: usize,
    pub bytes: u64,
}

impl std::ops::AddAssign for Tidied {
    fn add_assign(&mut self, other: Self) {
        self.snapshots += other.snapshots;
        self.files += other.files;
        self.bytes += other.bytes;
    }
}

/// The data files each manifest names as live. A manifest never changes once
/// written, and a table has one for every commit until they are merged, so
/// each is read once and remembered while anything still refers to it.
#[derive(Default)]
pub struct Manifests {
    live: HashMap<String, Arc<Vec<PathBuf>>>,
}

impl Manifests {
    async fn files(&mut self, table: &Table, path: &str) -> Result<Arc<Vec<PathBuf>>> {
        if let Some(known) = self.live.get(path) {
            return Ok(known.clone());
        }
        let bytes = table.file_io().new_input(path)?.read().await?;
        let manifest = Manifest::parse_avro(&bytes)?;
        let files: Vec<PathBuf> = manifest
            .entries()
            .iter()
            .filter(|entry| entry.is_alive())
            .map(|entry| local_path(entry.file_path()))
            .collect();
        let files = Arc::new(files);
        self.live.insert(path.to_string(), files.clone());
        Ok(files)
    }

    /// Forgets the manifests of the table in `table_dir` that nothing
    /// refers to any longer.
    pub(crate) fn keep_only(&mut self, table_dir: &Path, referred: &HashSet<String>) {
        self.live
            .retain(|path, _| referred.contains(path) || !local_path(path).starts_with(table_dir));
    }
}

/// The snapshots of `table` that have had their time: all but the newest
/// `keep` that were replaced before `cutoff_ms`.
pub fn stale_snapshots(table: &Table, keep: usize, cutoff_ms: i64) -> usize {
    let metadata = table.metadata();
    let mut snapshots: Vec<_> = metadata
        .snapshots()
        .map(|s| (s.sequence_number(), s.timestamp_ms()))
        .collect();
    snapshots.sort_unstable_by(|a, b| b.cmp(a));
    snapshots
        .iter()
        .skip(keep.max(1))
        .filter(|(_, at)| *at < cutoff_ms)
        .count()
}

/// Expires the snapshots that have had their time, in one commit. Returns
/// the table as it is afterwards and how many went.
pub async fn expire(
    catalog: &dyn Catalog,
    table: &Table,
    keep: usize,
    cutoff_ms: i64,
) -> Result<(Table, usize)> {
    let before = table.metadata().snapshots().len();
    let tx = Transaction::new(table);
    let action = tx
        .expire_snapshots()
        .retain_last(keep.max(1))
        .expire_older_than_ms(cutoff_ms);
    let after = action.apply(tx)?.commit(catalog).await?;
    let gone = before.saturating_sub(after.metadata().snapshots().len());
    Ok((after, gone))
}

/// Every file `table` still needs: its metadata as it is now and as it was
/// lately, and for each snapshot it keeps, the manifest list, the manifests
/// and the data files. Also the manifests themselves, by the names the table
/// gives them.
pub async fn referred(
    table: &Table,
    manifests: &mut Manifests,
) -> Result<(HashSet<PathBuf>, HashSet<String>)> {
    let metadata = table.metadata();
    let mut files = HashSet::new();
    let mut manifest_paths = HashSet::new();
    let now = table
        .metadata_location()
        .context("the table has no metadata file")?;
    files.insert(local_path(now));
    for earlier in metadata.metadata_log() {
        files.insert(local_path(&earlier.metadata_file));
    }
    for statistics in metadata.statistics_iter() {
        files.insert(local_path(&statistics.statistics_path));
    }
    for statistics in metadata.partition_statistics_iter() {
        files.insert(local_path(&statistics.statistics_path));
    }
    for snapshot in metadata.snapshots() {
        files.insert(local_path(snapshot.manifest_list()));
        let list = table
            .manifest_list_reader(snapshot)
            .load()
            .await
            .with_context(|| format!("reading {}", snapshot.manifest_list()))?;
        for manifest in list.entries() {
            if !manifest_paths.insert(manifest.manifest_path.clone()) {
                continue;
            }
            files.insert(local_path(&manifest.manifest_path));
            let live = manifests
                .files(table, &manifest.manifest_path)
                .await
                .with_context(|| format!("reading {}", manifest.manifest_path))?;
            files.extend(live.iter().cloned());
        }
    }
    Ok((files, manifest_paths))
}

/// Removes the files under `table_dir` that are of a kind Helios writes,
/// were last written before `before`, and are not in `referred`. Refuses,
/// removing nothing, unless the earlier metadata files aside, every file
/// referred to is there: a file that is named and missing means either the
/// table is damaged or the names are not being read as the disk has them,
/// and neither is a time to delete.
pub fn remove_unreferred(
    table_dir: &Path,
    referred: &HashSet<PathBuf>,
    earlier_metadata: &HashSet<PathBuf>,
    before: SystemTime,
) -> Result<(usize, u64)> {
    for path in referred {
        if !path.starts_with(table_dir) {
            bail!(
                "{} is part of the table and outside its directory {}",
                path.display(),
                table_dir.display()
            );
        }
        // Earlier metadata files are named in the log for as long as the
        // log is, whether or not they were ever removed by hand.
        if !earlier_metadata.contains(path) && !path.is_file() {
            bail!("{} is part of the table and is missing", path.display());
        }
    }

    let mut removed = 0;
    let mut bytes = 0;
    for (sub, kinds) in [
        ("data", &[".parquet"][..]),
        ("metadata", &[".avro", ".metadata.json"][..]),
    ] {
        let mut dirs = vec![table_dir.join(sub)];
        while let Some(dir) = dirs.pop() {
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e).with_context(|| format!("listing {}", dir.display())),
            };
            for entry in entries {
                let entry = entry?;
                let path = entry.path();
                // The kind of the entry itself: a link is not followed.
                let kind = entry.file_type()?;
                if kind.is_dir() {
                    dirs.push(path);
                    continue;
                }
                let name = entry.file_name();
                let ours = name
                    .to_str()
                    .is_some_and(|name| kinds.iter().any(|kind| name.ends_with(kind)));
                if !kind.is_file() || !ours || referred.contains(&path) {
                    continue;
                }
                let about = entry.metadata()?;
                if about.modified()? >= before {
                    continue;
                }
                match std::fs::remove_file(&path) {
                    Ok(()) => {
                        removed += 1;
                        bytes += about.len();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(e).with_context(|| format!("removing {}", path.display()));
                    }
                }
            }
        }
    }
    Ok((removed, bytes))
}

/// Milliseconds since 1970, as snapshots are stamped.
pub fn millis(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as i64)
}
