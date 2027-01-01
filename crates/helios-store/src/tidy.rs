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

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use iceberg::Catalog;
use iceberg::table::Table;
use iceberg::transaction::{ApplyTransactionAction, Transaction};

use crate::files::Remote;
use crate::manifests::Manifests;
use crate::words;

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
) -> Result<(HashSet<String>, HashSet<String>)> {
    let metadata = table.metadata();
    let mut files = HashSet::new();
    let mut manifest_paths = HashSet::new();
    let now = table
        .metadata_location()
        .context("the table has no metadata file")?;
    files.insert(now.to_string());
    for earlier in metadata.metadata_log() {
        files.insert(earlier.metadata_file.clone());
    }
    for statistics in metadata.statistics_iter() {
        files.insert(statistics.statistics_path.clone());
    }
    for statistics in metadata.partition_statistics_iter() {
        files.insert(statistics.statistics_path.clone());
    }
    for snapshot in metadata.snapshots() {
        files.insert(snapshot.manifest_list().to_string());
        let list = table
            .manifest_list_reader(snapshot)
            .load()
            .await
            .with_context(|| format!("reading {}", snapshot.manifest_list()))?;
        for manifest in list.entries() {
            if !manifest_paths.insert(manifest.manifest_path.clone()) {
                continue;
            }
            files.insert(manifest.manifest_path.clone());
            let live = manifests
                .live(table, manifest)
                .await
                .with_context(|| format!("reading {}", manifest.manifest_path))?;
            files.extend(live.iter().map(|file| file.location.clone()));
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
        ("index", &[words::SUFFIX][..]),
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
                // A word filter is needed for as long as the data file it
                // is of, which lies under `data` as this does under `index`.
                if sub == "index"
                    && data_file_of(table_dir, &path).is_some_and(|d| referred.contains(&d))
                {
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

/// The same for a table kept at `location` in object storage: removes the
/// objects under it that are of a kind Helios writes, were last written
/// before `before`, and are not in `referred`. One listing says both what
/// is there and whether everything referred to is.
pub async fn remove_unreferred_objects(
    remote: &Remote,
    location: &str,
    referred: &HashSet<String>,
    earlier_metadata: &HashSet<String>,
    before: SystemTime,
) -> Result<(usize, u64)> {
    let location = location.trim_end_matches('/');
    let under = format!("{location}/");
    let found = remote.list(location).await?;
    let there: HashSet<&str> = found.iter().map(|f| f.location.as_str()).collect();
    for name in referred {
        if !name.starts_with(&under) {
            bail!("{name} is part of the table and outside {location}");
        }
        if !earlier_metadata.contains(name) && !there.contains(name.as_str()) {
            bail!("{name} is part of the table and is missing");
        }
    }
    let before = millis(before);
    let mut removed = 0;
    let mut bytes = 0;
    for object in &found {
        let rest = &object.location[under.len()..];
        let ours = [
            ("data/", &[".parquet"][..]),
            ("metadata/", &[".avro", ".metadata.json"][..]),
            ("index/", &[words::SUFFIX][..]),
        ]
        .iter()
        .any(|(sub, kinds)| rest.starts_with(sub) && kinds.iter().any(|k| rest.ends_with(k)));
        if !ours || referred.contains(&object.location) || object.modified_ms >= before {
            continue;
        }
        // A word filter is needed for as long as the data file it is of.
        let of = rest
            .strip_prefix("index/")
            .and_then(|rest| rest.strip_suffix(words::SUFFIX))
            .map(|rest| format!("{under}data/{rest}"));
        if of.is_some_and(|data| referred.contains(&data)) {
            continue;
        }
        remote.remove(&object.location).await?;
        removed += 1;
        bytes += object.bytes;
    }
    Ok((removed, bytes))
}

/// Milliseconds since 1970, as snapshots are stamped.
pub fn millis(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as i64)
}

/// The data file a word filter is of.
fn data_file_of(table_dir: &Path, filter: &Path) -> Option<PathBuf> {
    let rest = filter.strip_prefix(table_dir.join("index")).ok()?;
    let rest = rest.to_str()?.strip_suffix(words::SUFFIX)?;
    Some(table_dir.join("data").join(rest))
}
