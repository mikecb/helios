//! Compaction: many small files of one hour made into few.
//!
//! Every flush writes a file for each hour of event time it holds, so an
//! hour of a busy table ends as sixty files and a manifest for each. Once an
//! hour has settled, its small files are read in the order they were
//! committed and written out again as one, and a commit swaps them.
//!
//! Iceberg's Rust library has appends and no commit that replaces files,
//! and does not let a caller build one through it (DESIGN 16). So that one
//! commit is written here, from the parts of the library that are public:
//! its manifest and manifest-list writers, its snapshot and its metadata
//! builder. What it produces is checked the way any writer's should be, by
//! reading the table with another implementation.
//!
//! The same commit merges manifests. A manifest that holds a replaced file
//! must be rewritten without it, and every small manifest is folded in with
//! those, so a table's list of manifests shrinks with each compaction
//! instead of growing by one with each flush.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use arrow::array::{AsArray, RecordBatch};
use arrow::datatypes::SchemaRef;
use iceberg::MetadataLocation;
use iceberg::spec::{
    DataFile, DataFileFormat, FormatVersion, Literal, MAIN_BRANCH, Manifest, ManifestContentType,
    ManifestFile, ManifestListWriter, ManifestStatus, ManifestWriterBuilder, Operation,
    PartitionKey, Snapshot, Struct, Summary,
};
use iceberg::table::Table;
use iceberg::writer::base_writer::data_file_writer::DataFileWriterBuilder;
use iceberg::writer::file_writer::ParquetWriterBuilder;
use iceberg::writer::file_writer::location_generator::{
    DefaultFileNameGenerator, DefaultLocationGenerator,
};
use iceberg::writer::file_writer::rolling_writer::RollingFileWriterBuilder;
use iceberg::writer::{IcebergWriter, IcebergWriterBuilder};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

use crate::WAL_SEQ_PROPERTY;
use crate::batch::conform;
use crate::manifests::{Live, Manifests};
use crate::recover::CatalogRow;
use crate::table::{self, local_path};
use crate::words::{self, Words};

/// When an hour's files are merged.
#[derive(Clone, Debug)]
pub struct Compaction {
    /// A file under this size is small, and may be merged with others.
    pub small_bytes: u64,
    /// An hour is compacted once it holds this many small files.
    pub min_files: usize,
    /// And only this long after the hour ended, when little more will come
    /// for it. A file that comes later still is merged in its turn.
    pub settle: Duration,
    /// The most that one call reads, so that it is done in good time.
    pub max_bytes: u64,
}

impl Default for Compaction {
    fn default() -> Self {
        Self {
            small_bytes: 32 << 20,
            min_files: 4,
            settle: Duration::from_secs(3600),
            max_bytes: 1 << 30,
        }
    }
}

/// What a compaction did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Compacted {
    /// Tables looked at.
    pub tables: usize,
    /// Hours of tables compacted.
    pub hours: usize,
    pub files_in: usize,
    pub files_out: usize,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub rows: u64,
}

impl std::ops::AddAssign for Compacted {
    fn add_assign(&mut self, other: Self) {
        self.tables += other.tables;
        self.hours += other.hours;
        self.files_in += other.files_in;
        self.files_out += other.files_out;
        self.bytes_in += other.bytes_in;
        self.bytes_out += other.bytes_out;
        self.rows += other.rows;
    }
}

/// A manifest with at least this many live files is left alone unless one
/// of them is replaced. Smaller ones are merged.
const LARGE_MANIFEST: usize = 1000;
/// The most files a merged manifest names.
const MANIFEST_FILES: usize = 4000;

/// The table's live data files.
pub async fn live(table: &Table, manifests: &mut Manifests) -> Result<Vec<Live>> {
    let Some(snapshot) = table.metadata().current_snapshot() else {
        return Ok(Vec::new());
    };
    let list = table.manifest_list_reader(snapshot).load().await?;
    let mut all = Vec::new();
    for manifest in list.entries() {
        all.extend(manifests.live(table, manifest).await?.iter().cloned());
    }
    Ok(all)
}

/// The hour to compact next and the files of it to merge, oldest hour
/// first; or nothing, if no hour is due. `skip` names hours already done
/// with in this run.
pub fn choose(
    live: &[Live],
    policy: &Compaction,
    now: SystemTime,
    skip: &HashSet<i32>,
) -> Option<(i32, Vec<Live>)> {
    let now_seconds = now.duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    let settled =
        |hour: i32| (i64::from(hour) + 1) * 3600 + policy.settle.as_secs() as i64 <= now_seconds;
    let mut hours: BTreeMap<i32, Vec<&Live>> = BTreeMap::new();
    for file in live {
        if let Some(hour) = file.hour
            && file.bytes < policy.small_bytes
            && settled(hour)
            && !skip.contains(&hour)
        {
            hours.entry(hour).or_default().push(file);
        }
    }
    let (hour, mut small) = hours
        .into_iter()
        .find(|(_, files)| files.len() >= policy.min_files.max(2))?;
    // In the order they were committed, which is nearly the order of their
    // times: each file is sorted by time, and a flush follows the last.
    small.sort_by(|a, b| (a.sequence_number, &a.location).cmp(&(b.sequence_number, &b.location)));
    let mut bytes = 0;
    let mut inputs = Vec::new();
    for file in small {
        if inputs.len() >= 2 && bytes + file.bytes > policy.max_bytes {
            break;
        }
        bytes += file.bytes;
        inputs.push(file.clone());
    }
    Some((hour, inputs))
}

/// How many rows of a data file are decoded into one batch. What takes
/// the batches does better with few big ones than with many small: each
/// is matched and counted column by column, and on several threads only
/// where there is enough in one to be worth it.
const ROWS_AT_ONCE: usize = 32 * 1024;

pub(crate) fn read(file: bytes::Bytes, schema: &SchemaRef) -> Result<Vec<RecordBatch>> {
    let reader = ParquetRecordBatchReaderBuilder::try_new(file)?
        .with_batch_size(ROWS_AT_ONCE)
        .build()?;
    let mut batches = Vec::new();
    for batch in reader {
        let batch = batch?;
        // A file from before a column was added has no such column; the
        // table's columns are matched by name and the rest are null.
        batches.push(conform(batch.schema().fields(), batch.columns(), schema)?);
    }
    Ok(batches)
}

/// The rows of a data file that a node with a share of the deciding is to
/// read, running the derivations `digest` is of: those marked as wanted
/// by it, and those that do not say (`helios_types::Share::wants`). The mark is read of every row and the
/// rest only of the rows kept. A file with no such column is read whole.
pub(crate) fn read_wanted(
    file: bytes::Bytes,
    schema: &SchemaRef,
    share: helios_types::Share,
    digest: u64,
) -> Result<Vec<RecordBatch>> {
    use parquet::arrow::ProjectionMask;
    use parquet::arrow::arrow_reader::{ArrowPredicateFn, RowFilter};

    let builder = ParquetRecordBatchReaderBuilder::try_new(file)?;
    let described = builder.parquet_schema();
    let mark = (0..described.num_columns()).find(|at| {
        described.column(*at).path().parts()
            == [helios_types::WANTED_BY.0, helios_types::WANTED_BY.1]
    });
    let builder = match mark {
        None => builder,
        Some(mark) => {
            let only = ProjectionMask::leaves(described, [mark]);
            let wanted = ArrowPredicateFn::new(only, move |marks: RecordBatch| {
                // The one column read is the object the mark is in.
                let count = marks.num_rows();
                let marks = marks
                    .column(0)
                    .as_any()
                    .downcast_ref::<arrow::array::StructArray>()
                    .and_then(|object| {
                        let marks = object.column(0).as_any();
                        marks.downcast_ref::<arrow::array::Int64Array>().cloned()
                    });
                let rows = match marks {
                    Some(marks) => marks
                        .iter()
                        .map(|mark| Some(share.wants(mark, digest)))
                        .collect(),
                    // Not as this Helios writes it: nothing is left out.
                    None => arrow::array::BooleanArray::from(vec![true; count]),
                };
                Ok(rows)
            });
            builder.with_row_filter(RowFilter::new(vec![Box::new(wanted)]))
        }
    };
    let mut batches = Vec::new();
    for batch in builder.with_batch_size(ROWS_AT_ONCE).build()? {
        let batch = batch?;
        batches.push(conform(batch.schema().fields(), batch.columns(), schema)?);
    }
    Ok(batches)
}

/// Writes the rows of `inputs`, in that order, as new data files of the
/// same hour. Nothing refers to them until [`replace`].
pub async fn merge(
    table: &Table,
    schema: &SchemaRef,
    hour: i32,
    inputs: &[Live],
) -> Result<(Vec<DataFile>, Vec<PathBuf>)> {
    let metadata = table.metadata();
    let iceberg_schema = metadata.current_schema().clone();
    let rolling = RollingFileWriterBuilder::new_with_default_file_size(
        ParquetWriterBuilder::new(table::writer_properties(table), iceberg_schema.clone()),
        table.file_io().clone(),
        DefaultLocationGenerator::new(metadata)?,
        DefaultFileNameGenerator::new(
            uuid::Uuid::now_v7().to_string(),
            None,
            DataFileFormat::Parquet,
        ),
    );
    let key = PartitionKey::new(
        metadata.default_partition_spec().as_ref().clone(),
        iceberg_schema,
        Struct::from_iter([Some(Literal::int(hour))]),
    );
    let mut writer = DataFileWriterBuilder::new(rolling).build(Some(key)).await?;
    // The words of the rows as they pass, for the filter kept beside the
    // new file. Text is some four times its size on disk.
    let column = words::column(table);
    let on_disk: u64 = inputs.iter().map(|f| f.bytes).sum();
    let mut found = Words::for_text_of(on_disk.saturating_mul(4));
    for input in inputs {
        // One small file at a time is all that is held, and it is read
        // whole from wherever the table's files are.
        let file = table
            .file_io()
            .new_input(&input.location)?
            .read()
            .await
            .with_context(|| format!("reading {}", input.location))?;
        let schema = schema.clone();
        let batches = tokio::task::spawn_blocking(move || read(file, &schema)).await??;
        for batch in batches {
            if let Some(text) = column.and_then(|c| batch.column_by_name(c)) {
                let text = text
                    .as_string_opt::<i32>()
                    .context("the record is not text")?;
                text.iter().flatten().for_each(|t| found.add(t.as_bytes()));
            }
            writer.write(batch).await?;
        }
    }
    let files = writer.close().await?;
    let filters = match column {
        Some(_) => HashMap::from([(Some(hour), found.filter())]),
        None => HashMap::new(),
    };
    let beside = words::write(table, &files, &filters).await?;
    Ok((files, beside))
}

/// What a compaction wrote: the data files, and the word filters kept
/// beside them.
#[derive(Clone)]
pub struct New {
    pub files: Vec<DataFile>,
    pub beside: Vec<PathBuf>,
}

/// An entry of a manifest with what it inherits from the manifest filled in.
struct Entry {
    file: DataFile,
    snapshot_id: i64,
    sequence_number: i64,
    file_sequence_number: Option<i64>,
}

fn entries(manifest: &Manifest, of: &ManifestFile) -> Vec<Entry> {
    manifest
        .entries()
        .iter()
        .filter(|entry| entry.is_alive())
        .map(|entry| {
            let added = entry.status() == ManifestStatus::Added;
            let inherited = added.then_some(of.sequence_number);
            Entry {
                file: entry.data_file().clone(),
                snapshot_id: entry.snapshot_id().unwrap_or(of.added_snapshot_id),
                sequence_number: entry
                    .sequence_number()
                    .or(inherited)
                    .unwrap_or(of.sequence_number),
                file_sequence_number: entry.file_sequence_number.or(inherited),
            }
        })
        .collect()
}

/// Commits `outputs` in place of `inputs`: a snapshot of the same rows in
/// other files.
///
/// Everything the commit names is written and synced before the catalog is
/// changed, and the catalog is changed only if it still names the metadata
/// this was built on.
pub async fn replace(
    row: &CatalogRow,
    table: &Table,
    table_dir: Option<&Path>,
    inputs: &[Live],
    new: New,
    manifests: &mut Manifests,
) -> Result<()> {
    let New {
        files: outputs,
        beside,
    } = new;
    let metadata = table.metadata();
    if metadata.format_version() != FormatVersion::V2 {
        bail!(
            "compaction is written for format version 2, and the table is {}",
            metadata.format_version()
        );
    }
    let current = metadata
        .current_snapshot()
        .context("the table has no snapshot")?;
    let location = table
        .metadata_location()
        .context("the table has no metadata file")?;
    let file_io = table.file_io();
    let schema = metadata.current_schema().clone();
    let spec = metadata.default_partition_spec().as_ref().clone();
    let metadata_dir = format!("{}/metadata", metadata.location());
    let commit = uuid::Uuid::now_v7();

    // The same rows, or no commit.
    let rows_in: u64 = inputs.iter().map(|f| f.rows).sum();
    let rows_out: u64 = outputs.iter().map(DataFile::record_count).sum();
    if rows_in != rows_out {
        bail!("{rows_in} rows were read and {rows_out} written");
    }

    let taken: HashSet<i64> = metadata.snapshots().map(|s| s.snapshot_id()).collect();
    let snapshot_id = loop {
        let id = (uuid::Uuid::new_v4().as_u128() as i64) & i64::MAX;
        if id != 0 && !taken.contains(&id) {
            break id;
        }
    };
    let sequence_number = metadata.last_sequence_number() + 1;

    // The manifests as they are: those to carry over untouched, and the
    // live files of the rest, to be written again.
    let replaced: HashSet<&str> = inputs.iter().map(|f| f.location.as_str()).collect();
    let list = table.manifest_list_reader(current).load().await?;
    let mut carried = Vec::new();
    let mut kept = Vec::new();
    let mut dropped = Vec::new();
    for manifest in list.entries() {
        if manifest.content != ManifestContentType::Data {
            bail!("the table has delete files, which compaction does not know");
        }
        if manifest.partition_spec_id != spec.spec_id() {
            bail!("the table has files partitioned another way, which compaction does not know");
        }
        let live = manifests.live(table, manifest).await?;
        let touched = live.iter().any(|f| replaced.contains(f.location.as_str()));
        if !touched && live.len() >= LARGE_MANIFEST {
            carried.push(manifest.clone());
            continue;
        }
        let bytes = file_io.new_input(&manifest.manifest_path)?.read().await?;
        for entry in entries(&Manifest::parse_avro(&bytes)?, manifest) {
            if replaced.contains(entry.file.file_path()) {
                dropped.push(entry);
            } else {
                kept.push(entry);
            }
        }
    }
    if dropped.len() != inputs.len() {
        bail!(
            "{} of the {} files to be replaced are in the table",
            dropped.len(),
            inputs.len()
        );
    }

    let mut written = Vec::new();
    let mut number = 0;
    let mut new_manifest = || {
        number += 1;
        let path = format!("{metadata_dir}/{commit}-m{number}.avro");
        anyhow::Ok(
            ManifestWriterBuilder::new(
                file_io.new_output(&path)?,
                Some(snapshot_id),
                schema.clone(),
                spec.clone(),
            )
            .build_v2_data(),
        )
    };
    // What changed: the new files added, the old ones marked as removed by
    // this snapshot.
    let bytes_out: u64 = outputs.iter().map(DataFile::file_size_in_bytes).sum();
    let files_out = outputs.len();
    let mut new_files: Vec<_> = outputs.iter().map(|f| local_path(f.file_path())).collect();
    new_files.extend(beside);
    let mut changes = new_manifest()?;
    for file in outputs {
        changes.add_file(file, sequence_number)?;
    }
    for entry in dropped {
        changes.add_delete_file(
            entry.file,
            entry.sequence_number,
            entry.file_sequence_number,
        )?;
    }
    written.push(changes.write_manifest_file().await?);
    // What did not: as it was, in fewer manifests.
    let mut kept = kept.into_iter().peekable();
    while kept.peek().is_some() {
        let mut manifest = new_manifest()?;
        for entry in kept.by_ref().take(MANIFEST_FILES) {
            manifest.add_existing_file(
                entry.file,
                entry.snapshot_id,
                entry.sequence_number,
                entry.file_sequence_number,
            )?;
        }
        written.push(manifest.write_manifest_file().await?);
    }

    let list_path = format!("{metadata_dir}/snap-{snapshot_id}-0-{commit}.avro");
    let mut list_writer = ManifestListWriter::v2(
        file_io.new_output(&list_path)?.writer().await?,
        snapshot_id,
        Some(current.snapshot_id()),
        sequence_number,
    );
    list_writer.add_manifests(written.into_iter().chain(carried))?;
    list_writer.close().await?;

    // The summary says what the commit did, and carries forward how far the
    // log is covered: compaction covers no more of it and no less.
    let before = &current.summary().additional_properties;
    let bytes_in: u64 = inputs.iter().map(|f| f.bytes).sum();
    let mut summary = HashMap::from([
        ("added-data-files".to_string(), files_out.to_string()),
        ("deleted-data-files".to_string(), inputs.len().to_string()),
        ("added-records".to_string(), rows_out.to_string()),
        ("deleted-records".to_string(), rows_in.to_string()),
        ("added-files-size".to_string(), bytes_out.to_string()),
        ("removed-files-size".to_string(), bytes_in.to_string()),
    ]);
    let total = |name: &str| before.get(name).and_then(|v| v.parse::<i64>().ok());
    if let Some(files) = total("total-data-files") {
        let now = files + files_out as i64 - inputs.len() as i64;
        summary.insert("total-data-files".to_string(), now.to_string());
    }
    if let Some(size) = total("total-files-size") {
        let now = size + bytes_out as i64 - bytes_in as i64;
        summary.insert("total-files-size".to_string(), now.to_string());
    }
    for unchanged in [
        "total-records",
        "total-delete-files",
        "total-position-deletes",
        "total-equality-deletes",
        WAL_SEQ_PROPERTY,
    ] {
        if let Some(value) = before.get(unchanged) {
            summary.insert(unchanged.to_string(), value.clone());
        }
    }

    // Dated by the clock, as the library dates the commits it makes, and
    // not by the time the caller reckons hours from: a snapshot dated ahead
    // of the clock would have every later commit refused as earlier than
    // it. Nor is it dated before the one it follows.
    let now = SystemTime::now();
    let at = (now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis()) as i64)
        .max(metadata.last_updated_ms());
    let snapshot = Snapshot::builder()
        .with_snapshot_id(snapshot_id)
        .with_parent_snapshot_id(Some(current.snapshot_id()))
        .with_sequence_number(sequence_number)
        .with_timestamp_ms(at)
        .with_manifest_list(list_path)
        .with_summary(Summary {
            operation: Operation::Replace,
            additional_properties: summary,
        })
        .with_schema_id(metadata.current_schema_id())
        .build();
    let next = metadata
        .clone()
        .into_builder(Some(location.to_string()))
        .set_branch_snapshot(snapshot, MAIN_BRANCH)?
        .build()?
        .metadata;
    let next_location = MetadataLocation::from_str(location)?.with_next_version();
    next.write_to(file_io, &next_location).await?;

    // On the disk before the catalog says so. What is in object storage
    // was kept as each write was answered.
    if let Some(dir) = table_dir {
        let dir = dir.to_path_buf();
        let data = new_files;
        tokio::task::spawn_blocking(move || table::sync_commit(&dir, &data))
            .await?
            .context("syncing the commit")?;
    }
    row.swap(location, &next_location.to_string(), Some(location))
        .await
        .context("changing the catalog")
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: i32 = 500_000;

    fn file(hour: i32, sequence_number: i64, bytes: u64) -> Live {
        Live {
            location: format!("file:///t/data/{hour}/{sequence_number}.parquet"),
            bytes,
            rows: 1,
            hour: Some(hour),
            sequence_number,
        }
    }

    fn at(hour: i32, minutes: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(hour as u64 * 3600 + minutes * 60)
    }

    fn chosen(live: &[Live], policy: &Compaction, now: SystemTime) -> Option<(i32, Vec<i64>)> {
        choose(live, policy, now, &HashSet::new())
            .map(|(hour, files)| (hour, files.iter().map(|f| f.sequence_number).collect()))
    }

    #[test]
    fn an_hour_is_chosen_once_settled_and_holding_enough_small_files() {
        let policy = Compaction::default();
        let mut live: Vec<Live> = (1..=4).rev().map(|n| file(HOUR, n, 1000)).collect();
        // Not until an hour after the hour has ended.
        assert_eq!(chosen(&live, &policy, at(HOUR + 1, 59)), None);
        // Then all of it, in the order it was committed.
        let all = Some((HOUR, vec![1, 2, 3, 4]));
        assert_eq!(chosen(&live, &policy, at(HOUR + 2, 0)), all);

        // Three small files are not worth a commit, and a large file is
        // left out of it however many there are.
        live.pop();
        assert_eq!(chosen(&live, &policy, at(HOUR + 2, 0)), None);
        live.push(file(HOUR, 9, policy.small_bytes));
        assert_eq!(chosen(&live, &policy, at(HOUR + 2, 0)), None);
        live.push(file(HOUR, 7, policy.small_bytes - 1));
        let small = Some((HOUR, vec![2, 3, 4, 7]));
        assert_eq!(chosen(&live, &policy, at(HOUR + 2, 0)), small);
    }

    #[test]
    fn the_oldest_hour_is_first_and_no_more_is_read_than_allowed() {
        let mut policy = Compaction::default();
        let mut live: Vec<Live> = (1..=6).map(|n| file(HOUR + 1, n, 400)).collect();
        live.extend((7..=10).map(|n| file(HOUR, n, 400)));
        let now = at(HOUR + 3, 0);
        assert_eq!(chosen(&live, &policy, now), Some((HOUR, vec![7, 8, 9, 10])));
        // An hour done with in this run is passed over.
        let skip = HashSet::from([HOUR]);
        let next = choose(&live, &policy, now, &skip).unwrap();
        assert_eq!((next.0, next.1.len()), (HOUR + 1, 6));
        // What is read stops at the limit, but two files are always read:
        // fewer would merge nothing.
        policy.max_bytes = 1000;
        assert_eq!(chosen(&live, &policy, now), Some((HOUR, vec![7, 8])));
        policy.max_bytes = 1;
        assert_eq!(chosen(&live, &policy, now), Some((HOUR, vec![7, 8])));
    }
}

#[cfg(test)]
mod wanted_tests {
    use std::sync::Arc;

    use arrow::array::{ArrayRef, Int64Array, StringArray, StructArray};
    use arrow::datatypes::{DataType, Field, Fields, Schema};
    use helios_types::Share;

    use super::*;

    fn file(schema: &SchemaRef, columns: Vec<ArrayRef>) -> bytes::Bytes {
        let batch = RecordBatch::try_new(schema.clone(), columns).unwrap();
        let mut bytes = Vec::new();
        let mut writer =
            parquet::arrow::ArrowWriter::try_new(&mut bytes, schema.clone(), None).unwrap();
        writer.write(&batch).unwrap();
        writer.close().unwrap();
        bytes.into()
    }

    #[test]
    fn a_node_with_a_share_reads_the_rows_marked_for_it_and_those_not_marked() {
        let (object, attribute) = helios_types::WANTED_BY;
        let inside = Fields::from(vec![
            Field::new("kind", DataType::Utf8, true),
            Field::new(attribute, DataType::Int64, true),
        ]);
        let schema: SchemaRef = Arc::new(Schema::new(vec![
            Field::new("who", DataType::Utf8, true),
            Field::new(object, DataType::Struct(inside.clone()), true),
        ]));
        let marks = vec![
            // For the first of three, for the second, for both, for none.
            Some(Share::mark(3, 7, 0b001)),
            Some(Share::mark(3, 7, 0b010)),
            Some(Share::mark(3, 7, 0b011)),
            Some(Share::mark(3, 7, 0)),
            // Not marked, marked for another number of parts, and marked
            // by a node that runs other derivations.
            None,
            Some(Share::mark(4, 7, 0)),
            Some(Share::mark(3, 8, 0)),
        ];
        let who = ["a", "b", "ab", "none", "unmarked", "of four", "others"];
        let helios = StructArray::new(
            inside,
            vec![
                Arc::new(StringArray::from(vec![None::<&str>; 7])),
                Arc::new(Int64Array::from(marks)),
            ],
            None,
        );
        let bytes = file(
            &schema,
            vec![Arc::new(StringArray::from(who.to_vec())), Arc::new(helios)],
        );
        let wanted = |share: &str| -> Vec<String> {
            let share: Share = share.parse().unwrap();
            read_wanted(bytes.clone(), &schema, share, 7)
                .unwrap()
                .iter()
                .flat_map(|batch| {
                    let who = batch.column(0).as_string::<i32>();
                    (0..batch.num_rows())
                        .map(|row| who.value(row).to_string())
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        assert_eq!(wanted("1/3"), ["a", "ab", "unmarked", "of four", "others"]);
        assert_eq!(wanted("2/3"), ["b", "ab", "unmarked", "of four", "others"]);
        assert_eq!(wanted("3/3"), ["unmarked", "of four", "others"]);
        // And all of it is there for whoever reads it whole.
        assert_eq!(read(bytes.clone(), &schema).unwrap()[0].num_rows(), 7);

        // A file from before events were marked has no such column, and
        // is read whole.
        let plain: SchemaRef = Arc::new(Schema::new(vec![Field::new("who", DataType::Utf8, true)]));
        let older = file(&plain, vec![Arc::new(StringArray::from(who.to_vec()))]);
        let rows: usize = read_wanted(older, &schema, "3/3".parse().unwrap(), 7)
            .unwrap()
            .iter()
            .map(RecordBatch::num_rows)
            .sum();
        assert_eq!(rows, 7);
    }
}
