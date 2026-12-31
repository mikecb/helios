//! The event store (DESIGN 8).
//!
//! Events live in one Apache Iceberg table of Parquet files, with a SQLite
//! catalog beside it. The newest events are held in memory as Arrow batches,
//! where queries can already see them, and are flushed to the table about once
//! a minute in a single commit.
//!
//! Each commit records the number of the last write-ahead-log segment whose
//! records it holds, in the snapshot's own summary. That makes "committed" and
//! "safe to drop from the log" one atomic fact, and it is what start-up reads
//! to know which segments to replay.

mod batch;
mod table;

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use arrow::array::RecordBatch;
use arrow::datatypes::SchemaRef;
use iceberg::Catalog;
use iceberg::table::Table;

pub use batch::build_batch;
pub use helios_types::TimeBounds;

/// The Arrow schema of the events table, without opening a store.
pub fn events_schema() -> Result<SchemaRef> {
    table::new_arrow_schema()
}

/// The snapshot property holding the last log segment a commit covers.
pub const WAL_SEQ_PROPERTY: &str = "helios.wal-seq";

pub struct Store {
    catalog: Arc<dyn Catalog>,
    schema: SchemaRef,
    table_dir: PathBuf,
    state: RwLock<State>,
    /// One flush at a time.
    flushing: tokio::sync::Mutex<()>,
}

struct State {
    /// The table as of the last commit this process made or loaded.
    table: Table,
    /// Batches appended since the last flush began.
    active: Buffer,
    /// Batches a flush is writing now, or failed to write and will retry.
    frozen: Buffer,
}

#[derive(Default)]
struct Buffer {
    batches: Vec<RecordBatch>,
    rows: usize,
    bytes: usize,
    /// The last log segment whose records are all in this buffer or behind it.
    wal_seq: Option<u64>,
}

impl Buffer {
    fn push(&mut self, batch: RecordBatch, wal_seq: Option<u64>) {
        self.rows += batch.num_rows();
        self.bytes += batch.get_array_memory_size();
        self.batches.push(batch);
        self.wal_seq = self.wal_seq.max(wal_seq);
    }

    fn absorb(&mut self, other: &mut Buffer) {
        self.batches.append(&mut other.batches);
        self.rows += std::mem::take(&mut other.rows);
        self.bytes += std::mem::take(&mut other.bytes);
        self.wal_seq = self.wal_seq.max(other.wal_seq.take());
    }
}

/// A consistent picture for one query: the committed table and everything
/// buffered that is not yet in it. Taken together they hold each event once.
pub struct View {
    pub table: Table,
    pub buffered: Vec<RecordBatch>,
    pub schema: SchemaRef,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flushed {
    pub rows: usize,
    pub files: usize,
    pub bytes: u64,
    /// Log segments up to this one are now in the table and may be removed.
    pub wal_seq: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Buffered {
    pub rows: usize,
    pub bytes: usize,
}

impl Store {
    /// Opens the store under `dir`, creating the catalog and the table on first use.
    pub async fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let dir = dir.canonicalize()?;
        let (catalog, table) = table::open(&dir).await?;
        let schema = table::arrow_schema(&table)?;
        let table_dir = table::local_path(table.metadata().location());
        Ok(Self {
            catalog,
            schema,
            table_dir,
            state: RwLock::new(State {
                table,
                active: Buffer::default(),
                frozen: Buffer::default(),
            }),
            flushing: tokio::sync::Mutex::new(()),
        })
    }

    /// The Arrow schema of the events table. Batches given to [`Store::append`]
    /// must have exactly this schema; [`build_batch`] makes them.
    pub fn schema(&self) -> SchemaRef {
        self.schema.clone()
    }

    /// The last log segment the committed table covers, if it has any commits.
    pub fn committed_wal_seq(&self) -> Option<u64> {
        table::wal_seq(&self.state.read().unwrap().table)
    }

    /// Adds a batch to the in-memory buffer, where queries see it at once.
    /// `wal_seq` says that every record of log segments up to that number has
    /// now been appended.
    pub fn append(&self, batch: RecordBatch, wal_seq: Option<u64>) {
        debug_assert_eq!(batch.schema().fields(), self.schema.fields());
        self.state.write().unwrap().active.push(batch, wal_seq);
    }

    pub fn buffered(&self) -> Buffered {
        let st = self.state.read().unwrap();
        Buffered {
            rows: st.active.rows + st.frozen.rows,
            bytes: st.active.bytes + st.frozen.bytes,
        }
    }

    pub fn view(&self) -> View {
        let st = self.state.read().unwrap();
        let mut buffered = st.frozen.batches.clone();
        buffered.extend(st.active.batches.iter().cloned());
        View {
            table: st.table.clone(),
            buffered,
            schema: self.schema.clone(),
        }
    }

    /// Writes everything buffered to the table in one commit. Returns `None`
    /// if there was nothing to write.
    ///
    /// If writing or committing fails, the batches stay buffered and visible,
    /// and the next flush tries again. Files written by a failed attempt are
    /// left unreferenced.
    pub async fn flush(&self) -> Result<Option<Flushed>> {
        let _one = self.flushing.lock().await;

        let (table, batches, wal_seq) = {
            let mut guard = self.state.write().unwrap();
            let st = &mut *guard;
            st.frozen.absorb(&mut st.active);
            if st.frozen.rows == 0 {
                return Ok(None);
            }
            (
                st.table.clone(),
                st.frozen.batches.clone(),
                st.frozen.wal_seq,
            )
        };
        // A commit always says how far the log is covered, so carry the last
        // figure forward when this flush has none of its own.
        let wal_seq = wal_seq.max(table::wal_seq(&table));

        let rows = batches.iter().map(RecordBatch::num_rows).sum();
        let schema = self.schema.clone();
        let sorted = tokio::task::spawn_blocking(move || batch::sort_for_write(&schema, &batches))
            .await?
            .context("sorting the buffer")?;
        let files = table::write_files(&table, sorted)
            .await
            .context("writing data files")?;
        let bytes = files.iter().map(|f| f.file_size_in_bytes()).sum();
        let count = files.len();
        let data_paths: Vec<PathBuf> = files
            .iter()
            .map(|f| table::local_path(f.file_path()))
            .collect();

        let committed = match table::commit(self.catalog.as_ref(), &table, files, wal_seq).await {
            Ok(committed) => committed,
            Err(e) => {
                // An error does not prove the commit did not happen. Helios is
                // the table's only writer, so if the table has moved on, it was
                // this commit that moved it; writing the rows again would
                // duplicate them.
                match table::reload(self.catalog.as_ref(), &table).await {
                    Ok(now) if table::snapshot_id(&now) != table::snapshot_id(&table) => now,
                    _ => return Err(e.context("committing to the events table")),
                }
            }
        };
        {
            let mut st = self.state.write().unwrap();
            st.table = committed;
            st.frozen = Buffer::default();
        }

        // The commit is in the catalog, but the files it names may still be in
        // the page cache. Sync them before anyone is told the log can go.
        let table_dir = self.table_dir.clone();
        tokio::task::spawn_blocking(move || table::sync_commit(&table_dir, &data_paths))
            .await?
            .context("syncing committed files")?;
        Ok(Some(Flushed {
            rows,
            files: count,
            bytes,
            wal_seq,
        }))
    }
}
