//! The store (DESIGN 8).
//!
//! What Helios keeps lives in Apache Iceberg tables of Parquet files, with a
//! SQLite catalog beside them. There is a table of events for each dataset
//! that has a mapping, with the columns its mapping fills, and one table of
//! records, [`RECORDS`], for everything else. The newest rows of each are held
//! in memory as Arrow batches, where queries can already see them, and are
//! flushed about once a minute, a commit for each table that has any.
//!
//! Each commit records the number of the last write-ahead-log segment whose
//! rows for that table it holds, in the snapshot's own summary. That makes
//! "committed" and "need not be replayed" one atomic fact for each table, and
//! it is what start-up reads to know which of a segment's records a table
//! already has. A segment may be dropped from the log once every table has
//! what it held.

mod batch;
mod compact;
mod files;
pub mod follow;
pub mod index;
mod manifests;
mod recover;
mod table;
mod tidy;
pub mod words;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use arrow::array::RecordBatch;
use arrow::datatypes::{Fields, SchemaRef};
use iceberg::Catalog;
use iceberg::table::Table;

pub use batch::{build_batch, conform};
pub use compact::{Compacted, Compaction};
pub use helios_types::TimeBounds;
pub use recover::{Damaged, SteppedBack};
pub use tidy::{Retention, Tidied};

/// The table of records whose dataset has no mapping.
pub const RECORDS: &str = "records";

/// Names a table of events may not take: the tables Helios keeps, and the
/// ones it works out when asked.
pub const RESERVED: &[&str] = &[
    RECORDS,
    SIGNALS,
    EDGES,
    BINDINGS,
    QUERIES,
    "events",
    "coverage",
    "sources",
    "detections",
    "attacks",
    "indicators",
];

/// The table of what detections found. Helios fills it; no dataset does.
pub const SIGNALS: &str = "signals";
/// The table of edges: who did what to what (DESIGN 7.1).
pub const EDGES: &str = "edges";
/// The table of bindings: what a name meant, and from when (DESIGN 5.3).
pub const BINDINGS: &str = "bindings";

/// The table of what was asked of Helios, and by whom (DESIGN 14).
pub const QUERIES: &str = "queries";

/// The table property naming the dataset a table of events holds.
pub const DATASET_PROPERTY: &str = "helios.dataset";

/// The table property, with a node's name after it, holding the last
/// segment of that node's log whose rows the table has all of.
pub const LOG_PROPERTY: &str = "helios.log.";

/// The snapshot properties naming the flush that made a commit, and the
/// node whose flush it was.
pub const COMMIT_PROPERTY: &str = "helios.commit";
pub const NODE_PROPERTY: &str = "helios.node";
/// The snapshot property that says whether the node decided on the rows a
/// commit brought as it took them (DESIGN 15).
pub const DECIDED_PROPERTY: &str = "helios.decided";

/// The snapshot property that held the last log segment a commit covered,
/// while a store had one writer. Read still: see [`table::wal_seq`].
pub const WAL_SEQ_PROPERTY: &str = "helios.wal-seq";

/// The Arrow schema of the table of records, without opening a store.
pub fn records_schema() -> Result<SchemaRef> {
    table::new_records_arrow_schema()
}

/// Where a store keeps what is not in its data directory.
#[derive(Clone, Debug, Default)]
pub struct Kept {
    /// The catalog's database, as a `postgres://` URL. Nothing, and it is
    /// a file of SQLite in the data directory.
    pub catalog: Option<String>,
    /// Where the tables' files are, as `s3://bucket/prefix`. Nothing, and
    /// they are in the data directory.
    pub files: Option<String>,
    /// The name of a Helios that kept this store and is gone for good,
    /// whose place this one takes: see [`Store::keeps`].
    pub take_over: Option<String>,
    /// Never keep a store that other nodes can write, even if nobody else
    /// does: for a node started to take records or to answer queries and
    /// not to decide.
    pub never_keeps: bool,
}

/// The name of the Helios whose data directory this is, made on first use.
///
/// The log in this directory is numbered from one, and each table says how
/// much of it, by this name, it holds. The name is what ties the two: a
/// Helios with another directory, and so another log, is another Helios.
fn node_of(dir: &Path) -> Result<String> {
    let path = dir.join("node");
    match std::fs::read_to_string(&path) {
        Ok(name) if !name.trim().is_empty() => return Ok(name.trim().to_string()),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    }
    let name = uuid::Uuid::now_v7().to_string();
    // Whole or not at all, and on the disk before the catalog is told.
    let new = dir.join("node.new");
    let write = || -> std::io::Result<()> {
        use std::io::Write;
        let mut file = std::fs::File::create(&new)?;
        file.write_all(name.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&new, &path)?;
        std::fs::File::open(dir)?.sync_all()
    };
    write().with_context(|| format!("writing {}", path.display()))?;
    Ok(name)
}

/// Where what is said to every node of a store is kept: beside the tables,
/// and part of none of them, so that tidying a table leaves it be.
fn said_at(at: &str, name: &str) -> String {
    format!("{at}/said/{name}")
}

pub struct Store {
    catalog: Arc<dyn Catalog>,
    /// The catalog's database and the name its rows are kept under, for the
    /// commits Helios writes itself.
    db: String,
    catalog_name: &'static str,
    /// What this Helios is called, in the catalog and to whoever runs it.
    node: String,
    /// Whether it is the one that keeps the store.
    keeps: bool,
    /// Whether it decides on the rows it takes, which its commits say.
    decides: std::sync::atomic::AtomicBool,
    /// The object storage the tables' files are in, where they are not on
    /// this node's disk.
    remote: Option<files::Remote>,
    /// One piece of upkeep at a time: tidying or compaction.
    maintaining: tokio::sync::Mutex<()>,
    state: RwLock<State>,
    /// One flush, and one change to the tables, at a time.
    flushing: tokio::sync::Mutex<()>,
    /// What searches have asked of the files' filters.
    skipped: Arc<index::Skipped>,
    /// What upkeep has read of the tables' manifests.
    manifests: tokio::sync::Mutex<manifests::Manifests>,
    /// The tables that were stepped back when the store was opened, and
    /// those found damaged and left.
    stepped_back: Vec<SteppedBack>,
    damaged: Vec<Damaged>,
}

#[derive(Default)]
struct State {
    tables: BTreeMap<String, Held>,
    /// The last log segment whose rows have all been appended.
    appended: Option<u64>,
    /// The last log segment a flush has said is wholly committed.
    covered: Option<u64>,
    /// The files of commits whose sync failed: a table's directory and its
    /// new data files. The log is not said to be covered while any wait.
    unsynced: Vec<(PathBuf, Vec<PathBuf>)>,
}

struct Held {
    /// The table as of the last commit this process made or loaded.
    table: Table,
    /// The columns rows are given to this node in, and as files of them
    /// are written. They are the table's own unless another node has added
    /// some since this one asked for the columns it needs (`asked`): then
    /// they are what the table had, which every reader still understands.
    schema: SchemaRef,
    writes: iceberg::spec::SchemaRef,
    /// Whether this node has said which columns it needs of the table, and
    /// so builds rows to `schema`. A table it only reads takes whatever
    /// columns the table comes to have.
    asked: bool,
    /// The table's directory, where it has one: its files are synced there
    /// after each commit. Object storage has nothing to sync.
    dir: Option<PathBuf>,
    /// Batches appended since the last flush began.
    active: Buffer,
    /// Batches a flush is writing now, or failed to write and will retry.
    frozen: Buffer,
}

impl Held {
    fn new(table: Table) -> Result<Self> {
        Ok(Self {
            schema: table::arrow_schema(&table)?,
            writes: table.metadata().current_schema().clone(),
            asked: false,
            dir: (!files::is_remote(table.metadata().location()))
                .then(|| table::local_path(table.metadata().location())),
            table,
            active: Buffer::default(),
            frozen: Buffer::default(),
        })
    }
}

#[derive(Default)]
struct Buffer {
    batches: Vec<RecordBatch>,
    rows: usize,
    bytes: usize,
}

impl Buffer {
    fn push(&mut self, batch: RecordBatch) {
        self.rows += batch.num_rows();
        self.bytes += batch.get_array_memory_size();
        self.batches.push(batch);
    }

    fn absorb(&mut self, other: &mut Buffer) {
        self.batches.append(&mut other.batches);
        self.rows += std::mem::take(&mut other.rows);
        self.bytes += std::mem::take(&mut other.bytes);
    }
}

/// A consistent picture for one query: each table as committed and everything
/// buffered that is not yet in it, all taken at one moment. Together they
/// hold each row once.
pub struct View {
    pub tables: Vec<TableView>,
}

pub struct TableView {
    pub name: String,
    /// The dataset whose events this is, or `None` for the table of records.
    pub dataset: Option<String>,
    pub table: Table,
    pub buffered: Vec<RecordBatch>,
    pub schema: SchemaRef,
}

/// What is known of one table.
#[derive(Debug, Clone)]
pub struct TableInfo {
    pub name: String,
    pub dataset: Option<String>,
    pub schema: SchemaRef,
    pub properties: HashMap<String, String>,
    /// The last log segment whose rows for this table are committed.
    pub wal_seq: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flushed {
    pub rows: usize,
    pub files: usize,
    pub bytes: u64,
    /// Log segments up to this one are in the tables and may be removed.
    pub wal_seq: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Buffered {
    pub rows: usize,
    pub bytes: usize,
}

impl Store {
    /// Opens the store under `dir`, creating the catalog and the table of
    /// records on first use. With no log to make up for it, a table whose
    /// newest commit is not all on the disk is left as it is and listed by
    /// [`Store::damaged`]: see [`Store::open_with_log`].
    pub async fn open(dir: &Path) -> Result<Self> {
        Self::open_with(dir, &Kept::default(), None).await
    }

    /// Opens the store under `dir` with its catalog where `kept` says, and
    /// with the log's segments where there is a log: see
    /// [`Store::open_with_log`].
    pub async fn open_kept(dir: &Path, kept: &Kept, log: Option<&[u64]>) -> Result<Self> {
        Self::open_with(dir, kept, log).await
    }

    /// Opens the store beside a write-ahead log that holds the segments
    /// `log`, in order.
    ///
    /// A power cut just after a commit can leave the catalog naming files
    /// the disk never got. The log still has their rows, since it is trimmed
    /// only once a commit is synced. Such a table is stepped back to its
    /// newest commit that is whole, for the log to be replayed onto, and is
    /// listed by [`Store::stepped_back`]. If the log does not hold what the
    /// dropped commit covered, nothing is changed: the table is opened as it
    /// is and listed by [`Store::damaged`], or, where not even its metadata
    /// can be read, this fails.
    pub async fn open_with_log(dir: &Path, log: &[u64]) -> Result<Self> {
        Self::open_with(dir, &Kept::default(), Some(log)).await
    }

    async fn open_with(dir: &Path, kept: &Kept, log: Option<&[u64]>) -> Result<Self> {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let dir = dir.canonicalize()?;
        let node = node_of(&dir)?;
        let table::Opened {
            catalog,
            db,
            catalog_name,
            tables: loaded,
            stepped_back,
            damaged,
            remote,
            keeps,
        } = table::open(&dir, &node, kept, log).await?;
        let mut tables = BTreeMap::new();
        for table in loaded {
            tables.insert(table.identifier().name().to_string(), Held::new(table)?);
        }
        Ok(Self {
            catalog,
            db,
            catalog_name,
            node,
            keeps,
            decides: std::sync::atomic::AtomicBool::new(false),
            remote,
            maintaining: tokio::sync::Mutex::new(()),
            skipped: Arc::default(),
            state: RwLock::new(State {
                tables,
                ..State::default()
            }),
            flushing: tokio::sync::Mutex::new(()),
            manifests: tokio::sync::Mutex::default(),
            stepped_back,
            damaged,
        })
    }

    /// The catalog's database, said without what lets one into it.
    pub fn catalog(&self) -> String {
        table::without_secrets(&self.db)
    }

    /// What this Helios is called: a name made when its data directory
    /// was, and kept there. Each table says how far this node's log is
    /// written by it.
    pub fn node(&self) -> &str {
        &self.node
    }

    /// Whether this is the node that keeps the store: the one of those
    /// that write it that also expires snapshots, removes what nothing
    /// refers to and merges small files ([`Store::tidy`],
    /// [`Store::compact`]). The first to open a store keeps it. Where the
    /// files are on this node's disk there is no other.
    pub fn keeps(&self) -> bool {
        self.keeps
    }

    /// Whether other nodes can write this store too: its files are where
    /// they can reach them.
    pub fn shared(&self) -> bool {
        self.remote.is_some()
    }

    /// The rows of one of a table's data files that a node with this share
    /// of the deciding is to read, in the columns this node has the table
    /// in: those the node that took them marked for it, and those not
    /// marked, or marked by a node that runs other derivations than
    /// those `digest` is of.
    pub async fn rows_wanted(
        &self,
        table: &str,
        file: &str,
        share: helios_types::Share,
        digest: u64,
    ) -> Result<Vec<RecordBatch>> {
        let (held, schema) = self.held_table(table)?;
        let bytes = held
            .file_io()
            .new_input(file)?
            .read()
            .await
            .with_context(|| format!("reading {file}"))?;
        tokio::task::spawn_blocking(move || compact::read_wanted(bytes, &schema, share, digest))
            .await?
            .with_context(|| format!("reading {file}"))
    }

    /// Says whether this node decides on the rows it takes, for its
    /// commits to say from now on. A node that follows what this one
    /// commits goes by it.
    pub fn deciding(&self, decides: bool) {
        self.decides
            .store(decides, std::sync::atomic::Ordering::Relaxed);
    }

    /// Writes something every node of the store goes by, under a name, in
    /// place of what was said under it before. Only where the store is
    /// shared: elsewhere there is nobody to tell, and nothing is written.
    pub async fn say(&self, name: &str, bytes: Vec<u8>) -> Result<()> {
        let Some(remote) = &self.remote else {
            return Ok(());
        };
        remote.put(&said_at(&remote.at, name), bytes).await
    }

    /// What was last said under a name, unless it is what was read before:
    /// `known` is what came with it then. Returns what is said and what to
    /// give as `known` the next time; nothing where nothing has changed,
    /// nothing was ever said, or the store is not shared.
    pub async fn said(&self, name: &str, known: Option<&str>) -> Result<Option<(Vec<u8>, String)>> {
        let Some(remote) = &self.remote else {
            return Ok(None);
        };
        remote.get_changed(&said_at(&remote.at, name), known).await
    }

    fn of(&self) -> table::Of<'_> {
        table::Of {
            node: &self.node,
            keeps: self.keeps,
        }
    }

    fn held_table(&self, name: &str) -> Result<(Table, SchemaRef)> {
        let st = self.state.read().unwrap();
        let held = st
            .tables
            .get(name)
            .with_context(|| format!("there is no table {name}"))?;
        Ok((held.table.clone(), held.schema.clone()))
    }

    /// The commits other nodes have made to a table since it was followed
    /// `through`, oldest first, and where the table is now: as this node
    /// last learned of it ([`Store::refresh`]). A table with no commit yet
    /// is nowhere.
    pub async fn others_since(
        &self,
        table: &str,
        through: follow::Through,
    ) -> Result<(Vec<follow::Commit>, Option<follow::Through>)> {
        let (held, _) = self.held_table(table)?;
        let commits = follow::since(&held, &self.node, through).await?;
        Ok((commits, follow::now(&held)))
    }

    /// Whether any table says another node has written it: each names the
    /// nodes whose rows it holds.
    pub fn written_by_others(&self) -> bool {
        let mine = format!("{LOG_PROPERTY}{}", self.node);
        let st = self.state.read().unwrap();
        st.tables.values().any(|held| {
            held.table
                .metadata()
                .properties()
                .keys()
                .any(|key| key.starts_with(LOG_PROPERTY) && *key != mine)
        })
    }

    /// Where a table is now, as this node last learned of it.
    pub fn followed_to(&self, table: &str) -> Option<follow::Through> {
        let (held, _) = self.held_table(table).ok()?;
        follow::now(&held)
    }

    /// The rows of one of a table's data files, in the columns this node
    /// has the table in.
    pub async fn rows_of(&self, table: &str, file: &str) -> Result<Vec<RecordBatch>> {
        let (held, schema) = self.held_table(table)?;
        let bytes = held
            .file_io()
            .new_input(file)?
            .read()
            .await
            .with_context(|| format!("reading {file}"))?;
        tokio::task::spawn_blocking(move || compact::read(bytes, &schema))
            .await?
            .with_context(|| format!("reading the rows of {file}"))
    }

    /// Learns what other nodes have written since this one last looked:
    /// tables they have made, and commits to the tables it knows. One
    /// question of the catalog says whether anything has changed, and only
    /// a table that has is read again.
    ///
    /// Rows this node holds in memory are untouched, and so are the columns
    /// it builds them in: a table another node has added columns to is
    /// read, and written, in the columns this node asked for until it asks
    /// again. Returns how many tables were new or had moved on.
    pub async fn refresh(&self) -> Result<usize> {
        if !self.shared() {
            return Ok(0);
        }
        let now = recover::locations(&self.db, self.catalog_name, table::namespace_name()).await?;
        let stale: Vec<String> = {
            let st = self.state.read().unwrap();
            now.into_iter()
                .filter(|(name, location)| {
                    st.tables
                        .get(name)
                        .is_none_or(|held| held.table.metadata_location() != Some(location))
                })
                .map(|(name, _)| name)
                .collect()
        };
        let mut moved = 0;
        for name in stale {
            let fresh = self
                .catalog
                .load_table(&table::ident(&name))
                .await
                .with_context(|| format!("reading the table {name} again"))?;
            if self.adopt(&name, fresh)? {
                moved += 1;
            }
        }
        Ok(moved)
    }

    /// Takes a table as the catalog now has it, if that is later than what
    /// is held. A commit is never undone by a reading that began before it.
    fn adopt(&self, name: &str, fresh: Table) -> Result<bool> {
        let mut st = self.state.write().unwrap();
        let Some(held) = st.tables.get_mut(name) else {
            st.tables.insert(name.to_string(), Held::new(fresh)?);
            return Ok(true);
        };
        if table::version(&fresh) <= table::version(&held.table) {
            return Ok(false);
        }
        let waiting = held.active.rows + held.frozen.rows > 0;
        if !held.asked && !waiting {
            held.schema = table::arrow_schema(&fresh)?;
            held.writes = fresh.metadata().current_schema().clone();
        }
        held.table = fresh;
        Ok(true)
    }

    /// Where the tables' files are, where that is not this node's disk.
    pub fn files(&self) -> Option<&str> {
        self.remote.as_ref().map(|remote| remote.at.as_str())
    }

    /// The object storage the tables' files are in, for whoever reads them:
    /// the bucket, and a client of it.
    pub fn object_store(&self) -> Option<(url::Url, Arc<dyn object_store::ObjectStore>)> {
        self.remote
            .as_ref()
            .map(|remote| (remote.bucket.clone(), remote.client.clone()))
    }

    /// The count of files searches have asked the filters of, and of those
    /// they could leave unopened.
    pub fn skipped(&self) -> Arc<index::Skipped> {
        self.skipped.clone()
    }

    /// The tables found with something of their newest commit missing that
    /// the log could not make up for. They were left as they were.
    pub fn damaged(&self) -> &[Damaged] {
        &self.damaged
    }

    /// The tables whose newest commit had not reached the disk when the
    /// store was opened, and were stepped back to the one before.
    pub fn stepped_back(&self) -> &[SteppedBack] {
        &self.stepped_back
    }

    /// Every table, by name.
    pub fn tables(&self) -> Vec<TableInfo> {
        let st = self.state.read().unwrap();
        st.tables
            .iter()
            .map(|(name, held)| TableInfo {
                name: name.clone(),
                dataset: dataset_of(&held.table),
                schema: held.schema.clone(),
                properties: held.table.metadata().properties().clone(),
                wal_seq: table::wal_seq(&held.table, self.of()),
            })
            .collect()
    }

    /// The Arrow schema of a table. Batches given to [`Store::append`] must
    /// have exactly this schema: [`build_batch`] makes them for the table of
    /// records, and [`conform`] for a table of events.
    pub fn schema(&self, table: &str) -> Option<SchemaRef> {
        let st = self.state.read().unwrap();
        st.tables.get(table).map(|held| held.schema.clone())
    }

    /// The last log segment whose rows for this table are committed.
    pub fn committed_wal_seq(&self, table: &str) -> Option<u64> {
        let st = self.state.read().unwrap();
        st.tables
            .get(table)
            .and_then(|h| table::wal_seq(&h.table, self.of()))
    }

    /// Makes the table of events for `dataset`, or adds to it whichever of
    /// these columns it lacks, and sets `properties` on it. Returns its Arrow
    /// schema as it now is.
    ///
    /// A table only grows: no column is removed or changes its type. A table
    /// with rows buffered cannot be changed, since they have its old shape;
    /// start-up changes tables before it takes any.
    pub async fn ensure_table(
        &self,
        name: &str,
        dataset: &str,
        fields: &Fields,
        mut properties: HashMap<String, String>,
    ) -> Result<SchemaRef> {
        if RESERVED.contains(&name) {
            bail!("{name} is not a name a table of events may take");
        }
        properties.insert(DATASET_PROPERTY.to_string(), dataset.to_string());
        self.ensure(name, Some(dataset), fields, properties).await
    }

    /// Makes the table of signals, or adds to it whichever of these columns
    /// it lacks. It is a table like any other, written and read the same
    /// way, that holds no dataset: it is not among the events.
    pub async fn ensure_signals(&self, fields: &Fields) -> Result<SchemaRef> {
        self.ensure(SIGNALS, None, fields, HashMap::new()).await
    }

    /// Makes the table of edges, likewise: a table that holds no dataset.
    pub async fn ensure_edges(&self, fields: &Fields) -> Result<SchemaRef> {
        self.ensure(EDGES, None, fields, HashMap::new()).await
    }

    /// Makes the table of what was asked, likewise.
    pub async fn ensure_queries(&self, fields: &Fields) -> Result<SchemaRef> {
        self.ensure(QUERIES, None, fields, HashMap::new()).await
    }

    /// Makes the table of bindings, likewise.
    pub async fn ensure_bindings(&self, fields: &Fields) -> Result<SchemaRef> {
        self.ensure(BINDINGS, None, fields, HashMap::new()).await
    }

    async fn ensure(
        &self,
        name: &str,
        dataset: Option<&str>,
        fields: &Fields,
        properties: HashMap<String, String>,
    ) -> Result<SchemaRef> {
        let _one = self.flushing.lock().await;
        // Another node may be making the same table, or adding the same
        // columns, at this moment. Whichever loses looks again, and finds
        // most or all of what it wanted done.
        let mut tried = self.ensure_once(name, dataset, fields, &properties).await;
        if tried.is_err() && self.shared() {
            if let Ok(fresh) = self.catalog.load_table(&table::ident(name)).await {
                self.adopt(name, fresh)?;
            }
            tried = self.ensure_once(name, dataset, fields, &properties).await;
        }
        let table = tried?;
        let mut held = Held::new(table)?;
        held.asked = true;
        let schema = held.schema.clone();
        // A new table's files are synced with its first commit.
        self.state
            .write()
            .unwrap()
            .tables
            .insert(name.to_string(), held);
        Ok(schema)
    }

    async fn ensure_once(
        &self,
        name: &str,
        dataset: Option<&str>,
        fields: &Fields,
        properties: &HashMap<String, String>,
    ) -> Result<Table> {
        let existing = {
            let st = self.state.read().unwrap();
            match st.tables.get(name) {
                Some(held) if held.active.rows + held.frozen.rows > 0 => {
                    bail!("the table {name} has rows waiting to be written and cannot be changed")
                }
                Some(held) => Some(held.table.clone()),
                None => None,
            }
        };
        match existing {
            Some(table) => {
                let held = dataset_of(&table);
                if held.as_deref() != dataset {
                    let what = |held: Option<&str>| {
                        held.map_or("no dataset".to_string(), |d| format!("the dataset {d}"))
                    };
                    bail!(
                        "the table {name} holds {}, not {}",
                        what(held.as_deref()),
                        what(dataset)
                    );
                }
                table::widen(self.catalog.as_ref(), table, fields, properties).await
            }
            None => table::create(self.catalog.as_ref(), name, fields, properties.clone()).await,
        }
    }

    /// Adds batches to the in-memory buffers of the tables named, where
    /// queries see them at once. `wal_seq` says that with these, every row of
    /// log segments up to that number has been appended, to every table.
    ///
    /// One segment's rows for all its tables arrive in one call, so that no
    /// flush can take some and say the segment is covered.
    pub fn append(&self, wal_seq: Option<u64>, batches: Vec<(String, RecordBatch)>) -> Result<()> {
        let mut st = self.state.write().unwrap();
        for (name, batch) in &batches {
            let Some(held) = st.tables.get(name) else {
                bail!("there is no table {name}");
            };
            if batch.schema().fields() != held.schema.fields() {
                bail!("a batch for the table {name} does not have its columns");
            }
        }
        for (name, batch) in batches {
            if batch.num_rows() > 0 {
                st.tables.get_mut(&name).unwrap().active.push(batch);
            }
        }
        st.appended = st.appended.max(wal_seq);
        Ok(())
    }

    pub fn buffered(&self) -> Buffered {
        let st = self.state.read().unwrap();
        let mut buffered = Buffered { rows: 0, bytes: 0 };
        for held in st.tables.values() {
            buffered.rows += held.active.rows + held.frozen.rows;
            buffered.bytes += held.active.bytes + held.frozen.bytes;
        }
        buffered
    }

    pub fn view(&self) -> View {
        let st = self.state.read().unwrap();
        let tables = st
            .tables
            .iter()
            .map(|(name, held)| {
                let mut buffered = held.frozen.batches.clone();
                buffered.extend(held.active.batches.iter().cloned());
                TableView {
                    name: name.clone(),
                    dataset: dataset_of(&held.table),
                    table: held.table.clone(),
                    buffered,
                    schema: held.schema.clone(),
                }
            })
            .collect();
        View { tables }
    }

    /// Writes everything buffered to its table, a commit for each table that
    /// has any. Returns `None` if there was nothing to write and nothing new
    /// to say about the log.
    ///
    /// If writing or committing a table fails, its batches stay buffered and
    /// visible, the log is not said to be covered, and the next flush tries
    /// again. Files written by a failed attempt are left unreferenced.
    pub async fn flush(&self) -> Result<Option<Flushed>> {
        let _one = self.flushing.lock().await;

        // First what an earlier flush committed and could not sync. Until
        // it is on the disk the log must not be said to be covered, by this
        // flush or any other.
        let waiting = std::mem::take(&mut self.state.write().unwrap().unsynced);
        if !waiting.is_empty() {
            let synced = tokio::task::spawn_blocking(move || {
                for (at, (dir, files)) in waiting.iter().enumerate() {
                    if let Err(e) = table::sync_commit(dir, files) {
                        return Err((e, waiting[at..].to_vec()));
                    }
                }
                Ok(())
            })
            .await?;
            if let Err((e, still)) = synced {
                self.state.write().unwrap().unsynced.extend(still);
                return Err(e).context("syncing the files of an earlier commit");
            }
        }

        // Taken at one moment: what each table is to write, and the log
        // segment that all of it together covers.
        let (work, wal_seq, said) = {
            let mut guard = self.state.write().unwrap();
            let st = &mut *guard;
            let mut work = Vec::new();
            for (name, held) in &mut st.tables {
                held.frozen.absorb(&mut held.active);
                if held.frozen.rows > 0 {
                    work.push(Work {
                        name: name.clone(),
                        table: held.table.clone(),
                        schema: held.schema.clone(),
                        writes: held.writes.clone(),
                        dir: held.dir.clone(),
                        batches: held.frozen.batches.clone(),
                    });
                }
            }
            (work, st.appended, st.covered)
        };
        if work.is_empty() && wal_seq <= said {
            return Ok(None);
        }

        // Segments that gave no table a row are covered by no commit, and
        // once they are gone from the log nothing says they were there:
        // their numbers would be given out again at the next start. Where
        // a node takes other nodes' commits there are such segments all
        // day, so there the table of records is told how far the log goes.
        if work.is_empty()
            && self.remote.is_some()
            && let Some(seq) = wal_seq
        {
            let (records, _) = self.held_table(RECORDS)?;
            let marked = table::mark(self.catalog.as_ref(), &records, &self.node, seq)
                .await
                .context("saying how far the log is written")?;
            self.adopt(RECORDS, marked)?;
        }

        let mut flushed = Flushed {
            rows: 0,
            files: 0,
            bytes: 0,
            wal_seq,
        };
        let mut failed = None;
        for one in work {
            let name = one.name.clone();
            match self.flush_table(one, wal_seq).await {
                Ok((rows, files, bytes)) => {
                    flushed.rows += rows;
                    flushed.files += files;
                    flushed.bytes += bytes;
                }
                // Go on to the others: one table that cannot be written must
                // not keep the rest in memory.
                Err(e) => {
                    failed.get_or_insert(e.context(format!("flushing the table {name}")));
                }
            }
        }
        if let Some(e) = failed {
            return Err(e);
        }
        self.state.write().unwrap().covered = wal_seq;
        Ok(Some(flushed))
    }

    async fn flush_table(&self, work: Work, wal_seq: Option<u64>) -> Result<(usize, usize, u64)> {
        let Work {
            name,
            table,
            schema,
            writes,
            dir,
            batches,
        } = work;
        // What the table says of this node's log never goes back.
        let wal_seq = wal_seq.max(table::wal_seq(&table, self.of()));

        let rows = batches.iter().map(RecordBatch::num_rows).sum();
        let sorted = tokio::task::spawn_blocking(move || batch::sort_for_write(&schema, &batches))
            .await?
            .context("sorting the buffer")?;
        // The words of each hour's records, for the filter kept beside
        // each file (`words`). They are made while the files are written:
        // each is the work of one core, and a flush is what ingest waits on.
        let filters = words::column(&table).map(|column| {
            let rows = sorted.clone();
            tokio::task::spawn_blocking(move || words::by_hour(&rows, column))
        });
        let files = table::write_files(&table, writes, sorted)
            .await
            .context("writing data files")?;
        let filters = match filters {
            Some(made) => made.await?.context("making the word filters")?,
            None => HashMap::new(),
        };
        let bytes = files.iter().map(|f| f.file_size_in_bytes()).sum();
        let count = files.len();
        let mut data_paths: Vec<PathBuf> = files
            .iter()
            .map(|f| table::local_path(f.file_path()))
            .collect();
        // Written before the commit and synced with it. One that is there
        // without its data file is removed with other files nothing needs.
        data_paths.extend(
            words::write(&table, &files, &filters)
                .await
                .context("writing word filters")?,
        );

        let id = uuid::Uuid::now_v7().to_string();
        let committing = table::commit(
            self.catalog.as_ref(),
            &table,
            files,
            (
                &self.node,
                self.decides.load(std::sync::atomic::Ordering::Relaxed),
            ),
            wal_seq,
            &id,
        )
        .await;
        let committed = match committing {
            Ok(committed) => committed,
            Err(e) => {
                // An error does not prove the commit did not happen, and
                // writing the rows again would duplicate them. The table as
                // it now is says whether it did: each commit is marked with
                // the flush that made it. That the table has moved on says
                // nothing, since other nodes move it too.
                match table::reload(self.catalog.as_ref(), &table).await {
                    Ok(now) if table::has_commit(&now, &id) => now,
                    _ => return Err(e.context("committing")),
                }
            }
        };
        {
            let mut st = self.state.write().unwrap();
            let held = st.tables.get_mut(&name).expect("tables are not removed");
            // Unless a later reading of the catalog got there first.
            if table::version(&committed) > table::version(&held.table) {
                held.table = committed;
            }
            held.frozen = Buffer::default();
        }

        // The commit is in the catalog, but the files it names may still be in
        // the page cache. Sync them before anyone is told the log can go. If
        // that fails the rows are no longer buffered to be written again, so
        // the files are kept on a list and the next flush syncs them first.
        let Some(dir) = dir else {
            // In object storage a write that was answered is kept.
            return Ok((rows, count, bytes));
        };
        let (sync_dir, sync_files) = (dir.clone(), data_paths.clone());
        let synced =
            tokio::task::spawn_blocking(move || table::sync_commit(&sync_dir, &sync_files)).await?;
        if let Err(e) = synced {
            self.state.write().unwrap().unsynced.push((dir, data_paths));
            return Err(e).context("syncing committed files");
        }
        Ok((rows, count, bytes))
    }
}

impl Store {
    /// Expires the snapshots that have had their time and removes the files
    /// nothing refers to any longer, a table at a time. `now` is the time to
    /// reckon ages from.
    ///
    /// A table that cannot be tidied does not stop the others; the first
    /// failure is returned once all have been tried.
    pub async fn tidy(&self, retention: &Retention, now: SystemTime) -> Result<Tidied> {
        // The store's keeper does this, and nobody else ([`Store::keeps`]),
        // for every table there is, whoever made it.
        if !self.keeps {
            return Ok(Tidied::default());
        }
        self.refresh().await?;
        let names: Vec<String> = self.state.read().unwrap().tables.keys().cloned().collect();
        let mut total = Tidied::default();
        let mut failed = None;
        for name in names {
            match self.tidy_table(&name, retention, now).await {
                Ok(tidied) => total += tidied,
                Err(e) => {
                    failed.get_or_insert(e.context(format!("tidying the table {name}")));
                }
            }
        }
        match failed {
            Some(e) => Err(e),
            None => Ok(total),
        }
    }

    async fn tidy_table(
        &self,
        name: &str,
        retention: &Retention,
        now: SystemTime,
    ) -> Result<Tidied> {
        // Nor a compaction, whose new files are in the same case.
        let _maintaining = self.maintaining.lock().await;
        // No flush runs meanwhile. A flush's files are referred to by nothing
        // until it commits, and must not be taken for ones left behind.
        let _one = self.flushing.lock().await;
        // What other nodes have committed is part of the table too, and
        // must be known before anything is judged to be part of nothing.
        if self.shared() {
            let fresh = self
                .catalog
                .load_table(&table::ident(name))
                .await
                .context("reading the table as it is now")?;
            self.adopt(name, fresh)?;
        }
        let (mut table, dir) = {
            let st = self.state.read().unwrap();
            let held = st.tables.get(name).expect("tables are not removed");
            (held.table.clone(), held.dir.clone())
        };
        let mut tidied = Tidied::default();

        let cutoff = tidy::millis(now).saturating_sub(retention.snapshots.as_millis() as i64);
        if tidy::stale_snapshots(&table, retention.keep_snapshots, cutoff) > 0 {
            let had = table.metadata().snapshots().len();
            let after = match tidy::expire(
                self.catalog.as_ref(),
                &table,
                retention.keep_snapshots,
                cutoff,
            )
            .await
            {
                Ok((after, _)) => after,
                // As with a flush, an error does not prove the commit did not
                // happen. If the table has moved on, by this or by another
                // node's commit, it is gone on with as it now is: what it
                // still refers to is asked of it below, whichever it was.
                Err(e) => match table::reload(self.catalog.as_ref(), &table).await {
                    Ok(now) if now.metadata_location() != table.metadata_location() => now,
                    _ => return Err(e.context("expiring snapshots")),
                },
            };
            tidied.snapshots = had.saturating_sub(after.metadata().snapshots().len());
            self.adopt(name, after.clone())?;
            table = after;
        }

        let (referred, earlier) = {
            let mut manifests = self.manifests.lock().await;
            let (referred, manifest_paths) = tidy::referred(&table, &mut manifests).await?;
            manifests.keep_only(table.metadata().location(), &manifest_paths);
            let earlier: HashSet<String> = table
                .metadata()
                .metadata_log()
                .iter()
                .map(|log| log.metadata_file.clone())
                .collect();
            (referred, earlier)
        };
        let before = now
            .checked_sub(retention.unreferenced)
            .unwrap_or(UNIX_EPOCH);
        let (files, bytes) = match (dir, &self.remote) {
            (Some(dir), _) => {
                let local = |names: HashSet<String>| -> HashSet<PathBuf> {
                    names.iter().map(|name| table::local_path(name)).collect()
                };
                let (referred, earlier) = (local(referred), local(earlier));
                tokio::task::spawn_blocking(move || {
                    // The metadata that says what is kept must be on the disk
                    // before what it no longer names is taken off it.
                    table::sync_commit(&dir, &[]).context("syncing the table's metadata")?;
                    tidy::remove_unreferred(&dir, &referred, &earlier, before)
                })
                .await??
            }
            (None, Some(remote)) => {
                let at = table.metadata().location();
                tidy::remove_unreferred_objects(remote, at, &referred, &earlier, before).await?
            }
            (None, None) => bail!("the table is in object storage and the store has no client"),
        };
        tidied.files = files;
        tidied.bytes = bytes;
        Ok(tidied)
    }
}

impl Store {
    /// Merges the small files of hours that have settled, a table at a
    /// time, oldest hour first. `now` is the time an hour's age is reckoned
    /// from.
    ///
    /// The rows are read and written again with flushes going on as before;
    /// only the commit, which is quick, makes a flush wait. A table that
    /// cannot be compacted does not stop the others; the first failure is
    /// returned once all have been tried.
    pub async fn compact(&self, policy: &Compaction, now: SystemTime) -> Result<Compacted> {
        // The store's keeper does this, and nobody else ([`Store::keeps`]).
        if !self.keeps {
            return Ok(Compacted::default());
        }
        self.refresh().await?;
        let names: Vec<String> = self.state.read().unwrap().tables.keys().cloned().collect();
        let mut total = Compacted::default();
        let mut failed = None;
        let mut budget = policy.max_bytes;
        for name in names {
            match self.compact_table(&name, policy, now, &mut budget).await {
                Ok(compacted) => total += compacted,
                Err(e) => {
                    failed.get_or_insert(e.context(format!("compacting the table {name}")));
                }
            }
        }
        match failed {
            Some(e) => Err(e),
            None => Ok(total),
        }
    }

    async fn compact_table(
        &self,
        name: &str,
        policy: &Compaction,
        now: SystemTime,
        budget: &mut u64,
    ) -> Result<Compacted> {
        // One piece of upkeep at a time: tidying removes files nothing
        // refers to, which the files written here are until the commit.
        let _maintaining = self.maintaining.lock().await;
        let mut done = Compacted {
            tables: 1,
            ..Compacted::default()
        };
        let mut skip = HashSet::new();
        while *budget > 0 {
            let (table, schema, dir) = {
                let st = self.state.read().unwrap();
                let held = st.tables.get(name).expect("tables are not removed");
                (held.table.clone(), held.schema.clone(), held.dir.clone())
            };
            let live = {
                let mut manifests = self.manifests.lock().await;
                compact::live(&table, &mut manifests).await?
            };
            let policy = Compaction {
                max_bytes: *budget,
                ..policy.clone()
            };
            let Some((hour, inputs)) = compact::choose(&live, &policy, now, &skip) else {
                break;
            };
            // Whatever comes of it, this hour is not looked at again in
            // this run: what is left of it is too little or too much.
            skip.insert(hour);
            let bytes_in: u64 = inputs.iter().map(|f| f.bytes).sum();
            *budget = budget.saturating_sub(bytes_in);
            let (outputs, beside) = compact::merge(&table, &schema, hour, &inputs).await?;

            // Flushes have gone on meanwhile, so the commit is made on the
            // table as it is now. Only compaction takes files out of a
            // table, so the files read are still in it.
            let _one = self.flushing.lock().await;
            done.hours += 1;
            done.files_in += inputs.len();
            done.files_out += outputs.len();
            done.bytes_in += bytes_in;
            done.bytes_out += outputs.iter().map(|f| f.file_size_in_bytes()).sum::<u64>();
            done.rows += inputs.iter().map(|f| f.rows).sum::<u64>();
            let new = compact::New {
                files: outputs,
                beside,
            };
            // Other nodes commit too, and a commit of theirs between this
            // one's reading the table and changing the catalog loses it
            // the race. It is made again on the table as they left it.
            let mut tries = 0;
            let replaced = loop {
                tries += 1;
                if self.shared()
                    && let Ok(fresh) = self.catalog.load_table(&table::ident(name)).await
                {
                    self.adopt(name, fresh)?;
                }
                let current = {
                    let st = self.state.read().unwrap();
                    st.tables
                        .get(name)
                        .expect("tables are not removed")
                        .table
                        .clone()
                };
                let row =
                    recover::CatalogRow::new(&self.db, self.catalog_name, current.identifier());
                let replaced = {
                    let mut manifests = self.manifests.lock().await;
                    let new = new.clone();
                    compact::replace(&row, &current, dir.as_deref(), &inputs, new, &mut manifests)
                        .await
                };
                // Whether or not that worked, the table is what the catalog
                // now says it is.
                if let Ok(after) = table::reload(self.catalog.as_ref(), &current).await {
                    self.adopt(name, after)?;
                }
                match replaced {
                    Err(e) if tries < 4 && e.downcast_ref::<recover::Moved>().is_some() => {}
                    other => break other,
                }
            };
            replaced.with_context(|| format!("replacing the files of hour {hour}"))?;
        }
        Ok(done)
    }
}

struct Work {
    name: String,
    table: Table,
    schema: SchemaRef,
    writes: iceberg::spec::SchemaRef,
    dir: Option<PathBuf>,
    batches: Vec<RecordBatch>,
}

fn dataset_of(table: &Table) -> Option<String> {
    table.metadata().properties().get(DATASET_PROPERTY).cloned()
}

#[cfg(test)]
mod tests {
    use helios_types::{Format, Record};

    use super::*;

    fn rows(store: &Store, n: i64) -> Vec<(String, RecordBatch)> {
        let record = Record {
            dataset: "a".into(),
            source: "test".into(),
            received_at: 1_798_632_000_000_000 + n,
            format: Format::Json,
            body: format!(r#"{{"n":{n}}}"#).into(),
        };
        let parsed = helios_parse::parse(record.format, &record.body, record.received_at);
        let schema = store.schema(RECORDS).unwrap();
        let batch = build_batch(&schema, &[record], &[parsed], TimeBounds::default()).unwrap();
        vec![(RECORDS.to_string(), batch)]
    }

    #[tokio::test]
    async fn what_a_table_said_of_its_one_writers_log_is_the_keepers_and_nobody_elses() {
        use iceberg::transaction::{ApplyTransactionAction, Transaction};
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).await.unwrap();
        assert!(store.keeps());
        // A commit as they were made while a store had one writer: how far
        // its log was written is said in the snapshot, of nobody by name.
        let before = store.state.read().unwrap().tables[RECORDS].table.clone();
        let tx = Transaction::new(&before);
        let said = HashMap::from([(WAL_SEQ_PROPERTY.to_string(), "5".to_string())]);
        let old = tx
            .fast_append()
            .set_snapshot_properties(said)
            .apply(tx)
            .unwrap()
            .commit(store.catalog.as_ref())
            .await
            .unwrap();
        let keeper = store.of();
        let another = table::Of {
            node: "another",
            keeps: false,
        };
        assert_eq!(table::wal_seq(&old, keeper), Some(5));
        assert_eq!(table::wal_seq(&old, another), None);
        drop(store);

        // The keeper goes on from there, and now says it by name.
        let store = Store::open(dir.path()).await.unwrap();
        assert_eq!(store.committed_wal_seq(RECORDS), Some(5));
        store.append(Some(6), rows(&store, 6)).unwrap();
        store.flush().await.unwrap().unwrap();
        assert_eq!(store.committed_wal_seq(RECORDS), Some(6));
        let now = store.state.read().unwrap().tables[RECORDS].table.clone();
        let named = format!("{LOG_PROPERTY}{}", store.node());
        assert_eq!(now.metadata().properties()[&named], "6");
        // Once a table names anyone, what it said of nobody counts for
        // nothing: a node it does not name has written none of its log.
        assert_eq!(table::wal_seq(&now, another), None);
        let unnamed = table::Of {
            node: "unnamed",
            keeps: true,
        };
        assert_eq!(table::wal_seq(&now, unnamed), None);
        // And each commit can be known again by the flush that made it.
        let snapshot = now.metadata().current_snapshot().unwrap();
        let id = &snapshot.summary().additional_properties[COMMIT_PROPERTY];
        assert!(table::has_commit(&now, id));
        assert!(!table::has_commit(&now, "some-other-flush"));
        assert_eq!(
            snapshot.summary().additional_properties[NODE_PROPERTY],
            store.node()
        );
    }

    #[tokio::test]
    async fn the_log_is_not_said_to_be_covered_while_a_commit_waits_to_be_synced() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).await.unwrap();
        store.append(Some(1), rows(&store, 1)).unwrap();
        assert_eq!(store.flush().await.unwrap().unwrap().wal_seq, Some(1));

        // As if the sync after that commit had failed: one of its files is
        // still to be synced, and cannot be.
        let table_dir = store.state.read().unwrap().tables[RECORDS]
            .dir
            .clone()
            .expect("a store in a directory has its tables there");
        let file = table_dir.join("data").join("not-there-yet.parquet");
        store
            .state
            .write()
            .unwrap()
            .unsynced
            .push((table_dir, vec![file.clone()]));

        // More arrives. Nothing may be said to cover the log, and what
        // arrived stays buffered, and visible.
        store.append(Some(2), rows(&store, 2)).unwrap();
        for _ in 0..2 {
            let failed = store.flush().await.unwrap_err();
            assert!(
                format!("{failed:#}").contains("an earlier commit"),
                "{failed:#}"
            );
            assert_eq!(store.buffered().rows, 1);
            assert_eq!(store.committed_wal_seq(RECORDS), Some(1));
        }

        // Once it can be synced, everything goes through.
        std::fs::write(&file, b"x").unwrap();
        let flushed = store.flush().await.unwrap().unwrap();
        assert_eq!((flushed.rows, flushed.wal_seq), (1, Some(2)));
        assert!(store.state.read().unwrap().unsynced.is_empty());
        assert_eq!(store.buffered().rows, 0);
    }
}
