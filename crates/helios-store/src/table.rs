//! The Iceberg tables: their schemas, creation, widening, writing and
//! committing.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{Context, Result, bail};
use arrow::array::RecordBatch;
use arrow::datatypes::{DataType, Fields, Schema as ArrowSchema, SchemaRef};
use iceberg::arrow::{
    RecordBatchPartitionSplitter, arrow_schema_to_schema_auto_assign_ids, schema_to_arrow_schema,
};
use iceberg::io::{LocalFsStorageFactory, StorageFactory};
use iceberg::spec::{
    DataFile, DataFileFormat, NestedField, PrimitiveType, Schema, Transform, Type,
    UnboundPartitionSpec,
};
use iceberg::table::Table;
use iceberg::transaction::{AddColumn, ApplyTransactionAction, Transaction};
use iceberg::writer::base_writer::data_file_writer::DataFileWriterBuilder;
use iceberg::writer::file_writer::ParquetWriterBuilder;
use iceberg::writer::file_writer::location_generator::{
    DefaultFileNameGenerator, DefaultLocationGenerator,
};
use iceberg::writer::file_writer::rolling_writer::RollingFileWriterBuilder;
use iceberg::writer::partitioning::PartitioningWriter;
use iceberg::writer::partitioning::clustered_writer::ClusteredWriter;
use iceberg::{Catalog, CatalogBuilder, NamespaceIdent, TableCreation, TableIdent};
use iceberg_catalog_sql::{
    SQL_CATALOG_PROP_BIND_STYLE, SQL_CATALOG_PROP_URI, SQL_CATALOG_PROP_WAREHOUSE, SqlBindStyle,
    SqlCatalogBuilder,
};
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;

use crate::files::{Objects, Remote};
use crate::recover::{self, Damaged, SteppedBack};
use crate::{
    COMMIT_PROPERTY, DECIDED_PROPERTY, Kept, LOG_PROPERTY, NODE_PROPERTY, RECORDS, WAL_SEQ_PROPERTY,
};

const NAMESPACE: &str = "helios";
/// The catalog's own name, under which its rows are kept.
const CATALOG: &str = "helios";
/// What the table of records was called before there were tables of events.
const RECORDS_BEFORE: &str = "events";

/// The columns of the table of records: what is kept of a record whose
/// dataset has no mapping. The raw record, the two clocks, and the parser's
/// fields.
fn records() -> Result<Schema> {
    let string = || Type::Primitive(PrimitiveType::String);
    let time = || Type::Primitive(PrimitiveType::Timestamptz);
    Ok(Schema::builder()
        .with_fields(vec![
            // When it happened, by the record's own account; when Helios
            // received it, where the record does not say.
            NestedField::required(1, "time", time()).into(),
            NestedField::required(2, "received_at", time()).into(),
            NestedField::required(3, "dataset", string()).into(),
            NestedField::required(4, "source", string()).into(),
            NestedField::required(5, "format", string()).into(),
            // The record as received. Bytes that are not UTF-8 are replaced
            // here and kept exactly in `raw_bytes`.
            NestedField::required(6, "raw", string()).into(),
            // The parser's fields as one JSON object. Null for a JSON record,
            // whose `raw` already is one.
            NestedField::optional(7, "fields", string()).into(),
            // Why the record could not be read as its format, or why its own
            // time was not used.
            NestedField::optional(8, "error", string()).into(),
            NestedField::optional(9, "raw_bytes", Type::Primitive(PrimitiveType::Binary)).into(),
        ])
        .build()?)
}

fn namespace() -> NamespaceIdent {
    NamespaceIdent::new(NAMESPACE.to_string())
}

/// The namespace every table is in, as the catalog's rows have it.
pub fn namespace_name() -> &'static str {
    NAMESPACE
}

/// The table of that name.
pub fn ident(name: &str) -> TableIdent {
    TableIdent::new(namespace(), name.to_string())
}

/// Every table is split into a part for each hour of event time.
fn by_hour(schema: &Schema) -> Result<UnboundPartitionSpec> {
    let time = schema
        .field_by_name("time")
        .context("a table needs a time column")?;
    Ok(UnboundPartitionSpec::builder()
        .add_partition_field(time.id, "time_hour", Transform::Hour)?
        .build())
}

/// Where the catalog is kept when nothing says: a file of SQLite in the
/// data directory.
fn beside(dir: &Path) -> Result<String> {
    Ok(format!(
        "sqlite:{}?mode=rwc",
        in_a_url(&dir.join("catalog.sqlite"))?
    ))
}

/// A catalog's database as its URL names it, with nothing that lets one in:
/// for saying which it is.
pub fn without_secrets(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.split('?').next().unwrap_or(url).to_string();
    };
    let rest = rest.split('?').next().unwrap_or(rest);
    let rest = match rest.rsplit_once('@') {
        Some((_, host)) => host,
        None => rest,
    };
    format!("{scheme}://{rest}")
}

/// A URL is one of a database Helios keeps a catalog in.
fn known(url: &str) -> Result<()> {
    if url.starts_with("postgres://") || url.starts_with("postgresql://") {
        return Ok(());
    }
    bail!(
        "the catalog {} is not one Helios keeps: it is a PostgreSQL database, as          postgres://user@host/database, or, with nothing said, SQLite in the data directory",
        without_secrets(url)
    )
}

/// A path as the catalog's connection string takes it: that string ends the
/// path at `?`, and reads `%` as the start of an escape.
fn in_a_url(path: &Path) -> Result<String> {
    let path = path
        .to_str()
        .with_context(|| format!("{} is not a name in UTF-8", path.display()))?;
    Ok(path
        .replace('%', "%25")
        .replace('?', "%3F")
        .replace('#', "%23"))
}

/// The catalog and the tables in it, as they were found.
pub struct Opened {
    pub catalog: Arc<dyn Catalog>,
    /// The catalog's database, and the name its rows are kept under.
    pub db: String,
    pub catalog_name: &'static str,
    /// The object storage the tables' files are in, where they are not on
    /// this node's disk.
    pub remote: Option<Remote>,
    /// Whether this node is the one that keeps the store.
    pub keeps: bool,
    pub tables: Vec<Table>,
    pub stepped_back: Vec<SteppedBack>,
    pub damaged: Vec<Damaged>,
}

/// Opens the catalog and loads every table in it, making the table of records
/// on first use. The catalog is the database `kept` names, or SQLite in
/// `dir`; the files are in the object storage it names, or under `dir`.
pub async fn open(dir: &Path, node: &str, kept: &Kept, log: Option<&[u64]>) -> Result<Opened> {
    let remote = match &kept.files {
        Some(at) => {
            let remote = Remote::open(at)?;
            remote.reachable().await?;
            Some(remote)
        }
        None => None,
    };
    let (warehouse, storage): (String, Arc<dyn StorageFactory>) = match &remote {
        Some(remote) => (remote.at.clone(), Arc::new(Objects::new(remote.clone()))),
        None => {
            let warehouse = dir.join("warehouse");
            std::fs::create_dir_all(&warehouse)?;
            (
                warehouse.display().to_string(),
                Arc::new(LocalFsStorageFactory),
            )
        }
    };
    let db = match kept.catalog.as_deref() {
        Some(url) => {
            known(url)?;
            // Asked once before the catalog is: it keeps trying for half a
            // minute, and a database that is not there is not about to be.
            recover::reachable(url).await?;
            url.to_string()
        }
        None => beside(dir)?,
    };
    let props = HashMap::from([
        (SQL_CATALOG_PROP_URI.to_string(), db.clone()),
        (SQL_CATALOG_PROP_WAREHOUSE.to_string(), warehouse.clone()),
        (
            SQL_CATALOG_PROP_BIND_STYLE.to_string(),
            SqlBindStyle::DollarNumeric.to_string(),
        ),
    ]);
    let catalog = SqlCatalogBuilder::default()
        .with_storage_factory(storage)
        .load(CATALOG, props)
        .await
        .with_context(|| format!("opening the catalog {}", without_secrets(&db)))?;
    recover::is_this_store(&db, CATALOG, &warehouse, remote.is_some()).await?;

    let namespace = namespace();
    if !catalog.namespace_exists(&namespace).await? {
        catalog.create_namespace(&namespace, HashMap::new()).await?;
    }
    // A node told never to keep a store that others can write does not
    // ask to, and is not written down. On its own disk there is nobody
    // else to do the keeping.
    let keeps = if kept.never_keeps && remote.is_some() {
        if kept.take_over.is_some() {
            bail!(
                "this Helios is started not to decide, and so not to keep the store: \
                 it cannot take over from the one that did"
            );
        }
        false
    } else {
        recover::keeper(
            &db,
            (CATALOG, NAMESPACE),
            node,
            kept.take_over.as_deref(),
            log.is_some_and(|held| !held.is_empty()),
            remote.is_some(),
        )
        .await?
    };
    let of = Of { node, keeps };
    let ident = TableIdent::new(namespace.clone(), RECORDS.to_string());
    if !catalog.table_exists(&ident).await? {
        // A store made before events had tables of their own kept records in
        // a table called `events`. It is the same table under its new name.
        let before = TableIdent::new(namespace.clone(), RECORDS_BEFORE.to_string());
        if catalog.table_exists(&before).await? {
            catalog
                .rename_table(&before, &ident)
                .await
                .context("renaming the table of records")?;
        } else {
            let schema = records()?;
            let creation = TableCreation::builder()
                .name(RECORDS.to_string())
                .partition_spec(by_hour(&schema)?)
                .schema(schema)
                .build();
            catalog
                .create_table(&namespace, creation)
                .await
                .context("creating the table of records")?;
        }
    }
    let mut opened = Opened {
        tables: Vec::new(),
        stepped_back: Vec::new(),
        damaged: Vec::new(),
        catalog: Arc::new(catalog),
        db: db.clone(),
        catalog_name: CATALOG,
        remote,
        keeps,
    };
    for ident in opened.catalog.list_tables(&namespace).await? {
        let loading = async {
            if opened.remote.is_none() {
                return recover::load(opened.catalog.as_ref(), CATALOG, &db, &ident, log, of).await;
            }
            // What object storage has answered for, it keeps: there is no
            // commit there that did not reach the disk.
            Ok(recover::Loaded {
                table: opened.catalog.load_table(&ident).await?,
                stepped_back: None,
                damaged: None,
            })
        };
        let loaded = loading
            .await
            .with_context(|| format!("loading the table {}", ident.name()))?;
        opened.tables.push(loaded.table);
        opened.stepped_back.extend(loaded.stepped_back);
        opened.damaged.extend(loaded.damaged);
    }
    Ok(opened)
}

/// The Arrow schema a newly created table of records has.
pub fn new_records_arrow_schema() -> Result<SchemaRef> {
    Ok(Arc::new(schema_to_arrow_schema(&records()?)?))
}

pub fn arrow_schema(table: &Table) -> Result<SchemaRef> {
    Ok(Arc::new(schema_to_arrow_schema(
        table.metadata().current_schema(),
    )?))
}

/// Makes a table with these columns. Iceberg numbers them.
pub async fn create(
    catalog: &dyn Catalog,
    name: &str,
    fields: &Fields,
    properties: HashMap<String, String>,
) -> Result<Table> {
    let schema = arrow_schema_to_schema_auto_assign_ids(&ArrowSchema::new(fields.clone()))
        .context("a column has a type the table cannot hold")?;
    let creation = TableCreation::builder()
        .name(name.to_string())
        .partition_spec(by_hour(&schema)?)
        .schema(schema)
        .properties(properties)
        .build();
    catalog
        .create_table(&namespace(), creation)
        .await
        .with_context(|| format!("creating the table {name}"))
}

/// Adds to a table the columns of `fields` it does not have, at any depth,
/// and sets `properties`. Nothing is removed and no column changes its type:
/// files already written stay readable, and read as null where a column is
/// newer than they are.
pub async fn widen(
    catalog: &dyn Catalog,
    table: Table,
    fields: &Fields,
    properties: &HashMap<String, String>,
) -> Result<Table> {
    let have = arrow_schema(&table)?;
    let mut adds = Vec::new();
    missing(have.fields(), fields, "", &mut adds)?;
    let changed: Vec<(&String, &String)> = properties
        .iter()
        .filter(|(key, value)| table.metadata().properties().get(*key) != Some(*value))
        .collect();
    if adds.is_empty() && changed.is_empty() {
        return Ok(table);
    }

    let mut tx = Transaction::new(&table);
    if !adds.is_empty() {
        let mut update = tx.update_schema();
        for add in adds {
            update = update.add_column(add);
        }
        tx = update.apply(tx)?;
    }
    if !changed.is_empty() {
        let mut update = tx.update_table_properties();
        for (key, value) in changed {
            update = update.set(key.clone(), value.clone());
        }
        tx = update.apply(tx)?;
    }
    let name = table.identifier().name().to_string();
    tx.commit(catalog)
        .await
        .with_context(|| format!("adding columns to the table {name}"))
}

/// The columns of `want` that `have` lacks, as additions under `parent`.
fn missing(have: &Fields, want: &Fields, parent: &str, adds: &mut Vec<AddColumn>) -> Result<()> {
    for wanted in want {
        let path = if parent.is_empty() {
            wanted.name().clone()
        } else {
            format!("{parent}.{}", wanted.name())
        };
        let Some((_, has)) = have.find(wanted.name()) else {
            // Iceberg numbers a new column's own columns itself, so the
            // numbers given here only have to be there.
            let one = ArrowSchema::new(vec![wanted.as_ref().clone().with_nullable(true)]);
            let schema = arrow_schema_to_schema_auto_assign_ids(&one)
                .with_context(|| format!("the column {path} has a type the table cannot hold"))?;
            let kind = schema.as_struct().fields()[0].field_type.as_ref().clone();
            let add = AddColumn::builder()
                .name(wanted.name().clone())
                .field_type(kind);
            adds.push(if parent.is_empty() {
                add.build()
            } else {
                add.parent(parent).build()
            });
            continue;
        };
        match (has.data_type(), wanted.data_type()) {
            (DataType::Struct(has), DataType::Struct(wanted)) => missing(has, wanted, &path, adds)?,
            (DataType::List(has), DataType::List(wanted)) => {
                match (has.data_type(), wanted.data_type()) {
                    // A column added to a list of objects is added to each.
                    (DataType::Struct(has), DataType::Struct(wanted)) => {
                        missing(has, wanted, &path, adds)?
                    }
                    (has, wanted) => same(&path, has, wanted)?,
                }
            }
            (has, wanted) => same(&path, has, wanted)?,
        }
    }
    Ok(())
}

fn same(path: &str, has: &DataType, wanted: &DataType) -> Result<()> {
    if !has.equals_datatype(wanted) {
        bail!(
            "the column {path} is {has} in the table and would now be {wanted}; \
             a column does not change its type"
        );
    }
    Ok(())
}

/// Whose log a table is asked about: a node by its name, and whether it is
/// the one that keeps the store.
#[derive(Clone, Copy, Debug)]
pub struct Of<'a> {
    pub node: &'a str,
    pub keeps: bool,
}

/// The last segment of a node's log that the table holds all of.
///
/// Every node that writes a table has a log of its own, numbered from one,
/// and the table says of each how far it has been written: a property
/// named for the node, set by the commit that brings the rows. So two
/// nodes' commits cannot speak for each other's logs, whichever is made
/// on top of which.
///
/// A store written before there could be two said it once, for its one
/// writer, in each snapshot. That is still read, for the node that keeps
/// the store and until a table has a property for any node: the one writer
/// of then is the keeper of now, and nobody else's log is meant by it.
pub fn wal_seq(table: &Table, of: Of<'_>) -> Option<u64> {
    let properties = table.metadata().properties();
    if let Some(said) = properties.get(&format!("{LOG_PROPERTY}{}", of.node)) {
        return said.parse().ok();
    }
    if !of.keeps || properties.keys().any(|key| key.starts_with(LOG_PROPERTY)) {
        return None;
    }
    table
        .metadata()
        .current_snapshot()?
        .summary()
        .additional_properties
        .get(WAL_SEQ_PROPERTY)?
        .parse()
        .ok()
}

/// Whether the table has the commit a flush called `id`, in a snapshot it
/// still keeps.
pub fn has_commit(table: &Table, id: &str) -> bool {
    table.metadata().snapshots().any(|snapshot| {
        snapshot
            .summary()
            .additional_properties
            .get(COMMIT_PROPERTY)
            .is_some_and(|has| has == id)
    })
}

/// How a data file of `table` is written.
pub fn writer_properties(table: &Table) -> WriterProperties {
    let builder =
        WriterProperties::builder().set_compression(Compression::ZSTD(ZstdLevel::default()));
    crate::index::write_filters(builder, table).build()
}

/// Writes batches as Parquet data files, one or more for each hour of event
/// time they hold. Nothing is visible to readers until [`commit`].
///
/// One hour's file is open at a time, whatever order the rows come in. A
/// writer holds buffers and filters for every column, and rows that arrive
/// late may be of any hour: a month of them told at once is seven hundred
/// hours, and as many writers open together was more memory than there is.
///
/// `schema` is the table's columns as the batches have them. That is the
/// table's own unless another node has added columns since this one looked,
/// and then it is what the table had: the numbers of its columns are the
/// table's still, and a file without the new ones reads as null there.
pub async fn write_files(
    table: &Table,
    schema: iceberg::spec::SchemaRef,
    batches: Vec<RecordBatch>,
) -> Result<Vec<DataFile>> {
    let metadata = table.metadata();
    let rolling = RollingFileWriterBuilder::new_with_default_file_size(
        ParquetWriterBuilder::new(writer_properties(table), schema.clone()),
        table.file_io().clone(),
        DefaultLocationGenerator::new(metadata)?,
        DefaultFileNameGenerator::new(
            uuid::Uuid::now_v7().to_string(),
            None,
            DataFileFormat::Parquet,
        ),
    );
    let mut writer = ClusteredWriter::new(DataFileWriterBuilder::new(rolling));
    let splitter = RecordBatchPartitionSplitter::try_new_with_computed_values(
        schema,
        metadata.default_partition_spec().clone(),
    )?;
    // Each hour's rows together, the hours in the order they first appear
    // and the rows of each in the order they came.
    let mut hours = Vec::new();
    let mut place: HashMap<iceberg::spec::Struct, usize> = HashMap::new();
    for batch in &batches {
        for (key, part) in splitter.split(batch)? {
            let at = *place.entry(key.data().clone()).or_insert_with(|| {
                hours.push((key.clone(), Vec::new()));
                hours.len() - 1
            });
            hours[at].1.push(part);
        }
    }
    drop(batches);
    for (key, parts) in hours {
        for part in parts {
            writer.write(key.clone(), part).await?;
        }
    }
    Ok(writer.close().await?)
}

/// Appends the files to the table in one commit that also says how far
/// `node`'s log is written by it, where this flush has a figure for that.
///
/// The commit is made on the table as the catalog has it at that moment,
/// which another node may have moved on: the library looks again and makes
/// it anew if it lost the race. `id` is put in the snapshot so that the
/// commit can be known again ([`has_commit`]), and `decided` says whether
/// the node decided on the rows as it took them.
pub async fn commit(
    catalog: &dyn Catalog,
    table: &Table,
    files: Vec<DataFile>,
    (node, decided): (&str, bool),
    wal_seq: Option<u64>,
    id: &str,
) -> Result<Table> {
    let mut tries = 0;
    loop {
        tries += 1;
        let tx = Transaction::new(table);
        let append = tx
            .fast_append()
            .add_data_files(files.clone())
            .set_snapshot_properties(HashMap::from([
                (COMMIT_PROPERTY.to_string(), id.to_string()),
                (NODE_PROPERTY.to_string(), node.to_string()),
                (DECIDED_PROPERTY.to_string(), decided.to_string()),
            ]));
        let mut tx = append.apply(tx)?;
        if let Some(seq) = wal_seq {
            tx = tx
                .update_table_properties()
                .set(format!("{LOG_PROPERTY}{node}"), seq.to_string())
                .apply(tx)?;
        }
        match tx.commit(catalog).await {
            Ok(committed) => return Ok(committed),
            // The library makes a commit again when the catalog's row
            // moved under it, and not when the table moved between its
            // looking and the catalog's: that it calls a conflict and
            // leaves. Appending files conflicts with nothing, so it is
            // made again here, a little later each time.
            Err(e) if tries < COMMIT_TRIES && lost_the_race(&e) => {
                tokio::time::sleep(std::time::Duration::from_millis(20 * tries * tries)).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Says how far `node`'s log is written, in a commit that brings no rows:
/// for segments that gave no table any.
pub async fn mark(catalog: &dyn Catalog, table: &Table, node: &str, wal_seq: u64) -> Result<Table> {
    let mut tries = 0;
    loop {
        tries += 1;
        let tx = Transaction::new(table);
        let tx = tx
            .update_table_properties()
            .set(format!("{LOG_PROPERTY}{node}"), wal_seq.to_string())
            .apply(tx)?;
        match tx.commit(catalog).await {
            Ok(committed) => return Ok(committed),
            Err(e) if tries < COMMIT_TRIES && lost_the_race(&e) => {
                tokio::time::sleep(std::time::Duration::from_millis(20 * tries * tries)).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// How often a commit that loses the race to another node's is made again.
const COMMIT_TRIES: u64 = 8;

/// Whether a commit failed only because another was made first.
pub fn lost_the_race(e: &iceberg::Error) -> bool {
    e.kind() == iceberg::ErrorKind::CatalogCommitConflicts
}

/// The number in a metadata file's name, which each commit makes one more.
pub fn version(table: &Table) -> u64 {
    table
        .metadata_location()
        .and_then(|location| location.rsplit('/').next())
        .and_then(|name| name.split('-').next())
        .and_then(|number| number.parse().ok())
        .unwrap_or(0)
}

/// The table as the catalog has it now.
pub async fn reload(catalog: &dyn Catalog, table: &Table) -> Result<Table> {
    Ok(catalog.load_table(table.identifier()).await?)
}

/// Iceberg names files as paths or as `file:` URLs. This gives the path.
pub fn local_path(location: &str) -> PathBuf {
    let rest = location
        .strip_prefix("file://")
        .or_else(|| location.strip_prefix("file:"))
        .unwrap_or(location);
    if rest.starts_with('/') {
        PathBuf::from(rest)
    } else {
        PathBuf::from(format!("/{rest}"))
    }
}

/// Syncs the data files of a commit and every metadata file not synced before.
///
/// Iceberg's local storage writes without syncing. The catalog commit itself
/// is durable (SQLite syncs), so without this a power cut could leave a commit
/// that names files the disk never received, after the log that could have
/// rebuilt them was removed.
pub fn sync_commit(table_dir: &Path, data_files: &[PathBuf]) -> std::io::Result<()> {
    static SYNCED: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    let synced = SYNCED.get_or_init(Default::default);

    let mut dirs = HashSet::new();
    for path in data_files {
        File::open(path)?.sync_all()?;
        if let Some(parent) = path.parent() {
            dirs.insert(parent.to_path_buf());
        }
    }
    let metadata_dir = table_dir.join("metadata");
    for entry in std::fs::read_dir(&metadata_dir)? {
        let path = entry?.path();
        if path.is_file() && !synced.lock().unwrap().contains(&path) {
            File::open(&path)?.sync_all()?;
            synced.lock().unwrap().insert(path);
        }
    }
    dirs.insert(metadata_dir);
    for dir in dirs {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}
