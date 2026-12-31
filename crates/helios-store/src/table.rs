//! The Iceberg table: its schema, creation, writing and committing.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{Context, Result};
use arrow::array::RecordBatch;
use arrow::datatypes::SchemaRef;
use iceberg::arrow::{RecordBatchPartitionSplitter, schema_to_arrow_schema};
use iceberg::io::LocalFsStorageFactory;
use iceberg::spec::{
    DataFile, DataFileFormat, NestedField, PrimitiveType, Schema, Transform, Type,
    UnboundPartitionSpec,
};
use iceberg::table::Table;
use iceberg::transaction::{ApplyTransactionAction, Transaction};
use iceberg::writer::base_writer::data_file_writer::DataFileWriterBuilder;
use iceberg::writer::file_writer::ParquetWriterBuilder;
use iceberg::writer::file_writer::location_generator::{
    DefaultFileNameGenerator, DefaultLocationGenerator,
};
use iceberg::writer::file_writer::rolling_writer::RollingFileWriterBuilder;
use iceberg::writer::partitioning::PartitioningWriter;
use iceberg::writer::partitioning::fanout_writer::FanoutWriter;
use iceberg::{Catalog, CatalogBuilder, NamespaceIdent, TableCreation, TableIdent};
use iceberg_catalog_sql::{
    SQL_CATALOG_PROP_BIND_STYLE, SQL_CATALOG_PROP_URI, SQL_CATALOG_PROP_WAREHOUSE, SqlBindStyle,
    SqlCatalogBuilder,
};
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;

use crate::WAL_SEQ_PROPERTY;

const NAMESPACE: &str = "helios";
const TABLE: &str = "events";

/// The columns of the events table. Phase 1 has no schema beyond what the
/// parser finds: the raw record, the two clocks, and the parser's fields.
fn schema() -> Result<Schema> {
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

pub async fn open(dir: &Path) -> Result<(Arc<dyn Catalog>, Table)> {
    let warehouse = dir.join("warehouse");
    std::fs::create_dir_all(&warehouse)?;
    let db = dir.join("catalog.sqlite");
    let props = HashMap::from([
        (
            SQL_CATALOG_PROP_URI.to_string(),
            format!("sqlite:{}?mode=rwc", db.display()),
        ),
        (
            SQL_CATALOG_PROP_WAREHOUSE.to_string(),
            warehouse.display().to_string(),
        ),
        (
            SQL_CATALOG_PROP_BIND_STYLE.to_string(),
            SqlBindStyle::DollarNumeric.to_string(),
        ),
    ]);
    let catalog = SqlCatalogBuilder::default()
        .with_storage_factory(Arc::new(LocalFsStorageFactory))
        .load("helios", props)
        .await
        .context("opening the catalog")?;

    let namespace = NamespaceIdent::new(NAMESPACE.to_string());
    if !catalog.namespace_exists(&namespace).await? {
        catalog.create_namespace(&namespace, HashMap::new()).await?;
    }
    let ident = TableIdent::new(namespace.clone(), TABLE.to_string());
    let table = if catalog.table_exists(&ident).await? {
        catalog.load_table(&ident).await?
    } else {
        let partition = UnboundPartitionSpec::builder()
            .add_partition_field(1, "time_hour", Transform::Hour)?
            .build();
        let creation = TableCreation::builder()
            .name(TABLE.to_string())
            .schema(schema()?)
            .partition_spec(partition)
            .build();
        catalog
            .create_table(&namespace, creation)
            .await
            .context("creating the events table")?
    };
    Ok((Arc::new(catalog), table))
}

/// The Arrow schema a newly created events table has.
pub fn new_arrow_schema() -> Result<SchemaRef> {
    Ok(Arc::new(schema_to_arrow_schema(&schema()?)?))
}

pub fn arrow_schema(table: &Table) -> Result<SchemaRef> {
    Ok(Arc::new(schema_to_arrow_schema(
        table.metadata().current_schema(),
    )?))
}

/// The last log segment the table's current snapshot covers.
pub fn wal_seq(table: &Table) -> Option<u64> {
    table
        .metadata()
        .current_snapshot()?
        .summary()
        .additional_properties
        .get(WAL_SEQ_PROPERTY)?
        .parse()
        .ok()
}

/// Writes batches as Parquet data files, one or more for each hour of event
/// time they hold. Nothing is visible to readers until [`commit`].
pub async fn write_files(table: &Table, batches: Vec<RecordBatch>) -> Result<Vec<DataFile>> {
    let metadata = table.metadata();
    let schema = metadata.current_schema().clone();
    let props = WriterProperties::builder()
        .set_compression(Compression::ZSTD(ZstdLevel::default()))
        .build();
    let rolling = RollingFileWriterBuilder::new_with_default_file_size(
        ParquetWriterBuilder::new(props, schema.clone()),
        table.file_io().clone(),
        DefaultLocationGenerator::new(metadata)?,
        DefaultFileNameGenerator::new(
            uuid::Uuid::now_v7().to_string(),
            None,
            DataFileFormat::Parquet,
        ),
    );
    let mut writer = FanoutWriter::new(DataFileWriterBuilder::new(rolling));
    let splitter = RecordBatchPartitionSplitter::try_new_with_computed_values(
        schema,
        metadata.default_partition_spec().clone(),
    )?;
    for batch in &batches {
        for (key, part) in splitter.split(batch)? {
            writer.write(key, part).await?;
        }
    }
    Ok(writer.close().await?)
}

/// Appends the files to the table in one commit that also records `wal_seq`.
pub async fn commit(
    catalog: &dyn Catalog,
    table: &Table,
    files: Vec<DataFile>,
    wal_seq: Option<u64>,
) -> Result<Table> {
    let tx = Transaction::new(table);
    let mut append = tx.fast_append().add_data_files(files);
    if let Some(seq) = wal_seq {
        append = append.set_snapshot_properties(HashMap::from([(
            WAL_SEQ_PROPERTY.to_string(),
            seq.to_string(),
        )]));
    }
    Ok(append.apply(tx)?.commit(catalog).await?)
}

/// The table as the catalog has it now.
pub async fn reload(catalog: &dyn Catalog, table: &Table) -> Result<Table> {
    Ok(catalog.load_table(table.identifier()).await?)
}

pub fn snapshot_id(table: &Table) -> Option<i64> {
    table.metadata().current_snapshot().map(|s| s.snapshot_id())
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
