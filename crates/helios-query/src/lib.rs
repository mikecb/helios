//! SQL over what Helios keeps (DESIGN 10).
//!
//! A query sees a table for each dataset that has a mapping, named for it,
//! with the columns its mapping fills; `events`, every one of those tables
//! together, with the columns every event has; and `records`, the records of
//! datasets with no mapping. Each is what its table has committed and what is
//! still buffered in memory, taken at one moment so that a row appears once.
//! Queries are read-only.

mod committed;
mod functions;
mod needles;
mod reckoned;

use std::sync::Arc;

use anyhow::Result;
use datafusion::arrow::array::RecordBatch;
use datafusion::arrow::compute::cast;
use datafusion::arrow::datatypes::{DataType, Field, Fields, Schema, SchemaRef};
use datafusion::catalog::{MemorySchemaProvider, SchemaProvider};
use datafusion::datasource::MemTable;
use datafusion::execution::SendableRecordBatchStream;
use datafusion::execution::context::SQLOptions;
use datafusion::execution::runtime_env::RuntimeEnvBuilder;
use datafusion::prelude::{SessionConfig, SessionContext};
use helios_store::Store;

pub use reckoned::Reckoned;

/// The table of every event, whatever its dataset.
pub const EVENTS: &str = "events";

/// Runs one SQL statement and returns its rows as a stream.
///
/// `events` are the columns every event has: the ones `events` gives.
///
/// Anything that would change state (DDL, DML, `SET`, `COPY`) is refused.
pub async fn query(
    store: &Store,
    events: &Fields,
    sql: &str,
    limits: &Limits,
) -> Result<SendableRecordBatchStream> {
    query_with(store, events, &[], sql, limits).await
}

/// [`query`], with tables beside the store's that are worked out when read.
pub async fn query_with(
    store: &Store,
    events: &Fields,
    reckoned: &[Reckoned],
    sql: &str,
    limits: &Limits,
) -> Result<SendableRecordBatchStream> {
    let ctx = context(store, events, limits).await?;
    for table in reckoned {
        ctx.register_table(table.name.as_str(), Arc::new(table.clone()))?;
    }
    let read_only = SQLOptions::new()
        .with_allow_ddl(false)
        .with_allow_dml(false)
        .with_allow_statements(false);
    let frame = ctx.sql_with_options(sql, read_only).await?;
    Ok(frame.execute_stream().await?)
}

/// What one query may use.
#[derive(Debug, Clone, Default)]
pub struct Limits {
    /// The most memory the query's operators may hold. A sort or a join that
    /// needs more spills to disk where it can and fails where it cannot. This
    /// does not count the buffered rows a query reads, which are shared.
    pub memory_bytes: Option<usize>,
}

async fn context(store: &Store, events: &Fields, limits: &Limits) -> Result<SessionContext> {
    let view = store.view();
    let config = SessionConfig::new().with_information_schema(true);
    let mut runtime = RuntimeEnvBuilder::new();
    if let Some(bytes) = limits.memory_bytes {
        runtime = runtime.with_memory_limit(bytes, 1.0);
    }
    let ctx = SessionContext::new_with_config_rt(config, runtime.build_arc()?);
    ctx.register_udf(functions::json_get());
    ctx.register_udf(functions::has_word());

    // Each table's two halves, kept out of the way of the names queries use.
    let parts = Arc::new(MemorySchemaProvider::new());
    ctx.catalog(CATALOG)
        .expect("the default catalog")
        .register_schema(PARTS, parts.clone())?;

    let mut every = Vec::new();
    for table in view.tables {
        let name = table.name;
        let schema = plain(&table.schema);
        let committed = committed::Committed::new(table.table, schema.clone(), store.skipped());
        parts.register_table(format!("{name}_committed"), Arc::new(committed))?;
        let buffered = table
            .buffered
            .iter()
            .map(|batch| recast(batch, &schema))
            .collect::<Result<Vec<_>>>()?;
        let buffered = MemTable::try_new(schema, vec![buffered])?;
        parts.register_table(format!("{name}_buffered"), Arc::new(buffered))?;
        ctx.sql(&format!(
            "CREATE VIEW \"{name}\" AS \
             SELECT * FROM {PARTS}.\"{name}_committed\" UNION ALL \
             SELECT * FROM {PARTS}.\"{name}_buffered\""
        ))
        .await?;
        if let Some(dataset) = &table.dataset {
            let mut columns = vec![format!("'{}' AS dataset", dataset.replace('\'', "''"))];
            for field in events {
                let name = quoted(field.name());
                columns.push(format!("{} AS {name}", only(&name, field)));
            }
            every.push(format!("SELECT {} FROM \"{name}\"", columns.join(", ")));
        }
    }
    if every.is_empty() {
        // No dataset has a mapping yet. The table is there all the same, so
        // that a query written for later does not fail now.
        let mut fields = vec![Field::new("dataset", DataType::Utf8, false)];
        fields.extend(events.iter().map(|f| f.as_ref().clone()));
        let schema = Arc::new(Schema::new(fields));
        let none: Vec<Vec<RecordBatch>> = vec![vec![]];
        ctx.register_table(EVENTS, Arc::new(MemTable::try_new(schema, none)?))?;
    } else {
        ctx.sql(&format!(
            "CREATE VIEW {EVENTS} AS {}",
            every.join(" UNION ALL ")
        ))
        .await?;
    }
    Ok(ctx)
}

/// A table's columns as queries see them: names and types, without the
/// number Iceberg gives each column, which rides along on every field and
/// inside every object. Two tables number the same column differently, and
/// DataFusion will not plan a union whose inputs differ even in that.
fn plain(schema: &Schema) -> SchemaRef {
    fn field(f: &Field) -> Field {
        let data_type = match f.data_type() {
            DataType::Struct(children) => {
                DataType::Struct(children.iter().map(|c| field(c)).collect())
            }
            DataType::List(element) => DataType::List(Arc::new(field(element))),
            other => other.clone(),
        };
        Field::new(f.name(), data_type, f.is_nullable())
    }
    Arc::new(Schema::new(
        schema.fields().iter().map(|f| field(f)).collect::<Vec<_>>(),
    ))
}

/// Rows still in memory, in the shape [`plain`] gives their table. Nothing
/// is copied: only the types that name the columns change.
fn recast(batch: &RecordBatch, schema: &SchemaRef) -> Result<RecordBatch> {
    let columns = batch
        .columns()
        .iter()
        .zip(schema.fields())
        .map(|(column, field)| {
            if column.data_type() == field.data_type() {
                Ok(column.clone())
            } else {
                cast(column, field.data_type())
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(RecordBatch::try_new(schema.clone(), columns)?)
}

const CATALOG: &str = "datafusion";
const PARTS: &str = "parts";

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// A column cut down to what `field` has of it, as SQL. A table of events has
/// the columns every event has and more of its own, inside objects too;
/// tables can only be read together in the shape they share.
fn only(column: &str, field: &Field) -> String {
    match field.data_type() {
        DataType::Struct(children) => {
            let parts: Vec<String> = children
                .iter()
                .map(|child| {
                    let name = child.name().replace('\'', "''");
                    let inside = only(&format!("{column}['{name}']"), child);
                    format!("'{name}', {inside}")
                })
                .collect();
            format!("named_struct({})", parts.join(", "))
        }
        _ => column.to_string(),
    }
}
