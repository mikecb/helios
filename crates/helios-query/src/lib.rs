//! SQL over what Helios keeps (DESIGN 10).
//!
//! A query sees a table for each dataset that has a mapping, named for it,
//! with the columns its mapping fills; `events`, every one of those tables
//! together, with the columns every event has; and `records`, the records of
//! datasets with no mapping. Each is what its table has committed and what is
//! still buffered in memory, taken at one moment so that a row appears once.
//! Queries are read-only.
//!
//! A query is asked by somebody, who may be kept from some datasets
//! ([`Access`], DESIGN 14). A table they may not read is there, with its
//! columns, and cannot be read: the query fails and says which. `events` is
//! the events of the datasets they may read, and `records` the records of
//! those.

mod access;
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
use object_store::limit::LimitStore;
use object_store::local::LocalFileSystem;
use url::Url;

pub use access::{Access, GRAPH, NotAllowed};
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
    Ok(
        query_as(store, events, reckoned, sql, limits, &Access::all())
            .await?
            .rows,
    )
}

/// What a query gives, and what it read to give it.
pub struct Asked {
    pub rows: SendableRecordBatchStream,
    /// What it read, by the names [`Access`] goes by: each dataset, and
    /// each table that is not a dataset's.
    pub read: Vec<String>,
}

/// [`query_with`], asked by somebody. Where they may not read something
/// the query reads, the error is a [`NotAllowed`].
pub async fn query_as(
    store: &Store,
    events: &Fields,
    reckoned: &[Reckoned],
    sql: &str,
    limits: &Limits,
    access: &Access,
) -> Result<Asked> {
    let noted = Arc::new(access::Noted::default());
    let ctx = context(store, events, limits, access, &noted).await?;
    for table in reckoned {
        let name = table.name.as_str();
        if access.may(name) {
            let (rows, noted, named) = (table.rows.clone(), noted.clone(), name.to_string());
            let table = Reckoned {
                name: named.clone(),
                schema: table.schema.clone(),
                rows: Arc::new(move || {
                    noted.read(&named);
                    rows()
                }),
            };
            ctx.register_table(name, Arc::new(table))?;
        } else {
            let kept = access::Kept::new(name, table.schema.clone(), noted.clone());
            ctx.register_table(name, Arc::new(kept))?;
        }
    }
    let read_only = SQLOptions::new()
        .with_allow_ddl(false)
        .with_allow_dml(false)
        .with_allow_statements(false);
    let planned = async {
        let frame = ctx.sql_with_options(sql, read_only).await?;
        frame.execute_stream().await
    };
    match planned.await {
        Ok(rows) => Ok(Asked {
            rows,
            read: noted.all_read(),
        }),
        Err(failed) => match noted.all_kept() {
            kept if kept.is_empty() => Err(failed.into()),
            kept => Err(NotAllowed {
                who: access.who.clone(),
                kept,
            }
            .into()),
        },
    }
}

/// How many files here one query has open at once.
const OPEN_AT_ONCE: usize = 64;

/// What one query may use.
#[derive(Debug, Clone, Default)]
pub struct Limits {
    /// The most memory the query's operators may hold. A sort or a join that
    /// needs more spills to disk where it can and fails where it cannot. This
    /// does not count the buffered rows a query reads, which are shared.
    pub memory_bytes: Option<usize>,
}

/// The name [`Access`] knows a table by: its dataset's, where it holds
/// one, and otherwise its own. The graph's two tables are the graph.
pub fn known_as<'a>(table: &'a str, dataset: Option<&'a str>) -> &'a str {
    match (dataset, table) {
        (Some(dataset), _) => dataset,
        (None, helios_store::EDGES | helios_store::BINDINGS) => access::GRAPH,
        (None, table) => table,
    }
}

async fn context(
    store: &Store,
    events: &Fields,
    limits: &Limits,
    access: &Access,
    noted: &Arc<access::Noted>,
) -> Result<SessionContext> {
    let view = store.view();
    let config = SessionConfig::new().with_information_schema(true);
    let mut runtime = RuntimeEnvBuilder::new();
    if let Some(bytes) = limits.memory_bytes {
        runtime = runtime.with_memory_limit(bytes, 1.0);
    }
    let ctx = SessionContext::new_with_config_rt(config, runtime.build_arc()?);
    // Where the tables' files are objects, they are read with the client
    // that wrote them.
    match store.object_store() {
        Some((bucket, client)) => {
            ctx.register_object_store(&bucket, client);
        }
        // Where they are files here, so many are open at once and no more.
        // A scan looks at every file it is to read before it reads any, all
        // together, and each look holds the file open until it is taken: a
        // month of hours that late rows have left ten small files in is
        // more files than a process may have open.
        None => {
            let files = LimitStore::new(LocalFileSystem::new(), OPEN_AT_ONCE);
            ctx.register_object_store(&Url::parse("file://")?, Arc::new(files));
        }
    }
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
        let known = known_as(&name, table.dataset.as_deref()).to_string();
        // The records of many datasets are in one table: it is read by
        // anybody, as the records of the datasets they may read.
        let of_many = name == helios_store::RECORDS;
        if !of_many && !access.may(&known) {
            let kept = access::Kept::new(&known, schema, noted.clone());
            ctx.register_table(name.as_str(), Arc::new(kept))?;
            continue;
        }
        let committed = committed::Committed::new(table.table, schema.clone(), store.skipped())
            .noting(noted.clone(), &known);
        parts.register_table(format!("{name}_committed"), Arc::new(committed))?;
        let buffered = table
            .buffered
            .iter()
            .map(|batch| recast(batch, &schema))
            .collect::<Result<Vec<_>>>()?;
        let buffered = MemTable::try_new(schema, vec![buffered])?;
        parts.register_table(format!("{name}_buffered"), Arc::new(buffered))?;
        let theirs = match of_many {
            true => access.only("dataset"),
            false => None,
        };
        let theirs = theirs
            .map(|theirs| format!(" WHERE {theirs}"))
            .unwrap_or_default();
        ctx.sql(&format!(
            "CREATE VIEW \"{name}\" AS \
             SELECT * FROM {PARTS}.\"{name}_committed\"{theirs} UNION ALL \
             SELECT * FROM {PARTS}.\"{name}_buffered\"{theirs}"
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
    // The halves are not for a query to name: a view holds what it reads,
    // and a query that went round a view would go round what the view
    // leaves out.
    for name in parts.table_names() {
        parts.deregister_table(&name)?;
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
