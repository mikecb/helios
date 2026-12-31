//! SQL over the events (DESIGN 10).
//!
//! A query sees one table, `events`: the committed Iceberg table and the
//! batches still buffered in memory, taken at one moment so that each event
//! appears once. Queries are read-only.

mod functions;
mod narrow;

use std::sync::Arc;

use anyhow::Result;
use datafusion::datasource::MemTable;
use datafusion::execution::SendableRecordBatchStream;
use datafusion::execution::context::SQLOptions;
use datafusion::execution::runtime_env::RuntimeEnvBuilder;
use datafusion::prelude::{SessionConfig, SessionContext};
use helios_store::Store;
use iceberg_datafusion::IcebergStaticTableProvider;

/// Runs one SQL statement and returns its rows as a stream.
///
/// Anything that would change state (DDL, DML, `SET`, `COPY`) is refused.
pub async fn query(store: &Store, sql: &str, limits: &Limits) -> Result<SendableRecordBatchStream> {
    let ctx = context(store, limits).await?;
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
    /// does not count the buffered events a query reads, which are shared.
    pub memory_bytes: Option<usize>,
}

async fn context(store: &Store, limits: &Limits) -> Result<SessionContext> {
    let view = store.view();
    let config = SessionConfig::new().with_information_schema(true);
    let mut runtime = RuntimeEnvBuilder::new();
    if let Some(bytes) = limits.memory_bytes {
        runtime = runtime.with_memory_limit(bytes, 1.0);
    }
    let ctx = SessionContext::new_with_config_rt(config, runtime.build_arc()?);
    ctx.register_udf(functions::json_get());

    let committed = IcebergStaticTableProvider::try_new_from_table(view.table).await?;
    let committed = narrow::NarrowWhenEmpty::new(Arc::new(committed), "format")?;
    ctx.register_table("events_committed", Arc::new(committed))?;
    let buffered = MemTable::try_new(view.schema, vec![view.buffered])?;
    ctx.register_table("events_buffered", Arc::new(buffered))?;
    ctx.sql(
        "CREATE VIEW events AS \
         SELECT * FROM events_committed UNION ALL SELECT * FROM events_buffered",
    )
    .await?;
    Ok(ctx)
}
