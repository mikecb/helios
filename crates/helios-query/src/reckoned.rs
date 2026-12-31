//! A table that is worked out when a query reads it, and not kept.

use std::sync::Arc;

use async_trait::async_trait;
use datafusion::arrow::array::RecordBatch;
use datafusion::arrow::datatypes::SchemaRef;
use datafusion::catalog::{Session, TableProvider};
use datafusion::common::{DataFusionError, Result};
use datafusion::datasource::MemTable;
use datafusion::logical_expr::{Expr, TableType};
use datafusion::physical_plan::ExecutionPlan;

/// A table by this name, of these columns, whose rows are whatever `rows`
/// gives at the moment a query reads it. A query that does not name the
/// table costs nothing.
#[derive(Clone)]
pub struct Reckoned {
    pub name: String,
    pub schema: SchemaRef,
    pub rows: Arc<dyn Fn() -> anyhow::Result<RecordBatch> + Send + Sync>,
}

impl std::fmt::Debug for Reckoned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reckoned")
            .field("name", &self.name)
            .finish()
    }
}

#[async_trait]
impl TableProvider for Reckoned {
    fn schema(&self) -> SchemaRef {
        self.schema.clone()
    }

    fn table_type(&self) -> TableType {
        TableType::Base
    }

    async fn scan(
        &self,
        state: &dyn Session,
        projection: Option<&Vec<usize>>,
        filters: &[Expr],
        limit: Option<usize>,
    ) -> Result<Arc<dyn ExecutionPlan>> {
        let rows = (self.rows)().map_err(|e| DataFusionError::External(e.into()))?;
        MemTable::try_new(self.schema.clone(), vec![vec![rows]])?
            .scan(state, projection, filters, limit)
            .await
    }
}
