//! A table that reads one narrow column when a query needs none.

use std::sync::Arc;

use async_trait::async_trait;
use datafusion::arrow::datatypes::SchemaRef;
use datafusion::catalog::{Session, TableProvider};
use datafusion::common::Result;
use datafusion::logical_expr::{Expr, TableProviderFilterPushDown, TableType};
use datafusion::physical_expr::PhysicalExpr;
use datafusion::physical_plan::ExecutionPlan;
use datafusion::physical_plan::projection::ProjectionExec;

/// `SELECT count(*)` asks a table for rows with no columns. The Iceberg scan
/// answers that by reading every column, which makes counting as dear as
/// reading everything. This asks it for one small column instead and then
/// drops it, leaving only the row counts.
#[derive(Debug)]
pub struct NarrowWhenEmpty {
    inner: Arc<dyn TableProvider>,
    column: usize,
}

impl NarrowWhenEmpty {
    pub fn new(inner: Arc<dyn TableProvider>, column: &str) -> Result<Self> {
        let column = inner.schema().index_of(column)?;
        Ok(Self { inner, column })
    }
}

#[async_trait]
impl TableProvider for NarrowWhenEmpty {
    fn schema(&self) -> SchemaRef {
        self.inner.schema()
    }

    fn table_type(&self) -> TableType {
        self.inner.table_type()
    }

    fn supports_filters_pushdown(
        &self,
        filters: &[&Expr],
    ) -> Result<Vec<TableProviderFilterPushDown>> {
        self.inner.supports_filters_pushdown(filters)
    }

    async fn scan(
        &self,
        state: &dyn Session,
        projection: Option<&Vec<usize>>,
        filters: &[Expr],
        limit: Option<usize>,
    ) -> Result<Arc<dyn ExecutionPlan>> {
        match projection {
            Some(columns) if columns.is_empty() => {
                let narrow = self
                    .inner
                    .scan(state, Some(&vec![self.column]), filters, limit)
                    .await?;
                let none: Vec<(Arc<dyn PhysicalExpr>, String)> = Vec::new();
                Ok(Arc::new(ProjectionExec::try_new(none, narrow)?))
            }
            other => self.inner.scan(state, other, filters, limit).await,
        }
    }
}
