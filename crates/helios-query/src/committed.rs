//! What a table has committed, as something to query.
//!
//! Iceberg says which files a query needs: it keeps, for every file, the
//! hours of event time the file holds and the range of each column in it, so
//! a query over one afternoon is not shown a year of files. DataFusion then
//! reads those files. Its Parquet reader skips the parts of a file a filter
//! rules out, counts rows without reading any, and reads a file written before
//! a column was added, at any depth, as holding null there.
//!
//! That last is why the files are not read by Iceberg's own reader, which as
//! of 0.11 fills in a column only at the top level and fails on a file older
//! than a column inside an object.
//!
//! Columns are matched to a file's by name. Helios is the only writer of its
//! tables and never renames a column or removes one, so a name means in every
//! file what it means in the table.

use std::sync::Arc;

use async_trait::async_trait;
use datafusion::arrow::datatypes::SchemaRef;
use datafusion::catalog::{Session, TableProvider};
use datafusion::common::{DataFusionError, Result};
use datafusion::datasource::file_format::parquet::ParquetFormat;
use datafusion::datasource::listing::{
    ListingOptions, ListingTable, ListingTableConfig, ListingTableUrl,
};
use datafusion::logical_expr::{Expr, TableProviderFilterPushDown, TableType};
use datafusion::physical_plan::ExecutionPlan;
use datafusion::physical_plan::empty::EmptyExec;
use futures::TryStreamExt;
use iceberg::scan::FileScanTask;
use iceberg::table::Table;
use iceberg_datafusion::physical_plan::convert_filters_to_predicate;
use url::Url;

#[derive(Debug)]
pub struct Committed {
    table: Table,
    schema: SchemaRef,
}

impl Committed {
    pub fn new(table: Table, schema: SchemaRef) -> Self {
        Self { table, schema }
    }

    /// The files of the table's current snapshot that could hold a row the
    /// filters keep.
    async fn files(&self, filters: &[Expr]) -> Result<Vec<FileScanTask>> {
        let mut scan = self.table.scan();
        if let Some(predicate) = convert_filters_to_predicate(filters) {
            scan = scan.with_filter(predicate);
        }
        let scan = scan.build().map_err(external)?;
        scan.plan_files()
            .await
            .map_err(external)?
            .try_collect()
            .await
            .map_err(external)
    }
}

/// Where a file is, for DataFusion. Iceberg names a file by its path or as a
/// `file:` URL. A path is not handed over as one: DataFusion reads `*`, `?`
/// and `[` in a path as a pattern, and a data directory may be called
/// anything.
fn location(file: &str) -> Result<ListingTableUrl> {
    let url = if file.starts_with('/') {
        Url::from_file_path(file)
            .map_err(|()| DataFusionError::Internal(format!("{file} is not a path to a file")))?
    } else {
        Url::parse(file).map_err(|e| DataFusionError::External(Box::new(e)))?
    };
    ListingTableUrl::try_new(url, None)
}

fn external(e: iceberg::Error) -> DataFusionError {
    DataFusionError::External(Box::new(e))
}

#[async_trait]
impl TableProvider for Committed {
    fn schema(&self) -> SchemaRef {
        self.schema.clone()
    }

    fn table_type(&self) -> TableType {
        TableType::Base
    }

    fn supports_filters_pushdown(
        &self,
        filters: &[&Expr],
    ) -> Result<Vec<TableProviderFilterPushDown>> {
        // Used to leave out files, and parts of files, that cannot match.
        // Rows are still checked afterwards.
        Ok(vec![TableProviderFilterPushDown::Inexact; filters.len()])
    }

    async fn scan(
        &self,
        state: &dyn Session,
        projection: Option<&Vec<usize>>,
        filters: &[Expr],
        limit: Option<usize>,
    ) -> Result<Arc<dyn ExecutionPlan>> {
        let files = self.files(filters).await?;
        if files.is_empty() {
            let schema = match projection {
                Some(columns) => Arc::new(self.schema.project(columns)?),
                None => self.schema.clone(),
            };
            return Ok(Arc::new(EmptyExec::new(schema)));
        }
        let mut urls = Vec::with_capacity(files.len());
        for file in &files {
            if !file.deletes().is_empty() {
                // Helios removes whole files, never rows from one. A file with
                // rows marked deleted was put there by something else, and
                // reading it as if they were not would be wrong.
                return Err(DataFusionError::NotImplemented(format!(
                    "{} has rows marked deleted, which Helios does not read",
                    file.data_file_path()
                )));
            }
            urls.push(location(file.data_file_path())?);
        }
        let config = ListingTableConfig::new_with_multi_paths(urls)
            .with_listing_options(ListingOptions::new(Arc::new(ParquetFormat::default())))
            .with_schema(self.schema.clone());
        ListingTable::try_new(config)?
            .scan(state, projection, filters, limit)
            .await
    }
}
