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
use datafusion::common::runtime::SpawnedTask;
use datafusion::common::{DataFusionError, Result};
use datafusion::datasource::file_format::parquet::ParquetFormat;
use datafusion::datasource::listing::{
    ListingOptions, ListingTable, ListingTableConfig, ListingTableUrl,
};
use datafusion::logical_expr::{Expr, TableProviderFilterPushDown, TableType};
use datafusion::physical_plan::ExecutionPlan;
use datafusion::physical_plan::empty::EmptyExec;
use futures::{StreamExt, TryStreamExt};
use helios_store::index::{
    Needle, Skipped, in_object_storage, indexed, io_of, may_hold, may_hold_object,
};
use iceberg::scan::FileScanTask;
use iceberg::table::Table;
use iceberg_datafusion::physical_plan::convert_filters_to_predicate;
use url::Url;

use crate::needles::{needles, words};

#[derive(Debug)]
pub struct Committed {
    table: Table,
    schema: SchemaRef,
    skipped: Arc<Skipped>,
    /// Where to say that a query read it, and by what name.
    noting: Option<(Arc<crate::access::Noted>, String)>,
}

impl Committed {
    pub fn new(table: Table, schema: SchemaRef, skipped: Arc<Skipped>) -> Self {
        Self {
            table,
            schema,
            skipped,
            noting: None,
        }
    }

    /// Says to `noted`, when a query reads it, that `known` was read.
    pub(crate) fn noting(mut self, noted: Arc<crate::access::Noted>, known: &str) -> Self {
        self.noting = Some((noted, known.to_string()));
        self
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

/// The files whose filters do not rule them out, in the order given.
async fn could_hold(
    files: Vec<FileScanTask>,
    needles: Vec<Needle>,
    skipped: Arc<Skipped>,
) -> Result<Vec<FileScanTask>> {
    let workers = std::thread::available_parallelism().map_or(4, |n| n.get());
    let share = files.len().div_ceil(workers).max(1);
    let needles = Arc::new(needles);
    let mut asking = Vec::new();
    let mut files = files.into_iter().peekable();
    while files.peek().is_some() {
        let some: Vec<FileScanTask> = files.by_ref().take(share).collect();
        let (needles, skipped) = (needles.clone(), skipped.clone());
        asking.push(SpawnedTask::spawn_blocking(move || {
            some.into_iter()
                .filter(|file| may_hold(file.data_file_path(), &needles, &skipped))
                .collect::<Vec<_>>()
        }));
    }
    let mut kept = Vec::new();
    for some in asking {
        kept.extend(
            some.join()
                .await
                .map_err(|e| DataFusionError::External(Box::new(e)))?,
        );
    }
    Ok(kept)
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
        if let Some((noted, known)) = &self.noting {
            noted.read(known);
        }
        let mut files = self.files(filters).await?;
        // Where a filter says a row must hold a value in a column the table
        // keeps filters for, each file's are asked whether it could, before
        // it is opened.
        let indexed = indexed(&self.table);
        let mut needles = needles(filters);
        needles.retain(|needle| indexed.contains(&needle.column));
        if !needles.is_empty() && !files.is_empty() {
            files = if in_object_storage(&self.table) {
                // Each is a few requests and no work: many are asked at once.
                let io = io_of(&self.table);
                let asked = futures::stream::iter(files)
                    .map(|file| {
                        let (io, needles, skipped) = (io.clone(), &needles, &self.skipped);
                        async move {
                            may_hold_object(
                                &io,
                                file.data_file_path(),
                                file.file_size_in_bytes(),
                                needles,
                                skipped,
                            )
                            .await
                            .then_some(file)
                        }
                    })
                    .buffered(32)
                    .collect::<Vec<_>>()
                    .await;
                asked.into_iter().flatten().collect()
            } else {
                could_hold(files, needles, self.skipped.clone()).await?
            };
        }
        // And where one says its record must hold a word, the file's filter
        // of words is.
        let words: Vec<String> = match helios_store::words::column(&self.table) {
            Some(of) => words(filters)
                .into_iter()
                .filter_map(|(column, needle)| (column == of).then_some(needle))
                .collect(),
            None => Vec::new(),
        };
        let words = helios_store::words::hashes(&words);
        if !words.is_empty() && !files.is_empty() {
            let asked = futures::stream::iter(files)
                .map(|file| async {
                    let could = helios_store::words::may_hold(
                        &self.table,
                        file.data_file_path(),
                        &words,
                        &self.skipped,
                    )
                    .await;
                    could.then_some(file)
                })
                .buffered(16)
                .collect::<Vec<_>>()
                .await;
            files = asked.into_iter().flatten().collect();
        }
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
