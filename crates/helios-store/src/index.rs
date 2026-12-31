//! Finding the files that could hold a value.
//!
//! A log store is mostly asked for needles: one address, one user, one hash,
//! among months of rows. A dataset names the columns such searches are made
//! on, and every data file written for it then carries Parquet's own bloom
//! filter for each: a few bits for every distinct value, which answer
//! "certainly not here" or "perhaps". A search for a value asks each file's
//! filters before it opens the file.
//!
//! The filters are part of the Parquet file, where any engine that reads
//! Parquet finds them.

use std::fs::File;
use std::sync::atomic::{AtomicU64, Ordering};

use iceberg::table::Table;
use parquet::bloom_filter::Sbbf;
use parquet::file::metadata::ParquetMetaDataReader;
use parquet::file::properties::WriterPropertiesBuilder;
use parquet::schema::types::ColumnPath;

use crate::table::local_path;

/// The table property that lists the columns to keep filters for, as dotted
/// paths separated by commas.
pub const INDEX_PROPERTY: &str = "helios.index";

/// One wrong "perhaps" in a hundred, for about ten bits a distinct value.
const FALSE_POSITIVES: f64 = 0.01;

/// The columns a table keeps filters for.
pub fn indexed(table: &Table) -> Vec<String> {
    match table.metadata().properties().get(INDEX_PROPERTY) {
        Some(list) => list
            .split(',')
            .filter(|c| !c.is_empty())
            .map(str::to_string)
            .collect(),
        None => Vec::new(),
    }
}

/// Has the files written for `table` carry its filters.
pub fn write_filters(mut to: WriterPropertiesBuilder, table: &Table) -> WriterPropertiesBuilder {
    for column in indexed(table) {
        let path = ColumnPath::new(column.split('.').map(str::to_string).collect());
        to = to
            .set_column_bloom_filter_enabled(path.clone(), true)
            .set_column_bloom_filter_fpp(path, FALSE_POSITIVES);
    }
    to
}

/// A column and the values one of which a row must have in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Needle {
    /// A dotted path: `src_endpoint.ip`.
    pub column: String,
    pub values: Vec<String>,
}

/// How many files searches have asked the filters of, and how many those
/// let them leave unopened.
#[derive(Debug, Default)]
pub struct Skipped {
    pub asked: AtomicU64,
    pub skipped: AtomicU64,
    /// The same for the filters of words (`words`).
    pub words_asked: AtomicU64,
    pub words_skipped: AtomicU64,
}

/// Whether the data file at `location` could hold a row that has, for every
/// needle, one of its values. False only when a filter says so of every
/// part of the file; a file with no filter for a column, or one that cannot
/// be read, could hold anything.
pub fn may_hold(location: &str, needles: &[Needle], counts: &Skipped) -> bool {
    counts.asked.fetch_add(1, Ordering::Relaxed);
    let could = holds(location, needles).unwrap_or(true);
    if !could {
        counts.skipped.fetch_add(1, Ordering::Relaxed);
    }
    could
}

fn holds(location: &str, needles: &[Needle]) -> Result<bool, Box<dyn std::error::Error>> {
    let file = File::open(local_path(location))?;
    let metadata = ParquetMetaDataReader::new().parse_and_finish(&file)?;
    let columns = metadata.file_metadata().schema_descr().columns();
    for needle in needles {
        let Some(at) = columns
            .iter()
            .position(|c| c.max_rep_level() == 0 && c.path().string() == needle.column)
        else {
            continue;
        };
        let mut nowhere = true;
        for group in metadata.row_groups() {
            let found = match Sbbf::read_from_column_chunk(group.column(at), &file)? {
                Some(filter) => needle.values.iter().any(|v| filter.check(v.as_str())),
                None => true,
            };
            if found {
                nowhere = false;
                break;
            }
        }
        if nowhere {
            return Ok(false);
        }
    }
    Ok(true)
}
