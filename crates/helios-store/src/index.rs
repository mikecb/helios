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
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use iceberg::io::FileIO;
use iceberg::table::Table;
use parquet::bloom_filter::Sbbf;
use parquet::errors::ParquetError;
use parquet::file::metadata::ParquetMetaDataReader;
use parquet::file::properties::WriterPropertiesBuilder;
use parquet::file::reader::{ChunkReader, Length};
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

/// Whether a table's files are objects, to be asked over the network, and
/// not files on this node's disk.
pub fn in_object_storage(table: &Table) -> bool {
    crate::files::is_remote(table.metadata().location())
}

/// [`may_hold`] for a data file in object storage, `bytes` long. Where a
/// file on a disk is opened and read about, an object is asked for its end
/// and then for each filter: three requests for one needle, and none for
/// the rows.
pub async fn may_hold_object(
    io: &FileIO,
    location: &str,
    bytes: u64,
    needles: &[Needle],
    counts: &Skipped,
) -> bool {
    counts.asked.fetch_add(1, Ordering::Relaxed);
    let could = holds_object(io, location, bytes, needles)
        .await
        .unwrap_or(true);
    if !could {
        counts.skipped.fetch_add(1, Ordering::Relaxed);
    }
    could
}

/// What is read of a file's end before it is known how long its footer
/// is. A file of a flush has a footer of a few kilobytes.
const END: u64 = 64 << 10;

async fn holds_object(
    io: &FileIO,
    location: &str,
    bytes: u64,
    needles: &[Needle],
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let file = io.new_input(location)?.reader().await?;
    let mut reader = ParquetMetaDataReader::new();
    let mut from = bytes.saturating_sub(END);
    loop {
        let end = Part {
            from,
            bytes: file.read(from..bytes).await?,
            of: bytes,
        };
        match reader.try_parse_sized(&end, bytes) {
            Ok(()) => break,
            // The footer is longer than what was read: it says by how much.
            Err(ParquetError::NeedMoreData(needed)) if (needed as u64) > bytes - from => {
                from = bytes.saturating_sub(needed as u64);
            }
            Err(e) => return Err(e.into()),
        }
    }
    let metadata = reader.finish()?;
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
            let column = group.column(at);
            let (Some(offset), Some(length)) =
                (column.bloom_filter_offset(), column.bloom_filter_length())
            else {
                // No filter, or one whose length is not said: it could hold
                // anything.
                nowhere = false;
                break;
            };
            let (offset, length) = (u64::try_from(offset)?, u64::try_from(length)?);
            let part = Part {
                from: offset,
                bytes: file.read(offset..offset + length).await?,
                of: bytes,
            };
            let found = match Sbbf::read_from_column_chunk(column, &part)? {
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

/// Part of a file, read as if it were the file: what is asked for is there
/// or it is an error, never another part's bytes.
struct Part {
    from: u64,
    bytes: Bytes,
    of: u64,
}

impl Length for Part {
    fn len(&self) -> u64 {
        self.of
    }
}

impl ChunkReader for Part {
    type T = bytes::buf::Reader<Bytes>;

    fn get_read(&self, start: u64) -> parquet::errors::Result<Self::T> {
        use bytes::Buf;
        let end = self.from + self.bytes.len() as u64;
        if start < self.from || start > end {
            return Err(ParquetError::NeedMoreData(
                self.of.saturating_sub(start) as usize
            ));
        }
        Ok(self.bytes.slice((start - self.from) as usize..).reader())
    }

    fn get_bytes(&self, start: u64, length: usize) -> parquet::errors::Result<Bytes> {
        let end = self.from + self.bytes.len() as u64;
        if start < self.from || start + length as u64 > end {
            return Err(ParquetError::NeedMoreData(
                self.of.saturating_sub(start) as usize
            ));
        }
        let at = (start - self.from) as usize;
        Ok(self.bytes.slice(at..at + length))
    }
}

/// A table's way to its files, to hand to whatever asks them in turn.
pub fn io_of(table: &Table) -> Arc<FileIO> {
    Arc::new(table.file_io().clone())
}
