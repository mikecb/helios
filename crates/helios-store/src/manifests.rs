//! What a table's manifests say of its data files, read once.
//!
//! A manifest never changes once written, and a table has one for every
//! commit until compaction merges them. Tidying and compaction both need to
//! know which data files are live, so each manifest is read once and the
//! little that is needed of each file is remembered while anything still
//! refers to the manifest.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use anyhow::Result;
use iceberg::spec::{Literal, Manifest, ManifestFile, PrimitiveLiteral};
use iceberg::table::Table;

/// A live data file, as far as choosing what to keep and what to merge needs.
#[derive(Clone, Debug)]
pub struct Live {
    /// Its location, as the table names it.
    pub location: String,
    pub bytes: u64,
    pub rows: u64,
    /// The hour of event time it holds, in hours since 1970: its partition.
    pub hour: Option<i32>,
    /// The sequence number of the commit that added it.
    pub sequence_number: i64,
}

#[derive(Default)]
pub struct Manifests {
    live: HashMap<String, Arc<Vec<Live>>>,
}

/// The hour a data file's partition names.
pub fn hour_of(partition: &iceberg::spec::Struct) -> Option<i32> {
    match partition.iter().next()?? {
        Literal::Primitive(PrimitiveLiteral::Int(hour)) => Some(*hour),
        _ => None,
    }
}

impl Manifests {
    /// The live data files a manifest names.
    pub async fn live(&mut self, table: &Table, manifest: &ManifestFile) -> Result<Arc<Vec<Live>>> {
        let path = &manifest.manifest_path;
        if let Some(known) = self.live.get(path) {
            return Ok(known.clone());
        }
        let bytes = table.file_io().new_input(path)?.read().await?;
        let read = Manifest::parse_avro(&bytes)?;
        let files: Vec<Live> = read
            .entries()
            .iter()
            .filter(|entry| entry.is_alive())
            .map(|entry| Live {
                location: entry.file_path().to_string(),
                bytes: entry.file_size_in_bytes(),
                rows: entry.record_count(),
                hour: hour_of(entry.data_file().partition()),
                // A file takes the number of the commit that added it, which
                // is its manifest's where the entry does not say.
                sequence_number: entry.sequence_number().unwrap_or(manifest.sequence_number),
            })
            .collect();
        let files = Arc::new(files);
        self.live.insert(path.clone(), files.clone());
        Ok(files)
    }

    /// Forgets the manifests of the table kept at `location` that nothing
    /// refers to any longer.
    pub fn keep_only(&mut self, location: &str, referred: &HashSet<String>) {
        let under = format!("{}/", location.trim_end_matches('/'));
        self.live
            .retain(|path, _| referred.contains(path) || !path.starts_with(&under));
    }
}
