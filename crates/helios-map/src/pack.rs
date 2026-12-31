//! Packs: a source's mappings, kept with the sample records that test them
//! (DESIGN 4, 5.2).
//!
//! A pack is a directory:
//!
//! ```text
//! sshd/
//!   pack.toml          what it is, and the datasets it defines
//!   sshd.vrl           a dataset's mapping
//!   samples/sshd.json  records of that dataset, and the event each becomes
//! ```
//!
//! The samples are the mapping's tests. Each is a record as it would arrive
//! and the whole event it must become, so a change to a mapping shows as a
//! change to events, which is what a person approving it reads (DESIGN 12.2).
//! Helios runs them; nobody's word is taken for the result.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use arrow::array::RecordBatch;
use arrow::datatypes::Schema;
use bytes::Bytes;
use helios_types::{Format, Record, TimeBounds, valid_dataset};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::columns::{Columns, Kind};
use crate::mapping::{Mapper, Mapping};

/// When a sample is taken to have been received, unless it says.
pub const SAMPLE_RECEIVED_AT: &str = "2026-01-01T00:00:00Z";

#[derive(Debug)]
pub struct Pack {
    pub dir: PathBuf,
    pub name: String,
    pub version: String,
    pub description: String,
    /// The OCSF version its datasets are mapped to.
    pub ocsf: String,
    pub datasets: Vec<Dataset>,
}

#[derive(Debug)]
pub struct Dataset {
    pub name: String,
    /// How this dataset's records are read, where that is not as they arrive:
    /// a syslog line sent over HTTP is still a syslog line.
    pub format: Option<Format>,
    pub mapping: Mapping,
    /// The mapping's text.
    pub source: String,
    /// The columns that identify a person (DESIGN 14).
    pub personal: Vec<String>,
    /// The columns searched for one value among very many: an address, a
    /// user, a hash. Each data file keeps a filter of the values it holds in
    /// them, so a search opens only the files that could hold its value
    /// (DESIGN 8.2).
    pub index: Vec<String>,
    /// Programs whose syslog messages belong to this dataset, by the name
    /// each gives itself. A syslog listener hears many programs on one port;
    /// this is how a message finds its mapping.
    pub syslog_app: Vec<String>,
    /// What this dataset is to a Sigma rule.
    pub sigma: Sigma,
    pub samples: Vec<Sample>,
    samples_path: PathBuf,
}

/// A dataset in Sigma's terms. A Sigma rule says what kind of log it is for
/// and names fields as that log does; this is which kinds this dataset is,
/// and which of its columns each of those names is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sigma {
    pub logsources: Vec<SigmaSource>,
    /// A field's name in the log's own terms, and the column it is. A name
    /// not given here is read from the record itself where records are JSON.
    pub fields: BTreeMap<String, String>,
}

/// A kind of log as a Sigma rule names it. A rule is for this dataset if
/// each of the three it names is the same here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigmaSource {
    pub category: Option<String>,
    pub product: Option<String>,
    pub service: Option<String>,
}

/// One record and the event it must become.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sample {
    /// What this sample is there to show.
    pub name: String,
    /// The record as it arrives: text, or for a JSON record the JSON itself.
    pub record: Json,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The event, as it is stored and read back: every column that is not
    /// null, with `unmapped` as the JSON it holds. `raw_data` is left out,
    /// being the record again. What went wrong, where something should, is
    /// in the event's own `metadata.debug`.
    #[serde(default)]
    pub event: Json,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackFile {
    name: String,
    version: String,
    #[serde(default)]
    description: String,
    ocsf: String,
    #[serde(default)]
    dataset: Vec<DatasetFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DatasetFile {
    name: String,
    format: Option<String>,
    mapping: String,
    #[serde(default)]
    columns: Vec<String>,
    #[serde(default)]
    personal: Vec<String>,
    #[serde(default)]
    index: Vec<String>,
    #[serde(default)]
    syslog_app: Vec<String>,
    #[serde(default)]
    sigma: SigmaFile,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct SigmaFile {
    #[serde(default)]
    logsource: Vec<SigmaSource>,
    #[serde(default)]
    fields: BTreeMap<String, String>,
}

/// What one sample did.
#[derive(Debug)]
pub struct SampleResult {
    pub dataset: String,
    pub name: String,
    /// Each way the event differed from the one expected. Empty if it did not.
    pub differences: Vec<String>,
    /// The event as it came out.
    pub event: Json,
}

/// What mapping a number of records took on one core.
#[derive(Debug, Clone, Copy)]
pub struct Measured {
    pub records: usize,
    /// The bytes of those records as they arrive.
    pub bytes: usize,
    /// Parsing them alone.
    pub parse_seconds: f64,
    /// Parsing them, mapping them and building their columns.
    pub seconds: f64,
}

impl SampleResult {
    pub fn passed(&self) -> bool {
        self.differences.is_empty()
    }
}

impl Pack {
    /// Reads a pack and compiles its mappings. Fails on anything that would
    /// stop it being used: a mapping that does not compile, a dataset named
    /// twice, a personal column the mapping does not fill.
    pub fn load(dir: &Path) -> Result<Pack> {
        let manifest = dir.join("pack.toml");
        let text = std::fs::read_to_string(&manifest)
            .with_context(|| format!("reading {}", manifest.display()))?;
        let file: PackFile =
            toml::from_str(&text).with_context(|| format!("in {}", manifest.display()))?;
        if helios_ocsf::schema(&file.ocsf).is_none() {
            bail!(
                "{}: OCSF {} is not a version Helios holds",
                manifest.display(),
                file.ocsf
            );
        }
        if file.dataset.is_empty() {
            bail!(
                "{}: a pack defines at least one dataset",
                manifest.display()
            );
        }

        let mut datasets = Vec::new();
        let mut names = BTreeSet::new();
        for d in file.dataset {
            if !valid_dataset(&d.name) {
                bail!("{}: {:?} is not a dataset name", manifest.display(), d.name);
            }
            if !names.insert(d.name.clone()) {
                bail!(
                    "{}: dataset {} is defined twice",
                    manifest.display(),
                    d.name
                );
            }
            let format = match &d.format {
                None => None,
                Some(name) => Some(Format::from_name(name).ok_or_else(|| {
                    anyhow!(
                        "dataset {}: {name:?} is not a format (json, syslog, text)",
                        d.name
                    )
                })?),
            };
            // A mapping is a file in the pack, and nowhere else.
            if d.mapping.contains(['/', '\\']) || d.mapping.starts_with('.') {
                bail!(
                    "dataset {}: the mapping is a file in the pack's own directory",
                    d.name
                );
            }
            let path = dir.join(&d.mapping);
            let source = std::fs::read_to_string(&path)
                .with_context(|| format!("reading {}", path.display()))?;
            let mapping = Mapping::compile_with(&source, &file.ocsf, &d.columns)
                .map_err(|errors| anyhow!("{} does not compile:\n{errors}", path.display()))?;
            for column in &d.personal {
                let holds_a_value = mapping.columns().paths().iter().any(|p| p == column);
                if !holds_a_value {
                    bail!(
                        "dataset {}: {column} is marked as identifying a person, and the mapping fills no such column",
                        d.name
                    );
                }
            }
            for column in &d.index {
                let found = mapping.columns().get(column);
                let why_not = match found {
                    None => Some("the mapping fills no such column"),
                    Some(c) if c.kind != Kind::String => Some("only a column of text can be"),
                    Some(_) if in_a_list(mapping.columns(), column) => {
                        Some("a column in a list cannot be")
                    }
                    Some(_) => None,
                };
                if let Some(why_not) = why_not {
                    bail!(
                        "dataset {}: {column} is to be indexed, and {why_not}",
                        d.name
                    );
                }
            }
            let samples_path = dir.join("samples").join(format!("{}.json", d.name));
            let samples = match std::fs::read_to_string(&samples_path) {
                Ok(text) => serde_json::from_str(&text)
                    .with_context(|| format!("in {}", samples_path.display()))?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(e) => {
                    return Err(e).with_context(|| format!("reading {}", samples_path.display()));
                }
            };
            for app in &d.syslog_app {
                // Kept as a list in one table property.
                if app.is_empty() || app.contains(',') {
                    bail!("dataset {}: {app:?} is not a program's name", d.name);
                }
            }
            for source in &d.sigma.logsource {
                if source == &SigmaSource::default() {
                    bail!(
                        "dataset {}: a Sigma logsource names a category, a product or a service",
                        d.name
                    );
                }
            }
            for (field, column) in &d.sigma.fields {
                let why_not = match mapping.columns().get(column) {
                    None => Some("the mapping fills no such column"),
                    Some(c) if matches!(c.kind, Kind::Object(_)) => {
                        Some("that is an object: name one of its attributes")
                    }
                    Some(_) => None,
                };
                if let Some(why_not) = why_not {
                    bail!(
                        "dataset {}: Sigma's {field} is said to be the column {column}, and {why_not}",
                        d.name
                    );
                }
            }
            datasets.push(Dataset {
                name: d.name,
                format,
                mapping,
                source,
                personal: d.personal,
                index: d.index,
                syslog_app: d.syslog_app,
                sigma: Sigma {
                    logsources: d.sigma.logsource,
                    fields: d.sigma.fields,
                },
                samples,
                samples_path,
            });
        }
        Ok(Pack {
            dir: dir.to_path_buf(),
            name: file.name,
            version: file.version,
            description: file.description,
            ocsf: file.ocsf,
            datasets,
        })
    }

    /// Runs every sample of every dataset.
    pub fn test(&self) -> Result<Vec<SampleResult>> {
        let mut results = Vec::new();
        for dataset in &self.datasets {
            results.extend(dataset.test()?);
        }
        Ok(results)
    }

    /// Rewrites each sample's event as what the mappings now make of it. For writing samples, and for accepting a change once it has
    /// been read: the difference then shows in the file.
    pub fn bless(&self) -> Result<()> {
        for dataset in &self.datasets {
            if dataset.samples.is_empty() {
                continue;
            }
            let results = dataset.test()?;
            let blessed: Vec<Sample> = dataset
                .samples
                .iter()
                .zip(results)
                .map(|(sample, result)| Sample {
                    event: result.event,
                    ..sample.clone()
                })
                .collect();
            let mut text = serde_json::to_string_pretty(&blessed)?;
            text.push('\n');
            std::fs::write(&dataset.samples_path, text)
                .with_context(|| format!("writing {}", dataset.samples_path.display()))?;
        }
        Ok(())
    }
}

impl Dataset {
    /// Runs this dataset's samples through its mapping, by the same path a
    /// record takes when it arrives, and reads back what would be stored.
    pub fn test(&self) -> Result<Vec<SampleResult>> {
        let mut mapper = Mapper::new(&self.mapping, self.mapping.columns(), TimeBounds::default());
        for sample in &self.samples {
            let record = self.record(sample)?;
            let parsed = helios_parse::parse(record.format, &record.body, record.received_at);
            mapper.map(&record, &parsed);
        }
        let events = events_as_json(&mut mapper)?;
        Ok(self
            .samples
            .iter()
            .zip(events)
            .map(|(sample, event)| {
                let mut differences = Vec::new();
                differ("event", &sample.event, &event, &mut differences);
                SampleResult {
                    dataset: self.name.clone(),
                    name: sample.name.clone(),
                    differences,
                    event,
                }
            })
            .collect())
    }

    /// Times this dataset's mapping on one core, over its own samples taken
    /// in turn: what a mapping costs is part of what a person approving it
    /// is told.
    pub fn measure(&self, records: usize) -> Result<Measured> {
        if self.samples.is_empty() {
            bail!("dataset {} has no samples to measure with", self.name);
        }
        let samples = self
            .samples
            .iter()
            .map(|sample| self.record(sample))
            .collect::<Result<Vec<_>>>()?;
        let mut bytes = 0;
        let started = std::time::Instant::now();
        for record in samples.iter().cycle().take(records) {
            bytes += record.body.len();
            std::hint::black_box(helios_parse::parse(
                record.format,
                &record.body,
                record.received_at,
            ));
        }
        let parse_seconds = started.elapsed().as_secs_f64();

        let mut mapper = Mapper::new(&self.mapping, self.mapping.columns(), TimeBounds::default());
        let started = std::time::Instant::now();
        for record in samples.iter().cycle().take(records) {
            let parsed = helios_parse::parse(record.format, &record.body, record.received_at);
            std::hint::black_box(mapper.map(record, &parsed));
            // Batches of the size the processor builds.
            if mapper.len() == 8192 {
                std::hint::black_box(mapper.finish());
            }
        }
        std::hint::black_box(mapper.finish());
        Ok(Measured {
            records,
            bytes,
            parse_seconds,
            seconds: started.elapsed().as_secs_f64(),
        })
    }

    /// The events these records become, as the batch that would be stored.
    pub fn events(&self, records: &[Record]) -> Result<RecordBatch> {
        let mut mapper = Mapper::new(&self.mapping, self.mapping.columns(), TimeBounds::default());
        for record in records {
            let parsed = helios_parse::parse(record.format, &record.body, record.received_at);
            mapper.map(record, &parsed);
        }
        let schema = Arc::new(Schema::new(mapper.fields().clone()));
        Ok(RecordBatch::try_new(schema, mapper.finish())?)
    }

    /// A sample as the record it stands for.
    pub fn record(&self, sample: &Sample) -> Result<Record> {
        let here = || format!("dataset {}, sample {:?}", self.name, sample.name);
        let format = match &sample.format {
            Some(name) => Format::from_name(name)
                .ok_or_else(|| anyhow!("{}: {name:?} is not a format", here()))?,
            None => match (self.format, &sample.record) {
                (Some(format), _) => format,
                (None, Json::String(_)) => Format::Text,
                (None, _) => Format::Json,
            },
        };
        let body = match &sample.record {
            Json::String(text) => Bytes::from(text.clone()),
            other => Bytes::from(serde_json::to_vec(other)?),
        };
        let received_at = sample.received_at.as_deref().unwrap_or(SAMPLE_RECEIVED_AT);
        let received_at = helios_parse::parse_rfc3339(received_at)
            .ok_or_else(|| anyhow!("{}: received_at {received_at:?} is not a time", here()))?;
        Ok(Record {
            dataset: self.name.clone(),
            source: sample
                .source
                .clone()
                .unwrap_or_else(|| "sample".to_string()),
            received_at,
            format,
            body,
        })
    }
}

/// The events a mapper has built, each as it would be read back from its
/// table: every column that is not null, with `unmapped` as the JSON it
/// holds and without `raw_data`.
pub fn events_as_json(mapper: &mut Mapper<'_>) -> Result<Vec<Json>> {
    let schema = Arc::new(Schema::new(mapper.fields().clone()));
    let batch = RecordBatch::try_new(schema, mapper.finish())?;
    let mut out = Vec::new();
    let mut writer = arrow::json::LineDelimitedWriter::new(&mut out);
    writer.write(&batch)?;
    writer.finish()?;
    let mut events = Vec::with_capacity(batch.num_rows());
    for line in out.split(|b| *b == b'\n').filter(|line| !line.is_empty()) {
        let mut event: Json = serde_json::from_slice(line)?;
        if let Some(object) = event.as_object_mut() {
            object.remove("raw_data");
            if let Some(Json::String(text)) = object.get("unmapped") {
                let held = serde_json::from_str(text)?;
                object.insert("unmapped".to_string(), held);
            }
        }
        events.push(event);
    }
    Ok(events)
}

/// Says where two JSON values differ, one line for each place.
fn differ(at: &str, expected: &Json, got: &Json, out: &mut Vec<String>) {
    match (expected, got) {
        (Json::Object(e), Json::Object(g)) => {
            let names: BTreeSet<&String> = e.keys().chain(g.keys()).collect();
            for name in names {
                let at = format!("{at}.{name}");
                match (e.get(name), g.get(name)) {
                    (Some(e), Some(g)) => differ(&at, e, g, out),
                    (Some(e), None) => out.push(format!("{at}: expected {e}, got nothing")),
                    (None, Some(g)) => out.push(format!("{at}: not expected, got {g}")),
                    (None, None) => {}
                }
            }
        }
        (Json::Array(e), Json::Array(g)) if e.len() == g.len() => {
            for (i, (e, g)) in e.iter().zip(g).enumerate() {
                differ(&format!("{at}[{i}]"), e, g, out);
            }
        }
        (e, g) if e == g => {}
        (e, g) => out.push(format!("{at}: expected {e}, got {g}")),
    }
}

/// Whether the column at a dotted path is a list or lies inside one.
fn in_a_list(columns: &Columns, path: &str) -> bool {
    let mut upto = String::new();
    path.split('.').any(|name| {
        if !upto.is_empty() {
            upto.push('.');
        }
        upto.push_str(name);
        columns.get(&upto).is_some_and(|c| c.is_array)
    })
}
