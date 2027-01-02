//! Which table a record goes to, and by which mapping.
//!
//! A dataset with a mapping has a table of events of its own. A record
//! belongs to one by the dataset it arrived in, or, for a syslog message that
//! arrived in a dataset with no mapping, by the program that wrote it: a
//! syslog listener hears many programs on one port.
//!
//! Where a record goes must not change while the log still holds records
//! that have been routed. A table knows which of a log segment's records it
//! has by the segment's number alone, so a record replayed to a different
//! table than it first went to would be kept twice. So the routes are part of
//! each table: the dataset it holds and the programs it takes are its own
//! properties, the log is replayed by the routes the tables record, and only
//! when the log is empty are new tables made and routes changed.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, anyhow, bail};
use arrow::datatypes::{Fields, SchemaRef};
use helios_map::{Columns, Mapping, Pack, STACK_BYTES};
use helios_parse::Parsed;
use helios_store::index::INDEX_PROPERTY;
use helios_store::{RESERVED, Store, TableInfo};
use helios_types::{Format, Record};
use serde::Serialize;

/// The table property listing the programs whose syslog messages a table
/// takes, separated by commas.
pub const SYSLOG_APP_PROPERTY: &str = "helios.syslog-app";
/// The table property holding the version of OCSF a table's columns are of.
pub const OCSF_PROPERTY: &str = "helios.ocsf";

/// One dataset's events: where they go and how they are made.
pub struct Target {
    pub table: String,
    pub dataset: String,
    /// How the dataset's records are read, where not as they arrive.
    pub format: Option<Format>,
    pub mapping: Arc<Mapping>,
    /// The table's columns, as what builds events knows them.
    pub columns: Columns,
    /// The table's columns, as the table knows them.
    pub schema: SchemaRef,
    pub apps: Vec<String>,
    /// The columns its data files keep filters for.
    pub index: Vec<String>,
    /// The dataset as rules are compiled against it: the kinds of log it
    /// is, and the columns its table has.
    pub sigma: helios_detect::Dataset,
    pub counts: Arc<Counts>,
}

/// What has happened to one dataset's records since start.
#[derive(Default)]
pub struct Counts {
    /// Events the mapping made.
    pub mapped: AtomicU64,
    /// Records the mapping could not make an event of, kept as Base Events.
    pub base_events: AtomicU64,
    /// Events with something noted as having gone wrong.
    pub with_notes: AtomicU64,
    /// Events with values that had no column.
    pub unplaced: AtomicU64,
}

#[derive(Serialize)]
pub struct CountsSnapshot {
    pub table: String,
    pub mapped: u64,
    pub base_events: u64,
    pub with_notes: u64,
    pub unplaced: u64,
}

#[derive(Default)]
pub struct Routes {
    pub targets: Vec<Arc<Target>>,
    by_dataset: HashMap<String, usize>,
    by_app: HashMap<String, usize>,
}

impl Routes {
    /// The target a record arriving in this dataset has, if it has one.
    pub fn for_dataset(&self, dataset: &str) -> Option<usize> {
        self.by_dataset.get(dataset).copied()
    }

    /// The target of a syslog message whose dataset has none, by the program
    /// that wrote it.
    pub fn for_syslog(&self, record: &Record, parsed: &Parsed) -> Option<usize> {
        if record.format != Format::Syslog || self.by_app.is_empty() {
            return None;
        }
        let app = parsed.fields.as_ref()?.get("app")?.as_str()?;
        self.by_app.get(app).copied()
    }

    pub fn counts(&self) -> BTreeMap<String, CountsSnapshot> {
        let load = |n: &AtomicU64| n.load(Ordering::Relaxed);
        self.targets
            .iter()
            .map(|t| {
                let snapshot = CountsSnapshot {
                    table: t.table.clone(),
                    mapped: load(&t.counts.mapped),
                    base_events: load(&t.counts.base_events),
                    with_notes: load(&t.counts.with_notes),
                    unplaced: load(&t.counts.unplaced),
                };
                (t.dataset.clone(), snapshot)
            })
            .collect()
    }

    fn push(&mut self, target: Target) -> Result<()> {
        let at = self.targets.len();
        for app in &target.apps {
            if let Some(other) = self.by_app.insert(app.clone(), at) {
                bail!(
                    "syslog messages from {app} are claimed by both the datasets {} and {}",
                    self.targets[other].dataset,
                    target.dataset
                );
            }
        }
        self.by_dataset.insert(target.dataset.clone(), at);
        self.targets.push(Arc::new(target));
        Ok(())
    }
}

/// A dataset some pack has a mapping for.
#[derive(Clone)]
pub struct Wanted {
    pub dataset: String,
    pub format: Option<Format>,
    pub mapping: Arc<Mapping>,
    pub apps: Vec<String>,
    /// The columns searched for one value, which data files keep filters
    /// for. Unlike `apps` this changes nothing about where a record goes, so
    /// a pack's word is taken at once.
    pub index: Vec<String>,
    /// What rules are told of the dataset. Its columns are the mapping's
    /// here, and the table's once it has one.
    pub sigma: helios_detect::Dataset,
}

/// A rule some pack has.
#[derive(Clone)]
pub struct KeptRule {
    pub pack: String,
    pub rule: helios_detect::PackRule,
}

/// A planted attack some pack has, mapped as that pack maps.
#[derive(Clone)]
pub struct KeptAttack {
    pub pack: String,
    pub attack: helios_detect::PackAttack,
}

/// What the packs hold.
#[derive(Default)]
pub struct Packs {
    pub wanted: Vec<Wanted>,
    pub rules: Vec<KeptRule>,
    pub attacks: Vec<KeptAttack>,
    pub derivations: Vec<crate::derive::KeptDerivation>,
    pub patterns: Vec<helios_graph::pattern::Kept>,
    pub models: Vec<crate::models::KeptModel>,
}

impl Wanted {
    fn ocsf(&self) -> &str {
        &self.mapping.schema().version
    }
}

/// The name of a dataset's table. A dataset's name may hold `.` and `-`,
/// which SQL would need quoted in a table's.
pub fn table_name(dataset: &str) -> String {
    dataset.replace(['.', '-'], "_")
}

/// Where a dataset's pack is, among the packs under `dir`, and how many
/// datasets that pack defines. Reads only the manifests.
pub fn pack_of(dir: &Path, dataset: &str) -> Result<Option<(std::path::PathBuf, usize)>> {
    #[derive(serde::Deserialize)]
    struct Manifest {
        #[serde(default)]
        dataset: Vec<Named>,
    }
    #[derive(serde::Deserialize)]
    struct Named {
        name: String,
    }
    let mut found = None;
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let path = entry.path();
        let Ok(text) = std::fs::read_to_string(path.join("pack.toml")) else {
            continue;
        };
        // A pack that cannot be read is no dataset's here. Whatever goes by
        // the packs next reads them whole, and says what is wrong with it.
        let Ok(manifest) = toml::from_str::<Manifest>(&text) else {
            continue;
        };
        if manifest.dataset.iter().any(|d| d.name == dataset) {
            found = Some((path, manifest.dataset.len()));
        }
    }
    Ok(found)
}

/// Loads every pack under `dir`: each directory in it that holds a
/// `pack.toml`. These are mappings whoever runs Helios put there, which is
/// what makes them approved (DESIGN 5.2).
pub fn load_packs(dir: &Path) -> Result<Packs> {
    let mut dirs = Vec::new();
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        // A directory whose name begins with a dot is a pack on its way in
        // or out, and not one to go by.
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let path = entry.path();
        if path.join("pack.toml").is_file() {
            dirs.push(path);
        }
    }
    dirs.sort();
    // VRL's compiler recurses with the program's nesting.
    let packs = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(move || {
            dirs.iter()
                .map(|d| Pack::load(d))
                .collect::<Result<Vec<_>>>()
        })?
        .join()
        .map_err(|_| anyhow!("compiling the mappings panicked"))??;

    let mut wanted: Vec<Wanted> = Vec::new();
    let mut rules = Vec::new();
    let mut attacks = Vec::new();
    let mut derivations = Vec::new();
    let mut patterns = Vec::new();
    let mut models = Vec::new();
    let mut tables: HashMap<String, String> = HashMap::new();
    for pack in packs {
        let derived = helios_derive::pack::load(&pack)
            .map_err(|why| anyhow!("the derivations of the pack {}: {why}", pack.name))?;
        derivations.extend(derived.iter().cloned().map(|derivation| {
            crate::derive::KeptDerivation {
                pack: pack.name.clone(),
                ocsf: pack.ocsf.clone(),
                derivation,
            }
        }));
        let planted = helios_derive::rules::Derived::of(&pack, &derived)
            .attacks(&pack)
            .map_err(|why| anyhow!("the planted attacks of the pack {}: {why}", pack.name))?;
        attacks.extend(planted.into_iter().map(|attack| KeptAttack {
            pack: pack.name.clone(),
            attack,
        }));
        let kept = helios_detect::pack::load(&pack)
            .map_err(|why| anyhow!("the rules of the pack {}: {why}", pack.name))?;
        let graph_patterns = helios_graph::pattern::load(&pack.name, &pack.dir)
            .map_err(|why| anyhow!("the patterns of the pack {}: {why}", pack.name))?;
        // A rule and a pattern are both detections, named for their pack
        // and their file: one name is one detection.
        if let Some(both) = graph_patterns
            .iter()
            .find(|one| kept.iter().any(|rule| rule.name() == one.pattern.name))
        {
            bail!(
                "the pack {} has a rule and a pattern both named {}",
                pack.name,
                both.pattern.name
            );
        }
        // A model is a detection too, and is read now so that one that
        // cannot be stops Helios starting and says why.
        for model in helios_model::pack::load(&pack)
            .map_err(|why| anyhow!("the models of the pack {}: {why}", pack.name))?
        {
            let id = model.name(&pack.name);
            let (definition, _) = helios_model::pack::compile(&pack, &model)
                .map_err(|why| anyhow!("the model {id}: {why}"))?;
            let taken = kept.iter().any(|rule| rule.name() == id)
                || graph_patterns.iter().any(|one| one.pattern.id() == id);
            if taken {
                bail!(
                    "the pack {} has a model and a rule or a pattern both named {id}",
                    pack.name
                );
            }
            models.push(crate::models::KeptModel {
                pack: pack.name.clone(),
                model,
                definition,
            });
        }
        patterns.extend(graph_patterns);
        rules.extend(kept.into_iter().map(|rule| KeptRule {
            pack: pack.name.clone(),
            rule,
        }));
        for dataset in pack.datasets {
            let table = table_name(&dataset.name);
            if RESERVED.contains(&table.as_str()) {
                bail!(
                    "the pack {} has a mapping for a dataset named {}, which is a name Helios keeps",
                    pack.name,
                    dataset.name
                );
            }
            if let Some(other) = tables.insert(table.clone(), dataset.name.clone()) {
                bail!(
                    "the datasets {other} and {} would both have the table {table}",
                    dataset.name
                );
            }
            for warning in dataset.mapping.warnings() {
                tracing::warn!(pack = pack.name, dataset = dataset.name, "{warning}");
            }
            wanted.push(Wanted {
                sigma: helios_detect::pack::dataset(&dataset),
                dataset: dataset.name,
                format: dataset.format,
                mapping: Arc::new(dataset.mapping),
                apps: dataset.syslog_app,
                index: dataset.index,
            });
        }
    }
    Ok(Packs {
        wanted,
        rules,
        attacks,
        derivations,
        patterns,
        models,
    })
}

/// Whether the tables there are differ from the ones wanted in where records
/// go: a dataset with a mapping and no table yet, or a table that takes
/// different programs' syslog messages than its pack now says.
pub fn changes(store: &Store, wanted: &[Wanted]) -> bool {
    let tables = store.tables();
    wanted.iter().any(|w| {
        match tables
            .iter()
            .find(|t| t.dataset.as_deref() == Some(&w.dataset))
        {
            Some(table) => apps_of(table) != w.apps,
            None => true,
        }
    })
}

fn apps_of(table: &TableInfo) -> Vec<String> {
    list_of(table, SYSLOG_APP_PROPERTY)
}

/// A table property that is a list, separated by commas.
fn list_of(table: &TableInfo, property: &str) -> Vec<String> {
    match table.properties.get(property) {
        Some(list) if !list.is_empty() => list.split(',').map(str::to_string).collect(),
        _ => Vec::new(),
    }
}

/// The routes of the tables there are, each with the mapping its dataset now
/// has, and with whatever columns that mapping newly fills added to it.
/// Nothing about where a record goes is changed: each table takes the
/// programs it took.
pub async fn of_tables(store: &Store, wanted: &[Wanted]) -> Result<Routes> {
    let mut routes = Routes::default();
    for table in store.tables() {
        let Some(dataset) = table.dataset.clone() else {
            continue;
        };
        // What a derivation makes is a dataset no record is sent to.
        if table
            .properties
            .contains_key(crate::derive::DERIVATION_PROPERTY)
        {
            continue;
        }
        let was = table.properties.get(OCSF_PROPERTY).cloned();
        let mut now = match wanted.iter().find(|w| w.dataset == dataset) {
            Some(w) => {
                if was.as_deref().is_some_and(|was| was != w.ocsf()) {
                    bail!(
                        "the table {} holds OCSF {} and the mapping for {dataset} is for {}; \
                         moving a table to another version is not something Helios does yet",
                        table.name,
                        was.unwrap_or_default(),
                        w.ocsf()
                    );
                }
                w.clone()
            }
            None => {
                // Its pack is gone. The table stays, and so does the route:
                // the dataset's records are kept as events that say only
                // what the parser found.
                tracing::warn!(
                    dataset,
                    "no pack has a mapping for this dataset any more; its records are kept as Base Events"
                );
                let ocsf = was.unwrap_or_else(|| helios_ocsf::CURRENT.to_string());
                Wanted {
                    // No pack says what kind of log this is any more. A rule
                    // written for the dataset by name still runs on it.
                    sigma: helios_detect::Dataset {
                        name: dataset.clone(),
                        logsources: Vec::new(),
                        fields: BTreeMap::new(),
                        columns: Fields::empty(),
                        raw_column: helios_detect::pack::RAW_COLUMN.to_string(),
                        json: false,
                    },
                    dataset,
                    format: None,
                    mapping: Arc::new(Mapping::base_events(&ocsf).map_err(|e| anyhow!(e))?),
                    apps: Vec::new(),
                    // The files go on being written as they were.
                    index: list_of(&table, INDEX_PROPERTY),
                }
            }
        };
        now.apps = apps_of(&table);
        let counts = Arc::new(Counts::default());
        routes.push(target(store, &table.name, now, Some(&table.schema), counts).await?)?;
    }
    Ok(routes)
}

/// The routes the packs ask for: the tables there are, each now taking the
/// programs its pack says, and a new table for each dataset that has a
/// mapping and no table. Only for when the log is empty.
pub async fn of_packs(store: &Store, before: &Routes, wanted: &[Wanted]) -> Result<Routes> {
    let mut routes = Routes::default();
    for was in &before.targets {
        let now = Wanted {
            dataset: was.dataset.clone(),
            format: was.format,
            mapping: was.mapping.clone(),
            // A table whose pack is gone keeps the programs it took.
            apps: match wanted.iter().find(|w| w.dataset == was.dataset) {
                Some(w) => w.apps.clone(),
                None => was.apps.clone(),
            },
            index: match wanted.iter().find(|w| w.dataset == was.dataset) {
                Some(w) => w.index.clone(),
                None => was.index.clone(),
            },
            sigma: match wanted.iter().find(|w| w.dataset == was.dataset) {
                Some(w) => w.sigma.clone(),
                None => was.sigma.clone(),
            },
        };
        let counts = was.counts.clone();
        routes.push(target(store, &was.table, now, Some(&was.schema), counts).await?)?;
    }
    for w in wanted {
        if before.for_dataset(&w.dataset).is_none() {
            let table = table_name(&w.dataset);
            let counts = Arc::new(Counts::default());
            routes.push(target(store, &table, w.clone(), None, counts).await?)?;
        }
    }
    Ok(routes)
}

async fn target(
    store: &Store,
    table: &str,
    wanted: Wanted,
    has: Option<&SchemaRef>,
    counts: Arc<Counts>,
) -> Result<Target> {
    let ocsf = wanted.mapping.schema();
    let mut columns = Columns::base(ocsf);
    if let Some(has) = has {
        columns.merge(&Columns::from_fields(ocsf, has.fields()));
    }
    columns.merge(wanted.mapping.columns());
    let fields: Fields = columns.fields();
    let properties = HashMap::from([
        (OCSF_PROPERTY.to_string(), wanted.ocsf().to_string()),
        (SYSLOG_APP_PROPERTY.to_string(), wanted.apps.join(",")),
        (INDEX_PROPERTY.to_string(), wanted.index.join(",")),
    ]);
    let schema = store
        .ensure_table(table, &wanted.dataset, &fields, properties)
        .await
        .with_context(|| format!("the table for the dataset {}", wanted.dataset))?;
    let mut sigma = wanted.sigma;
    sigma.columns = schema.fields().clone();
    Ok(Target {
        sigma,
        table: table.to_string(),
        dataset: wanted.dataset,
        format: wanted.format,
        mapping: wanted.mapping,
        columns,
        schema,
        apps: wanted.apps,
        index: wanted.index,
        counts,
    })
}
