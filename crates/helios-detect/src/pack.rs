//! A pack's rules, kept with the records that test them.
//!
//! ```text
//! sshd/
//!   pack.toml                 the dataset, and which Sigma log sources it is
//!   rules/root_login.yml      a Sigma rule
//!   rules/root_login.json     records, and whether the rule fires on each
//! ```
//!
//! A rule's cases are its tests, as a mapping's samples are the mapping's.
//! Each is a record as it would arrive: it is read and mapped as it would
//! be, and the rule is run on the event it becomes. A rule is kept with a
//! record it fires on and one it does not, since a rule that fires on
//! everything and one that fires on nothing each pass half of that.

use std::path::Path;

use arrow::datatypes::Fields;
use helios_map::{Pack, Sample};
use serde::Deserialize;
use serde_json::Value as Json;

use crate::compile::{Dataset, Matcher, Place, is_for};
use crate::sigma::{Logsource, Rule};

/// The column that holds a record as it came.
pub const RAW_COLUMN: &str = "raw_data";

/// One test of a rule.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    /// What this record is, in a few words.
    pub name: String,
    /// The dataset it is a record of, where the rule is for several.
    #[serde(default)]
    pub dataset: Option<String>,
    /// The record: text as it is, anything else as JSON.
    #[serde(default)]
    pub record: Json,
    /// How it is read, if not as its dataset says.
    #[serde(default)]
    pub format: Option<String>,
    /// Several records in place of one, for a rule on what is made of
    /// several: the rule fires if it fires on any event they come to.
    #[serde(default)]
    pub records: Vec<crate::attack::Left>,
    pub fires: bool,
}

impl Case {
    /// The records of the case: its one, or its several.
    pub fn left(&self) -> Vec<crate::attack::Left> {
        if !self.records.is_empty() {
            return self.records.clone();
        }
        vec![crate::attack::Left {
            dataset: self.dataset.clone(),
            record: self.record.clone(),
            format: self.format.clone(),
        }]
    }
}

/// A rule of a pack.
#[derive(Debug, Clone)]
pub struct PackRule {
    /// The file it is in, within the pack's `rules`.
    pub file: String,
    /// Its text.
    pub source: String,
    /// The rule. For a correlation, the rule that fires on the event its
    /// count makes.
    pub rule: Rule,
    pub cases: Vec<Case>,
    /// What it counts, where the file is a Sigma correlation.
    pub counted: Option<Counted>,
}

/// A correlation of a pack, with the rules it counts found.
#[derive(Debug, Clone)]
pub struct Counted {
    pub correlation: crate::sigma::Correlation,
    /// The dataset its counts are kept as, which its rule is for.
    pub dataset: String,
    /// The rules it counts: each by its name in the pack, with its text.
    pub rules: Vec<(String, String, Rule)>,
}

impl PackRule {
    /// What the rule is called in its pack: its file's name without the
    /// ending.
    pub fn name(&self) -> String {
        Path::new(&self.file)
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.file.clone())
    }
}

/// What a rule's tests found.
#[derive(Debug)]
pub struct RuleResult {
    pub file: String,
    pub title: String,
    /// The datasets of the pack it runs on, and where it reads each field.
    pub runs_on: Vec<(String, Vec<(String, Place)>)>,
    pub cases: usize,
    /// What is wrong, if anything: one line each.
    pub failures: Vec<String>,
}

impl RuleResult {
    pub fn passed(&self) -> bool {
        self.failures.is_empty()
    }
}

/// A pack's dataset, as rules are compiled against it.
pub fn dataset(dataset: &helios_map::Dataset) -> Dataset {
    with_columns(dataset, dataset.mapping.columns().fields())
}

/// The same, with the columns its table has. A table keeps columns an older
/// mapping filled, so it may have more than the mapping now does.
pub fn with_columns(dataset: &helios_map::Dataset, columns: Fields) -> Dataset {
    Dataset {
        name: dataset.name.clone(),
        logsources: dataset
            .sigma
            .logsources
            .iter()
            .map(|source| Logsource {
                category: source.category.clone(),
                product: source.product.clone(),
                service: source.service.clone(),
            })
            .collect(),
        fields: dataset.sigma.fields.clone(),
        columns,
        raw_column: RAW_COLUMN.to_string(),
        json: dataset.format == Some(helios_types::Format::Json),
    }
}

/// Reads the rules of a pack: every `.yml` and `.yaml` file of its `rules`
/// directory, in the order of their names, each with the cases beside it.
/// A rule that cannot be read is an error; one that reads and does not
/// work is for [`test`] to say.
pub fn load(pack: &Pack) -> Result<Vec<PackRule>, String> {
    load_dir(&pack.name, &pack.dir.join("rules"))
}

fn load_dir(pack: &str, dir: &Path) -> Result<Vec<PackRule>, String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("reading {}: {e}", dir.display())),
    };
    let mut files = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|e| format!("reading {}: {e}", dir.display()))?
            .path();
        let is_rule = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e == "yml" || e == "yaml");
        if is_rule && path.is_file() {
            files.push(path);
        }
    }
    files.sort();
    let mut rules = Vec::new();
    for path in files {
        let file = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| format!("{}: the file's name is not text", path.display()))?
            .to_string();
        let source = std::fs::read_to_string(&path)
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        // What a correlation's counts are kept as: a dataset named for the
        // pack and the file.
        let stem = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or(&file);
        let dataset = format!("{pack}.{stem}");
        let read = crate::sigma::read(&source, &dataset)
            .map_err(|why| format!("{}: {why}", path.display()))?;
        let (rule, correlation) = match read {
            crate::sigma::Read::Rule(rule) => (rule, None),
            crate::sigma::Read::Correlation(correlation) => {
                if !helios_types::valid_dataset(&dataset) {
                    return Err(format!(
                        "{}: its counts would be kept as {dataset}, which is not a name a \
                         dataset may have",
                        path.display()
                    ));
                }
                (correlation.fires.clone(), Some(correlation))
            }
        };
        let cases_path = path.with_extension("json");
        let cases: Vec<Case> = match std::fs::read_to_string(&cases_path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|e| format!("in {}: {e}", cases_path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(format!("reading {}: {e}", cases_path.display())),
        };
        for case in &cases {
            if case.record.is_null() == case.records.is_empty() {
                return Err(format!(
                    "in {}: {:?} has a `record` or several `records`, and not both or neither",
                    cases_path.display(),
                    case.name
                ));
            }
        }
        rules.push(PackRule {
            file,
            source,
            rule,
            cases,
            counted: correlation.map(|correlation| Counted {
                correlation,
                dataset,
                rules: Vec::new(),
            }),
        });
    }
    // The rules each correlation counts, found among the pack's others by
    // what Sigma lets a rule be called: its `name`, its `id`, or here the
    // name of its file.
    struct Known {
        name: String,
        id: Option<String>,
        sigma_name: Option<String>,
        source: String,
        rule: Rule,
        is_correlation: bool,
    }
    let known: Vec<Known> = rules
        .iter()
        .map(|kept| Known {
            name: kept.name(),
            id: kept.rule.id.clone(),
            sigma_name: crate::sigma::name_of(&kept.source),
            source: kept.source.clone(),
            rule: kept.rule.clone(),
            is_correlation: kept.counted.is_some(),
        })
        .collect();
    for kept in &mut rules {
        let file = kept.file.clone();
        let Some(counted) = &mut kept.counted else {
            continue;
        };
        for wanted in &counted.correlation.rules {
            let found = known.iter().find(|known| {
                &known.name == wanted
                    || known.id.as_ref() == Some(wanted)
                    || known.sigma_name.as_ref() == Some(wanted)
            });
            match found {
                None => {
                    return Err(format!(
                        "{file}: it counts the rule {wanted}, and the pack has no rule of that \
                         name or id"
                    ));
                }
                Some(known) if known.is_correlation => {
                    return Err(format!(
                        "{file}: it counts {wanted}, which is itself a correlation. Helios \
                         does not read a correlation of correlations: write a derivation \
                         that reads the other's dataset"
                    ));
                }
                Some(known) => counted.rules.push((
                    known.name.clone(),
                    known.source.clone(),
                    known.rule.clone(),
                )),
            }
        }
    }
    Ok(rules)
}

/// Runs every rule of a pack over its own cases.
pub fn test(pack: &Pack, rules: &[PackRule]) -> Vec<RuleResult> {
    rules.iter().map(|rule| test_one(pack, rule)).collect()
}

/// Runs one rule of a pack over its own cases, on the datasets the pack
/// has mappings for.
pub fn test_one(pack: &Pack, kept: &PackRule) -> RuleResult {
    let mut result = RuleResult {
        file: kept.file.clone(),
        title: kept.rule.title.clone(),
        runs_on: Vec::new(),
        cases: kept.cases.len(),
        failures: Vec::new(),
    };
    // The datasets of this pack the rule is for, each with the rule alone.
    let mut matchers: Vec<(&helios_map::Dataset, Matcher)> = Vec::new();
    for mapped in &pack.datasets {
        let described = dataset(mapped);
        if !is_for(&kept.rule, &described) {
            continue;
        }
        let mut matcher = Matcher::new(described);
        match matcher.add(&kept.rule) {
            Ok(at) => {
                result
                    .runs_on
                    .push((mapped.name.clone(), matcher.reads(at).to_vec()));
                matchers.push((mapped, matcher));
            }
            Err(why) => result.failures.push(why),
        }
    }
    if matchers.is_empty() && result.failures.is_empty() {
        result.failures.push(
            "the rule's logsource is none this pack's datasets say they are: name one in \
             the dataset's [dataset.sigma] logsource, or write the rule for the product \
             helios and the dataset as its service"
                .to_string(),
        );
    }
    if !result.failures.is_empty() {
        return result;
    }

    let (mut fired, mut quiet) = (false, false);
    for case in &kept.cases {
        let found = match &case.dataset {
            Some(name) => matchers.iter().find(|(d, _)| &d.name == name),
            None if matchers.len() == 1 => matchers.first(),
            None => {
                result.failures.push(format!(
                    "{:?}: the rule runs on several datasets, so the case says which it is a \
                     record of",
                    case.name
                ));
                continue;
            }
        };
        let Some((mapped, matcher)) = found else {
            result.failures.push(format!(
                "{:?}: the rule does not run on the dataset {}",
                case.name,
                case.dataset.as_deref().unwrap_or_default()
            ));
            continue;
        };
        let records: Result<Vec<_>, _> = case
            .left()
            .into_iter()
            .map(|left| {
                mapped.record(&Sample {
                    name: case.name.clone(),
                    record: left.record,
                    format: left.format,
                    received_at: None,
                    source: None,
                    event: Json::Null,
                })
            })
            .collect();
        let batch = records.and_then(|records| mapped.events(&records));
        let batch = match batch {
            Ok(batch) => batch,
            Err(why) => {
                result.failures.push(format!("{:?}: {why:#}", case.name));
                continue;
            }
        };
        let fires = !matcher.matches(&batch)[0].is_empty();
        if fires != case.fires {
            result.failures.push(match case.fires {
                true => format!("{:?}: the rule should fire, and does not", case.name),
                false => format!("{:?}: the rule should not fire, and does", case.name),
            });
        }
        fired |= case.fires;
        quiet |= !case.fires;
    }
    if !fired {
        result
            .failures
            .push("no case is a record the rule fires on".to_string());
    }
    if !quiet {
        result
            .failures
            .push("no case is a record the rule does not fire on".to_string());
    }
    result
}
