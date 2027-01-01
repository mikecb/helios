//! Reading a Sigma rule: the YAML, as what it says.

use serde_yaml_ng::Value;

use crate::condition::{self, Condition};

/// The most a rule's text may be. A rule is written by someone else.
pub const MOST_RULE_BYTES: usize = 256 << 10;
/// The most values one rule may list, over all its selections.
const MOST_VALUES: usize = 20_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Informational => "informational",
            Level::Low => "low",
            Level::Medium => "medium",
            Level::High => "high",
            Level::Critical => "critical",
        }
    }
}

/// What kind of log a rule is for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Logsource {
    pub category: Option<String>,
    pub product: Option<String>,
    pub service: Option<String>,
}

impl Logsource {
    /// Whether a log of this kind is one a rule for `wanted` reads: each of
    /// category, product and service the rule names is what this is.
    pub fn answers(&self, wanted: &Logsource) -> bool {
        let same = |has: &Option<String>, wants: &Option<String>| match (has, wants) {
            (_, None) => true,
            (Some(has), Some(wants)) => has.eq_ignore_ascii_case(wants),
            (None, Some(_)) => false,
        };
        (wanted.category.is_some() || wanted.product.is_some() || wanted.service.is_some())
            && same(&self.category, &wanted.category)
            && same(&self.product, &wanted.product)
            && same(&self.service, &wanted.service)
    }
}

/// One value a rule compares with.
#[derive(Debug, Clone, PartialEq)]
pub enum Scalar {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Null,
}

/// One line of a selection: a field, how it is compared, and with what.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    /// `None`: no field, so the whole record.
    pub field: Option<String>,
    pub modifiers: Vec<String>,
    pub values: Vec<Scalar>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Selection {
    /// Strings looked for anywhere in the record: any of them.
    Keywords(Vec<Scalar>),
    /// Any of these, each being all of its items.
    Maps(Vec<Vec<Item>>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub title: String,
    pub id: Option<String>,
    pub status: Option<String>,
    pub description: Option<String>,
    pub author: Option<String>,
    pub level: Level,
    pub tags: Vec<String>,
    pub references: Vec<String>,
    pub falsepositives: Vec<String>,
    pub logsource: Logsource,
    /// In the order the rule gives them.
    pub selections: Vec<(String, Selection)>,
    pub condition: Condition,
}

/// The tag of a rule that finds a condition.
pub const CONDITION: &str = "helios.condition";

impl Rule {
    /// The ATT&CK techniques the rule claims, as its tags give them:
    /// `attack.t1110.001` is `T1110.001`.
    pub fn techniques(&self) -> Vec<String> {
        let mut all: Vec<String> = self
            .tags
            .iter()
            .filter_map(|tag| tag.strip_prefix("attack."))
            .filter(|rest| {
                let mut chars = rest.chars();
                matches!(chars.next(), Some('t' | 'T'))
                    && chars.next().is_some_and(|c| c.is_ascii_digit())
            })
            .map(str::to_uppercase)
            .collect();
        all.sort();
        all.dedup();
        all
    }

    /// Whether what the rule finds is a condition (a departure, a
    /// silence, a rate) and not something an actor did (DESIGN 13.3): it
    /// says so with the tag `helios.condition`.
    pub fn is_condition(&self) -> bool {
        self.tags
            .iter()
            .any(|tag| tag.eq_ignore_ascii_case(CONDITION))
    }

    /// The fields the rule reads, by the names it gives them.
    pub fn fields(&self) -> Vec<&str> {
        let mut all: Vec<&str> = self
            .selections
            .iter()
            .flat_map(|(_, selection)| match selection {
                Selection::Keywords(_) => &[][..],
                Selection::Maps(maps) => maps.as_slice(),
            })
            .flatten()
            .filter_map(|item| item.field.as_deref())
            .collect();
        all.sort_unstable();
        all.dedup();
        all
    }
}

fn text(value: &Value, what: &str) -> Result<String, String> {
    match value {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        _ => Err(format!("{what} is not text")),
    }
}

fn optional(map: &serde_yaml_ng::Mapping, key: &str) -> Result<Option<String>, String> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => text(value, key).map(Some),
    }
}

fn list(map: &serde_yaml_ng::Mapping, key: &str) -> Result<Vec<String>, String> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Sequence(items)) => items.iter().map(|item| text(item, key)).collect(),
        Some(one) => Ok(vec![text(one, key)?]),
    }
}

fn scalar(value: &Value, of: &str) -> Result<Scalar, String> {
    Ok(match value {
        Value::Null => Scalar::Null,
        Value::Bool(b) => Scalar::Bool(*b),
        Value::String(s) => Scalar::Str(s.clone()),
        Value::Number(n) => match (n.as_i64(), n.as_f64()) {
            (Some(i), _) => Scalar::Int(i),
            (None, Some(f)) if f.is_finite() => Scalar::Float(f),
            _ => Scalar::Str(n.to_string()),
        },
        _ => return Err(format!("{of} holds something that is not a value")),
    })
}

fn values(value: &Value, of: &str, count: &mut usize) -> Result<Vec<Scalar>, String> {
    let found = match value {
        Value::Sequence(items) => items
            .iter()
            .map(|item| scalar(item, of))
            .collect::<Result<Vec<_>, _>>()?,
        one => vec![scalar(one, of)?],
    };
    *count += found.len();
    if *count > MOST_VALUES {
        return Err(format!("the rule lists more than {MOST_VALUES} values"));
    }
    Ok(found)
}

fn items(map: &serde_yaml_ng::Mapping, of: &str, count: &mut usize) -> Result<Vec<Item>, String> {
    let mut found = Vec::new();
    for (key, value) in map {
        let key = text(key, "a field's name")?;
        let mut pieces = key.split('|');
        let field = pieces.next().unwrap_or("").trim();
        let modifiers: Vec<String> = pieces.map(|m| m.trim().to_string()).collect();
        if modifiers.iter().any(String::is_empty) {
            return Err(format!("{key:?} in {of} has an empty modifier"));
        }
        found.push(Item {
            field: (!field.is_empty()).then(|| field.to_string()),
            modifiers,
            values: values(value, &format!("{key:?} in {of}"), count)?,
        });
    }
    if found.is_empty() {
        return Err(format!("the selection {of} is empty"));
    }
    Ok(found)
}

fn selection(name: &str, value: &Value, count: &mut usize) -> Result<Selection, String> {
    match value {
        Value::Mapping(map) => Ok(Selection::Maps(vec![items(map, name, count)?])),
        Value::Sequence(all) if all.is_empty() => Err(format!("the selection {name} is empty")),
        Value::Sequence(all) if all.iter().all(Value::is_mapping) => {
            let maps = all
                .iter()
                .map(|one| items(one.as_mapping().expect("checked"), name, count))
                .collect::<Result<_, _>>()?;
            Ok(Selection::Maps(maps))
        }
        Value::Sequence(all) if all.iter().any(Value::is_mapping) => Err(format!(
            "the selection {name} mixes plain values with fields"
        )),
        other => Ok(Selection::Keywords(values(other, name, count)?)),
    }
}

/// Reads the rules of a file: one, or several as documents of one file.
pub fn parse(source: &str) -> Result<Vec<Rule>, String> {
    use serde::Deserialize;
    if source.len() > MOST_RULE_BYTES {
        return Err(format!(
            "a rule file may be {MOST_RULE_BYTES} bytes at most"
        ));
    }
    let mut rules = Vec::new();
    for document in serde_yaml_ng::Deserializer::from_str(source) {
        let value = Value::deserialize(document).map_err(|e| format!("not YAML: {e}"))?;
        if value.is_null() {
            continue;
        }
        rules.push(rule(&value)?);
    }
    if rules.is_empty() {
        return Err("there is no rule in it".to_string());
    }
    Ok(rules)
}

/// What a correlation counts.
#[derive(Debug, Clone, PartialEq)]
pub enum Counts {
    /// The events its rules fire on.
    Events,
    /// The different values of one field among them.
    Values(String),
    /// How many of its rules fired.
    Rules,
    /// Nothing: its rules fired one after another, in the order given.
    InOrder,
}

/// A Sigma correlation: a count, over a span of time and for each of some
/// group, of the events other rules fire on. Helios reads one as a
/// derivation that makes the count an event, and a rule on that event.
#[derive(Debug, Clone, PartialEq)]
pub struct Correlation {
    pub title: String,
    /// The rules it counts, as it names them: by Sigma's `name`, by `id`,
    /// or by the name a pack knows them by.
    pub rules: Vec<String>,
    pub counts: Counts,
    /// The fields whose values make a group, in the rules' own names.
    pub group_by: Vec<String>,
    /// Over how long, as written: `5m`.
    pub timespan: String,
    /// What the count must come to: each of `gte`, `gt`, `lte`, `lt` and
    /// `eq` that is given.
    pub condition: Vec<(String, f64)>,
    /// The rule that fires on the event the count makes: everything the
    /// correlation says of itself, for the dataset named when it was read.
    pub fires: Rule,
}

/// One document of a rule file.
#[derive(Debug, Clone, PartialEq)]
pub enum Read {
    Rule(Rule),
    Correlation(Correlation),
}

/// The name Sigma lets a rule be called by where another refers to it.
pub fn name_of(source: &str) -> Option<String> {
    use serde::Deserialize;
    let document = serde_yaml_ng::Deserializer::from_str(source).next()?;
    let value = Value::deserialize(document).ok()?;
    value.get("name")?.as_str().map(str::to_string)
}

/// Reads a file that holds one rule or one correlation. `dataset` is what
/// a correlation's count would be kept as, which the rule that fires on it
/// is written for.
pub fn read(source: &str, dataset: &str) -> Result<Read, String> {
    use serde::Deserialize;
    if source.len() > MOST_RULE_BYTES {
        return Err(format!(
            "a rule file may be {MOST_RULE_BYTES} bytes at most"
        ));
    }
    let mut found = None;
    for document in serde_yaml_ng::Deserializer::from_str(source) {
        let value = Value::deserialize(document).map_err(|e| format!("not YAML: {e}"))?;
        if value.is_null() {
            continue;
        }
        if found.is_some() {
            return Err(
                "a pack keeps one rule to a file, so that each has its own cases; \
                 a correlation names the rules it counts, each in its own file"
                    .to_string(),
            );
        }
        found = Some(match value.get("correlation") {
            Some(_) => Read::Correlation(correlation(&value, dataset)?),
            None => Read::Rule(rule(&value)?),
        });
    }
    found.ok_or_else(|| "there is no rule in it".to_string())
}

fn correlation(value: &Value, dataset: &str) -> Result<Correlation, String> {
    let Value::Mapping(map) = value else {
        return Err("a rule is a mapping of names to values".to_string());
    };
    let Some(Value::Mapping(of)) = map.get("correlation") else {
        return Err("correlation is not a mapping".to_string());
    };
    for key in of.keys() {
        let key = text(key, "a name in correlation")?;
        match key.as_str() {
            "type" | "rules" | "group-by" | "timespan" | "condition" => {}
            "aliases" => {
                return Err(
                    "this correlation has aliases, which give one name to fields that \
                     differ between its rules. Helios does not read those yet: where the \
                     rules are for one dataset, name the field as they do"
                        .to_string(),
                );
            }
            other => {
                return Err(format!(
                    "correlation has {other:?}, which Helios does not know"
                ));
            }
        }
    }
    let rules = list(of, "rules")?;
    if rules.is_empty() {
        return Err("the correlation names no rules to count".to_string());
    }
    let group_by = list(of, "group-by")?;
    if group_by.is_empty() {
        return Err(
            "the correlation has no group-by, so it would count everything together. \
             Helios counts for each of something: say what"
                .to_string(),
        );
    }
    let timespan =
        optional(of, "timespan")?.ok_or("the correlation has no timespan to count over")?;
    let mut condition = Vec::new();
    let mut field = None;
    match of.get("condition") {
        Some(Value::Mapping(given)) => {
            for (key, value) in given {
                let key = text(key, "a name in the correlation's condition")?;
                match key.as_str() {
                    "field" => field = Some(text(value, "the condition's field")?),
                    "gte" | "gt" | "lte" | "lt" | "eq" => {
                        let number = value
                            .as_f64()
                            .ok_or_else(|| format!("the condition's {key} is not a number"))?;
                        condition.push((key, number));
                    }
                    "neq" => {
                        return Err(
                            "a condition of `neq` is true of nearly every count, and Helios \
                             does not read it"
                                .to_string(),
                        );
                    }
                    other => {
                        return Err(format!(
                            "the correlation's condition has {other:?}: it may have gte, gt, \
                             lte, lt, eq and field"
                        ));
                    }
                }
            }
        }
        Some(_) => return Err("the correlation's condition is not a mapping".to_string()),
        None => {}
    }
    let kind = optional(of, "type")?.ok_or("the correlation has no type")?;
    let counts = match (kind.as_str(), field) {
        ("event_count", None) => Counts::Events,
        ("value_count", Some(field)) => Counts::Values(field),
        ("value_count", None) => {
            return Err("a value_count says in its condition which field's values".to_string());
        }
        ("temporal", None) => Counts::Rules,
        (_, Some(_)) => {
            return Err(format!(
                "a {kind} counts no field's values, and its condition names one"
            ));
        }
        ("temporal_ordered", None) => Counts::InOrder,
        (other, _) => {
            return Err(format!(
                "Helios does not read correlations of type {other:?}. It reads event_count, \
                 value_count, temporal and temporal_ordered"
            ));
        }
    };
    match (&counts, condition.is_empty()) {
        // Rules that all fire: as many as there are, unless it says.
        (Counts::Rules, true) => condition.push(("gte".to_string(), rules.len() as f64)),
        // In order, it is all of them or it is not the sequence.
        (Counts::InOrder, true) => {}
        (Counts::InOrder, false) => {
            let all = condition.len() == 1
                && matches!(condition[0].0.as_str(), "gte" | "eq")
                && condition[0].1 == rules.len() as f64;
            if !all {
                return Err(format!(
                    "rules in order are all of them in order: a condition here can only say \
                     so, as gte or eq of {}",
                    rules.len()
                ));
            }
            condition.clear();
        }
        (_, true) => return Err("the correlation has no condition on its count".to_string()),
        _ => {}
    }

    // The rule that fires on the count: what the correlation says of
    // itself, on the event the derivation makes, the first time it is told.
    let mut fires = map.clone();
    fires.remove("correlation");
    let mut logsource = serde_yaml_ng::Mapping::new();
    logsource.insert("product".into(), crate::NATIVE.into());
    logsource.insert("service".into(), dataset.into());
    fires.insert("logsource".into(), Value::Mapping(logsource));
    let mut first = serde_yaml_ng::Mapping::new();
    first.insert("helios.revision".into(), 1.into());
    let mut detection = serde_yaml_ng::Mapping::new();
    detection.insert("first_told".into(), Value::Mapping(first));
    detection.insert("condition".into(), "first_told".into());
    fires.insert("detection".into(), Value::Mapping(detection));
    let fires = rule(&Value::Mapping(fires))?;
    Ok(Correlation {
        title: fires.title.clone(),
        rules,
        counts,
        group_by,
        timespan,
        condition,
        fires,
    })
}

fn rule(value: &Value) -> Result<Rule, String> {
    let Value::Mapping(map) = value else {
        return Err("a rule is a mapping of names to values".to_string());
    };
    if map.contains_key("correlation") {
        return Err(
            "this is a correlation: a count over the events other rules fire on. Helios \
             reads one from a pack's rules, beside the rules it counts"
                .to_string(),
        );
    }
    if map.contains_key("action") {
        return Err(
            "this is a rule collection (`action:`), which Sigma has retired; give each rule \
             whole"
                .to_string(),
        );
    }
    let title = optional(map, "title")?.ok_or("the rule has no title")?;
    let logsource = match map.get("logsource") {
        Some(Value::Mapping(source)) => Logsource {
            category: optional(source, "category")?,
            product: optional(source, "product")?,
            service: optional(source, "service")?,
        },
        Some(_) => return Err("logsource is not a mapping".to_string()),
        None => return Err("the rule has no logsource".to_string()),
    };
    if logsource == Logsource::default() {
        return Err("the logsource names no category, product or service".to_string());
    }
    let level = match optional(map, "level")?.as_deref() {
        None => Level::Medium,
        Some("informational") => Level::Informational,
        Some("low") => Level::Low,
        Some("medium") => Level::Medium,
        Some("high") => Level::High,
        Some("critical") => Level::Critical,
        Some(other) => {
            return Err(format!(
                "the level {other:?} is not informational, low, medium, high or critical"
            ));
        }
    };

    let Some(Value::Mapping(detection)) = map.get("detection") else {
        return Err("the rule has no detection".to_string());
    };
    let mut selections = Vec::new();
    let mut conditions = None;
    let mut count = 0;
    for (name, value) in detection {
        let name = text(name, "a selection's name")?;
        match name.as_str() {
            "condition" => conditions = Some(value),
            "timeframe" => {
                return Err(
                    "a timeframe counts over several events, which Sigma now writes as a \
                     correlation: a file of its own that names this rule"
                        .to_string(),
                );
            }
            _ => selections.push((name.clone(), selection(&name, value, &mut count)?)),
        }
    }
    if selections.is_empty() {
        return Err("the detection has no selections".to_string());
    }
    let condition = match conditions {
        Some(Value::String(one)) => condition::parse(one)?,
        // Several conditions are any of them.
        Some(Value::Sequence(several)) if !several.is_empty() => {
            let mut all = Vec::new();
            for one in several {
                all.push(condition::parse(&text(one, "a condition")?)?);
            }
            if all.len() == 1 {
                all.remove(0)
            } else {
                Condition::Or(all)
            }
        }
        _ => return Err("the detection has no condition".to_string()),
    };
    Ok(Rule {
        title,
        id: optional(map, "id")?,
        status: optional(map, "status")?,
        description: optional(map, "description")?,
        author: optional(map, "author")?,
        level,
        tags: list(map, "tags")?,
        references: list(map, "references")?,
        falsepositives: list(map, "falsepositives")?,
        logsource,
        selections,
        condition,
    })
}
