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

fn rule(value: &Value) -> Result<Rule, String> {
    let Value::Mapping(map) = value else {
        return Err("a rule is a mapping of names to values".to_string());
    };
    if map.contains_key("correlation") {
        return Err(
            "this is a correlation: a count or a sequence over several events. Helios does \
             not run those yet"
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
                    "a timeframe counts over several events; that is a correlation, which \
                     Helios does not run yet"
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
