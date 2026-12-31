//! From a rule as written to tests of an event's columns.
//!
//! A Sigma rule names fields as its log source does. A dataset says which
//! of those names are which of its columns; a name it does not place is read
//! from the record itself where the record is JSON. Every distinct test of
//! every rule is kept once, so that rules which ask the same thing of an
//! event ask it once.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use arrow::datatypes::{DataType, Fields};
use ipnet::IpNet;
use regex::Regex;

use crate::condition::{self, Condition};
use crate::pattern::{self, Mode, Part, StrTest};
use crate::sigma::{Item, Logsource, Rule, Scalar, Selection};

/// The product a rule names to say that its fields are Helios's own columns,
/// and its service a dataset.
pub const NATIVE: &str = "helios";

/// Where in an event a test looks.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Place {
    /// A column, by its path.
    Column(Vec<String>),
    /// A path into the record as it came, which is JSON.
    Raw(String),
    /// The whole record: its text, and every value of it if it is JSON.
    Record,
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Place::Column(path) => write!(f, "the column {}", path.join(".")),
            Place::Raw(path) => write!(f, "{path} of the record"),
            Place::Record => write!(f, "the whole record"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Cmp {
    Eq,
    Lt,
    Lte,
    Gt,
    Gte,
}

#[derive(Debug, Clone)]
pub enum Test {
    Str(StrTest),
    Re(Regex),
    Cidr(IpNet),
    Num(Cmp, f64),
    Bool(bool),
    /// There is a value.
    Present,
    /// Compared with the values of another place of the same event.
    Ref {
        other: usize,
        mode: Mode,
        cased: bool,
    },
}

#[derive(Debug, Clone)]
pub struct Atom {
    pub place: usize,
    pub test: Test,
}

/// A selection: tests, combined.
#[derive(Debug, Clone)]
pub enum Expr {
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
    Atom(usize),
}

/// A condition: selections, combined. A selection is worked out once for a
/// batch however often the condition names it.
#[derive(Debug, Clone)]
pub enum Cond {
    And(Vec<Cond>),
    Or(Vec<Cond>),
    Not(Box<Cond>),
    Selection(usize),
}

/// A rule, ready to run.
#[derive(Debug, Clone)]
pub struct Compiled {
    pub selections: Vec<Expr>,
    pub condition: Cond,
}

/// The most tests one rule may come to. A value can stand for many: each
/// dash `windash` rewrites multiplies them by five.
const MOST_TESTS: usize = 50_000;
/// The most terms a rule's condition may come to once `1 of` and `all of`
/// are written out.
const MOST_TERMS: usize = 10_000;

/// What is gathered while one rule is compiled.
#[derive(Default)]
struct Build {
    reads: Vec<(String, Place)>,
    tests: usize,
}

/// A dataset, as much of it as rules are compiled against.
#[derive(Debug, Clone)]
pub struct Dataset {
    pub name: String,
    /// The kinds of log this is, in Sigma's terms.
    pub logsources: Vec<Logsource>,
    /// Which column each of the log's own field names is.
    pub fields: BTreeMap<String, String>,
    /// The columns of the dataset's table.
    pub columns: Fields,
    /// The column that holds the record as it came.
    pub raw_column: String,
    /// Whether records are JSON, so that a field no column holds can be read
    /// from the record.
    pub json: bool,
}

/// The rules for one dataset, compiled together.
#[derive(Debug)]
pub struct Matcher {
    pub(crate) dataset: Dataset,
    pub(crate) places: Vec<Place>,
    place_of: HashMap<Place, usize>,
    pub(crate) atoms: Vec<Atom>,
    atom_of: HashMap<String, usize>,
    pub(crate) rules: Vec<Compiled>,
    reads: Vec<Vec<(String, Place)>>,
    /// The tests arranged to be made together, built when first needed.
    plan: std::sync::OnceLock<crate::plan::Plan>,
}

/// The transformations of a value, in the order a rule gives them.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Transform {
    Windash,
    Utf16le,
    Utf16be,
    Utf16,
    Base64,
    Base64Offset,
}

#[derive(Debug, Default)]
struct How {
    mode: Option<Mode>,
    all: bool,
    cased: bool,
    re: Option<Vec<char>>,
    cidr: bool,
    exists: bool,
    fieldref: bool,
    cmp: Option<Cmp>,
    transforms: Vec<Transform>,
}

const MODIFIERS: &str = "contains, startswith, endswith, all, cased, re (with i, m, s), cidr, \
    exists, fieldref, lt, lte, gt, gte, windash, base64, base64offset, utf16le, utf16be, utf16, wide";

fn how(modifiers: &[String]) -> Result<How, String> {
    let mut how = How::default();
    let mode = |how: &mut How, mode| match how.mode.replace(mode) {
        Some(_) => Err("two of contains, startswith and endswith on one field".to_string()),
        None => Ok(()),
    };
    for modifier in modifiers {
        match modifier.as_str() {
            "contains" => mode(&mut how, Mode::Contains)?,
            "startswith" => mode(&mut how, Mode::StartsWith)?,
            "endswith" => mode(&mut how, Mode::EndsWith)?,
            "all" => how.all = true,
            "cased" => how.cased = true,
            "re" => how.re = Some(Vec::new()),
            "i" | "m" | "s" => match &mut how.re {
                Some(flags) => flags.push(modifier.chars().next().expect("one letter")),
                None => return Err(format!("`{modifier}` belongs after `re`")),
            },
            "cidr" => how.cidr = true,
            "exists" => how.exists = true,
            "fieldref" => how.fieldref = true,
            "lt" => how.cmp = Some(Cmp::Lt),
            "lte" => how.cmp = Some(Cmp::Lte),
            "gt" => how.cmp = Some(Cmp::Gt),
            "gte" => how.cmp = Some(Cmp::Gte),
            "windash" => how.transforms.push(Transform::Windash),
            "utf16le" | "wide" => how.transforms.push(Transform::Utf16le),
            "utf16be" => how.transforms.push(Transform::Utf16be),
            "utf16" => how.transforms.push(Transform::Utf16),
            "base64" => how.transforms.push(Transform::Base64),
            "base64offset" => how.transforms.push(Transform::Base64Offset),
            "expand" => {
                return Err(
                    "`expand` fills a placeholder from a list kept outside the rule, and \
                     Helios keeps no such lists yet"
                        .to_string(),
                );
            }
            other => {
                return Err(format!(
                    "Helios does not know the modifier `{other}`. It knows: {MODIFIERS}"
                ));
            }
        }
    }
    let special = [how.re.is_some(), how.cidr, how.exists, how.cmp.is_some()]
        .iter()
        .filter(|on| **on)
        .count();
    if special > 1 {
        return Err("only one of re, cidr, exists and a comparison fits one field".to_string());
    }
    if special == 1 && (how.mode.is_some() || !how.transforms.is_empty() || how.fieldref) {
        return Err(
            "re, cidr, exists and comparisons take the value as it is: no other modifier \
             but `all` goes with them"
                .to_string(),
        );
    }
    if how.fieldref && !how.transforms.is_empty() {
        return Err("fieldref names a field, which cannot be encoded".to_string());
    }
    Ok(how)
}

/// A value on its way through a rule's transformations.
#[derive(Debug, Clone)]
enum Val {
    Parts(Vec<Part>),
    Bytes(Vec<u8>),
    /// Encoded: plain text in which case matters.
    Encoded(String),
}

fn literal(parts: &[Part], what: &str) -> Result<String, String> {
    match parts {
        [] => Ok(String::new()),
        [Part::Lit(s)] => Ok(s.clone()),
        _ => Err(format!("a value with wildcards cannot be {what}")),
    }
}

/// The most places in one value where `windash` may put another dash: each
/// multiplies the forms to look for by five.
const MOST_DASHES: usize = 4;
const DASHES: [char; 5] = ['-', '/', '\u{2013}', '\u{2014}', '\u{2015}'];

/// Every form of a value with its option dashes written each way Windows
/// reads them: a `-` or `/` that begins a word.
fn windash(parts: Vec<Part>) -> Result<Vec<Vec<Part>>, String> {
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let mut forms: Vec<Vec<Part>> = vec![Vec::new()];
    let mut dashes = 0;
    for part in parts {
        let Part::Lit(text) = part else {
            for form in &mut forms {
                form.push(part.clone());
            }
            continue;
        };
        let chars: Vec<char> = text.chars().collect();
        let mut texts = vec![String::new()];
        for (i, &c) in chars.iter().enumerate() {
            let begins_word = matches!(c, '-' | '/')
                && (i == 0 || !is_word(chars[i - 1]))
                && chars.get(i + 1).is_some_and(|&next| is_word(next));
            if !begins_word {
                texts.iter_mut().for_each(|t| t.push(c));
                continue;
            }
            dashes += 1;
            if dashes > MOST_DASHES {
                return Err(format!(
                    "windash on a value with more than {MOST_DASHES} options"
                ));
            }
            texts = texts
                .iter()
                .flat_map(|t| DASHES.iter().map(move |dash| format!("{t}{dash}")))
                .collect();
        }
        forms = forms
            .iter()
            .flat_map(|form| {
                texts.iter().map(move |t| {
                    let mut form = form.clone();
                    form.push(Part::Lit(t.clone()));
                    form
                })
            })
            .collect();
    }
    Ok(forms)
}

fn utf16(text: &str, big_endian: bool, mark: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if mark {
        out.extend_from_slice(&[0xff, 0xfe]);
    }
    for unit in text.encode_utf16() {
        out.extend_from_slice(&if big_endian {
            unit.to_be_bytes()
        } else {
            unit.to_le_bytes()
        });
    }
    out
}

/// The three forms base64 gives a run of bytes, by where in a longer run it
/// starts. The characters that depend on its neighbours are cut off.
fn base64_offsets(bytes: &[u8]) -> Vec<String> {
    use base64::Engine;
    const START: [usize; 3] = [0, 2, 3];
    const CUT: [usize; 3] = [0, 3, 2];
    (0..3)
        .map(|shift| {
            let mut padded = vec![b' '; shift];
            padded.extend_from_slice(bytes);
            let encoded = base64::engine::general_purpose::STANDARD.encode(&padded);
            let end = encoded.len() - CUT[(bytes.len() + shift) % 3];
            encoded[START[shift].min(end)..end].to_string()
        })
        .collect()
}

fn transformed(value: &str, transforms: &[Transform]) -> Result<Vec<Val>, String> {
    use base64::Engine;
    let mut all = vec![Val::Parts(pattern::parts(value))];
    for transform in transforms {
        let mut next = Vec::new();
        for val in all {
            match (transform, val) {
                (Transform::Windash, Val::Parts(parts)) => {
                    next.extend(windash(parts)?.into_iter().map(Val::Parts));
                }
                (Transform::Utf16le, Val::Parts(parts)) => {
                    next.push(Val::Bytes(utf16(
                        &literal(&parts, "encoded")?,
                        false,
                        false,
                    )));
                }
                (Transform::Utf16be, Val::Parts(parts)) => {
                    next.push(Val::Bytes(utf16(&literal(&parts, "encoded")?, true, false)));
                }
                (Transform::Utf16, Val::Parts(parts)) => {
                    next.push(Val::Bytes(utf16(&literal(&parts, "encoded")?, false, true)));
                }
                (Transform::Base64 | Transform::Base64Offset, val) => {
                    let bytes = match val {
                        Val::Parts(parts) => literal(&parts, "encoded")?.into_bytes(),
                        Val::Bytes(bytes) => bytes,
                        Val::Encoded(text) => text.into_bytes(),
                    };
                    if *transform == Transform::Base64 {
                        let encoded = base64::engine::general_purpose::STANDARD.encode(&bytes);
                        next.push(Val::Encoded(encoded));
                    } else {
                        next.extend(base64_offsets(&bytes).into_iter().map(Val::Encoded));
                    }
                }
                (_, Val::Bytes(_) | Val::Encoded(_)) => {
                    return Err(
                        "windash and the utf16 encodings go before base64, not after an encoding"
                            .to_string(),
                    );
                }
            }
        }
        all = next;
    }
    if all.iter().any(|val| matches!(val, Val::Bytes(_))) {
        return Err(
            "a value in utf16 is bytes, not text: follow it with base64 or base64offset"
                .to_string(),
        );
    }
    Ok(all)
}

fn number(value: &Scalar) -> Option<f64> {
    match value {
        Scalar::Int(i) => Some(*i as f64),
        Scalar::Float(f) => Some(*f),
        Scalar::Str(s) => s.trim().parse().ok().filter(|f: &f64| f.is_finite()),
        _ => None,
    }
}

fn as_text(value: &Scalar) -> Option<String> {
    match value {
        Scalar::Str(s) => Some(s.clone()),
        Scalar::Int(i) => Some(i.to_string()),
        Scalar::Float(f) => Some(f.to_string()),
        Scalar::Bool(b) => Some(b.to_string()),
        Scalar::Null => None,
    }
}

impl Matcher {
    pub fn new(dataset: Dataset) -> Self {
        Self {
            dataset,
            places: Vec::new(),
            place_of: HashMap::new(),
            atoms: Vec::new(),
            atom_of: HashMap::new(),
            rules: Vec::new(),
            reads: Vec::new(),
            plan: std::sync::OnceLock::new(),
        }
    }

    pub fn dataset(&self) -> &Dataset {
        &self.dataset
    }

    /// How many rules it holds.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub(crate) fn plan(&self) -> &crate::plan::Plan {
        self.plan
            .get_or_init(|| crate::plan::Plan::build(self.places.len(), &self.atoms))
    }

    /// How many places in an event its rules look.
    pub fn places(&self) -> usize {
        self.places.len()
    }

    /// How many distinct tests its rules come to.
    pub fn tests(&self) -> usize {
        self.atoms.len()
    }

    /// Whether a rule is for this dataset: it names the dataset itself, or a
    /// kind of log the dataset says it is.
    pub fn is_for(&self, rule: &Rule) -> bool {
        is_for(rule, &self.dataset)
    }

    /// Where a rule reads each of its fields, by the names it gives them.
    pub fn reads(&self, rule: usize) -> &[(String, Place)] {
        &self.reads[rule]
    }

    fn place(&mut self, place: Place) -> usize {
        if let Some(&at) = self.place_of.get(&place) {
            return at;
        }
        self.places.push(place.clone());
        self.place_of.insert(place, self.places.len() - 1);
        self.places.len() - 1
    }

    fn atom(&mut self, place: usize, test: Test) -> Expr {
        let key = match &test {
            Test::Str(t) => format!("{place}|str|{}", t.key()),
            Test::Re(regex) => format!("{place}|re|{}", regex.as_str()),
            Test::Cidr(net) => format!("{place}|cidr|{net}"),
            Test::Num(cmp, v) => format!("{place}|num|{cmp:?}|{}", v.to_bits()),
            Test::Bool(b) => format!("{place}|bool|{b}"),
            Test::Present => format!("{place}|present"),
            Test::Ref { other, mode, cased } => format!("{place}|ref|{other}|{mode:?}|{cased}"),
        };
        if let Some(&at) = self.atom_of.get(&key) {
            return Expr::Atom(at);
        }
        self.atoms.push(Atom { place, test });
        self.atom_of.insert(key, self.atoms.len() - 1);
        Expr::Atom(self.atoms.len() - 1)
    }

    /// Where a field of a rule is, in this dataset.
    fn field(&mut self, native: bool, field: &str, build: &mut Build) -> Result<usize, String> {
        let dataset = &self.dataset;
        let place = if native {
            Place::Column(
                column(&dataset.columns, field)
                    .map_err(|why| format!("{field}: {why} in the dataset {}", dataset.name))?,
            )
        } else if let Some(path) = dataset.fields.get(field) {
            Place::Column(column(&dataset.columns, path).map_err(|why| {
                format!(
                    "the dataset {} says {field} is its column {path}, but {why}",
                    dataset.name
                )
            })?)
        } else if dataset.json {
            Place::Raw(field.to_string())
        } else {
            return Err(format!(
                "the dataset {} has nothing by the name {field}: its pack says which column \
                 no such field is, and its records are not JSON to read it from",
                dataset.name
            ));
        };
        if !build.reads.iter().any(|(name, _)| name == field) {
            build.reads.push((field.to_string(), place.clone()));
        }
        Ok(self.place(place))
    }

    fn item(&mut self, native: bool, item: &Item, build: &mut Build) -> Result<Expr, String> {
        let named = item.field.as_deref().unwrap_or("a keyword");
        let how = how(&item.modifiers).map_err(|why| format!("{named}: {why}"))?;
        let place = match &item.field {
            Some(field) => self.field(native, field, build)?,
            None => self.place(Place::Record),
        };
        // With no field a string is looked for anywhere in the record.
        let mode = how.mode.unwrap_or(match item.field {
            Some(_) => Mode::Equals,
            None => Mode::Contains,
        });
        if item.values.is_empty() {
            return Err(format!("{named} is compared with nothing"));
        }
        let mut each = Vec::new();
        for value in &item.values {
            let one = self
                .value(native, place, &how, mode, value, build)
                .map_err(|why| format!("{named}: {why}"))?;
            each.push(one);
            if build.tests > MOST_TESTS {
                return Err(format!("the rule comes to more than {MOST_TESTS} tests"));
            }
        }
        Ok(match (each.len(), how.all) {
            (1, _) => each.remove(0),
            (_, true) => Expr::And(each),
            (_, false) => Expr::Or(each),
        })
    }

    fn value(
        &mut self,
        native: bool,
        place: usize,
        how: &How,
        mode: Mode,
        value: &Scalar,
        build: &mut Build,
    ) -> Result<Expr, String> {
        build.tests += 1;
        if how.exists {
            return match value {
                Scalar::Bool(true) => Ok(self.atom(place, Test::Present)),
                Scalar::Bool(false) => Ok(Expr::Not(Box::new(self.atom(place, Test::Present)))),
                _ => Err("exists is true or false".to_string()),
            };
        }
        if let Some(flags) = &how.re {
            let Scalar::Str(pattern) = value else {
                return Err("a regular expression is text".to_string());
            };
            let regex = pattern::regex(pattern, flags)?;
            return Ok(self.atom(place, Test::Re(regex)));
        }
        if how.cidr {
            let text = as_text(value).ok_or("a network is text such as 10.0.0.0/8")?;
            let net: IpNet = text
                .parse()
                .or_else(|_| text.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| format!("{text:?} is not a network such as 10.0.0.0/8"))?;
            return Ok(self.atom(place, Test::Cidr(net)));
        }
        if let Some(cmp) = how.cmp {
            let v = number(value).ok_or("a comparison is with a number")?;
            return Ok(self.atom(place, Test::Num(cmp, v)));
        }
        if how.fieldref {
            let Scalar::Str(other) = value else {
                return Err("fieldref names another field".to_string());
            };
            let other = self.field(native, other, build)?;
            let test = Test::Ref {
                other,
                mode,
                cased: how.cased,
            };
            return Ok(self.atom(place, test));
        }
        let plain = how.mode.is_none() && how.transforms.is_empty();
        match value {
            Scalar::Null if plain => {
                return Ok(Expr::Not(Box::new(self.atom(place, Test::Present))));
            }
            Scalar::Null => return Err("nothing cannot be compared in part or encoded".to_string()),
            Scalar::Bool(b) if plain => return Ok(self.atom(place, Test::Bool(*b))),
            Scalar::Int(_) | Scalar::Float(_) if plain => {
                let v = number(value).expect("a number");
                return Ok(self.atom(place, Test::Num(Cmp::Eq, v)));
            }
            _ => {}
        }
        let text = as_text(value).expect("not null");
        let mut forms = Vec::new();
        let all = transformed(&text, &how.transforms)?;
        build.tests += all.len();
        for val in all {
            let (parts, cased) = match val {
                Val::Parts(parts) => (parts, how.cased),
                // In an encoding the case of a letter is part of what it says.
                Val::Encoded(text) => (pattern::plain(&text), true),
                Val::Bytes(_) => unreachable!("refused above"),
            };
            let test = StrTest::new(&pattern::with_mode(parts, mode), cased)?;
            forms.push(self.atom(place, Test::Str(test)));
        }
        Ok(if forms.len() == 1 {
            forms.remove(0)
        } else {
            Expr::Or(forms)
        })
    }

    fn selection(
        &mut self,
        native: bool,
        selection: &Selection,
        build: &mut Build,
    ) -> Result<Expr, String> {
        match selection {
            Selection::Keywords(values) => {
                let item = Item {
                    field: None,
                    modifiers: Vec::new(),
                    values: values.clone(),
                };
                self.item(native, &item, build)
            }
            Selection::Maps(maps) => {
                let mut any = Vec::new();
                for map in maps {
                    let mut all = Vec::new();
                    for item in map {
                        all.push(self.item(native, item, build)?);
                    }
                    any.push(if all.len() == 1 {
                        all.remove(0)
                    } else {
                        Expr::And(all)
                    });
                }
                Ok(if any.len() == 1 {
                    any.remove(0)
                } else {
                    Expr::Or(any)
                })
            }
        }
    }

    /// Adds a rule, and gives the number it is known by here. A rule that
    /// cannot be run on this dataset is refused with the reason, and nothing
    /// of it is kept.
    pub fn add(&mut self, rule: &Rule) -> Result<usize, String> {
        let native = is_native(rule);
        if native && rule.logsource.service.as_deref() != Some(self.dataset.name.as_str()) {
            return Err(format!(
                "a rule of the product {NATIVE} names its dataset as its service, and this \
                 one is not for {}",
                self.dataset.name
            ));
        }
        let before = (self.places.len(), self.atoms.len());
        let built = self.build(native, rule);
        match built {
            Ok((compiled, reads)) => {
                // What was arranged did not know of this rule's tests.
                self.plan = std::sync::OnceLock::new();
                self.rules.push(compiled);
                self.reads.push(reads);
                Ok(self.rules.len() - 1)
            }
            Err(why) => {
                // Nothing of a refused rule stays to be tested for.
                self.places.truncate(before.0);
                self.atoms.truncate(before.1);
                self.place_of.retain(|_, at| *at < before.0);
                self.atom_of.retain(|_, at| *at < before.1);
                Err(why)
            }
        }
    }

    fn build(
        &mut self,
        native: bool,
        rule: &Rule,
    ) -> Result<(Compiled, Vec<(String, Place)>), String> {
        let mut build = Build::default();
        let mut names: Vec<&str> = Vec::new();
        let mut selections = Vec::new();
        for (name, selection) in &rule.selections {
            let expr = self
                .selection(native, selection, &mut build)
                .map_err(|why| format!("in {name}: {why}"))?;
            names.push(name);
            selections.push(expr);
        }
        let mut terms = 0;
        let condition = resolve(&rule.condition, &names, &mut terms)?;
        let compiled = Compiled {
            selections,
            condition,
        };
        Ok((compiled, build.reads))
    }
}

/// A rule's condition, over its selections by their numbers.
fn resolve(condition: &Condition, names: &[&str], terms: &mut usize) -> Result<Cond, String> {
    let mut fitting = |pattern: &str| -> Result<Vec<Cond>, String> {
        let found: Vec<Cond> = names
            .iter()
            .enumerate()
            .filter(|(_, name)| condition::fits(pattern, name))
            .map(|(at, _)| Cond::Selection(at))
            .collect();
        if found.is_empty() {
            return Err(format!(
                "the condition asks for {pattern}, and no selection is named so"
            ));
        }
        *terms += found.len();
        Ok(found)
    };
    let resolved = match condition {
        Condition::And(all) => Cond::And(
            all.iter()
                .map(|one| resolve(one, names, terms))
                .collect::<Result<_, _>>()?,
        ),
        Condition::Or(all) => Cond::Or(
            all.iter()
                .map(|one| resolve(one, names, terms))
                .collect::<Result<_, _>>()?,
        ),
        Condition::Not(inner) => Cond::Not(Box::new(resolve(inner, names, terms)?)),
        Condition::Selection(name) => {
            *terms += 1;
            names
                .iter()
                .position(|has| has == name)
                .map(Cond::Selection)
                .ok_or_else(|| {
                    format!("the condition names {name}, and there is no such selection")
                })?
        }
        Condition::OneOf(pattern) => Cond::Or(fitting(pattern)?),
        Condition::AllOf(pattern) => Cond::And(fitting(pattern)?),
    };
    if *terms > MOST_TERMS {
        return Err(format!(
            "the condition comes to more than {MOST_TERMS} terms once written out"
        ));
    }
    Ok(resolved)
}

fn is_native(rule: &Rule) -> bool {
    rule.logsource
        .product
        .as_deref()
        .is_some_and(|product| product.eq_ignore_ascii_case(NATIVE))
}

/// Whether a rule is for a dataset.
pub fn is_for(rule: &Rule, dataset: &Dataset) -> bool {
    if is_native(rule) {
        return rule.logsource.service.as_deref() == Some(dataset.name.as_str());
    }
    dataset
        .logsources
        .iter()
        .any(|has| has.answers(&rule.logsource))
}

/// A column by its dotted path, if the table has it and it holds values.
pub fn column(columns: &Fields, path: &str) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    let mut at = columns;
    let mut pieces = path.split('.').peekable();
    while let Some(piece) = pieces.next() {
        let Some((_, field)) = at.find(piece) else {
            return Err(format!("there is no column {path}"));
        };
        found.push(piece.to_string());
        let mut kind = field.data_type();
        if let DataType::List(element) | DataType::LargeList(element) = kind {
            kind = element.data_type();
        }
        match (kind, pieces.peek()) {
            (DataType::Struct(children), Some(_)) => at = children,
            (DataType::Struct(_), None) => {
                return Err(format!("{path} is an object: name one of its attributes"));
            }
            (_, Some(_)) => return Err(format!("there is no column {path}")),
            (_, None) => {}
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_is_found_wherever_in_a_longer_run_it_starts() {
        use base64::Engine;
        let needle = b"/bin/bash";
        let forms = base64_offsets(needle);
        assert_eq!(forms, ["L2Jpbi9iYXNo", "9iaW4vYmFza", "vYmluL2Jhc2"]);
        // Each prefix length lands on one of the three forms.
        for prefix in ["", "x", "xy", "xyz", "curl x | "] {
            for suffix in ["", "!", " -c", " -c id"] {
                let whole = format!("{prefix}/bin/bash{suffix}");
                let encoded = base64::engine::general_purpose::STANDARD.encode(&whole);
                assert!(
                    forms.iter().any(|form| encoded.contains(form.as_str())),
                    "{whole:?} as {encoded}"
                );
            }
        }
        // Short values, where cutting leaves little.
        for needle in ["a", "ab", "abc"] {
            for prefix in ["", "x", "xy"] {
                let whole = format!("{prefix}{needle}zz");
                let encoded = base64::engine::general_purpose::STANDARD.encode(&whole);
                let forms = base64_offsets(needle.as_bytes());
                assert!(
                    forms.iter().any(|f| encoded.contains(f.as_str())),
                    "{needle} {prefix}"
                );
            }
        }
    }

    #[test]
    fn an_option_dash_is_written_every_way_windows_reads_it() {
        let forms = windash(pattern::parts(" -enc ")).unwrap();
        let texts: Vec<String> = forms
            .iter()
            .map(|form| match &form[..] {
                [Part::Lit(s)] => s.clone(),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            texts,
            [
                " -enc ",
                " /enc ",
                " \u{2013}enc ",
                " \u{2014}enc ",
                " \u{2015}enc "
            ]
        );
        // A dash or a slash inside a word is left.
        assert_eq!(windash(pattern::parts("a-b c/d")).unwrap().len(), 1);
        assert_eq!(windash(pattern::parts("-a -b")).unwrap().len(), 25);
        assert!(windash(pattern::parts("-a -b -c -d -e")).is_err());
        // Wildcards stay where they were.
        let forms = windash(pattern::parts("* -x*")).unwrap();
        assert_eq!(forms.len(), 5);
        assert_eq!(forms[1], [Part::Star, Part::Lit(" /x".into()), Part::Star]);
    }

    #[test]
    fn utf16_is_as_windows_writes_it() {
        assert_eq!(utf16("ab", false, false), [b'a', 0, b'b', 0]);
        assert_eq!(utf16("ab", true, false), [0, b'a', 0, b'b']);
        assert_eq!(utf16("a", false, true), [0xff, 0xfe, b'a', 0]);
    }
}
