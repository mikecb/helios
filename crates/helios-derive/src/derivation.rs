//! A derivation made ready to run: what it reads found in the tables it
//! reads from, and the program that writes its events compiled.

use std::collections::BTreeMap;
use std::sync::Arc;

use arrow::array::RecordBatch;
use arrow::datatypes::{Schema, SchemaRef};
use chrono::SecondsFormat;
use helios_detect::Matcher;
use helios_map::{Columns, Mapper, Mapping, ObjectMap, Value, from_json};
use helios_parse::Parsed;
use helios_types::{Format, Record, TimeBounds};
use serde_json::{Value as Json, json};
use sha2::{Digest, Sha256};

use crate::aggregate::{Counts, Measured, Seen, State, Telling};
use crate::define::{Definition, Edge, Kind, Measure, OBJECT, OUTCOME, SUBJECT};
use crate::ordered::Role;
use crate::read;

/// Who an event Helios derived says made it, in `metadata.product.name`.
pub const PRODUCT: &str = "Helios";
/// Who it says sent it, in `metadata.log_source`.
pub const SOURCE: &str = "helios";

/// A dataset a derivation may read.
#[derive(Debug, Clone)]
pub struct Readable {
    /// The dataset as conditions are compiled against it.
    pub described: helios_detect::Dataset,
    /// How many derivations deep its events are: 0 for events as mapped.
    pub level: u32,
}

struct Input {
    dataset: String,
    /// Whether its events are derived ones. Those are counted when they
    /// became final, which is when Helios says it received them, and not
    /// when what they tell of began: a session that ran from nine to five
    /// is one of five o'clock's.
    derived: bool,
    /// The conditions asked of its events, and which of them each is:
    /// `where`, `starts` and `ends`.
    matcher: Option<Matcher>,
    picks: Option<usize>,
    starts: Option<usize>,
    ends: Option<usize>,
    /// For a sequence: where each of its steps is in the matcher, for the
    /// steps that events of this dataset can be.
    steps: Vec<Option<usize>>,
    /// Rules in place of `where`: where each is in the matcher, and its
    /// number among the derivation's.
    counted: Vec<(usize, usize)>,
    /// The column the records are kept in as they came.
    raw_column: String,
    key: Vec<Spot>,
    measures: Vec<Spot>,
    carry: Vec<Vec<String>>,
}

/// Where a part of the key, or what a measure is of, is read from.
enum Spot {
    Column(Vec<String>),
    /// A path into the record as it came, which is JSON: so for a field a
    /// Sigma correlation names that the dataset keeps in no column.
    Record(String),
    /// The rules the event fired.
    Rules,
}

pub struct Derivation {
    /// `<pack>/<file's name without its ending>`.
    pub name: String,
    /// The first sixteen hex digits of the SHA-256 of its text.
    pub version: String,
    pub definition: Definition,
    pub level: u32,
    /// What its author should know and nothing refused.
    pub warnings: Vec<String>,
    /// The program that writes its events. An interaction has none: what
    /// it makes is rows of the table of edges, which Helios writes.
    mapping: Option<Mapping>,
    columns: Columns,
    schema: SchemaRef,
    inputs: Vec<Input>,
}

impl std::fmt::Debug for Derivation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Derivation")
            .field("name", &self.name)
            .field("version", &self.version)
            .field("level", &self.level)
            .finish()
    }
}

/// The version of a derivation's text.
pub fn version(source: &str) -> String {
    let digest = Sha256::digest(source.as_bytes());
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

const TIME: &str = "time";
const LOGGED: [&str; 2] = ["metadata", "logged_time"];

impl Derivation {
    /// Compiles a derivation against the datasets it reads. `readable` has
    /// every dataset there is to read, by name.
    pub fn compile(
        name: &str,
        source: &str,
        definition: Definition,
        ocsf: &str,
        readable: &BTreeMap<String, Readable>,
    ) -> Result<Derivation, String> {
        let mut inputs = Vec::new();
        let mut level = 0;
        for dataset in definition.reads.all() {
            let Some(found) = readable.get(dataset) else {
                return Err(format!("it reads {dataset}, and there is no such dataset"));
            };
            level = level.max(found.level + 1);
            let columns = &found.described.columns;
            let here = |why: String| format!("in {dataset}: {why}");
            for needed in [TIME.to_string(), LOGGED.join(".")] {
                read::place(columns, &needed).map_err(here)?;
            }
            let mut matcher = Matcher::new(found.described.clone());
            let mut asked = |what: &str, of: &Option<serde_yaml_ng::Value>| {
                let Some(of) = of else {
                    return Ok(None);
                };
                let rule = rule(name, dataset, what, of)?;
                matcher
                    .add(&rule)
                    .map(Some)
                    .map_err(|why| format!("{what}, in {dataset}: {why}"))
            };
            let picks = asked("where", &definition.picks)?;
            let starts = asked("starts", &definition.starts)?;
            let ends = asked("ends", &definition.ends)?;
            let mut steps = Vec::new();
            for step in &definition.steps {
                let here = step.dataset.as_ref().is_none_or(|of| of == dataset);
                steps.push(match (&step.picks, here) {
                    (Some(_), true) => asked(&format!("the step {}", step.name), &step.picks)?,
                    _ => None,
                });
            }
            // Rules in place of `where`: those of them that are for this
            // dataset, each by its number among them all.
            let mut counted = Vec::new();
            for (number, (rule_name, rule)) in definition.counted.iter().enumerate() {
                if !helios_detect::is_for(rule, &found.described) {
                    continue;
                }
                let at = matcher
                    .add(rule)
                    .map_err(|why| format!("the rule {rule_name}, in {dataset}: {why}"))?;
                counted.push((at, number));
            }
            if !definition.counted.is_empty() && counted.is_empty() {
                return Err(format!("none of the rules it counts is for {dataset}"));
            }
            // And in place of a step's `where`, in what was read from
            // Sigma: the rules are the steps, in their order.
            if definition.kind == Kind::Sequence && !definition.counted.is_empty() {
                for (number, step) in steps.iter_mut().enumerate() {
                    *step = counted
                        .iter()
                        .find(|(_, of)| *of == number)
                        .map(|(at, _)| *at);
                }
            }
            let matcher = (!matcher.is_empty()).then_some(matcher);
            let place = |what: &str, part: &str, path: &str| {
                read::place(columns, path)
                    .map_err(|why| format!("{what} {part}, in {dataset}: {why}"))
            };
            // A field named as the log names it is found as a rule's is:
            // the column the dataset says it is; a column, where the rules
            // here are written in column names; or the record itself,
            // where records are JSON.
            let in_columns = counted.iter().all(|(_, number)| {
                definition.counted[*number].1.logsource.product.as_deref()
                    == Some(helios_detect::NATIVE)
            });
            let spot = |what: &str, part: &str, path: &str| -> Result<Spot, String> {
                if !definition.in_log_names {
                    return place(what, part, path).map(Spot::Column);
                }
                match found.described.fields.get(path) {
                    Some(column) => place(what, part, column).map(Spot::Column),
                    None if in_columns => place(what, part, path).map(Spot::Column),
                    None if found.described.json => Ok(Spot::Record(path.to_string())),
                    None => Err(format!(
                        "{what} {part}, in {dataset}: the dataset has nothing by the name \
                         {path}: its pack says which column no such field is, and its \
                         records are not JSON to read it from"
                    )),
                }
            };
            let key = definition
                .key
                .iter()
                .map(|(part, path)| spot("the key's", part, path))
                .collect::<Result<_, _>>()?;
            let mut measures = Vec::new();
            for (measure, what) in &definition.measures {
                if what.column() == crate::define::RULES {
                    measures.push(Spot::Rules);
                    continue;
                }
                let spot = spot("the measure", measure, what.column())?;
                let is_number =
                    matches!(&spot, Spot::Column(path) if read::is_number(columns, path));
                if matches!(what, Measure::Sum(_)) && !is_number {
                    return Err(format!(
                        "the measure {measure}, in {dataset}: {} is not a number, so there is no sum of it",
                        what.column()
                    ));
                }
                measures.push(spot);
            }
            let carry = definition
                .carry
                .iter()
                .map(|(part, path)| place("the carried", part, path))
                .collect::<Result<_, _>>()?;
            inputs.push(Input {
                dataset: dataset.to_string(),
                derived: found.level > 0,
                matcher,
                picks,
                starts,
                ends,
                steps,
                counted,
                raw_column: found.described.raw_column.clone(),
                key,
                measures,
                carry,
            });
        }

        if definition.table().is_some() {
            let fields = match definition.kind {
                Kind::Binding => helios_graph::bindings::fields(),
                _ => helios_graph::fields(),
            };
            return Ok(Derivation {
                name: name.to_string(),
                version: version(source),
                definition,
                level,
                warnings: Vec::new(),
                mapping: None,
                columns: Columns::default(),
                schema: Arc::new(Schema::new(fields)),
                inputs,
            });
        }
        let mapping =
            Mapping::compile(&definition.emit, ocsf).map_err(|why| format!("emit: {why}"))?;
        let schema = mapping.schema();
        let mut columns = mapping.columns().clone();
        for path in [
            &["count"][..],
            &["duration"],
            &["end_time"],
            &["start_time"],
            &["metadata", "uid"],
            &["metadata", "product", "name"],
            &["metadata", "product", "feature", "name"],
            &["metadata", "product", "feature", "version"],
            &[helios_ocsf::EXTENSION, "kind"],
            &[helios_ocsf::EXTENSION, "level"],
            &[helios_ocsf::EXTENSION, "revision"],
            &[helios_ocsf::EXTENSION, "is_open"],
            &[helios_ocsf::EXTENSION, "key"],
            &[helios_ocsf::EXTENSION, "derived_from"],
        ] {
            columns
                .add(schema, path)
                .map_err(|_| format!("OCSF {ocsf} has no {}", path.join(".")))?;
        }
        let warnings = mapping.warnings().to_vec();
        let schema = Arc::new(Schema::new(columns.fields()));
        Ok(Derivation {
            name: name.to_string(),
            version: version(source),
            definition,
            level,
            warnings,
            mapping: Some(mapping),
            columns,
            schema,
            inputs,
        })
    }

    /// The columns of the events it makes.
    pub fn columns(&self) -> &Columns {
        &self.columns
    }

    /// The same, as a batch of them has them.
    pub fn schema(&self) -> &SchemaRef {
        &self.schema
    }

    /// What it makes, as something another derivation may read.
    pub fn readable(&self) -> Readable {
        Readable {
            described: helios_detect::Dataset {
                name: self.definition.dataset.clone(),
                logsources: Vec::new(),
                fields: BTreeMap::new(),
                columns: self.schema.fields().clone(),
                raw_column: helios_detect::pack::RAW_COLUMN.to_string(),
                json: true,
            },
            level: self.level,
        }
    }

    pub fn reads(&self, dataset: &str) -> bool {
        self.inputs.iter().any(|input| input.dataset == dataset)
    }

    /// Adds a batch of one dataset's events to the groups. Returns the
    /// groups that are now to be told of for the first time.
    pub fn take(&self, state: &mut State, dataset: &str, batch: &RecordBatch) -> Vec<Telling> {
        self.take_share(state, dataset, batch, None)
    }

    /// The same, at a node that shares the deciding with others (DESIGN
    /// 15): of the events picked, only those whose group is this node's
    /// are taken, and the rest are another's to take. An event with no key
    /// is nobody's group and is counted by every node that sees it.
    pub fn take_share(
        &self,
        state: &mut State,
        dataset: &str,
        batch: &RecordBatch,
        share: Option<helios_types::Share>,
    ) -> Vec<Telling> {
        let Some((source, input)) = self
            .inputs
            .iter()
            .enumerate()
            .find(|(_, input)| input.dataset == dataset)
        else {
            return Vec::new();
        };
        state.counts.read += batch.num_rows() as u64;
        let mut hits = match &input.matcher {
            Some(matcher) => matcher.matches(batch),
            None => Vec::new(),
        };
        // Where rules stand in place of `where`: the rows any of them
        // fired on, and for each row which.
        let mut fired: std::collections::BTreeMap<u32, Vec<String>> = Default::default();
        for (at, number) in &input.counted {
            for row in &hits[*at] {
                fired
                    .entry(*row)
                    .or_default()
                    .push(self.definition.counted[*number].0.clone());
            }
        }
        let mut hit = |at: Option<usize>| at.map(|at| std::mem::take(&mut hits[at]));
        let rows: Vec<u32> = match (hit(input.picks), input.counted.is_empty()) {
            (Some(rows), _) => rows,
            (None, true) => (0..batch.num_rows() as u32).collect(),
            (None, false) => fired.keys().copied().collect(),
        };
        let (starts, ends) = (hit(input.starts), hit(input.ends));
        let steps: Vec<Option<Vec<u32>>> = input.steps.iter().map(|at| hit(*at)).collect();
        let among = |rows: &Option<Vec<u32>>, row: u32| {
            rows.as_ref()
                .is_some_and(|rows| rows.binary_search(&row).is_ok())
        };
        // Of a sequence, only what is one of its steps is anything to it.
        let rows: Vec<u32> = match self.definition.kind {
            Kind::Sequence => rows
                .into_iter()
                .filter(|row| steps.iter().any(|step| among(step, *row)))
                .collect(),
            _ => rows,
        };
        let rows = match share {
            Some(share) if !share.is_whole() && self.definition.binds.is_none() => {
                self.of_share(input, batch, rows, share)
            }
            _ => rows,
        };
        state.counts.picked += rows.len() as u64;
        if rows.is_empty() {
            return Vec::new();
        }
        let role = |row: u32| {
            if self.definition.kind == Kind::Sequence {
                let mut which = 0u32;
                for (at, step) in steps.iter().enumerate() {
                    if among(step, row) {
                        which |= 1 << at;
                    }
                }
                return Role::Step {
                    first: which.trailing_zeros() as u8,
                    steps: which,
                };
            }
            let among = |rows: &Option<Vec<u32>>| among(rows, row);
            match (among(&starts), among(&ends)) {
                (true, _) => Role::Start,
                (false, true) => Role::End,
                (false, false) => Role::Other,
            }
        };
        let path = |pieces: &[&str]| pieces.iter().map(|p| p.to_string()).collect::<Vec<_>>();
        let logged = read::instants(batch, &path(&LOGGED), &rows);
        let times = match input.derived {
            true => logged.clone(),
            false => read::instants(batch, &path(&[TIME]), &rows),
        };
        // What is read from the records themselves, each record read once.
        let of_records: Vec<&str> = input
            .key
            .iter()
            .chain(&input.measures)
            .filter_map(|spot| match spot {
                Spot::Record(path) => Some(path.as_str()),
                _ => None,
            })
            .collect();
        let mut from_records =
            read::of_records(batch, &input.raw_column, &of_records, &rows).into_iter();
        let mut texts = |spot: &Spot| match spot {
            Spot::Column(path) => read::texts(batch, path, &rows),
            Spot::Record(_) => from_records.next().unwrap_or_default(),
            Spot::Rules => Vec::new(),
        };
        let key: Vec<_> = input.key.iter().map(&mut texts).collect();
        enum Column {
            Texts(Vec<Option<String>>),
            Numbers(Vec<Option<f64>>),
            /// The rules each row fired.
            Rules,
        }
        let measures: Vec<Column> = self
            .definition
            .measures
            .values()
            .zip(&input.measures)
            .map(|(measure, spot)| match (measure, spot) {
                (_, Spot::Rules) => Column::Rules,
                (Measure::Sum(_), Spot::Column(path)) => {
                    Column::Numbers(read::numbers(batch, path, &rows))
                }
                (_, spot) => Column::Texts(texts(spot)),
            })
            .collect();
        let carry: Vec<_> = input
            .carry
            .iter()
            .map(|path| read::texts(batch, path, &rows))
            .collect();

        let mut tellings = Vec::new();
        for at in 0..rows.len() {
            let Some(time) = times[at] else {
                state.counts.without_key += 1;
                continue;
            };
            if let Some(binds) = &self.definition.binds {
                let part = |name: &str| {
                    let at_part = self.definition.key.keys().position(|part| part == name)?;
                    key[at_part][at].as_deref()
                };
                match said(binds, time, part) {
                    Some(said) => state.said.push(said),
                    None => state.counts.without_key += 1,
                }
                continue;
            }
            let key = match &self.definition.edge {
                None => key
                    .iter()
                    .map(|part| part[at].clone())
                    .collect::<Option<Vec<_>>>(),
                Some(edge) => self.ends(edge, key.iter().map(|part| part[at].as_deref())),
            };
            let Some(key) = key else {
                state.counts.without_key += 1;
                continue;
            };
            let measured: Vec<Measured> = measures
                .iter()
                .map(|column| match column {
                    Column::Texts(texts) => {
                        texts[at].clone().map_or(Measured::Nothing, Measured::Text)
                    }
                    Column::Numbers(numbers) => {
                        numbers[at].map_or(Measured::Nothing, Measured::Number)
                    }
                    Column::Rules => {
                        Measured::Several(fired.get(&rows[at]).cloned().unwrap_or_default())
                    }
                })
                .collect();
            let carried: Vec<Option<String>> =
                carry.iter().map(|column| column[at].clone()).collect();
            let seen = Seen {
                key,
                time,
                logged: logged[at].unwrap_or(time),
                measured: &measured,
                carried: &carried,
                source,
            };
            match self.definition.kind {
                Kind::Aggregate | Kind::Interaction => {
                    tellings.extend(state.add(&self.definition, seen))
                }
                _ if self.definition.is_rate() => {
                    state.rates.add(&self.definition, &mut state.counts, seen)
                }
                _ => state
                    .ordered
                    .push(&self.definition, &mut state.counts, seen, role(rows[at])),
            }
        }
        tellings
    }

    /// Closes what is over by `now`, the clock records are received by.
    /// Returns what is to be told of.
    pub fn close(&self, state: &mut State, now: i64) -> Vec<Telling> {
        match self.definition.kind {
            // A binding holds nothing to close: what it said is said.
            Kind::Binding => Vec::new(),
            Kind::Aggregate | Kind::Interaction => state.close(&self.definition, now),
            _ if self.definition.is_rate() => {
                state.rates.close(&self.definition, &mut state.counts, now)
            }
            _ => state
                .ordered
                .advance(&self.definition, &mut state.counts, now),
        }
    }

    /// Of some rows, those whose group is a share's, and those with no
    /// key. Only the key is read here, so that what is another node's costs
    /// this one no more than finding that out.
    fn of_share(
        &self,
        input: &Input,
        batch: &RecordBatch,
        rows: Vec<u32>,
        share: helios_types::Share,
    ) -> Vec<u32> {
        let hashes = self.hashes(input, batch, &rows);
        rows.into_iter()
            .zip(hashes)
            .filter(|(_, hash)| hash.is_none_or(|hash| share.holds(hash)))
            .map(|(row, _)| row)
            .collect()
    }

    /// For each of some rows, the hash of the key its group is held
    /// under: what says which node holds it, where nodes share the
    /// deciding. Nothing for a row with no key.
    fn hashes(&self, input: &Input, batch: &RecordBatch, rows: &[u32]) -> Vec<Option<u64>> {
        let of_records: Vec<&str> = input
            .key
            .iter()
            .filter_map(|spot| match spot {
                Spot::Record(path) => Some(path.as_str()),
                _ => None,
            })
            .collect();
        let mut from_records =
            read::of_records(batch, &input.raw_column, &of_records, rows).into_iter();
        let key: Vec<Vec<Option<String>>> = input
            .key
            .iter()
            .map(|spot| match spot {
                Spot::Column(path) => read::texts(batch, path, rows),
                Spot::Record(_) => from_records.next().unwrap_or_default(),
                Spot::Rules => vec![None; rows.len()],
            })
            .collect();
        (0..rows.len())
            .map(|at| {
                let parts = key.iter().map(|part| part[at].as_deref());
                let named = match &self.definition.edge {
                    None => parts
                        .map(|part| part.map(str::to_string))
                        .collect::<Option<Vec<_>>>(),
                    Some(edge) => self.ends(edge, parts),
                };
                named.map(|named| helios_types::Share::hash(named.iter().map(String::as_str)))
            })
            .collect()
    }

    /// Adds to `wanted`, for each row of a batch of events as mapped, the
    /// parts of the deciding that hold a group of this derivation the row
    /// would be counted in, a bit each (`helios_types::Share::bit`); or
    /// the parts `whole` names, where what this derivation reads is not
    /// divided by key. Nothing is held or counted by asking. It may say more than
    /// will be taken, and never less: what a derivation leaves out by what
    /// it holds, it leaves out when the row is read.
    pub fn wanted_by(
        &self,
        dataset: &str,
        batch: &RecordBatch,
        parts: u32,
        whole: Option<u64>,
        wanted: &mut [u64],
    ) {
        let Some(input) = self.inputs.iter().find(|input| input.dataset == dataset) else {
            return;
        };
        let hits = match &input.matcher {
            Some(matcher) => matcher.matches(batch),
            None => Vec::new(),
        };
        let rows: Vec<u32> = match (input.picks, input.counted.is_empty()) {
            (Some(at), _) => hits[at].clone(),
            (None, true) => (0..batch.num_rows() as u32).collect(),
            (None, false) => {
                let mut fired: Vec<u32> = input
                    .counted
                    .iter()
                    .flat_map(|(at, _)| hits[*at].iter().copied())
                    .collect();
                fired.sort_unstable();
                fired.dedup();
                fired
            }
        };
        let rows: Vec<u32> = match self.definition.kind {
            Kind::Sequence => {
                let steps: Vec<&Vec<u32>> = input
                    .steps
                    .iter()
                    .filter_map(|at| at.map(|at| &hits[at]))
                    .collect();
                rows.into_iter()
                    .filter(|row| steps.iter().any(|step| step.binary_search(row).is_ok()))
                    .collect()
            }
            _ => rows,
        };
        // What names mean is every node's to hold.
        let whole = match self.definition.binds {
            Some(_) => Some(helios_types::Share::every()),
            None => whole,
        };
        if let Some(to) = whole {
            for row in rows {
                wanted[row as usize] |= to;
            }
            return;
        }
        let hashes = self.hashes(input, batch, &rows);
        for (row, hash) in rows.iter().zip(hashes) {
            // An event with no key is part of no group, and is only
            // counted as such by a node that reads it: nobody wants it.
            if let Some(hash) = hash {
                wanted[*row as usize] |= helios_types::Share::bit(parts, hash);
            }
        }
    }

    /// The key of an event an interaction takes: the entities at its two
    /// ends by the names they are known by, and how it went. `None` where
    /// either end names nothing. `parts` are in the order of the key's.
    fn ends<'a>(
        &self,
        edge: &Edge,
        parts: impl Iterator<Item = Option<&'a str>>,
    ) -> Option<Vec<String>> {
        let named = |kind, value: Option<&str>| {
            helios_graph::Entity::new(kind, value?).map(|entity| entity.name)
        };
        self.definition
            .key
            .keys()
            .zip(parts)
            .map(|(part, value)| match part.as_str() {
                SUBJECT => named(edge.subject, value),
                OBJECT => named(edge.object, value),
                _ => Some(edge.outcome(value).as_str().to_string()),
            })
            .collect()
    }

    /// Writes an interaction's groups as rows of the table of edges. An
    /// end that is a name which meant something when the first of its
    /// events happened is an end of what it meant, and the row says the
    /// name.
    fn tell_edges(
        &self,
        edge: &Edge,
        tellings: &[Telling],
        counts: &mut Counts,
        bindings: &helios_graph::Bindings,
    ) -> Result<Option<RecordBatch>, String> {
        let definition = &self.definition;
        let reads = serde_json::to_string(&definition.reads.all()).map_err(|e| e.to_string())?;
        let mut rows = Vec::with_capacity(tellings.len());
        for telling in tellings {
            let group = &telling.group;
            let part = |name: &str| {
                let at = definition.key.keys().position(|part| part == name)?;
                group.key.get(at).map(String::as_str)
            };
            let end = |kind, name: &str| helios_graph::Entity::new(kind, part(name)?);
            counts.made += 1;
            let (Some(subject), Some(object)) =
                (end(edge.subject, SUBJECT), end(edge.object, OBJECT))
            else {
                counts.failed += 1;
                continue;
            };
            let outcome = match part(OUTCOME) {
                Some(word) => {
                    helios_graph::Outcome::named(word).unwrap_or(helios_graph::Outcome::Unknown)
                }
                None => edge.outcome(None),
            };
            let meant = |named: helios_graph::Entity| match bindings.resolve(&named, group.first) {
                Some(meant) => (meant.clone(), Some(named)),
                None => (named, None),
            };
            let ((subject, subject_was), (object, object_was)) = (meant(subject), meant(object));
            rows.push(helios_graph::Row {
                time: group.window,
                within: definition.within.0,
                subject,
                predicate: edge.predicate,
                object,
                outcome,
                count: group.count,
                first: group.first,
                last: group.last,
                derivation: self.name.clone(),
                version: self.version.clone(),
                reads: reads.clone(),
                uid: self.id(&group.key, group.window),
                subject_was,
                object_was,
            });
        }
        if rows.is_empty() {
            return Ok(None);
        }
        helios_graph::batch(&rows).map(Some)
    }

    /// The id of a group's event, the same however often it is told of.
    pub fn id(&self, key: &[String], window: i64) -> String {
        let mut hash = Sha256::new();
        hash.update(self.name.as_bytes());
        for part in key {
            hash.update([0]);
            hash.update(part.as_bytes());
        }
        hash.update([0]);
        hash.update(window.to_be_bytes());
        hash.finalize()[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// The group as `emit` is given it, in `.record`.
    fn group(&self, telling: &Telling) -> serde_json::Map<String, Json> {
        let group = &telling.group;
        let definition = &self.definition;
        let key: serde_json::Map<String, Json> = definition
            .key
            .keys()
            .zip(&group.key)
            .map(|(name, value)| (name.clone(), json!(value)))
            .collect();
        let measures: serde_json::Map<String, Json> = definition
            .measures
            .keys()
            .zip(group.measures(definition))
            .map(|(name, value)| (name.clone(), number(value)))
            .collect();
        let full: Vec<&String> = definition
            .measures
            .keys()
            .zip(&group.full)
            .filter(|(_, full)| **full)
            .map(|(name, _)| name)
            .collect();
        let carried = |pick: fn(&crate::aggregate::Carried) -> &Option<(i64, String)>| -> Json {
            definition
                .carry
                .keys()
                .zip(&group.carried)
                .map(|(name, carried)| {
                    let value = pick(carried).as_ref().map(|(_, value)| value.clone());
                    (name.clone(), json!(value))
                })
                .collect::<serde_json::Map<String, Json>>()
                .into()
        };
        let mut record = serde_json::Map::new();
        record.insert("id".into(), json!(self.id(&group.key, group.window)));
        record.insert("name".into(), json!(self.name));
        record.insert("title".into(), json!(self.definition.title));
        record.insert("key".into(), key.into());
        record.insert("count".into(), json!(group.count));
        record.insert("measures".into(), measures.into());
        record.insert("full".into(), json!(full));
        record.insert("first".into(), carried(|c| &c.first));
        record.insert("last".into(), carried(|c| &c.last));
        record.insert("start".into(), json!(rfc3339(group.first)));
        record.insert("end".into(), json!(rfc3339(group.last)));
        if definition.kind == Kind::Aggregate {
            record.insert(
                "window".into(),
                json!({
                    "from": rfc3339(group.window),
                    "to": rfc3339(group.window + definition.within.0),
                }),
            );
        }
        if let Some(outcome) = &group.outcome {
            record.insert("outcome".into(), json!(outcome));
        }
        // One of the events it is made of: when, and what was carried.
        let part = |part: &crate::aggregate::Part| -> Json {
            let mut said = serde_json::Map::new();
            said.insert("time".into(), json!(rfc3339(part.time)));
            for (name, value) in definition.carry.keys().zip(&part.carried) {
                said.insert(name.clone(), json!(value));
            }
            said.into()
        };
        if let Some(rate) = &group.rate {
            record.insert(
                "rate".into(),
                json!({
                    "usual": rate.usual,
                    "spread": rate.spread,
                    "furthest": rate.furthest,
                    "buckets": rate.buckets,
                    "per": definition.within.to_string(),
                }),
            );
        }
        if definition.kind == Kind::Sequence {
            let steps: serde_json::Map<String, Json> = definition
                .steps
                .iter()
                .zip(&group.steps)
                .map(|(step, seen)| (step.name.clone(), part(seen)))
                .collect();
            record.insert("steps".into(), steps.into());
        }
        if definition.kind == Kind::Fusion {
            let reads = definition.reads.all();
            let sources: serde_json::Map<String, Json> = group
                .sources
                .iter()
                .filter_map(|(at, seen)| Some((reads.get(*at)?.to_string(), part(seen))))
                .collect();
            let missing: Vec<&str> = reads
                .iter()
                .enumerate()
                .filter(|(at, _)| !group.sources.contains_key(at))
                .map(|(_, dataset)| *dataset)
                .collect();
            record.insert("sources".into(), sources.into());
            record.insert("missing".into(), json!(missing));
        }
        record.insert("open".into(), json!(telling.open));
        record
    }

    /// Writes groups as events: `emit` for what the event says, and Helios
    /// for what it is. `None` where there are none.
    pub fn tell(
        &self,
        tellings: &[Telling],
        bounds: TimeBounds,
        counts: &mut Counts,
        bindings: &helios_graph::Bindings,
    ) -> Result<Option<RecordBatch>, String> {
        if tellings.is_empty() {
            return Ok(None);
        }
        if let Some(edge) = &self.definition.edge {
            return self.tell_edges(edge, tellings, counts, bindings);
        }
        // On a thread with the stack a mapping is given: the program is
        // one, and VRL frees what a program built by recursion.
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .stack_size(helios_map::STACK_BYTES)
                .spawn_scoped(scope, || self.tell_here(tellings, bounds, counts))
                .map_err(|e| format!("starting a thread to write events on: {e}"))?
                .join()
                .map_err(|_| "the thread writing events panicked".to_string())?
        })
    }

    fn tell_here(
        &self,
        tellings: &[Telling],
        bounds: TimeBounds,
        counts: &mut Counts,
    ) -> Result<Option<RecordBatch>, String> {
        let definition = &self.definition;
        let Some(mapping) = &self.mapping else {
            return Err("it has no program to write events with".to_string());
        };
        let mut mapper = Mapper::new(mapping, &self.columns, bounds);
        for telling in tellings {
            let group = &telling.group;
            let fields = self.group(telling);
            let body = serde_json::to_vec(&fields).map_err(|e| e.to_string())?;
            let record = Record {
                dataset: definition.dataset.clone(),
                source: SOURCE.to_string(),
                received_at: telling.at,
                format: Format::Json,
                body: body.into(),
            };
            let key = fields.get("key").cloned().unwrap_or(Json::Null);
            let parsed = Parsed {
                time: Some(group.first),
                fields: Some(fields),
                error: None,
            };
            let said = mapper.map_with(&record, &parsed, |event, rest| {
                // The group is the record, and is kept as that.
                rest.clear();
                // When it happened is not the program's to say.
                event.remove("time");
                event.insert("start_time".into(), instant(group.first));
                event.insert("end_time".into(), instant(group.last));
                event.insert(
                    "duration".into(),
                    Value::Integer((group.last - group.first) / 1000),
                );
                event.insert(
                    "count".into(),
                    Value::Integer(group.count.min(i32::MAX as u64) as i64),
                );
                let metadata = object(event, "metadata");
                metadata.insert("uid".into(), self.id(&group.key, group.window).into());
                let product = object(metadata, "product");
                product.insert("name".into(), PRODUCT.into());
                let feature = object(product, "feature");
                feature.insert("name".into(), self.name.as_str().into());
                feature.insert("version".into(), self.version.as_str().into());
                // Where the events under it are to be found: an aggregate's
                // in its window, anything else's between its first and last.
                let (from, to) = match definition.kind {
                    Kind::Aggregate => (group.window, group.window + definition.within.0),
                    _ => (group.first, group.last),
                };
                let mut from = json!({
                    "datasets": definition.reads.all(),
                    "picked": definition.picks.is_some(),
                    "key": key,
                    "from": rfc3339(from),
                    "to": rfc3339(to),
                    "count": group.count,
                });
                if let Some(outcome) = &group.outcome {
                    from["outcome"] = json!(outcome);
                }
                let mut helios = ObjectMap::new();
                helios.insert("kind".into(), definition.kind.as_str().into());
                helios.insert("level".into(), Value::Integer(self.level as i64));
                helios.insert("revision".into(), Value::Integer(group.told as i64));
                helios.insert("is_open".into(), Value::Boolean(telling.open));
                helios.insert("key".into(), from_json(&key));
                helios.insert("derived_from".into(), from_json(&from));
                event.insert(helios_ocsf::EXTENSION.into(), Value::Object(helios));
            });
            counts.made += 1;
            if !said.mapped || said.error.is_some() {
                counts.failed += 1;
            }
        }
        let columns = mapper.finish();
        RecordBatch::try_new(self.schema.clone(), columns)
            .map(Some)
            .map_err(|e| e.to_string())
    }
}

/// The object at `name`, made if it is not there or is something else.
fn object<'a>(of: &'a mut ObjectMap, name: &str) -> &'a mut ObjectMap {
    let at = of
        .entry(name.into())
        .or_insert_with(|| Value::Object(ObjectMap::new()));
    if !matches!(at, Value::Object(_)) {
        *at = Value::Object(ObjectMap::new());
    }
    match at {
        Value::Object(object) => object,
        _ => unreachable!("it was just made one"),
    }
}

fn instant(micros: i64) -> Value {
    chrono::DateTime::from_timestamp_micros(micros).map_or(Value::Null, Value::Timestamp)
}

/// What one event of a binding says. `None` where it names nothing, or
/// begins a meaning and says none.
fn said<'a>(
    binds: &crate::define::Binds,
    time: i64,
    part: impl Fn(&str) -> Option<&'a str>,
) -> Option<crate::aggregate::Said> {
    use crate::define::{ENDS, LASTS, LONGEST_LASTING, MEANS, NAME};
    let name = helios_graph::Entity::new(binds.name, part(NAME)?)?;
    let means = part(MEANS).and_then(|means| helios_graph::Entity::new(binds.means, means));
    if part(ENDS).is_some_and(|value| binds.ends.contains(value)) {
        return Some(crate::aggregate::Said {
            time,
            name,
            means,
            ends: true,
            lasting: 0,
        });
    }
    let means = means?;
    // As the event says, in seconds, where it says anything that is a
    // length of time.
    let lasting = part(LASTS)
        .and_then(|seconds| seconds.parse::<f64>().ok())
        .filter(|seconds| seconds.is_finite() && *seconds >= 1.0)
        .map_or(binds.lasts, |seconds| {
            (seconds * 1_000_000.0).min(LONGEST_LASTING as f64) as i64
        });
    Some(crate::aggregate::Said {
        time,
        name,
        means: Some(means),
        ends: false,
        lasting,
    })
}

pub(crate) fn rfc3339(micros: i64) -> Option<String> {
    chrono::DateTime::from_timestamp_micros(micros)
        .map(|at| at.to_rfc3339_opts(SecondsFormat::Micros, true))
}

/// A number as JSON has it: whole where it is whole.
fn number(value: f64) -> Json {
    if value.fract() == 0.0 && value.abs() < 9e15 {
        json!(value as i64)
    } else {
        json!(value)
    }
}

/// One of a derivation's conditions as the rule it is: one for a dataset
/// by name, in the names of its columns.
pub fn rule(
    name: &str,
    dataset: &str,
    what: &str,
    picks: &serde_yaml_ng::Value,
) -> Result<helios_detect::Rule, String> {
    use serde_yaml_ng::{Mapping, Value};
    let mut logsource = Mapping::new();
    logsource.insert("product".into(), helios_detect::NATIVE.into());
    logsource.insert("service".into(), dataset.into());
    let mut document = Mapping::new();
    document.insert("title".into(), name.into());
    document.insert("logsource".into(), Value::Mapping(logsource));
    document.insert("detection".into(), picks.clone());
    let text = serde_yaml_ng::to_string(&document).map_err(|e| format!("{what}: {e}"))?;
    let mut rules = helios_detect::parse(&text).map_err(|why| format!("{what}: {why}"))?;
    Ok(rules.remove(0))
}
