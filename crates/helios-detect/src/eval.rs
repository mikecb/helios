//! Running the rules of a dataset over a batch of its events.
//!
//! The batch is the same thing whether it was just made of records or was
//! read back from the table, so a rule says of an event what it will say of
//! it again in a replay.

use std::borrow::Cow;
use std::net::IpAddr;

use arrow::array::{Array, AsArray, RecordBatch};
use arrow::compute::cast;
use arrow::datatypes::{DataType, Float64Type, Int64Type, TimeUnit, TimestampMicrosecondType};
use serde_json::Value;

use crate::compile::{Atom, Cmp, Cond, Expr, Matcher, Place, Test};
use crate::pattern::Mode;

/// One value of an event, at some place in it.
#[derive(Debug, Clone)]
enum Leaf<'a> {
    Str(Cow<'a, str>),
    Int(i64),
    Float(f64),
    Bool(bool),
}

impl Leaf<'_> {
    fn text(&self) -> Cow<'_, str> {
        match self {
            Leaf::Str(s) => Cow::Borrowed(s.as_ref()),
            Leaf::Int(i) => Cow::Owned(i.to_string()),
            Leaf::Float(f) => Cow::Owned(f.to_string()),
            Leaf::Bool(b) => Cow::Borrowed(if *b { "true" } else { "false" }),
        }
    }

    fn number(&self) -> Option<f64> {
        match self {
            Leaf::Int(i) => Some(*i as f64),
            Leaf::Float(f) => Some(*f),
            Leaf::Str(s) => s.trim().parse().ok(),
            Leaf::Bool(_) => None,
        }
    }
}

/// The values at one place, each with the row it is of, rows ascending.
type Values<'a> = Vec<(u32, Leaf<'a>)>;

/// No row: an element of a list that no row holds.
const NONE: u32 = u32::MAX;

/// One bit to a row.
#[derive(Debug, Clone)]
struct Bits {
    words: Vec<u64>,
    len: usize,
}

impl Bits {
    fn new(len: usize) -> Self {
        Self {
            words: vec![0; len.div_ceil(64)],
            len,
        }
    }

    fn set(&mut self, at: u32) {
        self.words[at as usize / 64] |= 1 << (at % 64);
    }

    fn get(&self, at: u32) -> bool {
        self.words[at as usize / 64] & (1 << (at % 64)) != 0
    }

    fn and(mut self, other: &Bits) -> Self {
        for (word, other) in self.words.iter_mut().zip(&other.words) {
            *word &= other;
        }
        self
    }

    fn or(mut self, other: &Bits) -> Self {
        for (word, other) in self.words.iter_mut().zip(&other.words) {
            *word |= other;
        }
        self
    }

    fn not(mut self) -> Self {
        for word in &mut self.words {
            *word = !*word;
        }
        // The bits past the last row stay clear.
        if !self.len.is_multiple_of(64)
            && let Some(last) = self.words.last_mut()
        {
            *last &= (1 << (self.len % 64)) - 1;
        }
        self
    }

    fn ones(&self) -> Vec<u32> {
        let mut out = Vec::new();
        for (at, &word) in self.words.iter().enumerate() {
            let mut word = word;
            while word != 0 {
                out.push(at as u32 * 64 + word.trailing_zeros());
                word &= word - 1;
            }
        }
        out
    }
}

/// The values of a column, down a path through objects and lists.
fn walk<'a>(array: &'a dyn Array, path: &[String], rows: Cow<'_, [u32]>, out: &mut Values<'a>) {
    match array.data_type() {
        DataType::Struct(_) => {
            let object = array.as_struct();
            let Some(child) = path.first().and_then(|name| object.column_by_name(name)) else {
                return;
            };
            // Nothing is under an object that is not there.
            let rows = match object.nulls() {
                Some(nulls) => Cow::Owned(
                    rows.iter()
                        .enumerate()
                        .map(|(i, &row)| if nulls.is_valid(i) { row } else { NONE })
                        .collect(),
                ),
                None => rows,
            };
            walk(child.as_ref(), &path[1..], rows, out);
        }
        DataType::List(_) => {
            let list = array.as_list::<i32>();
            let mut under = vec![NONE; list.values().len()];
            let offsets = list.value_offsets();
            for (i, &row) in rows.iter().enumerate() {
                if row != NONE && list.is_valid(i) {
                    under[offsets[i] as usize..offsets[i + 1] as usize].fill(row);
                }
            }
            walk(list.values().as_ref(), path, Cow::Owned(under), out);
        }
        DataType::LargeList(_) => {
            let list = array.as_list::<i64>();
            let mut under = vec![NONE; list.values().len()];
            let offsets = list.value_offsets();
            for (i, &row) in rows.iter().enumerate() {
                if row != NONE && list.is_valid(i) {
                    under[offsets[i] as usize..offsets[i + 1] as usize].fill(row);
                }
            }
            walk(list.values().as_ref(), path, Cow::Owned(under), out);
        }
        _ if path.is_empty() => leaves(array, &rows, out),
        _ => {}
    }
}

/// The values of a column that holds values.
fn leaves<'a>(array: &'a dyn Array, rows: &[u32], out: &mut Values<'a>) {
    let there = |i: usize| rows[i] != NONE && array.is_valid(i);
    macro_rules! strings {
        ($strings:expr) => {{
            let strings = $strings;
            for i in (0..strings.len()).filter(|&i| there(i)) {
                out.push((rows[i], Leaf::Str(Cow::Borrowed(strings.value(i)))));
            }
        }};
    }
    match array.data_type() {
        DataType::Utf8 => strings!(array.as_string::<i32>()),
        DataType::LargeUtf8 => strings!(array.as_string::<i64>()),
        DataType::Utf8View => strings!(array.as_string_view()),
        DataType::Boolean => {
            let bools = array.as_boolean();
            for i in (0..bools.len()).filter(|&i| there(i)) {
                out.push((rows[i], Leaf::Bool(bools.value(i))));
            }
        }
        kind if kind.is_integer() => {
            // A count too large for a signed long is compared as text.
            if let Ok(longs) = cast(array, &DataType::Int64) {
                let longs = longs.as_primitive::<Int64Type>();
                for i in (0..longs.len()).filter(|&i| there(i) && longs.is_valid(i)) {
                    out.push((rows[i], Leaf::Int(longs.value(i))));
                }
            }
        }
        kind if kind.is_floating() => {
            if let Ok(floats) = cast(array, &DataType::Float64) {
                let floats = floats.as_primitive::<Float64Type>();
                for i in (0..floats.len()).filter(|&i| there(i)) {
                    out.push((rows[i], Leaf::Float(floats.value(i))));
                }
            }
        }
        DataType::Timestamp(_, _) => {
            let micros = DataType::Timestamp(TimeUnit::Microsecond, None);
            if let Ok(times) = cast(array, &micros) {
                let times = times.as_primitive::<TimestampMicrosecondType>();
                for i in (0..times.len()).filter(|&i| there(i)) {
                    if let Some(at) = chrono::DateTime::from_timestamp_micros(times.value(i)) {
                        let text = at.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
                        out.push((rows[i], Leaf::Str(Cow::Owned(text))));
                    }
                }
            }
        }
        DataType::Null => {}
        // Anything else, as it would be written.
        _ => {
            if let Ok(texts) = cast(array, &DataType::Utf8) {
                let texts = texts.as_string::<i32>();
                for i in (0..texts.len()).filter(|&i| there(i) && texts.is_valid(i)) {
                    out.push((rows[i], Leaf::Str(Cow::Owned(texts.value(i).to_string()))));
                }
            }
        }
    }
}

/// A value of a record, as the values it is: a list is each of its
/// elements, and an object is itself written out.
fn json_leaf<'a>(value: &'a Value, row: u32, out: &mut Values<'a>) {
    match value {
        Value::Null => {}
        Value::String(s) => out.push((row, Leaf::Str(Cow::Borrowed(s)))),
        Value::Bool(b) => out.push((row, Leaf::Bool(*b))),
        Value::Number(n) => match (n.as_i64(), n.as_f64()) {
            (Some(i), _) => out.push((row, Leaf::Int(i))),
            (None, Some(f)) => out.push((row, Leaf::Float(f))),
            _ => out.push((row, Leaf::Str(Cow::Owned(n.to_string())))),
        },
        Value::Array(items) => items.iter().for_each(|item| json_leaf(item, row, out)),
        Value::Object(_) => out.push((row, Leaf::Str(Cow::Owned(value.to_string())))),
    }
}

/// The values at a dotted path in a record. A key may itself hold dots, so
/// the longest key that fits is taken first; a list on the way is each of
/// its elements, or the one a number in the path picks.
fn json_at<'a>(value: &'a Value, path: &str, row: u32, out: &mut Values<'a>) {
    if path.is_empty() {
        return json_leaf(value, row, out);
    }
    match value {
        Value::Object(map) => {
            let mut end = path.len();
            loop {
                if let Some(found) = map.get(&path[..end]) {
                    let tail = path[end..].strip_prefix('.').unwrap_or(&path[end..]);
                    return json_at(found, tail, row, out);
                }
                match path[..end].rfind('.') {
                    Some(dot) => end = dot,
                    None => return,
                }
            }
        }
        Value::Array(items) => {
            let (head, tail) = path.split_once('.').unwrap_or((path, ""));
            match head.parse::<usize>() {
                Ok(index) => {
                    if let Some(item) = items.get(index) {
                        json_at(item, tail, row, out);
                    }
                }
                Err(_) => items.iter().for_each(|item| json_at(item, path, row, out)),
            }
        }
        _ => {}
    }
}

/// Every value anywhere in a record.
fn json_all<'a>(value: &'a Value, row: u32, out: &mut Values<'a>) {
    match value {
        Value::Array(items) => items.iter().for_each(|item| json_all(item, row, out)),
        Value::Object(map) => map.values().for_each(|item| json_all(item, row, out)),
        one => json_leaf(one, row, out),
    }
}

/// The records of a batch as they came, and as JSON where they are JSON.
struct Records<'a> {
    text: Vec<Option<&'a str>>,
    json: Vec<Option<Value>>,
}

fn records<'a>(batch: &'a RecordBatch, column: &str, parse: bool) -> Records<'a> {
    let mut text = vec![None; batch.num_rows()];
    if let Some(array) = batch.column_by_name(column) {
        let mut found = Values::new();
        let rows: Vec<u32> = (0..batch.num_rows() as u32).collect();
        leaves(array.as_ref(), &rows, &mut found);
        // Text columns give text that lives as long as the batch.
        for (row, leaf) in found {
            if let Leaf::Str(Cow::Borrowed(s)) = leaf {
                text[row as usize] = Some(s);
            }
        }
    }
    let json = text
        .iter()
        .map(|text| {
            let text = text.filter(|_| parse)?;
            // Only an object is a record with fields.
            text.trim_start()
                .starts_with('{')
                .then(|| serde_json::from_str(text).ok())
                .flatten()
        })
        .collect();
    Records { text, json }
}

fn compare(mode: Mode, value: &str, with: &str) -> bool {
    match mode {
        Mode::Equals => value == with,
        Mode::Contains => value.contains(with),
        Mode::StartsWith => value.starts_with(with),
        Mode::EndsWith => value.ends_with(with),
    }
}

impl Matcher {
    /// The rows of a batch each rule fires on, by the rule's number.
    pub fn matches(&self, batch: &RecordBatch) -> Vec<Vec<u32>> {
        let rows = batch.num_rows();
        if rows == 0 || self.rules.is_empty() {
            return vec![Vec::new(); self.rules.len()];
        }
        let parse = self.dataset.json && self.places.iter().any(|p| !matches!(p, Place::Column(_)));
        let records = records(batch, &self.dataset.raw_column, parse);

        // What each place holds, for every row at once.
        let values: Vec<Values<'_>> = self
            .places
            .iter()
            .map(|place| {
                let mut out = Values::new();
                match place {
                    Place::Column(path) => {
                        if let Some(top) = batch.column_by_name(&path[0]) {
                            let all: Vec<u32> = (0..rows as u32).collect();
                            walk(top.as_ref(), &path[1..], Cow::Owned(all), &mut out);
                        }
                    }
                    Place::Raw(path) => {
                        for (row, json) in records.json.iter().enumerate() {
                            if let Some(json) = json {
                                json_at(json, path, row as u32, &mut out);
                            }
                        }
                    }
                    Place::Record => {
                        // The text as it came, and each value of it too
                        // where it is JSON: a string written with escapes in
                        // the text is itself among the values.
                        for row in 0..rows {
                            if let Some(text) = records.text[row] {
                                out.push((row as u32, Leaf::Str(Cow::Borrowed(text))));
                            }
                            if let Some(json) = &records.json[row] {
                                json_all(json, row as u32, &mut out);
                            }
                        }
                    }
                }
                out
            })
            .collect();

        // Each test, for every row at once: the tests of one place share
        // one pass over its values.
        let mut hits: Vec<Bits> = self.atoms.iter().map(|_| Bits::new(rows)).collect();
        let mut by_place: Vec<Vec<usize>> = vec![Vec::new(); self.places.len()];
        for (at, atom) in self.atoms.iter().enumerate() {
            by_place[atom.place].push(at);
        }
        for (place, atoms) in by_place.iter().enumerate() {
            let simple: Vec<(usize, &Atom)> = atoms
                .iter()
                .map(|&at| (at, &self.atoms[at]))
                .filter(|(_, atom)| !matches!(atom.test, Test::Ref { .. }))
                .collect();
            let folds = simple
                .iter()
                .any(|(_, atom)| matches!(&atom.test, Test::Str(test) if test.folds()));
            let texts = simple
                .iter()
                .any(|(_, atom)| matches!(atom.test, Test::Str(_) | Test::Re(_) | Test::Cidr(_)));
            for (row, leaf) in &values[place] {
                let text = if texts {
                    leaf.text()
                } else {
                    Cow::Borrowed("")
                };
                let lower = if folds {
                    text.to_lowercase()
                } else {
                    String::new()
                };
                for &(at, atom) in &simple {
                    if hits[at].get(*row) {
                        continue;
                    }
                    let hit = match &atom.test {
                        Test::Str(test) => test.matches(&text, &lower),
                        Test::Re(regex) => regex.is_match(&text),
                        Test::Cidr(net) => text
                            .trim()
                            .parse::<IpAddr>()
                            .is_ok_and(|ip| net.contains(&ip)),
                        Test::Num(cmp, with) => leaf.number().is_some_and(|v| match cmp {
                            Cmp::Eq => v == *with,
                            Cmp::Lt => v < *with,
                            Cmp::Lte => v <= *with,
                            Cmp::Gt => v > *with,
                            Cmp::Gte => v >= *with,
                        }),
                        Test::Bool(with) => match leaf {
                            Leaf::Bool(b) => b == with,
                            Leaf::Str(s) => {
                                s.eq_ignore_ascii_case(if *with { "true" } else { "false" })
                            }
                            _ => false,
                        },
                        Test::Present => true,
                        Test::Ref { .. } => unreachable!("kept apart"),
                    };
                    if hit {
                        hits[at].set(*row);
                    }
                }
            }
            // A value compared with another place of the same event.
            for &at in atoms {
                let Test::Ref { other, mode, cased } = &self.atoms[at].test else {
                    continue;
                };
                let fold = |leaf: &Leaf<'_>| match cased {
                    true => leaf.text().into_owned(),
                    false => leaf.text().to_lowercase(),
                };
                let (mine, theirs) = (&values[place], &values[*other]);
                let mut from = 0;
                for (row, leaf) in mine {
                    while from < theirs.len() && theirs[from].0 < *row {
                        from += 1;
                    }
                    let value = fold(leaf);
                    let found = theirs[from..]
                        .iter()
                        .take_while(|(their_row, _)| their_row == row)
                        .any(|(_, with)| compare(*mode, &value, &fold(with)));
                    if found {
                        hits[at].set(*row);
                    }
                }
            }
        }

        fn eval(expr: &Expr, hits: &[Bits], rows: usize) -> Bits {
            match expr {
                Expr::Atom(at) => hits[*at].clone(),
                Expr::Not(inner) => eval(inner, hits, rows).not(),
                Expr::And(all) => all.iter().fold(Bits::new(rows).not(), |so_far, one| {
                    so_far.and(&eval(one, hits, rows))
                }),
                Expr::Or(all) => all.iter().fold(Bits::new(rows), |so_far, one| {
                    so_far.or(&eval(one, hits, rows))
                }),
            }
        }
        fn combine(cond: &Cond, selections: &[Bits], rows: usize) -> Bits {
            match cond {
                Cond::Selection(at) => selections[*at].clone(),
                Cond::Not(inner) => combine(inner, selections, rows).not(),
                Cond::And(all) => all.iter().fold(Bits::new(rows).not(), |so_far, one| {
                    so_far.and(&combine(one, selections, rows))
                }),
                Cond::Or(all) => all.iter().fold(Bits::new(rows), |so_far, one| {
                    so_far.or(&combine(one, selections, rows))
                }),
            }
        }
        self.rules
            .iter()
            .map(|rule| {
                let selections: Vec<Bits> = rule
                    .selections
                    .iter()
                    .map(|selection| eval(selection, &hits, rows))
                    .collect();
                combine(&rule.condition, &selections, rows).ones()
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bits_keep_to_their_rows() {
        let mut bits = Bits::new(70);
        bits.set(0);
        bits.set(69);
        assert_eq!(bits.ones(), [0, 69]);
        let all = Bits::new(70).not();
        assert_eq!(all.ones().len(), 70);
        assert_eq!(bits.clone().not().ones().len(), 68);
        assert_eq!(bits.clone().and(&all).ones(), [0, 69]);
        assert_eq!(Bits::new(64).not().ones().len(), 64);
        assert_eq!(Bits::new(0).not().ones(), [] as [u32; 0]);
    }

    #[test]
    fn a_path_into_a_record_finds_every_value_it_could_mean() {
        let doc: Value = serde_json::from_str(
            r#"{"a":{"b":"x","n":3,"list":[{"k":"v"},{"k":"w"},2]},"a.b":"dotted","t":true,
                "z":null,"o":{"p":1}}"#,
        )
        .unwrap();
        let at = |path: &str| {
            let mut out = Values::new();
            json_at(&doc, path, 0, &mut out);
            out.iter()
                .map(|(_, leaf)| leaf.text().into_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(at("a.n"), ["3"]);
        // The whole key wins over splitting it.
        assert_eq!(at("a.b"), ["dotted"]);
        // A list on the way is each of its elements; a number picks one.
        assert_eq!(at("a.list.k"), ["v", "w"]);
        assert_eq!(at("a.list.1.k"), ["w"]);
        assert_eq!(at("a.list.2"), ["2"]);
        assert_eq!(at("t"), ["true"]);
        assert_eq!(at("z"), [] as [&str; 0]);
        assert_eq!(at("missing.x"), [] as [&str; 0]);
        assert_eq!(at("o"), [r#"{"p":1}"#]);
        let mut all = Values::new();
        json_all(&doc, 0, &mut all);
        assert_eq!(all.len(), 8);
    }
}
