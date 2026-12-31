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

use crate::compile::{Cmp, Compiled, Cond, Expr, Matcher, Place, Test};
use crate::pattern::Mode;
use crate::record::{Tree, Wanted};

/// One value of an event, at some place in it.
#[derive(Debug, Clone)]
pub(crate) enum Leaf<'a> {
    Str(Cow<'a, str>),
    Int(i64),
    Float(f64),
    Bool(bool),
    /// Something that is there and is not a value: an object in a record.
    Other,
}

impl Leaf<'_> {
    pub(crate) fn text(&self) -> Cow<'_, str> {
        match self {
            Leaf::Str(s) => Cow::Borrowed(s.as_ref()),
            Leaf::Int(i) => Cow::Owned(i.to_string()),
            Leaf::Float(f) => Cow::Owned(f.to_string()),
            Leaf::Bool(b) => Cow::Borrowed(if *b { "true" } else { "false" }),
            Leaf::Other => Cow::Borrowed(""),
        }
    }

    pub(crate) fn number(&self) -> Option<f64> {
        match self {
            Leaf::Int(i) => Some(*i as f64),
            Leaf::Float(f) => Some(*f),
            Leaf::Str(s) => s.trim().parse().ok(),
            Leaf::Bool(_) | Leaf::Other => None,
        }
    }
}

/// The values at one place, each with the row it is of, rows ascending.
pub(crate) type Values<'a> = Vec<(u32, Leaf<'a>)>;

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

    /// These bits, or `None` if none is set.
    fn some(self) -> Option<Self> {
        self.words.iter().any(|word| *word != 0).then_some(self)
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
pub(crate) fn walk<'a>(
    array: &'a dyn Array,
    path: &[String],
    rows: Cow<'_, [u32]>,
    out: &mut Values<'a>,
) {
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

/// The records of a batch, as the text each came as.
fn records<'a>(batch: &'a RecordBatch, column: &str) -> Vec<Option<&'a str>> {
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
    text
}

fn compare(mode: Mode, value: &str, with: &str) -> bool {
    match mode {
        Mode::Equals => value == with,
        Mode::Contains => value.contains(with),
        Mode::StartsWith => value.starts_with(with),
        Mode::EndsWith => value.ends_with(with),
    }
}

/// Whether one value passes one test, taken alone.
pub(crate) fn passes(test: &Test, leaf: &Leaf<'_>, text: &str, lower: &str) -> bool {
    // What is not a value is there, and is nothing else.
    if matches!(leaf, Leaf::Other) {
        return matches!(test, Test::Present);
    }
    match test {
        Test::Str(test) => test.matches(text, lower),
        Test::Re(regex) => regex.is_match(text),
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
            Leaf::Str(s) => s.eq_ignore_ascii_case(if *with { "true" } else { "false" }),
            _ => false,
        },
        Test::Present => true,
        // Needs the other place too: see `refs`.
        Test::Ref { .. } => false,
    }
}

/// A value in lower case, without a copy where it already is.
pub(crate) fn lowered(text: &str) -> Cow<'_, str> {
    if text.bytes().any(|b| b.is_ascii_uppercase() || b >= 0x80) {
        Cow::Owned(text.to_lowercase())
    } else {
        Cow::Borrowed(text)
    }
}

impl Matcher {
    /// The rows of a batch each rule fires on, by the rule's number.
    pub fn matches(&self, batch: &RecordBatch) -> Vec<Vec<u32>> {
        self.run(batch, true)
    }

    /// The same, with every test made on its own: what [`matches`] must
    /// agree with, kept to be checked against and not to be used.
    ///
    /// [`matches`]: Self::matches
    #[doc(hidden)]
    pub fn matches_one_by_one(&self, batch: &RecordBatch) -> Vec<Vec<u32>> {
        self.run(batch, false)
    }

    fn run(&self, batch: &RecordBatch, together: bool) -> Vec<Vec<u32>> {
        let rows = batch.num_rows();
        if rows == 0 || self.rules.is_empty() {
            return vec![Vec::new(); self.rules.len()];
        }
        // What each place holds, for every row at once.
        let mut values: Vec<Values<'_>> = vec![Values::new(); self.places.len()];
        let mut wanted = Wanted {
            paths: Vec::new(),
            all: None,
        };
        for (at, place) in self.places.iter().enumerate() {
            match place {
                Place::Column(path) => {
                    if let Some(top) = batch.column_by_name(&path[0]) {
                        let all: Vec<u32> = (0..rows as u32).collect();
                        walk(top.as_ref(), &path[1..], Cow::Owned(all), &mut values[at]);
                    }
                }
                Place::Raw(path) => wanted.paths.push((path, at)),
                Place::Record => wanted.all = Some(at),
            }
        }
        if !wanted.paths.is_empty() || wanted.all.is_some() {
            let records = records(batch, &self.dataset.raw_column);
            for (row, text) in records.iter().enumerate() {
                let (row, Some(text)) = (row as u32, *text) else {
                    continue;
                };
                // The text as it came, and each value of it too where it is
                // JSON: a string written with escapes in the text is itself
                // among the values.
                if let Some(all) = wanted.all {
                    values[all].push((row, Leaf::Str(Cow::Borrowed(text))));
                }
                if !self.dataset.json {
                    continue;
                }
                if together {
                    crate::record::read(text, row, &wanted, &mut values);
                } else if let Some(tree) = Tree::of(text) {
                    for (path, at) in &wanted.paths {
                        tree.at(path, row, &mut values[*at]);
                    }
                    if let Some(all) = wanted.all {
                        tree.all(row, &mut values[all]);
                    }
                }
            }
        }

        let mut hits = Hits::new(self.atoms.len(), rows);
        if together {
            self.plan().run(&self.atoms, &values, &mut hits);
        } else {
            self.one_by_one(&values, &mut hits);
        }
        self.refs(&values, &mut hits);

        if together {
            // Most rules fire on nothing in most batches, and are let go at
            // the first selection that found nothing.
            self.rules
                .iter()
                .map(|rule| {
                    let mut worked = vec![None; rule.selections.len()];
                    combine_lazily(&rule.condition, rule, &mut worked, &hits)
                        .map(|bits| bits.ones())
                        .unwrap_or_default()
                })
                .collect()
        } else {
            self.rules
                .iter()
                .map(|rule| {
                    let selections: Vec<Bits> = rule
                        .selections
                        .iter()
                        .map(|selection| eval(selection, &hits))
                        .collect();
                    combine(&rule.condition, &selections, rows).ones()
                })
                .collect()
        }
    }

    /// Each test on each value of its place, one at a time.
    fn one_by_one(&self, values: &[Values<'_>], hits: &mut Hits) {
        for (at, atom) in self.atoms.iter().enumerate() {
            for (row, leaf) in &values[atom.place] {
                let text = leaf.text();
                let lower = text.to_lowercase();
                if passes(&atom.test, leaf, &text, &lower) {
                    hits.set(at, *row);
                }
            }
        }
    }

    /// The tests that compare a value with another place of the same event.
    fn refs(&self, values: &[Values<'_>], hits: &mut Hits) {
        for (at, atom) in self.atoms.iter().enumerate() {
            let Test::Ref { other, mode, cased } = &atom.test else {
                continue;
            };
            let is_value = |leaf: &Leaf<'_>| !matches!(leaf, Leaf::Other);
            let fold = |leaf: &Leaf<'_>| match cased {
                true => leaf.text().into_owned(),
                false => leaf.text().to_lowercase(),
            };
            let (mine, theirs) = (&values[atom.place], &values[*other]);
            let mut from = 0;
            for (row, leaf) in mine.iter().filter(|(_, leaf)| is_value(leaf)) {
                while from < theirs.len() && theirs[from].0 < *row {
                    from += 1;
                }
                let value = fold(leaf);
                let found = theirs[from..]
                    .iter()
                    .take_while(|(their_row, _)| their_row == row)
                    .any(|(_, with)| is_value(with) && compare(*mode, &value, &fold(with)));
                if found {
                    hits.set(at, *row);
                }
            }
        }
    }
}

/// Which rows each test passed on. Most tests pass on no row of a batch, and
/// those are given no bits at all.
pub(crate) struct Hits {
    rows: usize,
    bits: Vec<Option<Bits>>,
}

impl Hits {
    fn new(atoms: usize, rows: usize) -> Self {
        Self {
            rows,
            bits: vec![None; atoms],
        }
    }

    pub(crate) fn set(&mut self, atom: usize, row: u32) {
        let rows = self.rows;
        self.bits[atom]
            .get_or_insert_with(|| Bits::new(rows))
            .set(row);
    }

    pub(crate) fn has(&self, atom: usize, row: u32) -> bool {
        self.bits[atom].as_ref().is_some_and(|bits| bits.get(row))
    }
}

fn eval(expr: &Expr, hits: &Hits) -> Bits {
    let rows = hits.rows;
    match expr {
        Expr::Atom(at) => hits.bits[*at].clone().unwrap_or_else(|| Bits::new(rows)),
        Expr::Not(inner) => eval(inner, hits).not(),
        Expr::And(all) => all.iter().fold(Bits::new(rows).not(), |so_far, one| {
            so_far.and(&eval(one, hits))
        }),
        Expr::Or(all) => all
            .iter()
            .fold(Bits::new(rows), |so_far, one| so_far.or(&eval(one, hits))),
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

/// The same as [`eval`], where no rows at all is `None` and costs nothing:
/// an `and` stops at the first part that found none.
fn eval_lazily(expr: &Expr, hits: &Hits) -> Option<Bits> {
    match expr {
        Expr::Atom(at) => hits.bits[*at].clone(),
        Expr::Not(inner) => match eval_lazily(inner, hits) {
            None => Some(Bits::new(hits.rows).not()),
            Some(bits) => bits.not().some(),
        },
        Expr::And(all) => {
            // A test that passed nowhere settles it before anything is built.
            let settled = all
                .iter()
                .any(|one| matches!(one, Expr::Atom(at) if hits.bits[*at].is_none()));
            if settled {
                return None;
            }
            let mut so_far: Option<Bits> = None;
            for one in all {
                let bits = eval_lazily(one, hits)?;
                so_far = Some(match so_far {
                    None => bits,
                    Some(before) => before.and(&bits).some()?,
                });
            }
            so_far.or_else(|| Some(Bits::new(hits.rows).not()))
        }
        Expr::Or(all) => {
            all.iter()
                .fold(None, |so_far, one| match (so_far, eval_lazily(one, hits)) {
                    (None, found) => found,
                    (so_far, None) => so_far,
                    (Some(before), Some(bits)) => Some(before.or(&bits)),
                })
        }
    }
}

/// A condition over selections, each worked out when it is first needed and
/// not again.
fn combine_lazily(
    cond: &Cond,
    rule: &Compiled,
    worked: &mut Vec<Option<Option<Bits>>>,
    hits: &Hits,
) -> Option<Bits> {
    match cond {
        Cond::Selection(at) => worked[*at]
            .get_or_insert_with(|| eval_lazily(&rule.selections[*at], hits))
            .clone(),
        Cond::Not(inner) => match combine_lazily(inner, rule, worked, hits) {
            None => Some(Bits::new(hits.rows).not()),
            Some(bits) => bits.not().some(),
        },
        Cond::And(all) => {
            let mut so_far: Option<Bits> = None;
            for one in all {
                let bits = combine_lazily(one, rule, worked, hits)?;
                so_far = Some(match so_far {
                    None => bits,
                    Some(before) => before.and(&bits).some()?,
                });
            }
            so_far.or_else(|| Some(Bits::new(hits.rows).not()))
        }
        Cond::Or(all) => {
            let mut so_far: Option<Bits> = None;
            for one in all {
                so_far = match (so_far, combine_lazily(one, rule, worked, hits)) {
                    (None, found) => found,
                    (so_far, None) => so_far,
                    (Some(before), Some(bits)) => Some(before.or(&bits)),
                };
            }
            so_far
        }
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
}
