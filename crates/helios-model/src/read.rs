//! From events to what each entity did, in order.

use std::collections::{BTreeSet, HashMap};

use arrow::array::RecordBatch;
use helios_derive::read;
use helios_detect::{Dataset, Matcher, Place};

use crate::define::{Definition, Kind, Part};

/// The column every event's time is in.
pub const TIME: &str = "time";
/// What stands for a part an event has nothing of.
pub const NOTHING: &str = "-";
/// What `since_last` is for the first thing of an entity that was read.
pub const FIRST: &str = "first";
/// The most of a text an embedding model weighs, in characters: what is
/// past that is left off.
pub const MOST_OF_A_TEXT: usize = 512;

/// Texts, each kept once and known by a number.
#[derive(Debug, Default, Clone)]
pub struct Names {
    names: Vec<String>,
    numbers: HashMap<String, u32>,
}

impl Names {
    pub fn number(&mut self, name: &str) -> u32 {
        if let Some(&number) = self.numbers.get(name) {
            return number;
        }
        let number = self.names.len() as u32;
        self.names.push(name.to_string());
        self.numbers.insert(name.to_string(), number);
        number
    }

    pub fn name(&self, number: u32) -> &str {
        self.names.get(number as usize).map_or("?", String::as_str)
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// Every one of them, each where its number says.
    pub fn all(&self) -> &[String] {
        &self.names
    }
}

enum Read {
    Text(Vec<String>),
    Number(Vec<String>, Vec<f64>),
    /// Not read from an event: put in once the order is known.
    SinceLast,
}

/// What reads a model's events out of batches of its dataset.
pub struct Reader {
    matcher: Option<Matcher>,
    entity: Vec<String>,
    kind: String,
    parts: Vec<Read>,
    /// Where the text an embedding model weighs is. With it, an event is
    /// what that text is, and one without it is not read.
    value: Option<Vec<String>>,
    since_last: Option<Vec<i64>>,
    columns: BTreeSet<String>,
}

/// What was read: for each event taken, who, when, and what it is called
/// but for how long it was since the last.
#[derive(Debug, Default, Clone)]
pub struct Calls {
    pub entities: Names,
    partial: Names,
    rows: Vec<(u32, i64, u32)>,
}

/// What each entity did, in the order it did it.
#[derive(Debug, Default, Clone)]
pub struct Sequences {
    pub entities: Names,
    pub symbols: Names,
    pub each: Vec<Sequence>,
}

#[derive(Debug, Default, Clone)]
pub struct Sequence {
    pub entity: u32,
    pub times: Vec<i64>,
    pub symbols: Vec<u32>,
}

/// Reads rows of the table of edges for a link model: each of its
/// derivation's, and of the outcome it asks for, is something its subject
/// did, called by its object. Says how many rows were not edges at all.
pub fn edges(
    definition: &Definition,
    rows: &RecordBatch,
    calls: &mut Calls,
) -> Result<u64, String> {
    let Some(of) = &definition.of_edge else {
        return Err("it was not read with its pack, and does not know its edges".to_string());
    };
    let (rows, not_edges) = helios_graph::rows(rows)?;
    for row in rows {
        if row.derivation != of.derivation {
            continue;
        }
        if definition
            .outcome
            .as_deref()
            .is_some_and(|outcome| outcome != row.outcome.as_str())
        {
            continue;
        }
        calls.push(&row.subject.to_string(), row.first, &row.object.to_string());
    }
    Ok(not_edges)
}

fn under(value: f64, lines: &[f64]) -> String {
    match lines.iter().find(|line| value < **line) {
        Some(line) => format!("<{line}"),
        None => format!("{}+", lines.last().copied().unwrap_or(0.0)),
    }
}

impl Reader {
    /// What reads a model's events from a dataset, or why it cannot: a
    /// column it names that the dataset has not, a `where` that does not
    /// hold together.
    pub fn new(name: &str, definition: &Definition, dataset: &Dataset) -> Result<Reader, String> {
        let columns = &dataset.columns;
        read::place(columns, TIME)?;
        let entity = read::place(columns, &definition.entity.is)
            .map_err(|why| format!("its entity: {why}"))?;
        let mut needed: BTreeSet<String> = [TIME.to_string(), entity[0].clone()].into();
        let mut parts = Vec::new();
        let mut since_last = None;
        let value = match (definition.kind, &definition.value) {
            (Kind::Embedding, Some(column)) => {
                let place =
                    read::place(columns, column).map_err(|why| format!("its value: {why}"))?;
                needed.insert(place[0].clone());
                Some(place)
            }
            _ => None,
        };
        for part in &definition.symbol {
            parts.push(match part {
                Part::Column(column) => {
                    let place =
                        read::place(columns, column).map_err(|why| format!("its symbol: {why}"))?;
                    needed.insert(place[0].clone());
                    Read::Text(place)
                }
                Part::Number { column, under } => {
                    let place =
                        read::place(columns, column).map_err(|why| format!("its symbol: {why}"))?;
                    if !read::is_number(columns, &place) {
                        return Err(format!("its symbol: {column} is not a number"));
                    }
                    needed.insert(place[0].clone());
                    Read::Number(place, under.clone())
                }
                Part::SinceLast { since_last: lines } => {
                    since_last = Some(lines.iter().map(|line| line.0).collect());
                    Read::SinceLast
                }
            });
        }
        let matcher = match &definition.picks {
            None => None,
            Some(picks) => {
                let rule = helios_derive::derivation::rule(name, &dataset.name, "where", picks)?;
                let mut matcher = Matcher::new(dataset.clone());
                let at = matcher.add(&rule).map_err(|why| format!("where: {why}"))?;
                for (field, place) in matcher.reads(at) {
                    match place {
                        Place::Column(path) => {
                            needed.insert(path[0].clone());
                        }
                        // The record as it came is not among what a model
                        // is given to read: it is read over weeks of
                        // events, by their columns.
                        Place::Raw(_) | Place::Record => {
                            return Err(format!(
                                "where: {field} is not a column of {}, and a model reads columns only",
                                dataset.name
                            ));
                        }
                    }
                }
                Some(matcher)
            }
        };
        Ok(Reader {
            matcher,
            entity,
            kind: definition.entity.kind.clone(),
            parts,
            value,
            since_last,
            columns: needed,
        })
    }

    /// The columns it reads, each by the name of the one at the top: all
    /// that a batch given to [`read`](Self::read) need have.
    pub fn columns(&self) -> &BTreeSet<String> {
        &self.columns
    }

    /// Takes what a batch of the dataset's events holds.
    pub fn read(&self, batch: &RecordBatch, into: &mut Calls) {
        let rows: Vec<u32> = match &self.matcher {
            Some(matcher) => matcher.matches(batch).swap_remove(0),
            None => (0..batch.num_rows() as u32).collect(),
        };
        if rows.is_empty() {
            return;
        }
        let entities = read::texts(batch, &self.entity, &rows);
        let times = read::instants(batch, &[TIME.to_string()], &rows);
        if let Some(place) = &self.value {
            let values = read::texts(batch, place, &rows);
            for ((entity, time), value) in entities.iter().zip(&times).zip(&values) {
                let (Some(entity), Some(time), Some(value)) = (entity, time, value) else {
                    continue;
                };
                let value = value.trim();
                if value.is_empty() {
                    continue;
                }
                let end = value
                    .char_indices()
                    .nth(MOST_OF_A_TEXT)
                    .map_or(value.len(), |(at, _)| at);
                into.push(&format!("{}:{entity}", self.kind), *time, &value[..end]);
            }
            return;
        }
        let parts: Vec<Vec<String>> = self
            .parts
            .iter()
            .map(|part| match part {
                Read::Text(place) => read::texts(batch, place, &rows)
                    .into_iter()
                    .map(|text| text.unwrap_or_else(|| NOTHING.to_string()))
                    .collect(),
                Read::Number(place, lines) => read::numbers(batch, place, &rows)
                    .into_iter()
                    .map(|number| match number {
                        Some(number) => under(number, lines),
                        None => NOTHING.to_string(),
                    })
                    .collect(),
                // Its place is kept, to be filled in.
                Read::SinceLast => vec!["\u{0}".to_string(); rows.len()],
            })
            .collect();
        let mut called = String::new();
        for (row, (entity, time)) in entities.iter().zip(&times).enumerate() {
            // An event that does not say who or when is nobody's.
            let (Some(entity), Some(time)) = (entity, time) else {
                continue;
            };
            called.clear();
            for (at, part) in parts.iter().enumerate() {
                if at > 0 {
                    called.push(' ');
                }
                called.push_str(&part[row]);
            }
            let entity = into.entities.number(&format!("{}:{entity}", self.kind));
            let partial = into.partial.number(&called);
            into.rows.push((entity, *time, partial));
        }
    }

    /// What each entity did in order, with how long it was since its last
    /// put in where the model's symbol has it.
    pub fn sequences(&self, calls: Calls) -> Sequences {
        calls.sequences(self.since_last.as_deref())
    }
}

/// How a length of time in microseconds is written in a symbol.
fn length(micros: i64) -> String {
    let seconds = micros / 1_000_000;
    for (unit, letter) in [(86_400, 'd'), (3_600, 'h'), (60, 'm')] {
        if seconds != 0 && seconds % unit == 0 {
            return format!("{}{letter}", seconds / unit);
        }
    }
    format!("{seconds}s")
}

impl Calls {
    /// How many events were taken.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Adds one thing an entity did, already called what it is called but
    /// for how long since its last: `\0` stands where that goes.
    pub fn push(&mut self, entity: &str, time: i64, called: &str) {
        let entity = self.entities.number(entity);
        let partial = self.partial.number(called);
        self.rows.push((entity, time, partial));
    }

    /// What each entity did in order. Things done at the same instant are
    /// in the order of what they are called, so that the same events read
    /// in another order come to the same.
    pub fn sequences(mut self, since_last: Option<&[i64]>) -> Sequences {
        let partial = &self.partial;
        self.rows.sort_unstable_by(|a, b| {
            (a.0, a.1)
                .cmp(&(b.0, b.1))
                .then_with(|| partial.name(a.2).cmp(partial.name(b.2)))
        });
        let mut symbols = Names::default();
        let mut each: Vec<Sequence> = Vec::new();
        let mut last: Option<(u32, i64)> = None;
        for (entity, time, called) in &self.rows {
            let called = self.partial.name(*called);
            let symbol = match since_last {
                None => symbols.number(called),
                Some(lines) => {
                    let since = match last {
                        Some((of, at)) if of == *entity => {
                            let gap = time - at;
                            match lines.iter().find(|line| gap < **line) {
                                Some(line) => format!("<{}", length(*line)),
                                None => format!("{}+", length(*lines.last().unwrap_or(&0))),
                            }
                        }
                        _ => FIRST.to_string(),
                    };
                    symbols.number(&called.replace('\u{0}', &since))
                }
            };
            match each.last_mut() {
                Some(sequence) if sequence.entity == *entity => {
                    sequence.times.push(*time);
                    sequence.symbols.push(symbol);
                }
                _ => each.push(Sequence {
                    entity: *entity,
                    times: vec![*time],
                    symbols: vec![symbol],
                }),
            }
            last = Some((*entity, *time));
        }
        Sequences {
            entities: self.entities,
            symbols,
            each,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_read_is_put_in_order_with_how_long_since_the_last() {
        let second = 1_000_000;
        let mut calls = Calls::default();
        // Out of order, and of two entities.
        calls.push("user:ana", 70 * second, "ask \u{0}");
        calls.push("user:ben", 5 * second, "ask \u{0}");
        calls.push("user:ana", 10 * second, "list \u{0}");
        calls.push("user:ana", 10 * second + 500_000, "ask \u{0}");
        calls.push("user:ana", 4_000 * second, "ask \u{0}");
        assert_eq!(calls.len(), 5);
        let lines = [second, 60 * second, 3_600 * second];
        let read = calls.sequences(Some(&lines));
        assert_eq!(read.each.len(), 2);
        let ana = &read.each[0];
        assert_eq!(read.entities.name(ana.entity), "user:ana");
        let said: Vec<&str> = ana.symbols.iter().map(|s| read.symbols.name(*s)).collect();
        assert_eq!(said, ["list first", "ask <1s", "ask <1m", "ask 1h+"]);
        assert!(ana.times.is_sorted());
        let ben = &read.each[1];
        assert_eq!(read.symbols.name(ben.symbols[0]), "ask first");
        // The same thing done is the same symbol, whoever did it.
        assert_eq!(read.symbols.len(), 5);
    }

    #[test]
    fn a_number_is_called_by_the_line_it_is_under() {
        assert_eq!(under(10.0, &[256.0, 1024.0]), "<256");
        assert_eq!(under(256.0, &[256.0, 1024.0]), "<1024");
        assert_eq!(under(5000.0, &[256.0, 1024.0]), "1024+");
        assert_eq!(length(60_000_000), "1m");
        assert_eq!(length(90_000_000), "90s");
    }
}
