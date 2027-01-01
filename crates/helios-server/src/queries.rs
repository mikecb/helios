//! What was asked of Helios, and by whom (DESIGN 14).
//!
//! Where Helios knows people, every query is a row of the table
//! `queries`: who asked, by what way in, what, which datasets it read,
//! and whom it named. A question that was refused is a row too. The
//! table is one of Helios's own, written and kept as the table of signals
//! is, and is not among the events: asking does not change what is asked
//! about.
//!
//! Whom a query is *about* is read from its text: an entity written
//! whole (`user:ana`), or the name of an entity the file of people says
//! somebody is, in quotes. A query that reads of somebody without naming
//! them (every row of a table) is about nobody here, and `read` says
//! what it touched.

use std::collections::BTreeSet;
use std::sync::Arc;

use arrow::array::TimestampMicrosecondArray;
use arrow::array::{ArrayRef, Int64Array, ListBuilder, StringArray, StringBuilder};
use arrow::datatypes::{DataType, Field, Fields, TimeUnit};
use helios_store::QUERIES;

use crate::people::{People, Who};
use crate::process::Core;

/// The zone a time is kept in, as every table of Helios's names it.
const UTC: &str = "+00:00";

/// The ways in.
pub(crate) const HTTP: &str = "http";
pub(crate) const MCP: &str = "mcp";
pub(crate) const AGENT: &str = "agent";

/// How a question ended.
pub(crate) const ANSWERED: &str = "answered";
pub(crate) const REFUSED: &str = "refused";
pub(crate) const FAILED: &str = "failed";

/// The longest text kept of one question.
const LONGEST: usize = 16 * 1024;
/// The most entities one question is said to be about.
const MOST_ABOUT: usize = 32;

/// The columns of the table `queries`.
pub fn fields() -> Fields {
    let text = |name: &str| Field::new(name, DataType::Utf8, false);
    let list = |name: &str| {
        Field::new(
            name,
            DataType::List(Arc::new(Field::new("element", DataType::Utf8, true))),
            true,
        )
    };
    Fields::from(vec![
        Field::new(
            "time",
            DataType::Timestamp(TimeUnit::Microsecond, Some(UTC.into())),
            false,
        ),
        // Who asked: a person's name, `operator`, or `anyone`.
        text("by"),
        // The way in: `http`, `mcp`, or `agent` for a run somebody asked for.
        text("via"),
        // What kind of question: `query` for SQL, and otherwise its name.
        text("asked"),
        // The question itself: the SQL, or what it was asked with.
        text("text"),
        // The datasets it read, by the names their rules go by.
        list("read"),
        // The entities it named.
        list("about"),
        // `answered`, `refused` or `failed`.
        text("outcome"),
        Field::new("rows", DataType::Int64, true),
        Field::new("took_ms", DataType::Int64, false),
    ])
}

/// One question, as it is kept.
pub(crate) struct Asked<'a> {
    pub who: &'a Who,
    pub via: &'a str,
    pub asked: &'a str,
    pub text: &'a str,
    pub read: Vec<String>,
    pub about: Vec<String>,
    pub outcome: &'a str,
    pub rows: Option<usize>,
    pub took_ms: u128,
}

/// The texts in single quotes in a query, with `''` read as one.
fn quoted(sql: &str) -> Vec<String> {
    let (mut found, mut chars) = (Vec::new(), sql.chars().peekable());
    while let Some(c) = chars.next() {
        if c != '\'' {
            continue;
        }
        let mut text = String::new();
        while let Some(c) = chars.next() {
            if c != '\'' {
                text.push(c);
            } else if chars.peek() == Some(&'\'') {
                chars.next();
                text.push('\'');
            } else {
                break;
            }
        }
        found.push(text);
    }
    found
}

/// The entities some texts name: one written whole, or the name of one
/// somebody is.
pub(crate) fn about<'a>(people: &People, texts: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut found = BTreeSet::new();
    for text in texts {
        if let Ok(entity) = helios_graph::Entity::parse(text) {
            found.insert(entity.to_string());
            continue;
        }
        for entity in people.entities() {
            if entity.split_once(':').is_some_and(|(_, name)| name == text) {
                found.insert(entity.to_string());
            }
        }
    }
    found.into_iter().take(MOST_ABOUT).collect()
}

/// The entities a query's text names.
pub(crate) fn about_sql(people: &People, sql: &str) -> Vec<String> {
    let texts = quoted(sql);
    about(people, texts.iter().map(String::as_str))
}

/// Keeps one question, where questions are kept. A question that cannot
/// be kept is said in the log and does not fail the asking.
pub(crate) fn note(core: &Core, asked: Asked<'_>) {
    let Some(schema) = core.store.schema(QUERIES) else {
        return;
    };
    let list = |values: &[String]| -> ArrayRef {
        let mut builder = ListBuilder::new(StringBuilder::new());
        for value in values {
            builder.values().append_value(value);
        }
        builder.append(true);
        Arc::new(builder.finish())
    };
    let mut text = asked.text;
    if text.len() > LONGEST {
        let mut end = LONGEST;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text = &text[..end];
    }
    let one = |value: &str| -> ArrayRef { Arc::new(StringArray::from(vec![value])) };
    let columns: Vec<ArrayRef> = vec![
        Arc::new(
            TimestampMicrosecondArray::from(vec![helios_types::now_micros()]).with_timezone(UTC),
        ),
        one(asked.who.name()),
        one(asked.via),
        one(asked.asked),
        one(text),
        list(&asked.read),
        list(&asked.about),
        one(asked.outcome),
        Arc::new(Int64Array::from(vec![asked.rows.map(|rows| rows as i64)])),
        Arc::new(Int64Array::from(vec![
            asked.took_ms.min(i64::MAX as u128) as i64
        ])),
    ];
    let kept = helios_store::conform(&fields(), &columns, &schema)
        .and_then(|batch| core.store.append(None, vec![(QUERIES.to_string(), batch)]));
    if let Err(e) = kept {
        tracing::error!(error = %format!("{e:#}"), "a question asked could not be recorded");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whom_a_query_names_is_read_from_what_it_quotes() {
        let people = People::read(
            br#"{"people": [
                {"name": "ana", "token_sha256": "0000000000000000000000000000000000000000000000000000000000000001", "is": ["user:ana", "user:ana-admin"]},
                {"name": "ben", "token_sha256": "0000000000000000000000000000000000000000000000000000000000000002", "is": ["user:ben", "address:203.0.113.9"]}
            ]}"#,
        )
        .unwrap();
        assert_eq!(
            quoted("SELECT 'a', 'it''s' FROM t WHERE x = '' AND y = 'open"),
            ["a", "it's", "", "open"]
        );
        let sql =
            "SELECT * FROM sshd WHERE \"user\".name = 'ben' OR src_endpoint.ip = '203.0.113.9'";
        assert_eq!(about_sql(&people, sql), ["address:203.0.113.9", "user:ben"]);
        // One written whole is named whoever it is; a name not in quotes,
        // or of nobody, names nobody.
        assert_eq!(
            about_sql(&people, "SELECT 'host:web-1', ana, 'carol' FROM t"),
            ["host:web-1"]
        );
        assert!(about_sql(&people, "SELECT count(*) FROM sshd").is_empty());
    }
}
