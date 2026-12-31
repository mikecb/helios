//! What matching costs: timing a matcher on one core, and rules made up in
//! number to time it with.

use std::borrow::Cow;
use std::time::Instant;

use arrow::array::RecordBatch;
use arrow::datatypes::{DataType, Fields};

use crate::compile::Matcher;
use crate::eval::{Leaf, Values, walk};
use crate::sigma::Rule;

/// What a timing found.
#[derive(Debug, Clone)]
pub struct Measured {
    pub rules: usize,
    /// The distinct tests the rules come to, and the places they look.
    pub tests: usize,
    pub places: usize,
    /// How long the tests took to arrange, once.
    pub arrange_seconds: f64,
    pub events: usize,
    pub seconds: f64,
    /// How many times a rule fired.
    pub fired: usize,
}

/// Runs a matcher over a batch again and again, until so many events.
pub fn measure(matcher: &Matcher, batch: &RecordBatch, events: usize) -> Measured {
    let started = Instant::now();
    // The first use arranges the tests; it is timed apart.
    std::hint::black_box(matcher.matches(&batch.slice(0, batch.num_rows().min(1))));
    let arrange_seconds = started.elapsed().as_secs_f64();

    let (mut done, mut fired) = (0, 0);
    let started = Instant::now();
    while done < events && batch.num_rows() > 0 {
        let hits = std::hint::black_box(matcher.matches(batch));
        fired += hits.iter().map(Vec::len).sum::<usize>();
        done += batch.num_rows();
    }
    Measured {
        rules: matcher.len(),
        tests: matcher.tests(),
        places: matcher.places(),
        arrange_seconds,
        events: done,
        seconds: started.elapsed().as_secs_f64(),
        fired,
    }
}

/// The columns of text a batch has, outside lists, each with how many of
/// its values are there and one of them.
fn text_columns(batch: &RecordBatch) -> Vec<(Vec<String>, usize, String)> {
    fn paths(fields: &Fields, under: &[String], out: &mut Vec<Vec<String>>) {
        for field in fields {
            let mut path = under.to_vec();
            path.push(field.name().clone());
            match field.data_type() {
                DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View => out.push(path),
                DataType::Struct(children) => paths(children, &path, out),
                _ => {}
            }
        }
    }
    let mut all = Vec::new();
    paths(batch.schema().fields(), &[], &mut all);
    let rows: Vec<u32> = (0..batch.num_rows() as u32).collect();
    all.into_iter()
        .filter_map(|path| {
            let mut values = Values::new();
            let top = batch.column_by_name(&path[0])?;
            walk(top.as_ref(), &path[1..], Cow::Borrowed(&rows), &mut values);
            let one = values.iter().find_map(|(_, leaf)| match leaf {
                Leaf::Str(text) if !text.is_empty() => Some(text.to_string()),
                _ => None,
            })?;
            Some((path, values.len(), one))
        })
        .collect()
}

/// Rules made up to time a matcher with: `count` of them, in the dataset's
/// own columns, none like another. Each looks in the three columns of text
/// most often filled for a string that begins as a real value does and then
/// does not go on as one, so that the matcher is led some way before it
/// finds nothing, as with real rules and ordinary events.
pub fn made_up(dataset: &str, batch: &RecordBatch, count: usize) -> Vec<Rule> {
    let mut columns = text_columns(batch);
    // The record itself and what a mapping left are not what rules name.
    columns.retain(|(path, _, _)| !matches!(path[0].as_str(), "raw_data" | "unmapped"));
    columns.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    columns.truncate(3);
    let plain = |value: &str| -> String {
        let kept: String = value
            .chars()
            .filter(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ' '))
            .take(6)
            .collect();
        kept.trim().to_string()
    };

    let mut rules = Vec::with_capacity(count);
    for i in 0..count {
        let mut detection = String::new();
        let mut names = Vec::new();
        for (at, (path, _, value)) in columns.iter().enumerate() {
            let (modifier, needle) = match (i + at) % 4 {
                0 => ("", format!("{}{i}", plain(value))),
                1 => ("|contains", format!("{}-{i}-", plain(value))),
                2 => ("|startswith", format!("{}{i}", plain(value))),
                _ => ("|endswith", format!("{i}{}", plain(value))),
            };
            detection.push_str(&format!(
                "  s{at}:\n    {}{modifier}: '{needle}'\n",
                path.join(".")
            ));
            names.push(format!("s{at}"));
        }
        if i % 4 == 0 || names.is_empty() {
            detection.push_str(&format!("  keywords:\n    - 'made up {i} '\n"));
            names.push("keywords".to_string());
        }
        let text = format!(
            "title: Made up {i}\nlogsource:\n  product: helios\n  service: {dataset}\n\
             detection:\n{detection}  condition: {}\n",
            names.join(" or ")
        );
        let rule = crate::sigma::parse(&text)
            .expect("a made-up rule is a rule")
            .remove(0);
        rules.push(rule);
    }
    rules
}
