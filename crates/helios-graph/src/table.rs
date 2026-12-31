//! The table of edges: one row for each edge in each stretch it was seen.

use std::sync::Arc;

use arrow::array::{
    Array, ArrayRef, Int64Array, RecordBatch, StringArray, TimestampMicrosecondArray,
};
use arrow::datatypes::{DataType, Field, Fields, Schema, TimeUnit};

use crate::{Entity, Kind, Outcome, Predicate};

/// The table's name. One Helios keeps: no dataset may take it.
pub const EDGES: &str = "edges";

/// As Iceberg gives a time zone back, so that the table read is the table written.
const UTC: &str = "+00:00";

/// One edge in one stretch of time: how often it was seen there, and when
/// first and last.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    /// When the stretch began, and how long it is. Microseconds.
    pub time: i64,
    pub within: i64,
    pub subject: Entity,
    pub predicate: Predicate,
    pub object: Entity,
    pub outcome: Outcome,
    pub count: u64,
    /// The first and the last event of it in the stretch.
    pub first: i64,
    pub last: i64,
    /// The interaction that says so, and the version of its text.
    pub derivation: String,
    pub version: String,
    /// The datasets the events are in, as JSON: where to look for them.
    pub reads: String,
    /// The row's id: the same however often the stretch is told of.
    pub uid: String,
    /// What the events named, where that is not what the edge is of: the
    /// name a binding said meant the subject, or the object, at the time
    /// (DESIGN 5.3). So that it can be explained, and done again.
    pub subject_was: Option<Entity>,
    pub object_was: Option<Entity>,
}

/// The columns of the table of edges.
pub fn fields() -> Fields {
    let text = |name: &str| Field::new(name, DataType::Utf8, false);
    let time = |name: &str| {
        Field::new(
            name,
            DataType::Timestamp(TimeUnit::Microsecond, Some(UTC.into())),
            false,
        )
    };
    Fields::from(vec![
        // When the stretch began.
        time("time"),
        // How long the stretch is, in milliseconds.
        Field::new("duration", DataType::Int64, false),
        text("subject_kind"),
        text("subject"),
        text("predicate"),
        text("object_kind"),
        text("object"),
        text("outcome"),
        Field::new("count", DataType::Int64, false),
        time("first_time"),
        time("last_time"),
        text("derivation"),
        text("version"),
        text("reads"),
        text("uid"),
        // The name in the events, as kind:name, where a binding said it
        // meant the entity above. Null where the events named the entity.
        Field::new("subject_was", DataType::Utf8, true),
        Field::new("object_was", DataType::Utf8, true),
    ])
}

/// Rows as a batch in the columns of [`fields`].
pub fn batch(rows: &[Row]) -> Result<RecordBatch, String> {
    let texts = |of: &dyn Fn(&Row) -> &str| -> ArrayRef {
        Arc::new(StringArray::from_iter_values(rows.iter().map(of)))
    };
    let times = |of: &dyn Fn(&Row) -> i64| -> ArrayRef {
        Arc::new(
            TimestampMicrosecondArray::from_iter_values(rows.iter().map(of)).with_timezone(UTC),
        )
    };
    let numbers = |of: &dyn Fn(&Row) -> i64| -> ArrayRef {
        Arc::new(Int64Array::from_iter_values(rows.iter().map(of)))
    };
    let was = |of: &dyn Fn(&Row) -> Option<&Entity>| -> ArrayRef {
        Arc::new(
            rows.iter()
                .map(|row| of(row).map(Entity::to_string))
                .collect::<StringArray>(),
        )
    };
    let columns: Vec<ArrayRef> = vec![
        times(&|row| row.time),
        numbers(&|row| row.within / 1000),
        texts(&|row| row.subject.kind.as_str()),
        texts(&|row| &row.subject.name),
        texts(&|row| row.predicate.as_str()),
        texts(&|row| row.object.kind.as_str()),
        texts(&|row| &row.object.name),
        texts(&|row| row.outcome.as_str()),
        numbers(&|row| row.count.min(i64::MAX as u64) as i64),
        times(&|row| row.first),
        times(&|row| row.last),
        texts(&|row| &row.derivation),
        texts(&|row| &row.version),
        texts(&|row| &row.reads),
        texts(&|row| &row.uid),
        was(&|row| row.subject_was.as_ref()),
        was(&|row| row.object_was.as_ref()),
    ];
    RecordBatch::try_new(Arc::new(Schema::new(fields())), columns).map_err(|e| e.to_string())
}

/// The rows of a batch of the table, whatever order its columns are in. A
/// row that is not an edge (a kind this Helios does not know, a count
/// below one) is left out and counted in what is returned second.
pub fn rows(batch: &RecordBatch) -> Result<(Vec<Row>, u64), String> {
    let column = |name: &str| {
        batch
            .column_by_name(name)
            .ok_or_else(|| format!("the table of edges has no column {name}"))
    };
    let texts = |name: &str| -> Result<StringArray, String> {
        let cast =
            arrow::compute::cast(column(name)?, &DataType::Utf8).map_err(|e| e.to_string())?;
        cast.as_any()
            .downcast_ref::<StringArray>()
            .cloned()
            .ok_or_else(|| format!("{name} is not text"))
    };
    let numbers = |name: &str| -> Result<Int64Array, String> {
        let cast =
            arrow::compute::cast(column(name)?, &DataType::Int64).map_err(|e| e.to_string())?;
        cast.as_any()
            .downcast_ref::<Int64Array>()
            .cloned()
            .ok_or_else(|| format!("{name} is not a number"))
    };
    let micros = |name: &str| -> Result<Int64Array, String> {
        let wanted = DataType::Timestamp(TimeUnit::Microsecond, None);
        let cast = arrow::compute::cast(column(name)?, &wanted).map_err(|e| e.to_string())?;
        numbers_of(&cast).ok_or_else(|| format!("{name} is not a time"))
    };
    let (time, first, last) = (micros("time")?, micros("first_time")?, micros("last_time")?);
    let (duration, count) = (numbers("duration")?, numbers("count")?);
    let (subject_kind, subject) = (texts("subject_kind")?, texts("subject")?);
    let (object_kind, object) = (texts("object_kind")?, texts("object")?);
    let (predicate, outcome) = (texts("predicate")?, texts("outcome")?);
    let (derivation, version) = (texts("derivation")?, texts("version")?);
    let (reads, uid) = (texts("reads")?, texts("uid")?);
    // Not in a table made before there were bindings.
    let was = |name: &str| batch.column_by_name(name).map(|_| texts(name)).transpose();
    let (subject_was, object_was) = (was("subject_was")?, was("object_was")?);

    let mut read = Vec::with_capacity(batch.num_rows());
    let mut not_edges = 0;
    for at in 0..batch.num_rows() {
        let entity = |kind: &StringArray, name: &StringArray| {
            Entity::new(Kind::named(kind.value(at))?, name.value(at))
        };
        let row = (|| {
            if time.is_null(at) || first.is_null(at) || last.is_null(at) || count.value(at) < 1 {
                return None;
            }
            Some(Row {
                time: time.value(at),
                within: duration.value(at).max(1).saturating_mul(1000),
                subject: entity(&subject_kind, &subject)?,
                predicate: Predicate::named(predicate.value(at))?,
                object: entity(&object_kind, &object)?,
                outcome: Outcome::named(outcome.value(at))?,
                count: count.value(at) as u64,
                first: first.value(at),
                last: last.value(at),
                derivation: derivation.value(at).to_string(),
                version: version.value(at).to_string(),
                reads: reads.value(at).to_string(),
                uid: uid.value(at).to_string(),
                subject_was: written(&subject_was, at),
                object_was: written(&object_was, at),
            })
        })();
        match row {
            Some(row) => read.push(row),
            None => not_edges += 1,
        }
    }
    Ok((read, not_edges))
}

/// The name a row says its events had, where it says one that reads.
fn written(column: &Option<StringArray>, at: usize) -> Option<Entity> {
    let column = column.as_ref()?;
    if column.is_null(at) {
        return None;
    }
    Entity::parse(column.value(at)).ok()
}

fn numbers_of(times: &ArrayRef) -> Option<Int64Array> {
    let times = times.as_any().downcast_ref::<TimestampMicrosecondArray>()?;
    Some(Int64Array::new(
        times.values().clone(),
        times.nulls().cloned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn row(subject: &str, object: &str, outcome: Outcome, time: i64, count: u64) -> Row {
        Row {
            time,
            within: 60_000_000,
            subject: Entity::parse(subject).unwrap(),
            predicate: Predicate::AuthenticatedTo,
            object: Entity::parse(object).unwrap(),
            outcome,
            count,
            first: time + 1,
            last: time + 2,
            derivation: "sshd/logins".to_string(),
            version: "0011223344556677".to_string(),
            reads: "[\"sshd\"]".to_string(),
            uid: format!("{subject}{object}{time}"),
            subject_was: None,
            object_was: None,
        }
    }

    #[test]
    fn rows_written_are_the_rows_read() {
        let mut written = vec![
            row("address:10.0.0.5", "host:web-1", Outcome::Succeeded, 0, 3),
            row(
                "address:10.0.0.9",
                "host:web-1",
                Outcome::Failed,
                60_000_000,
                41,
            ),
        ];
        written[1].subject = Entity::parse("host:laptop-3").unwrap();
        written[1].subject_was = Some(Entity::parse("address:10.0.0.9").unwrap());
        let batch = batch(&written).unwrap();
        assert_eq!(batch.schema().fields(), &fields());
        let (read, not_edges) = rows(&batch).unwrap();
        assert_eq!(read, written);
        assert_eq!(not_edges, 0);

        // A table made before there were bindings has no such columns.
        let older = batch
            .project(&(0..batch.num_columns() - 2).collect::<Vec<_>>())
            .unwrap();
        let (read, _) = rows(&older).unwrap();
        assert_eq!(read[1].subject_was, None);
        assert_eq!(read[1].subject, written[1].subject);
    }
}
