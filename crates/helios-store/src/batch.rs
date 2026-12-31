//! Building Arrow batches of events from parsed records.

use std::sync::Arc;

use anyhow::Result;
use arrow::array::{
    ArrayRef, AsArray, BinaryBuilder, RecordBatch, StringBuilder, TimestampMicrosecondArray,
};
use arrow::compute::{SortColumn, cast, concat_batches, lexsort_to_indices, take_record_batch};
use arrow::datatypes::{DataType, SchemaRef, TimeUnit, TimestampMicrosecondType};
use helios_parse::Parsed;
use helios_types::Record;

/// How far a record's own time may be from the time it was received and still
/// be used. Outside that, the time received is used and the reason recorded.
///
/// The table is partitioned by the hour of event time, so without a bound one
/// sender could create a partition, and a file, for every hour it cared to name.
#[derive(Debug, Clone, Copy)]
pub struct TimeBounds {
    pub max_age_micros: i64,
    pub max_ahead_micros: i64,
}

impl Default for TimeBounds {
    fn default() -> Self {
        const DAY: i64 = 86_400_000_000;
        Self {
            max_age_micros: 400 * DAY,
            max_ahead_micros: DAY,
        }
    }
}

/// Builds one batch in the events table's schema. `records` and `parsed` run in
/// step.
pub fn build_batch(
    schema: &SchemaRef,
    records: &[Record],
    parsed: &[Parsed],
    bounds: TimeBounds,
) -> Result<RecordBatch> {
    assert_eq!(records.len(), parsed.len());
    let n = records.len();
    let bytes: usize = records.iter().map(|r| r.body.len()).sum();

    let mut time = Vec::with_capacity(n);
    let mut received_at = Vec::with_capacity(n);
    let mut dataset = StringBuilder::with_capacity(n, n * 8);
    let mut source = StringBuilder::with_capacity(n, n * 16);
    let mut format = StringBuilder::with_capacity(n, n * 6);
    let mut raw = StringBuilder::with_capacity(n, bytes);
    let mut fields = StringBuilder::new();
    let mut error = StringBuilder::new();
    let mut raw_bytes = BinaryBuilder::new();

    for (r, p) in records.iter().zip(parsed) {
        let mut why = p.error.clone();
        let event_time = match p.time {
            Some(t)
                if t >= r.received_at.saturating_sub(bounds.max_age_micros)
                    && t <= r.received_at.saturating_add(bounds.max_ahead_micros) =>
            {
                t
            }
            Some(_) => {
                let note = "event time out of range; time received used";
                why = Some(match why {
                    Some(w) => format!("{w}; {note}"),
                    None => note.to_string(),
                });
                r.received_at
            }
            None => r.received_at,
        };
        time.push(event_time);
        received_at.push(r.received_at);
        dataset.append_value(&r.dataset);
        source.append_value(&r.source);
        format.append_value(r.format.as_str());
        match std::str::from_utf8(&r.body) {
            Ok(text) => {
                raw.append_value(text);
                raw_bytes.append_null();
            }
            Err(_) => {
                raw.append_value(String::from_utf8_lossy(&r.body));
                raw_bytes.append_value(&r.body);
            }
        }
        fields.append_option(p.fields.as_deref());
        error.append_option(why.as_deref());
    }

    let columns: Vec<ArrayRef> = vec![
        Arc::new(TimestampMicrosecondArray::from(time)),
        Arc::new(TimestampMicrosecondArray::from(received_at)),
        Arc::new(dataset.finish()),
        Arc::new(source.finish()),
        Arc::new(format.finish()),
        Arc::new(raw.finish()),
        Arc::new(fields.finish()),
        Arc::new(error.finish()),
        Arc::new(raw_bytes.finish()),
    ];
    // The table's Arrow types are Iceberg's to choose (which string and binary
    // encodings, which zone on a timestamp), so cast to them and do not assume.
    let columns = columns
        .into_iter()
        .zip(schema.fields())
        .map(|(col, field)| match (col.data_type(), field.data_type()) {
            // A zone is a label on the same numbers. Casting would go by way of
            // the calendar and turn an instant outside it into a null, which
            // these columns may not hold; found by fuzzing.
            (
                DataType::Timestamp(TimeUnit::Microsecond, None),
                DataType::Timestamp(TimeUnit::Microsecond, Some(zone)),
            ) => {
                let times = col.as_primitive::<TimestampMicrosecondType>().clone();
                Ok(Arc::new(times.with_timezone(zone.clone())) as ArrayRef)
            }
            _ => cast(&col, field.data_type()),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(RecordBatch::try_new(schema.clone(), columns)?)
}

/// Joins the buffered batches and orders them by dataset, then event time, so
/// that each file is sorted on the columns queries most often filter by.
pub fn sort_for_write(schema: &SchemaRef, batches: &[RecordBatch]) -> Result<Vec<RecordBatch>> {
    let all = concat_batches(schema, batches)?;
    let column = |name: &str| -> Result<SortColumn> {
        Ok(SortColumn {
            values: all.column(schema.index_of(name)?).clone(),
            options: None,
        })
    };
    let order = lexsort_to_indices(&[column("dataset")?, column("time")?], None)?;
    Ok(vec![take_record_batch(&all, &order)?])
}
