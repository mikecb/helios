//! Building Arrow batches for the tables: of records from parsed records,
//! and of events from columns built by name.

use std::sync::Arc;

use anyhow::{Result, bail};
use arrow::array::{
    Array, ArrayRef, AsArray, BinaryBuilder, ListArray, RecordBatch, RecordBatchOptions,
    StringBuilder, StructArray, TimestampMicrosecondArray, new_null_array,
};
use arrow::compute::{SortColumn, cast, concat_batches, lexsort_to_indices, take_record_batch};
use arrow::datatypes::{DataType, Field, Fields, SchemaRef, TimeUnit, TimestampMicrosecondType};
use helios_parse::Parsed;
use helios_types::{Format, Record, TIME_OUT_OF_RANGE, TimeBounds};

/// Builds one batch in the schema of the table of records. `records` and
/// `parsed` run in step.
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
        let (event_time, set_aside) = bounds.event_time(p.time, r.received_at);
        if set_aside {
            why = Some(match why {
                Some(w) => format!("{w}; {TIME_OUT_OF_RANGE}"),
                None => TIME_OUT_OF_RANGE.to_string(),
            });
        }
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
        // A JSON record's fields are the record, which `raw` already holds.
        match r.format {
            Format::Json => fields.append_null(),
            _ => fields.append_option(p.fields_json()),
        }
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

/// Joins the buffered batches and orders them by event time, and in the
/// table of records by dataset first, so that each file is sorted on what
/// queries most often filter by.
pub fn sort_for_write(schema: &SchemaRef, batches: &[RecordBatch]) -> Result<Vec<RecordBatch>> {
    let all = concat_batches(schema, batches)?;
    let by: Vec<SortColumn> = ["dataset", "time"]
        .iter()
        .filter_map(|name| schema.index_of(name).ok())
        .map(|index| SortColumn {
            values: all.column(index).clone(),
            options: None,
        })
        .collect();
    let order = lexsort_to_indices(&by, None)?;
    Ok(vec![take_record_batch(&all, &order)?])
}

/// Arranges columns built by name into a batch for a table: in the table's
/// order at every depth, carrying the table's own fields, and null where the
/// table has a column these do not.
///
/// What builds events knows the names and types of its columns. The table
/// also numbers them, and keeps them in the order they were added.
pub fn conform(fields: &Fields, columns: &[ArrayRef], schema: &SchemaRef) -> Result<RecordBatch> {
    let rows = columns.first().map_or(0, |c| c.len());
    let arranged = arrange(fields, columns, schema.fields(), rows, "")?;
    Ok(RecordBatch::try_new_with_options(
        schema.clone(),
        arranged,
        &RecordBatchOptions::new().with_row_count(Some(rows)),
    )?)
}

fn arrange(
    fields: &Fields,
    columns: &[ArrayRef],
    wanted: &Fields,
    rows: usize,
    parent: &str,
) -> Result<Vec<ArrayRef>> {
    for field in fields {
        if wanted.find(field.name()).is_none() {
            bail!("the table has no column {parent}{}", field.name());
        }
    }
    wanted
        .iter()
        .map(|want| match fields.find(want.name()) {
            Some((at, _)) => fit(&columns[at], want, &format!("{parent}{}", want.name())),
            None if want.is_nullable() => Ok(new_null_array(want.data_type(), rows)),
            None => bail!("nothing was given for the column {parent}{}", want.name()),
        })
        .collect()
}

/// One column as the table's field `want` has it.
fn fit(column: &ArrayRef, want: &Field, path: &str) -> Result<ArrayRef> {
    Ok(match (column.data_type(), want.data_type()) {
        (DataType::Struct(fields), DataType::Struct(wanted)) => {
            let from = column.as_struct();
            let children = arrange(
                fields,
                from.columns(),
                wanted,
                from.len(),
                &format!("{path}."),
            )?;
            Arc::new(StructArray::try_new(
                wanted.clone(),
                children,
                from.nulls().cloned(),
            )?)
        }
        (DataType::List(_), DataType::List(element)) => {
            let from = column.as_list::<i32>();
            let values = fit(from.values(), element, path)?;
            Arc::new(ListArray::try_new(
                element.clone(),
                from.offsets().clone(),
                values,
                from.nulls().cloned(),
            )?)
        }
        // A zone is a label on the same numbers; see `build_batch`.
        (
            DataType::Timestamp(TimeUnit::Microsecond, _),
            DataType::Timestamp(TimeUnit::Microsecond, zone),
        ) => {
            let times = column.as_primitive::<TimestampMicrosecondType>().clone();
            Arc::new(times.with_timezone_opt(zone.clone()))
        }
        (has, wanted) if has == wanted => column.clone(),
        (has, wanted) => bail!("the column {path} is {wanted} in the table and was built as {has}"),
    })
}
