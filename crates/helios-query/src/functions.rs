//! SQL functions that logs need and SQL lacks.

use std::sync::Arc;

use datafusion::arrow::array::{Array, ArrayRef, AsArray, BooleanArray, StringBuilder};
use datafusion::arrow::datatypes::DataType;
use datafusion::common::cast::as_string_array;
use datafusion::logical_expr::{ColumnarValue, ScalarUDF, Volatility, create_udf};
use helios_parse::json_path;

/// `json_get(text, path)`: the value at a dotted path in a JSON document, as
/// text. A string comes back without its quotes and anything else as JSON.
/// Null if the text is not JSON or the path leads nowhere. A path segment that
/// is a number indexes an array.
///
/// Until events have a schema (phase 2) this is how a field is reached:
/// `json_get(raw, 'user.name')` for a JSON record, `json_get(fields, 'app')`
/// for a syslog one.
pub fn json_get() -> ScalarUDF {
    create_udf(
        "json_get",
        vec![DataType::Utf8, DataType::Utf8],
        DataType::Utf8,
        Volatility::Immutable,
        Arc::new(|args: &[ColumnarValue]| {
            let arrays = ColumnarValue::values_to_arrays(args)?;
            let docs = as_string_array(&arrays[0])?;
            let paths = arrays[1].as_string::<i32>();
            let mut out = StringBuilder::with_capacity(docs.len(), 0);
            for i in 0..docs.len() {
                if docs.is_null(i) || paths.is_null(i) {
                    out.append_null();
                } else {
                    out.append_option(json_path(docs.value(i), paths.value(i)));
                }
            }
            Ok(ColumnarValue::Array(Arc::new(out.finish()) as ArrayRef))
        }),
    )
}

/// `has_word(text, 'needle')`: whether the text holds the needle, beginning
/// and ending where words do. `has_word(raw, 'mallory')` is true of
/// `for mallory from` and of `user=Mallory`, and not of `mallory2`;
/// `has_word(raw, '10.0.0.7')` is not true of `110.0.0.7` or `10.0.0.70`.
/// Letters match in either case. Null where the text is.
///
/// It is the search to use for a value that is somewhere in a record and in
/// no column. Every data file has a filter of the words in its records, so
/// only the files that could hold the needle are opened; `LIKE '%needle%'`
/// asks for the needle inside longer words too, which no such filter can
/// answer, and reads every row.
pub fn has_word() -> ScalarUDF {
    create_udf(
        "has_word",
        vec![DataType::Utf8, DataType::Utf8],
        DataType::Boolean,
        Volatility::Immutable,
        Arc::new(|args: &[ColumnarValue]| {
            let arrays = ColumnarValue::values_to_arrays(args)?;
            let texts = as_string_array(&arrays[0])?;
            let needles = arrays[1].as_string::<i32>();
            let found: BooleanArray = (0..texts.len())
                .map(|i| {
                    (texts.is_valid(i) && needles.is_valid(i)).then(|| {
                        helios_store::words::has_word(
                            texts.value(i).as_bytes(),
                            needles.value(i).as_bytes(),
                        )
                    })
                })
                .collect();
            Ok(ColumnarValue::Array(Arc::new(found) as ArrayRef))
        }),
    )
}
