//! SQL functions that logs need and SQL lacks.

use std::sync::Arc;

use datafusion::arrow::array::{Array, ArrayRef, AsArray, StringBuilder};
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
