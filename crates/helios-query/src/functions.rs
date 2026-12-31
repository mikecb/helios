//! SQL functions that logs need and SQL lacks.

use std::sync::Arc;

use datafusion::arrow::array::{Array, ArrayRef, AsArray, StringBuilder};
use datafusion::arrow::datatypes::DataType;
use datafusion::common::cast::as_string_array;
use datafusion::logical_expr::{ColumnarValue, ScalarUDF, Volatility, create_udf};
use serde_json::Value;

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
                    out.append_option(get(docs.value(i), paths.value(i)));
                }
            }
            Ok(ColumnarValue::Array(Arc::new(out.finish()) as ArrayRef))
        }),
    )
}

fn get(doc: &str, path: &str) -> Option<String> {
    let mut value: Value = serde_json::from_str(doc).ok()?;
    // A key may itself contain dots ("user.name" as one key), so the longest
    // key that matches is taken before the path is split further.
    let mut rest = path;
    while !rest.is_empty() {
        let (next, tail) = step(&mut value, rest)?;
        value = next;
        rest = tail;
    }
    match value {
        Value::Null => None,
        Value::String(s) => Some(s),
        other => Some(other.to_string()),
    }
}

fn step<'p>(value: &mut Value, path: &'p str) -> Option<(Value, &'p str)> {
    match value {
        Value::Object(map) => {
            let mut end = path.len();
            loop {
                if let Some(found) = map.remove(&path[..end]) {
                    let tail = path[end..].strip_prefix('.').unwrap_or(&path[end..]);
                    return Some((found, tail));
                }
                end = path[..end].rfind('.')?;
            }
        }
        Value::Array(items) => {
            let (head, tail) = path.split_once('.').unwrap_or((path, ""));
            let index: usize = head.parse().ok()?;
            (index < items.len()).then(|| (items.swap_remove(index), tail))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::get;

    #[test]
    fn paths() {
        let doc = r#"{"a":{"b":"x","n":3,"list":[{"k":"v"},2]},"a.b":"dotted","t":true,"z":null}"#;
        assert_eq!(get(doc, "a.n").as_deref(), Some("3"));
        assert_eq!(get(doc, "a.list.0.k").as_deref(), Some("v"));
        assert_eq!(get(doc, "a.list.1").as_deref(), Some("2"));
        assert_eq!(get(doc, "a.list").as_deref(), Some(r#"[{"k":"v"},2]"#));
        assert_eq!(get(doc, "t").as_deref(), Some("true"));
        // The whole-key match wins over splitting.
        assert_eq!(get(doc, "a.b").as_deref(), Some("dotted"));
        for missing in [
            "z", "nope", "a.nope", "a.list.9", "a.list.x", "t.x", "a.b.c",
        ] {
            assert_eq!(get(doc, missing), None, "{missing}");
        }
        assert_eq!(get("not json", "a"), None);
        assert_eq!(get(r#"{"a":1}"#, "").as_deref(), Some(r#"{"a":1}"#));
    }
}
