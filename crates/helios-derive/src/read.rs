//! Reading the columns a derivation names out of a batch of events.

use arrow::array::StructArray;
use arrow::array::{Array, ArrayRef, Float64Array, Int64Array, RecordBatch, StringArray};
use arrow::buffer::NullBuffer;
use arrow::compute::cast;
use arrow::datatypes::{DataType, Fields};

/// The column a dotted path names, where each event has one value of it:
/// not a list, and not an object.
pub fn place(columns: &Fields, path: &str) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    let mut at = columns;
    let mut pieces = path.split('.').peekable();
    while let Some(piece) = pieces.next() {
        let Some((_, field)) = at.find(piece) else {
            return Err(format!("there is no column {path}"));
        };
        found.push(piece.to_string());
        match (field.data_type(), pieces.peek()) {
            (DataType::List(_) | DataType::LargeList(_), _) => {
                return Err(format!(
                    "{path} is a list, or in one: an event may have many values of it"
                ));
            }
            (DataType::Struct(children), Some(_)) => at = children,
            (DataType::Struct(_), None) => {
                return Err(format!("{path} is an object: name one of its attributes"));
            }
            (_, Some(_)) => return Err(format!("there is no column {path}")),
            (_, None) => {}
        }
    }
    Ok(found)
}

/// One column of a batch, with the rows where anything above it is null.
struct Leaf {
    array: ArrayRef,
    above: Option<NullBuffer>,
}

impl Leaf {
    fn of(batch: &RecordBatch, path: &[String]) -> Option<Leaf> {
        let (first, rest) = path.split_first()?;
        let mut array = batch.column_by_name(first)?.clone();
        let mut above: Option<NullBuffer> = None;
        for piece in rest {
            let object = array.as_any().downcast_ref::<StructArray>()?;
            above = NullBuffer::union(above.as_ref(), object.nulls());
            let inside = object.column_by_name(piece)?.clone();
            array = inside;
        }
        Some(Leaf { array, above })
    }

    fn has(&self, row: usize) -> bool {
        self.array.is_valid(row) && self.above.as_ref().is_none_or(|n| n.is_valid(row))
    }
}

/// The values of one column in the rows named, as text. `None` where an
/// event has none. A batch without the column has none anywhere.
pub fn texts(batch: &RecordBatch, path: &[String], rows: &[u32]) -> Vec<Option<String>> {
    let nothing = || vec![None; rows.len()];
    let Some(leaf) = Leaf::of(batch, path) else {
        return nothing();
    };
    let Ok(text) = cast(&leaf.array, &DataType::Utf8) else {
        return nothing();
    };
    let Some(text) = text.as_any().downcast_ref::<StringArray>() else {
        return nothing();
    };
    rows.iter()
        .map(|&row| {
            let row = row as usize;
            leaf.has(row).then(|| text.value(row).to_string())
        })
        .collect()
}

/// The values at some paths of the record each row came as, where records
/// are JSON: for each path, the value in each of the rows named, as text.
/// A path's names are keys, and a key may itself hold dots, so that `a.b`
/// is the key `a.b` or the key `b` under the key `a`. Only text, numbers
/// and true and false are values; a record that is not JSON has none.
pub fn of_records(
    batch: &RecordBatch,
    raw_column: &str,
    paths: &[&str],
    rows: &[u32],
) -> Vec<Vec<Option<String>>> {
    let mut found = vec![vec![None; rows.len()]; paths.len()];
    if paths.is_empty() {
        return found;
    }
    let Some(leaf) = Leaf::of(batch, &[raw_column.to_string()]) else {
        return found;
    };
    let Ok(text) = cast(&leaf.array, &DataType::Utf8) else {
        return found;
    };
    let Some(text) = text.as_any().downcast_ref::<StringArray>() else {
        return found;
    };
    for (at, &row) in rows.iter().enumerate() {
        let row = row as usize;
        if !leaf.has(row) {
            continue;
        }
        let Ok(record) = serde_json::from_str::<serde_json::Value>(text.value(row)) else {
            continue;
        };
        for (path, found) in paths.iter().zip(&mut found) {
            found[at] = within(&record, path);
        }
    }
    found
}

fn within(value: &serde_json::Value, path: &str) -> Option<String> {
    use serde_json::Value;
    let Value::Object(object) = value else {
        return None;
    };
    // The whole of what is left as one key, then each shorter beginning.
    if let Some(found) = object.get(path) {
        return match found {
            Value::String(text) => Some(text.clone()),
            Value::Number(number) => Some(number.to_string()),
            Value::Bool(truth) => Some(truth.to_string()),
            _ => None,
        };
    }
    path.match_indices('.')
        .rev()
        .find_map(|(dot, _)| within(object.get(&path[..dot])?, &path[dot + 1..]))
}

/// The values of one column in the rows named, as numbers.
pub fn numbers(batch: &RecordBatch, path: &[String], rows: &[u32]) -> Vec<Option<f64>> {
    let nothing = || vec![None; rows.len()];
    let Some(leaf) = Leaf::of(batch, path) else {
        return nothing();
    };
    let Ok(number) = cast(&leaf.array, &DataType::Float64) else {
        return nothing();
    };
    let Some(number) = number.as_any().downcast_ref::<Float64Array>() else {
        return nothing();
    };
    rows.iter()
        .map(|&row| {
            let row = row as usize;
            (leaf.has(row) && number.is_valid(row)).then(|| number.value(row))
        })
        .collect()
}

/// The instants of one column in the rows named, in microseconds.
pub fn instants(batch: &RecordBatch, path: &[String], rows: &[u32]) -> Vec<Option<i64>> {
    let nothing = || vec![None; rows.len()];
    let Some(leaf) = Leaf::of(batch, path) else {
        return nothing();
    };
    if !matches!(
        leaf.array.data_type(),
        DataType::Timestamp(arrow::datatypes::TimeUnit::Microsecond, _)
    ) {
        return nothing();
    }
    let Ok(micros) = cast(&leaf.array, &DataType::Int64) else {
        return nothing();
    };
    let Some(micros) = micros.as_any().downcast_ref::<Int64Array>() else {
        return nothing();
    };
    rows.iter()
        .map(|&row| {
            let row = row as usize;
            leaf.has(row).then(|| micros.value(row))
        })
        .collect()
}

/// Whether a column holds numbers that can be added up.
pub fn is_number(columns: &Fields, path: &[String]) -> bool {
    let mut at = columns;
    for (depth, piece) in path.iter().enumerate() {
        let Some((_, field)) = at.find(piece) else {
            return false;
        };
        match field.data_type() {
            DataType::Struct(children) => at = children,
            kind => return depth + 1 == path.len() && kind.is_numeric(),
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use arrow::array::{Int32Array, StringArray, StructArray};
    use arrow::datatypes::{Field, Schema};

    use super::*;

    fn fields() -> Fields {
        let user = Fields::from(vec![
            Field::new("name", DataType::Utf8, true),
            Field::new("uid", DataType::Int32, true),
        ]);
        Fields::from(vec![
            Field::new("user", DataType::Struct(user.clone()), true),
            Field::new(
                "users",
                DataType::List(Arc::new(Field::new("item", DataType::Struct(user), true))),
                true,
            ),
        ])
    }

    #[test]
    fn a_place_is_one_value_to_an_event() {
        let fields = fields();
        assert_eq!(place(&fields, "user.name").unwrap(), ["user", "name"]);
        assert!(place(&fields, "user").unwrap_err().contains("is an object"));
        assert!(
            place(&fields, "users.name")
                .unwrap_err()
                .contains("is a list")
        );
        assert!(
            place(&fields, "user.name.first")
                .unwrap_err()
                .contains("no column")
        );
        assert!(place(&fields, "nobody").unwrap_err().contains("no column"));
        assert!(is_number(&fields, &["user".to_string(), "uid".to_string()]));
        assert!(!is_number(
            &fields,
            &["user".to_string(), "name".to_string()]
        ));
    }

    #[test]
    fn a_value_under_a_null_is_no_value() {
        let fields = fields();
        let DataType::Struct(inside) = fields[0].data_type().clone() else {
            unreachable!()
        };
        let user = StructArray::new(
            inside,
            vec![
                Arc::new(StringArray::from(vec![Some("jo"), Some("ghost"), None])),
                Arc::new(Int32Array::from(vec![Some(7), Some(8), Some(9)])),
            ],
            // The second event has no user at all, whatever lies under it.
            Some(vec![true, false, true].into()),
        );
        let schema = Arc::new(Schema::new(vec![fields[0].clone()]));
        let batch = RecordBatch::try_new(schema, vec![Arc::new(user)]).unwrap();
        let path = |leaf: &str| vec!["user".to_string(), leaf.to_string()];
        assert_eq!(
            texts(&batch, &path("name"), &[0, 1, 2]),
            [Some("jo".to_string()), None, None]
        );
        assert_eq!(
            texts(&batch, &path("uid"), &[2, 0]),
            [Some("9".to_string()), Some("7".to_string())]
        );
        assert_eq!(numbers(&batch, &path("uid"), &[0, 1]), [Some(7.0), None]);
        // A column the batch does not have is nothing anywhere.
        assert_eq!(texts(&batch, &path("email"), &[0]), [None]);
        assert_eq!(instants(&batch, &path("uid"), &[0]), [None]);
    }
}
