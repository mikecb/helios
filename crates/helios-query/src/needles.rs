//! What a query's filters say a row must hold, for asking the files'
//! filters with (the store's `index`).
//!
//! Only what is certain is taken: a column, or an attribute of an object
//! column at any depth, said to equal a piece of text or to be one of a
//! list of them. Filters are joined by AND, so each one found may rule a
//! file out by itself. Anything else is left for the rows to be checked
//! against, as every filter is in any case.

use datafusion::arrow::datatypes::DataType;
use datafusion::logical_expr::expr::InList;
use datafusion::logical_expr::{BinaryExpr, Cast, Expr, Operator, TryCast};
use datafusion::scalar::ScalarValue;
use helios_store::index::Needle;

pub fn needles(filters: &[Expr]) -> Vec<Needle> {
    let mut found = Vec::new();
    for filter in filters {
        collect(filter, &mut found);
    }
    found
}

/// The words a row's record must hold: each `has_word(column, 'text')`
/// among the filters, as the column and the text.
pub fn words(filters: &[Expr]) -> Vec<(String, String)> {
    fn collect(filter: &Expr, found: &mut Vec<(String, String)>) {
        match filter {
            Expr::BinaryExpr(BinaryExpr {
                left,
                op: Operator::And,
                right,
            }) => {
                collect(left, found);
                collect(right, found);
            }
            Expr::ScalarFunction(function) if function.name() == "has_word" => {
                if let [of, needle] = &function.args[..]
                    && let (Some(column), Some(needle)) = (column(of), text(needle))
                {
                    found.push((column, needle));
                }
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    for filter in filters {
        collect(filter, &mut found);
    }
    found
}

fn collect(filter: &Expr, found: &mut Vec<Needle>) {
    match filter {
        Expr::BinaryExpr(BinaryExpr { left, op, right }) => match op {
            Operator::And => {
                collect(left, found);
                collect(right, found);
            }
            Operator::Eq => {
                let needle = match (column(left), text(right)) {
                    (Some(column), Some(value)) => Some((column, value)),
                    _ => column(right).zip(text(left)),
                };
                if let Some((column, value)) = needle {
                    found.push(Needle {
                        column,
                        values: vec![value],
                    });
                }
            }
            _ => {}
        },
        Expr::InList(InList {
            expr,
            list,
            negated: false,
        }) => {
            let values: Option<Vec<String>> = list.iter().map(text).collect();
            if let (Some(column), Some(values)) = (column(expr), values)
                && !values.is_empty()
            {
                found.push(Needle { column, values });
            }
        }
        _ => {}
    }
}

fn is_text(kind: &DataType) -> bool {
    matches!(
        kind,
        DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View
    )
}

/// The dotted path of the column an expression reads, if it reads one and
/// nothing more.
fn column(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Column(column) => Some(column.name.clone()),
        // Text read as another kind of text is the same text.
        Expr::Cast(Cast { expr, field }) if is_text(field.data_type()) => column(expr),
        Expr::TryCast(TryCast { expr, field }) if is_text(field.data_type()) => column(expr),
        Expr::ScalarFunction(function) if function.name() == "get_field" => {
            let (of, names) = function.args.split_first()?;
            let mut path = column(of)?;
            for name in names {
                path.push('.');
                path.push_str(&text(name)?);
            }
            Some(path)
        }
        _ => None,
    }
}

fn text(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Literal(
            ScalarValue::Utf8(Some(text))
            | ScalarValue::LargeUtf8(Some(text))
            | ScalarValue::Utf8View(Some(text)),
            _,
        ) => Some(text.clone()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use datafusion::functions::core::expr_ext::FieldAccessor;
    use datafusion::prelude::{col, lit};

    use super::*;

    fn needle(column: &str, values: &[&str]) -> Needle {
        Needle {
            column: column.to_string(),
            values: values.iter().map(|v| v.to_string()).collect(),
        }
    }

    #[test]
    fn what_a_row_must_equal_is_found_at_any_depth_and_either_way_round() {
        let ip = col("src_endpoint").field("ip");
        let name = col("actor").field("user").field("name");
        let found = needles(&[
            ip.clone().eq(lit("203.0.113.9")),
            lit("root").eq(name).and(col("raw").eq(lit("x"))),
            ip.in_list(vec![lit("a"), lit("b")], false),
        ]);
        assert_eq!(
            found,
            vec![
                needle("src_endpoint.ip", &["203.0.113.9"]),
                needle("actor.user.name", &["root"]),
                needle("raw", &["x"]),
                needle("src_endpoint.ip", &["a", "b"]),
            ]
        );
    }

    #[test]
    fn nothing_is_taken_from_what_does_not_say_a_row_must_hold_a_value() {
        let ip = col("src_endpoint").field("ip");
        let found = needles(&[
            // Either would do, so neither is required.
            ip.clone().eq(lit("a")).or(col("raw").eq(lit("x"))),
            ip.clone().not_eq(lit("a")),
            ip.clone().in_list(vec![lit("a")], true),
            ip.clone().like(lit("a%")),
            // Not text, and filters hold a number another way.
            col("status_id").eq(lit(2)),
            ip.clone().in_list(vec![lit("a"), lit(1)], false),
            // Not a column's own value.
            datafusion::functions::string::expr_fn::lower(ip).eq(lit("a")),
        ]);
        assert_eq!(found, vec![]);
    }
}
