//! Reaching into a JSON document by a dotted path.

use serde_json::Value;

/// The value at a dotted path in a JSON document, as text. A string comes back
/// without its quotes and anything else as JSON. `None` if the text is not
/// JSON, the path leads nowhere, or the value there is null. A path segment
/// that is a number indexes an array. The empty path is the whole document.
pub fn json_path(doc: &str, path: &str) -> Option<String> {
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
    use super::json_path as get;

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
