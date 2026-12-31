use serde_json::Value;

use crate::Parsed;
use crate::time::{parse_epoch, parse_rfc3339};

/// Top-level keys that commonly hold the event time, in the order tried.
const TIME_KEYS: &[&str] = &[
    "time",
    "timestamp",
    "@timestamp",
    "ts",
    "eventTime",
    "event_time",
];

pub fn parse(body: &[u8]) -> Parsed {
    let value: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            return Parsed {
                error: Some(format!("not json: {e}")),
                ..Parsed::default()
            };
        }
    };
    let Value::Object(map) = value else {
        return Parsed {
            error: Some("json record is not an object".to_string()),
            ..Parsed::default()
        };
    };
    let time = TIME_KEYS.iter().find_map(|k| map.get(*k).and_then(time_of));
    Parsed {
        time,
        fields: Some(map),
        error: None,
    }
}

fn time_of(v: &Value) -> Option<i64> {
    match v {
        Value::String(s) => {
            parse_rfc3339(s).or_else(|| s.trim().parse::<f64>().ok().and_then(parse_epoch))
        }
        Value::Number(n) => n.as_f64().and_then(parse_epoch),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_798_632_000_000_000;

    #[test]
    fn finds_time_under_common_keys() {
        for body in [
            r#"{"time":"2026-12-30T12:00:00Z","a":1}"#,
            r#"{"a":1,"@timestamp":"2026-12-30T12:00:00.000Z"}"#,
            r#"{"ts":1798632000}"#,
            r#"{"timestamp":1798632000000}"#,
            r#"{"eventTime":"2026-12-30T12:00:00Z"}"#,
            r#"{"time":"1798632000"}"#,
        ] {
            let p = parse(body.as_bytes());
            assert_eq!(p.time, Some(T), "{body}");
            assert_eq!(p.error, None);
            assert!(p.fields.is_some());
        }
    }

    #[test]
    fn first_readable_key_wins() {
        let p = parse(br#"{"time":"nonsense","timestamp":1798632000}"#);
        assert_eq!(p.time, Some(T));
    }

    #[test]
    fn no_time_is_not_an_error() {
        let p = parse(br#"{"msg":"hello","time":null}"#);
        assert_eq!((p.time, &p.error), (None, &None));
        assert_eq!(p.fields.unwrap()["msg"], "hello");
    }

    #[test]
    fn bad_json_is_kept_with_a_reason() {
        let p = parse(b"{not json");
        assert!(p.error.unwrap().starts_with("not json"));
        let p = parse(b"[1,2]");
        assert_eq!(p.error.as_deref(), Some("json record is not an object"));
        let p = parse(&[0xff, 0xfe]);
        assert!(p.error.is_some());
    }
}
