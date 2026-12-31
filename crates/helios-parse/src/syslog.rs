//! RFC 5424 and RFC 3164 syslog.

use chrono::{DateTime, Datelike, NaiveDate, TimeZone, Utc};
use serde_json::{Map, Value};

use crate::Parsed;
use crate::time::parse_rfc3339;

pub fn parse(body: &[u8], received_at: i64) -> Parsed {
    let text = String::from_utf8_lossy(body);
    let text = text.trim_end_matches(['\n', '\r', '\0']);
    let mut fields = Map::new();

    let Some((pri, rest)) = priority(text) else {
        fields.insert("message".into(), Value::from(text));
        return Parsed {
            time: None,
            fields: Some(Value::Object(fields).to_string()),
            error: Some("syslog message has no priority".to_string()),
        };
    };
    fields.insert("facility".into(), Value::from(pri / 8));
    fields.insert("severity".into(), Value::from(pri % 8));

    let time = match rest.strip_prefix("1 ") {
        Some(rest) => rfc5424(rest, &mut fields),
        None => rfc3164(rest, received_at, &mut fields),
    };
    Parsed {
        time,
        fields: Some(Value::Object(fields).to_string()),
        error: None,
    }
}

/// `<n>` with n from 0 to 191.
fn priority(text: &str) -> Option<(u32, &str)> {
    let rest = text.strip_prefix('<')?;
    let end = rest.find('>')?;
    if end == 0 || end > 3 {
        return None;
    }
    let pri: u32 = rest[..end].parse().ok()?;
    (pri <= 191).then_some((pri, &rest[end + 1..]))
}

fn put(fields: &mut Map<String, Value>, key: &str, value: &str) {
    if !value.is_empty() && value != "-" {
        fields.insert(key.into(), Value::from(value));
    }
}

/// Splits off the next space-delimited token.
fn token(s: &str) -> (&str, &str) {
    match s.split_once(' ') {
        Some((head, tail)) => (head, tail),
        None => (s, ""),
    }
}

/// `TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA [MSG]`
fn rfc5424(rest: &str, fields: &mut Map<String, Value>) -> Option<i64> {
    let (ts, rest) = token(rest);
    let (host, rest) = token(rest);
    let (app, rest) = token(rest);
    let (procid, rest) = token(rest);
    let (msgid, rest) = token(rest);
    put(fields, "host", host);
    put(fields, "app", app);
    put(fields, "procid", procid);
    put(fields, "msgid", msgid);

    let (sd, msg) = structured_data(rest);
    put(fields, "structured_data", sd);
    let msg = msg.strip_prefix('\u{feff}').unwrap_or(msg);
    put(fields, "message", msg);
    parse_rfc3339(ts)
}

/// Splits `[id k="v"][id2 ...] message` into the bracketed part and the message.
/// Inside a quoted value, `\]` and `\"` do not end anything.
fn structured_data(s: &str) -> (&str, &str) {
    if let Some(msg) = s.strip_prefix("- ") {
        return ("-", msg);
    }
    if s == "-" || !s.starts_with('[') {
        return ("-", if s == "-" { "" } else { s });
    }
    let bytes = s.as_bytes();
    let (mut i, mut in_quotes, mut end) = (0, false, 0);
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_quotes => i += 1,
            b'"' => in_quotes = !in_quotes,
            b']' if !in_quotes => {
                end = i + 1;
                if bytes.get(end) != Some(&b'[') {
                    break;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if end == 0 {
        // An opening bracket that never closes: treat it all as the message.
        return ("-", s);
    }
    (&s[..end], s[end..].strip_prefix(' ').unwrap_or(&s[end..]))
}

/// `Mmm dd hh:mm:ss HOSTNAME TAG[pid]: MSG`. Many senders depart from it, so
/// each part is taken only if it is there.
fn rfc3164(rest: &str, received_at: i64, fields: &mut Map<String, Value>) -> Option<i64> {
    let (time, rest) = match bsd_timestamp(rest, received_at) {
        Some((t, rest)) => (Some(t), rest),
        None => {
            // Some senders put an RFC 3339 time where the BSD one belongs.
            let (first, tail) = token(rest);
            match parse_rfc3339(first) {
                Some(t) => (Some(t), tail),
                None => (None, rest),
            }
        }
    };
    if time.is_none() {
        put(fields, "message", rest);
        return None;
    }
    let (host, rest) = token(rest);
    put(fields, "host", host);

    // The tag runs to the first ':' or '[', and is at most 32 characters of
    // letters, digits and a few marks. Anything else means there is no tag.
    let tag_end = rest.find([':', '[', ' ']).unwrap_or(rest.len());
    let tag = &rest[..tag_end];
    let tagged = !tag.is_empty()
        && tag.len() <= 48
        && rest[tag_end..].starts_with([':', '['])
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/'));
    if !tagged {
        put(fields, "message", rest);
        return time;
    }
    put(fields, "app", tag);
    let mut rest = &rest[tag_end..];
    if let Some(after) = rest.strip_prefix('[')
        && let Some(close) = after.find(']')
    {
        put(fields, "procid", &after[..close]);
        rest = &after[close + 1..];
    }
    let rest = rest.strip_prefix(':').unwrap_or(rest);
    put(fields, "message", rest.strip_prefix(' ').unwrap_or(rest));
    time
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Reads `Mmm dd hh:mm:ss ` from the front. The format has no year and no zone.
/// The zone is taken as UTC. The year is the one that puts the time nearest to
/// when the message was received, which gets the turn of the year right.
fn bsd_timestamp(s: &str, received_at: i64) -> Option<(i64, &str)> {
    if s.len() < 16 || !s.is_char_boundary(15) || s.as_bytes()[15] != b' ' {
        return None;
    }
    let (stamp, rest) = (&s[..15], &s[16..]);
    let month = MONTHS.iter().position(|m| stamp.starts_with(m))? as u32 + 1;
    let day: u32 = stamp.get(4..6)?.trim_start().parse().ok()?;
    let hour: u32 = stamp.get(7..9)?.parse().ok()?;
    let minute: u32 = stamp.get(10..12)?.parse().ok()?;
    let second: u32 = stamp.get(13..15)?.parse().ok()?;
    if stamp.as_bytes()[3] != b' ' || stamp.as_bytes()[6] != b' ' {
        return None;
    }

    let received: DateTime<Utc> = Utc.timestamp_micros(received_at).single()?;
    let at = |year: i32| {
        NaiveDate::from_ymd_opt(year, month, day)?
            .and_hms_opt(hour, minute, second)
            .map(|t| t.and_utc().timestamp_micros())
    };
    let best = [received.year() - 1, received.year(), received.year() + 1]
        .into_iter()
        .filter_map(at)
        .min_by_key(|t| (t - received_at).abs())?;
    Some((best, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-12-30T12:00:00Z
    const NOW: i64 = 1_798_632_000_000_000;

    fn fields(p: &Parsed) -> Value {
        serde_json::from_str(p.fields.as_ref().unwrap()).unwrap()
    }

    #[test]
    fn rfc5424_full() {
        let p = parse(
            br#"<165>1 2026-12-30T12:00:00.000003Z host.example.com evntslog 8710 ID47 [exampleSDID@32473 iut="3" eventSource="App \"x\" ]"][other a="b"] An application event"#,
            NOW,
        );
        assert_eq!(p.error, None);
        assert_eq!(p.time, Some(NOW + 3));
        let f = fields(&p);
        assert_eq!(f["facility"], 20);
        assert_eq!(f["severity"], 5);
        assert_eq!(f["host"], "host.example.com");
        assert_eq!(f["app"], "evntslog");
        assert_eq!(f["procid"], "8710");
        assert_eq!(f["msgid"], "ID47");
        assert_eq!(
            f["structured_data"],
            r#"[exampleSDID@32473 iut="3" eventSource="App \"x\" ]"][other a="b"]"#
        );
        assert_eq!(f["message"], "An application event");
    }

    #[test]
    fn rfc5424_nil_values_are_left_out() {
        let p = parse(
            b"<34>1 2026-12-30T12:00:00Z mymachine su - - - 'su root' failed\n",
            NOW,
        );
        let f = fields(&p);
        assert_eq!(p.time, Some(NOW));
        assert_eq!(f["app"], "su");
        assert_eq!(f["message"], "'su root' failed");
        assert!(f.get("procid").is_none());
        assert!(f.get("msgid").is_none());
        assert!(f.get("structured_data").is_none());
    }

    #[test]
    fn rfc5424_without_message_or_time() {
        let p = parse(b"<34>1 - host app - - -", NOW);
        assert_eq!(p.time, None);
        assert_eq!(p.error, None);
        let f = fields(&p);
        assert_eq!(f["host"], "host");
        assert!(f.get("message").is_none());
    }

    #[test]
    fn rfc3164_with_pid() {
        let p = parse(b"<38>Dec 30 11:59:58 gate sshd[4721]: Failed password for root from 203.0.113.9 port 22 ssh2", NOW);
        assert_eq!(p.error, None);
        assert_eq!(p.time, Some(NOW - 2_000_000));
        let f = fields(&p);
        assert_eq!(f["facility"], 4);
        assert_eq!(f["severity"], 6);
        assert_eq!(f["host"], "gate");
        assert_eq!(f["app"], "sshd");
        assert_eq!(f["procid"], "4721");
        assert_eq!(
            f["message"],
            "Failed password for root from 203.0.113.9 port 22 ssh2"
        );
    }

    #[test]
    fn rfc3164_single_digit_day_and_no_pid() {
        // Received 2027-01-02; "Jan  2" must land in 2027.
        let received = NOW + 3 * 86_400_000_000;
        let p = parse(b"<13>Jan  2 12:00:00 nas kernel: eth0 link up", received);
        assert_eq!(p.time, Some(received));
        let f = fields(&p);
        assert_eq!(f["app"], "kernel");
        assert_eq!(f["message"], "eth0 link up");
    }

    #[test]
    fn rfc3164_year_turns_backwards() {
        // Received just after midnight on 1 January; "Dec 31" is last year.
        let received = 1_798_761_600_000_000 + 5_000_000; // 2027-01-01T00:00:05Z
        let p = parse(b"<13>Dec 31 23:59:59 nas cron: tick", received);
        assert_eq!(p.time, Some(1_798_761_600_000_000 - 1_000_000));
    }

    #[test]
    fn rfc3164_with_rfc3339_time_and_no_tag() {
        let p = parse(b"<13>2026-12-30T12:00:00Z switch port 4 went down", NOW);
        assert_eq!(p.time, Some(NOW));
        let f = fields(&p);
        assert_eq!(f["host"], "switch");
        assert_eq!(f["message"], "port 4 went down");
        assert!(f.get("app").is_none());
    }

    #[test]
    fn message_only_after_priority() {
        let p = parse(b"<13>something happened", NOW);
        assert_eq!(p.time, None);
        assert_eq!(p.error, None);
        assert_eq!(fields(&p)["message"], "something happened");
    }

    #[test]
    fn no_priority_is_kept_with_a_reason() {
        for body in [&b"plain text"[..], b"<999>x", b"<>x", b"<12", b""] {
            let p = parse(body, NOW);
            assert_eq!(p.error.as_deref(), Some("syslog message has no priority"));
            assert_eq!(p.time, None);
        }
    }

    #[test]
    fn bytes_that_are_not_utf8_do_not_panic() {
        let p = parse(&[b'<', b'1', b'3', b'>', 0xff, 0xfe, b' ', 0xc3], NOW);
        assert_eq!(p.error, None);
        assert!(fields(&p)["message"].is_string());
        // A multi-byte character straddling the timestamp boundary.
        let p = parse("<13>Dec 30 11:59:5é gate x: y".as_bytes(), NOW);
        assert_eq!(p.time, None);
    }
}
