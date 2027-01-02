//! A made-up month of an AI model's API, for measuring the models of the
//! `ai-api` pack on: what some hundreds of accounts of a few kinds might
//! ask of an API over some days, in the records that pack reads.
//!
//! It is made up. The kinds of account are guesses at what customers of
//! such an API do (an application people use by day, a job that runs at
//! night, a poll on the hour, a developer trying things, a program that
//! writes long documents), and nothing a model says of them says anything
//! of real customers. What it is good for is seeing a model and its
//! baseline side by side on the same events, with a planted attack among
//! them, and seeing what either costs to run.

use std::fmt::Write;

const SECOND: i64 = 1_000_000;
const HOUR: i64 = 3_600 * SECOND;
const DAY: i64 = 24 * HOUR;

/// xorshift64*, seeded by what it is for: the same month each time.
struct Rng(u64);

impl Rng {
    fn of(seed: u64, account: u64) -> Self {
        let mixed = seed
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(account.wrapping_mul(0xD1B5_4A32_D192_ED03));
        let mut rng = Rng(mixed | 1);
        for _ in 0..4 {
            rng.next();
        }
        rng
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// A whole number from `low` up to and not including `high`.
    fn between(&mut self, low: i64, high: i64) -> i64 {
        low + (self.next() % (high - low).max(1) as u64) as i64
    }

    /// Whether something with so many chances in a thousand happens.
    fn in_a_thousand(&mut self, chances: u64) -> bool {
        self.next() % 1_000 < chances
    }
}

struct Request<'a> {
    at: i64,
    account: u64,
    operation: &'a str,
    model: Option<&'a str>,
    error: Option<&'a str>,
    output: i64,
    agent: &'a str,
}

fn write(out: &mut String, number: &mut u64, request: &Request<'_>) {
    *number += 1;
    let Request {
        at,
        account,
        operation,
        model,
        error,
        output,
        agent,
    } = request;
    let (method, path) = match *operation {
        "models.list" => ("GET", "/v1/models"),
        _ => ("POST", "/v1/messages"),
    };
    let status = match error {
        None | Some("refused") => 200,
        Some("rate_limited") => 429,
        Some(_) => 500,
    };
    let _ = write!(
        out,
        r#"{{"timestamp":"{}","type":"request","request_id":"req_u{number:09}","account_id":"acct_u{account:04}","key_id":"key_u{account:04}","client_ip":"10.{}.{}.{}","user_agent":"{agent}","method":"{method}","path":"{path}","operation":"{operation}","status":{status}"#,
        crate::bench::rfc3339(*at),
        20 + account / 60_000,
        account / 250 % 250,
        account % 250 + 1,
    );
    if let Some(model) = model {
        let _ = write!(out, r#","model":"{model}""#);
    }
    match error {
        Some(error) => {
            let _ = write!(out, r#","error":"{error}""#);
            if *error == "refused" {
                let _ = write!(
                    out,
                    r#","input_tokens":{},"output_tokens":12"#,
                    300 + output / 4
                );
            }
        }
        None if model.is_some() => {
            let _ = write!(
                out,
                r#","input_tokens":{},"output_tokens":{output}"#,
                300 + output / 4
            );
        }
        None => {}
    }
    let _ = writeln!(out, r#","latency_ms":{}}}"#, 40 + output / 3);
}

/// How much comes back, for most requests: a few hundred tokens, now and
/// then a few thousand, seldom all that is allowed.
fn usual_output(rng: &mut Rng) -> i64 {
    match rng.next() % 100 {
        0..=2 => 4_096,
        3..=17 => rng.between(1_024, 4_000),
        18..=39 => rng.between(256, 1_024),
        _ => rng.between(20, 256),
    }
}

/// What one account asked from `from` to `until`, a line to a request, and
/// how many requests that was. The same for the same seed and account.
pub fn account(seed: u64, account: u64, from: i64, until: i64, out: &mut String) -> u64 {
    let mut rng = Rng::of(seed, account);
    let mut number = account * 1_000_000;
    let started = number;
    let first_day = from.div_euclid(DAY);
    let last_day = until.div_euclid(DAY);
    let mut put = |out: &mut String, request: Request<'_>| {
        if request.at >= from && request.at < until {
            write(out, &mut number, &request);
        }
    };
    let mine = if account.is_multiple_of(3) {
        "small-1"
    } else {
        "large-2"
    };
    let kind = account % 10;
    for day in first_day..=last_day {
        let midnight = day * DAY;
        match kind {
            // An application people use by day: a few sessions of a few
            // requests, seconds apart, in the hours its people work.
            0..=4 => {
                let opens = 6 + (account * 7 % 12) as i64;
                for _ in 0..rng.between(2, 7) {
                    let mut at = midnight + opens * HOUR + rng.between(0, 9 * HOUR);
                    for _ in 0..rng.between(3, 16) {
                        let error = match rng.next() % 1_000 {
                            0..=9 => Some("refused"),
                            10..=14 => Some("rate_limited"),
                            15..=16 => Some("overloaded"),
                            _ => None,
                        };
                        put(
                            out,
                            Request {
                                at,
                                account,
                                operation: "messages.create",
                                model: Some(mine),
                                error,
                                output: usual_output(&mut rng),
                                agent: "acme-sdk/1.4 python/3.12",
                            },
                        );
                        at += rng.between(2 * SECOND, 50 * SECOND);
                    }
                }
            }
            // A job that runs once a day and stops.
            5 | 6 => {
                let mut at = midnight + (account % 24) as i64 * HOUR + rng.between(0, 600 * SECOND);
                for _ in 0..rng.between(30, 80) {
                    put(
                        out,
                        Request {
                            at,
                            account,
                            operation: "messages.create",
                            model: Some(mine),
                            error: rng.in_a_thousand(4).then_some("rate_limited"),
                            output: rng.between(300, 2_000),
                            agent: "batch-runner/2.0",
                        },
                    );
                    at += rng.between(SECOND / 5, 3 * SECOND);
                }
            }
            // A poll on the hour: one small request, every hour.
            7 => {
                for hour in 0..24 {
                    put(
                        out,
                        Request {
                            at: midnight
                                + hour * HOUR
                                + (account % 60) as i64 * 60 * SECOND
                                + rng.between(0, 5 * SECOND),
                            account,
                            operation: "messages.create",
                            model: Some("small-1"),
                            error: None,
                            output: rng.between(20, 200),
                            agent: "cron-check/0.3",
                        },
                    );
                }
            }
            // A developer trying things, on some days.
            8 => {
                if rng.in_a_thousand(400) {
                    let mut at = midnight + rng.between(8 * HOUR, 22 * HOUR);
                    put(
                        out,
                        Request {
                            at,
                            account,
                            operation: "models.list",
                            model: None,
                            error: None,
                            output: 0,
                            agent: "curl/8.5.0",
                        },
                    );
                    for _ in 0..rng.between(2, 9) {
                        at += rng.between(5 * SECOND, 480 * SECOND);
                        let model = if rng.in_a_thousand(500) {
                            "small-1"
                        } else {
                            "large-2"
                        };
                        put(
                            out,
                            Request {
                                at,
                                account,
                                operation: "messages.create",
                                model: Some(model),
                                error: rng.in_a_thousand(30).then_some("refused"),
                                output: usual_output(&mut rng),
                                agent: "curl/8.5.0",
                            },
                        );
                    }
                }
            }
            // A program that writes long documents, a few at a time.
            _ => {
                for _ in 0..rng.between(1, 4) {
                    let mut at = midnight + rng.between(7 * HOUR, 20 * HOUR);
                    for _ in 0..rng.between(4, 11) {
                        let output = match rng.in_a_thousand(700) {
                            true => 4_096,
                            false => rng.between(1_500, 4_000),
                        };
                        put(
                            out,
                            Request {
                                at,
                                account,
                                operation: "messages.create",
                                model: Some("large-2"),
                                error: None,
                                output,
                                agent: "longform/0.9 node/22",
                            },
                        );
                        at += rng.between(20 * SECOND, 50 * SECOND);
                    }
                }
            }
        }
    }
    number - started
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_made_up_month_is_the_same_each_time_and_is_what_the_pack_reads() {
        let until = 1_767_225_600 * SECOND;
        let from = until - 3 * DAY;
        let mut month = String::new();
        let mut count = 0;
        for one in 0..20 {
            count += account(7, one, from, until, &mut month);
        }
        assert_eq!(count as usize, month.lines().count());
        assert!(count > 500, "{count}");
        let mut again = String::new();
        for one in 0..20 {
            account(7, one, from, until, &mut again);
        }
        assert_eq!(month, again);
        let mut other = String::new();
        account(8, 0, from, until, &mut other);
        assert!(!month.starts_with(&other));
        for line in month.lines() {
            let record: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(record["type"], "request");
            let at = chrono::DateTime::parse_from_rfc3339(record["timestamp"].as_str().unwrap())
                .unwrap()
                .timestamp_micros();
            assert!(at >= from && at < until);
            assert!(record["account_id"].as_str().unwrap().starts_with("acct_u"));
        }
    }
}
