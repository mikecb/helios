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
    /// Sent from somewhere that is not the account's own address.
    elsewhere: bool,
}

/// What an account's requests say they were sent by, day by day. A program
/// says the same thing for months and then its next version; now and then
/// one is written again in something else; a developer tries a tool for a
/// day. Made by a generator of its own, so that what is asked and when is
/// the same month whatever the clients are.
struct Clients {
    /// The client, and the day it is used from: the first from the start.
    usual: Vec<(i64, String)>,
    /// Days something else was used, and what.
    tried: Vec<(i64, String)>,
}

/// The makes of client an account of each kind might use: the name, the
/// lowest of its versions and what follows the version.
fn makes(kind: u64) -> &'static [(&'static str, i64, &'static str)] {
    match kind {
        0..=4 => &[
            ("acme-sdk/1.", 2, " python/3.12"),
            ("acme-sdk/1.", 3, " python/3.13"),
            ("acme-sdk-js/0.", 30, " node/22"),
            ("acme-sdk-js/0.", 31, " node/20"),
            ("acme-go/0.", 9, " go/1.23"),
        ],
        5 | 6 => &[
            ("batch-runner/2.", 0, ""),
            ("airflow-provider-acme/1.", 1, " python/3.11"),
            ("acme-sdk/1.", 2, " python/3.11"),
        ],
        7 => &[("cron-check/0.", 3, ""), ("uptime-probe/1.", 1, "")],
        8 => &[
            ("curl/8.", 4, ".0"),
            ("python-requests/2.", 31, ".0"),
            ("python-httpx/0.", 26, ".0"),
            ("PostmanRuntime/7.", 39, ".0"),
        ],
        _ => &[
            ("longform/0.", 8, " node/22"),
            ("acme-sdk-js/0.", 30, " node/22"),
        ],
    }
}

impl Clients {
    fn of(seed: u64, account: u64, first_day: i64, last_day: i64) -> Clients {
        let mut rng = Rng::of(seed ^ 0x636c_6965_6e74, account);
        let makes = makes(account % 10);
        let named = |make: usize, version: i64| {
            let (name, lowest, after) = makes[make % makes.len()];
            format!("{name}{}{after}", lowest + version)
        };
        let mut make = rng.between(0, makes.len() as i64) as usize;
        let mut version = rng.between(0, 3);
        let mut usual = vec![(i64::MIN, named(make, version))];
        let a_day = |rng: &mut Rng| rng.between(first_day, last_day + 1);
        // One in four goes over to its next version within the month.
        if rng.in_a_thousand(250) {
            version += 1;
            usual.push((a_day(&mut rng), named(make, version)));
        }
        // One in fifty is written again in something else.
        if rng.in_a_thousand(20) {
            make += 1;
            let from = a_day(&mut rng).max(usual.last().map_or(i64::MIN, |last| last.0));
            usual.push((from, named(make, rng.between(0, 3))));
        }
        let mut tried = Vec::new();
        if account % 10 == 8 {
            // A developer tries another tool for a day, now and then.
            for day in first_day..=last_day {
                if rng.in_a_thousand(20) {
                    let other = make + 1 + rng.between(0, makes.len() as i64 - 1) as usize;
                    tried.push((day, named(other, rng.between(0, 3))));
                }
            }
        }
        Clients { usual, tried }
    }

    fn on(&self, day: i64) -> &str {
        if let Some((_, tried)) = self.tried.iter().find(|(on, _)| *on == day) {
            return tried;
        }
        self.usual
            .iter()
            .rev()
            .find(|(from, _)| *from <= day)
            .map_or("", |(_, client)| client)
    }
}

/// What whoever takes a key might send requests with: what comes with
/// whatever they wrote their program in.
const TAKERS: [&str; 7] = [
    "python-httpx/0.27.2",
    "python-requests/2.32.3",
    "Go-http-client/2.0",
    "node-fetch/3.3.2",
    "aiohttp/3.9.5",
    "okhttp/4.12.0",
    "curl/8.5.0",
];

/// Which accounts' keys got out, where so many of so many did: spread
/// over the kinds of account.
pub fn victims(accounts: u64, leaked: u64) -> Vec<u64> {
    let leaked = leaked.min(accounts);
    // The kind of an account is its number's last digit: a step that ends
    // in nought and one more each time goes through every kind in turn.
    let step = (accounts / leaked.max(1) / 10 * 10).max(10);
    let mut victims: Vec<u64> = (0..leaked)
        .map(|one| (one * step + one) % accounts.max(1))
        .collect();
    victims.sort_unstable();
    victims.dedup();
    victims
}

/// What whoever took an account's key asked with it, over the day before
/// `until`: long answers of the large model one after another, from
/// another address and by another program. How many requests that was.
pub fn taken(seed: u64, account: u64, until: i64, out: &mut String) -> u64 {
    let mut rng = Rng::of(seed ^ 0x0074_616b_656e, account);
    let agent = TAKERS[(rng.next() % TAKERS.len() as u64) as usize];
    let mut number = account * 1_000_000 + 900_000;
    let started = number;
    let mut at = until - rng.between(2 * HOUR, 20 * HOUR);
    for _ in 0..rng.between(30, 80) {
        if at >= until {
            break;
        }
        write(
            out,
            &mut number,
            &Request {
                at,
                account,
                operation: "messages.create",
                model: Some("large-2"),
                error: None,
                output: rng.between(2_000, 4_096),
                agent,
                elsewhere: true,
            },
        );
        at += rng.between(20 * SECOND, 90 * SECOND);
    }
    number - started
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
        elsewhere,
    } = request;
    let address = match elsewhere {
        true => format!("203.0.113.{}", account % 250 + 1),
        false => format!(
            "10.{}.{}.{}",
            20 + account / 60_000,
            account / 250 % 250,
            account % 250 + 1
        ),
    };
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
        r#"{{"timestamp":"{}","type":"request","request_id":"req_u{number:09}","account_id":"acct_u{account:04}","key_id":"key_u{account:04}","client_ip":"{address}","user_agent":"{agent}","method":"{method}","path":"{path}","operation":"{operation}","status":{status}"#,
        crate::bench::rfc3339(*at),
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
    let clients = Clients::of(seed, account, first_day, last_day);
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
                                agent: clients.on(day),
                                elsewhere: false,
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
                            agent: clients.on(day),
                            elsewhere: false,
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
                            agent: clients.on(day),
                            elsewhere: false,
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
                            agent: clients.on(day),
                            elsewhere: false,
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
                                agent: clients.on(day),
                                elsewhere: false,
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
                                agent: clients.on(day),
                                elsewhere: false,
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

    #[test]
    fn clients_change_seldom_and_a_taken_key_is_used_from_elsewhere() {
        let until = 1_767_225_600 * SECOND;
        let from = until - 30 * DAY;
        let (first, last) = (from.div_euclid(DAY), until.div_euclid(DAY));
        let mut changed = 0;
        for account in 0..400 {
            let clients = Clients::of(1, account, first, last);
            assert!(!clients.on(first).is_empty());
            let different: std::collections::BTreeSet<&str> =
                (first..=last).map(|day| clients.on(day)).collect();
            assert!(different.len() <= 5, "{different:?}");
            changed += usize::from(different.len() > 1);
            // The same each time.
            assert_eq!(
                clients.on(last),
                Clients::of(1, account, first, last).on(last)
            );
        }
        // About one in four goes over to a new version, and few do more.
        assert!((70..170).contains(&changed), "{changed}");

        let victims = victims(300, 6);
        assert_eq!(victims.len(), 6);
        let kinds: std::collections::BTreeSet<u64> = victims.iter().map(|v| v % 10).collect();
        assert_eq!(kinds.len(), 6, "{victims:?}");
        assert_eq!(
            super::victims(300, 12)
                .iter()
                .filter(|v| *v % 10 == 8)
                .count(),
            1
        );
        assert!(super::victims(3, 9).len() <= 3 && super::victims(0, 2).is_empty());
        let mut sent = String::new();
        let count = taken(1, victims[0], until, &mut sent);
        assert!(count >= 30 && count as usize == sent.lines().count());
        for line in sent.lines() {
            let record: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(record["account_id"], format!("acct_u{:04}", victims[0]));
            assert!(
                record["client_ip"]
                    .as_str()
                    .unwrap()
                    .starts_with("203.0.113.")
            );
            assert!(TAKERS.contains(&record["user_agent"].as_str().unwrap()));
        }
    }
}
