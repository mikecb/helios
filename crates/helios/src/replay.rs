//! `helios replay`: what a detection would have found in what is stored.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::Args;
use serde_json::{Value, json};

use crate::proposal::{Client, plain, text};

#[derive(Args)]
pub struct ReplayArgs {
    /// The detection to replay: its pack and its rule,
    /// `sshd/root_login_accepted`. The replay is kept, and a detection can
    /// be turned on once it has been replayed as it now is.
    #[arg(required_unless_present = "rule", conflicts_with = "rule")]
    detection: Option<String>,
    /// A file holding one Sigma rule to replay, in place of a detection of
    /// a pack. Nothing of it is kept.
    #[arg(long)]
    rule: Option<PathBuf>,
    /// The event time to replay from: a time as RFC 3339
    /// (`2026-12-30T00:00:00Z`), or how long before `--to` (`90m`, `24h`, `7d`).
    #[arg(long, default_value = "24h")]
    from: String,
    /// The event time to replay to, and not including. Now, if not given.
    #[arg(long)]
    to: Option<String>,
    /// Who asks. Recorded as given: Helios does not yet know people.
    #[arg(long, env = "USER")]
    by: String,
    /// Print it all as JSON.
    #[arg(long)]
    json: bool,
    #[arg(long, env = "HELIOS_URL", default_value = "http://127.0.0.1:8760")]
    url: String,
    #[arg(long, env = "HELIOS_TOKEN", hide_env_values = true)]
    token: Option<String>,
}

/// A time as RFC 3339, in microseconds since 1970.
pub(crate) fn time(text: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|time| time.timestamp_micros())
}

/// A length of time as `90m`, `24h` or `7d`, in microseconds.
pub(crate) fn span(text: &str) -> Option<i64> {
    let (count, unit) = text.split_at(text.len().checked_sub(1)?);
    let count: i64 = count.parse().ok().filter(|count| *count > 0)?;
    let micros: i64 = match unit {
        "m" => 60_000_000,
        "h" => 3_600_000_000,
        "d" => 86_400_000_000,
        _ => return None,
    };
    count.checked_mul(micros)
}

pub(crate) fn rfc3339(micros: i64) -> Result<String> {
    Ok(chrono::DateTime::from_timestamp_micros(micros)
        .context("a time out of range")?
        .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true))
}

/// A count with its thousands apart.
fn count(value: &Value) -> String {
    let digits = value.as_u64().unwrap_or(0).to_string();
    let mut out = String::new();
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

fn show(report: &Value, kept: bool) {
    println!(
        "{} ({}), version {}",
        plain(report["detection"].as_str().unwrap_or("a rule in no pack")),
        plain(text(&report["title"])),
        text(&report["version"]),
    );
    found(report);
    println!("it took {:.1} s", report["seconds"].as_f64().unwrap_or(0.0));
    if kept {
        println!(
            "The replay is kept. `helios detection enable {}` turns it on.",
            text(&report["detection"])
        );
    }
}

/// What a replay found, as a person reads it. The report is as the API
/// gives it, or as a proposal keeps it, where what senders chose is under
/// names that say so.
pub(crate) fn found(report: &Value) {
    let list = |name: &str| report[name].as_array().cloned().unwrap_or_default();
    let either = |one: &Value, name: &str| match &one[name] {
        Value::Null => one[format!("untrusted_{name}").as_str()].clone(),
        found => found.clone(),
    };
    println!(
        "over events from {} to {}",
        text(&report["from"]),
        text(&report["to"])
    );
    println!(
        "  {} events read, {} signals",
        count(&report["events"]),
        count(&report["signals"])
    );
    for one in list("datasets") {
        let seen = if one["events"].as_u64() == Some(0) {
            // Nothing found where nothing was seen is not a finding.
            "no events in this time, so nothing could be found".to_string()
        } else {
            format!(
                "{} events, {} signals",
                count(&one["events"]),
                count(&one["signals"])
            )
        };
        println!("  {}: {seen}", plain(text(&one["dataset"])));
    }
    for one in list("cannot_run_on") {
        println!(
            "  cannot run on {}: {}",
            plain(text(&one["dataset"])),
            plain(text(&one["why"]))
        );
    }
    let days = list("days");
    if !days.is_empty() {
        println!("by day:");
    }
    for one in &days {
        println!(
            "  {}  {:>12} events  {:>10} signals",
            text(&one["day"]),
            count(&one["events"]),
            count(&one["signals"])
        );
    }
    let sources = list("sources");
    println!(
        "sources: {} sent these events, {} of them had signals{}",
        count(&report["sources_heard"]),
        sources.len(),
        if sources.len() == 10 { " or more" } else { "" },
    );
    for one in &sources {
        let name = either(one, "source");
        let name = match name.as_str().unwrap_or("") {
            "" => "(none named)",
            name => name,
        };
        println!(
            "  {:<32} {:>10} signals in {} events",
            plain(name),
            count(&one["signals"]),
            count(&one["events"])
        );
    }
    let samples = match list("samples") {
        samples if samples.is_empty() => list("untrusted_samples"),
        samples => samples,
    };
    if !samples.is_empty() {
        println!("for example:");
    }
    for one in &samples {
        let event = &either(one, "event");
        // The record as it came says most in the least room.
        let shown = match event["raw_data"].as_str() {
            Some(raw) => raw.to_string(),
            None => event.to_string(),
        };
        let shown: String = plain(&shown).chars().take(300).collect();
        println!(
            "  {} {} {}",
            text(&one["time"]),
            plain(either(one, "source").as_str().unwrap_or("-")),
            shown.replace('\n', " ")
        );
    }
    let planted = list("planted");
    if !planted.is_empty() {
        let caught = planted.iter().filter(|one| one["fired"] != 0).count();
        println!(
            "of the {} planted attacks for what it runs on, it would catch {caught}:",
            planted.len()
        );
    }
    for one in &planted {
        let verdict = if one["fired"] == 0 {
            "missed"
        } else {
            "caught"
        };
        println!(
            "  {verdict}  {:<44} {} of {} records",
            text(&one["attack"]),
            one["fired"],
            one["records"]
        );
    }
}

pub async fn run(args: ReplayArgs) -> Result<()> {
    let to = match &args.to {
        None => chrono::Utc::now().timestamp_micros(),
        Some(given) => {
            time(given).with_context(|| format!("--to {given} is not a time as RFC 3339"))?
        }
    };
    let from = match (time(&args.from), span(&args.from)) {
        (Some(from), _) => from,
        (None, Some(span)) => to - span,
        (None, None) => bail!(
            "--from {} is neither a time as RFC 3339 nor a length of time such as 24h or 7d",
            args.from
        ),
    };
    let client = Client {
        url: args.url,
        token: args.token.filter(|t| !t.is_empty()),
    };
    let (from, to) = (rfc3339(from)?, rfc3339(to)?);
    let report = match (&args.detection, &args.rule) {
        (Some(id), _) => {
            let Some((pack, rule)) = id.split_once('/') else {
                bail!(
                    "{id} is not a detection: one is named by its pack and its rule, as sshd/root_login_accepted"
                );
            };
            client
                .post(
                    &format!("/v1/detections/{pack}/{rule}/replay"),
                    json!({"from": from, "to": to, "by": args.by}),
                )
                .await?
        }
        (None, Some(path)) => {
            let rule = std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?;
            client
                .post("/v1/replay", json!({"from": from, "to": to, "rule": rule}))
                .await?
        }
        (None, None) => bail!("a detection or --rule must be given"),
    };
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        show(&report, args.detection.is_some());
    }
    Ok(())
}
