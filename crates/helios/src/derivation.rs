//! `helios derivation`: the derivations the packs hold, and how each is
//! doing.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::proposal::{Client, plain, text};
use crate::replay::{rfc3339, span, time};

#[derive(Args)]
pub struct DerivationArgs {
    #[command(subcommand)]
    command: DerivationCommand,
    #[arg(
        long,
        env = "HELIOS_URL",
        default_value = "http://127.0.0.1:8760",
        global = true
    )]
    url: String,
    #[arg(long, env = "HELIOS_TOKEN", hide_env_values = true, global = true)]
    token: Option<String>,
}

#[derive(Subcommand)]
enum DerivationCommand {
    /// Every derivation the packs hold: what it makes and from what,
    /// whether it is running, and what has become of the events it read.
    List {
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run a derivation over what is stored, and set what it makes beside
    /// what it made as the events arrived: the same, changed, made now and
    /// not then, made then and not now. Nothing is written.
    Replay {
        /// The derivation: its pack and its name, `sshd/password_guessed`.
        derivation: String,
        /// A file holding a derivation to run in place of the pack's, to
        /// see what a change to it would change. It must make the same
        /// dataset.
        #[arg(long = "as")]
        instead: Option<PathBuf>,
        /// The time to compare from, by when each derived event began: a
        /// time as RFC 3339 (`2026-12-30T00:00:00Z`), or how long before
        /// `--to` (`90m`, `24h`, `7d`).
        #[arg(long, default_value = "24h")]
        from: String,
        /// The time to compare to, and not including. Now, if not given.
        #[arg(long)]
        to: Option<String>,
        /// Take the events in the order they happened, each as if it had
        /// been received then, as `backfill` does: to see what taking
        /// history in would make beside what the table holds.
        #[arg(long)]
        as_it_happened: bool,
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Take history in: run a derivation over what is stored in the order
    /// it happened, as if each event had been received when it happened,
    /// and write what it makes that its table does not hold. For events
    /// that were sent long after they happened, which were too late for
    /// their windows as they arrived. What is in the table is left as it
    /// is, so asking twice writes once; no rule, baseline or pattern is
    /// asked about what is written.
    Backfill {
        /// The derivation: its pack and its name, `sshd/user_to_host`.
        derivation: String,
        /// The time to take history in from, by when each derived event
        /// began: a time as RFC 3339 (`2026-12-01T00:00:00Z`), or how long
        /// before `--to` (`24h`, `30d`).
        #[arg(long)]
        from: String,
        /// The time to take it in to, and not including. It must be far
        /// enough back that the derivation is done with it as it runs.
        #[arg(long)]
        to: String,
        /// How much time is asked for at once. Each asking stands alone.
        #[arg(long, default_value = "1d")]
        at_a_time: String,
        /// Who asks. Recorded as given.
        #[arg(long, env = "USER")]
        by: String,
        /// Why.
        #[arg(long, default_value = "")]
        note: String,
        /// Say what would be written, and write nothing.
        #[arg(long)]
        dry_run: bool,
        /// Print each answer as JSON.
        #[arg(long)]
        json: bool,
    },
    /// What history has been taken in: which derivation over what time,
    /// who asked, and what was written.
    Backfills {
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
}

fn count(value: &Value) -> u64 {
    value.as_u64().unwrap_or(0)
}

/// An event in a line: when it began, what it is about, and how many it
/// was made of.
fn line(event: &Value) -> String {
    // The key is kept as JSON in text.
    let key = match &event["helios"]["key"] {
        Value::String(key) => key.clone(),
        other => other.to_string(),
    };
    let mut line = format!("{} {}", text(&event["time"]), plain(&key));
    if let Some(n) = event["count"].as_u64() {
        line.push_str(&format!(", of {n}"));
    }
    line.chars().take(300).collect()
}

fn show_replay(report: &Value) {
    let list = |name: &str| report[name].as_array().cloned().unwrap_or_default();
    println!(
        "{}  {}",
        text(&report["derivation"]),
        plain(text(&report["title"]))
    );
    println!(
        "{} as {}, run {}{}",
        text(&report["kind"]).replace('_', " "),
        text(&report["dataset"]),
        if report["as_the_pack_has_it"] == Value::Bool(true) {
            "as the pack has it"
        } else {
            "as the text given has it"
        },
        if report["as_it_happened"] == Value::Bool(true) {
            ", over events taken as they happened"
        } else {
            ""
        }
    );
    println!(
        "events that began from {} to {}",
        text(&report["from"]),
        text(&report["to"])
    );
    let reads: Vec<String> = list("reads")
        .iter()
        .map(|read| format!("{} of {}", count(&read["events"]), text(&read["dataset"])))
        .collect();
    println!(
        "read {}, from {} to {}",
        reads.join(", "),
        text(&report["read_from"]),
        text(&report["read_to"])
    );
    println!(
        "makes {}; the table holds {}",
        count(&report["made"]),
        count(&report["stored"])
    );
    println!("  {:>8} the same", count(&report["same"]));
    println!("  {:>8} changed", count(&report["changed"]));
    println!(
        "  {:>8} made now and not stored",
        count(&report["only_now"])
    );
    println!(
        "  {:>8} stored and not made now",
        count(&report["only_stored"])
    );
    let versions = report["stored_versions"].as_object();
    let ran = text(&report["version"]);
    for (version, events) in versions.into_iter().flatten() {
        println!(
            "stored: {} made by the text {}{}",
            count(events),
            plain(&version.chars().take(12).collect::<String>()),
            if version == ran {
                ", which is this one"
            } else {
                ""
            }
        );
    }
    let days = list("days");
    if days.len() > 1 {
        println!("by day:");
        for day in &days {
            println!(
                "  {}  makes {:>6}, stored {:>6}: {} same, {} changed, {} new, {} gone",
                text(&day["day"]),
                count(&day["made"]),
                count(&day["stored"]),
                count(&day["same"]),
                count(&day["changed"]),
                count(&day["only_now"]),
                count(&day["only_stored"])
            );
        }
    }
    let samples = &report["samples"];
    let of = |name: &str| samples[name].as_array().cloned().unwrap_or_default();
    for changed in of("changed") {
        let differs: Vec<&str> = changed["differs_in"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        println!("changed: {}", line(&changed["now"]));
        for place in differs {
            let at = |event: &Value| {
                place
                    .split('.')
                    .fold(event.clone(), |value, piece| value[piece].clone())
            };
            let shown =
                |value: Value| -> String { plain(&value.to_string()).chars().take(120).collect() };
            println!(
                "  {}: was {}, now {}",
                plain(place),
                shown(at(&changed["stored"])),
                shown(at(&changed["now"]))
            );
        }
    }
    for event in of("only_now") {
        println!("made now and not stored: {}", line(&event));
    }
    for event in of("only_stored") {
        println!("stored and not made now: {}", line(&event));
    }
    let counts = &report["counts"];
    for (name, what) in [
        ("late", "received after their window had closed"),
        (
            "missed",
            "in time, and their window closed before they were reached",
        ),
        ("over", "left out, with the most groups already held"),
        ("without_key", "with no value in a column of the key"),
        ("failed", "events that could not be written as it says"),
    ] {
        if count(&counts[name]) > 0 {
            println!("{} {what}", count(&counts[name]));
        }
    }
    for note in list("notes") {
        println!("note: {}", plain(text(&note)));
    }
}

pub async fn run(args: DerivationArgs) -> Result<()> {
    let client = Client {
        url: args.url,
        token: args.token.filter(|t| !t.is_empty()),
    };
    match args.command {
        DerivationCommand::List { json } => {
            let all = client.get("/v1/derivations").await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&all)?);
                return Ok(());
            }
            let all = all["derivations"].as_array().cloned().unwrap_or_default();
            let mut running = 0;
            for one in &all {
                let runs = one["running"] == Value::Bool(true);
                running += runs as usize;
                println!(
                    "{:<8} {:<40} {}",
                    if runs { "running" } else { "STOPPED" },
                    text(&one["name"]),
                    plain(text(&one["title"]))
                );
                if !runs {
                    println!("         {}", plain(text(&one["why"])));
                    continue;
                }
                let list = |value: &Value| -> String {
                    value
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let key: Vec<&str> = one["key"]
                    .as_object()
                    .into_iter()
                    .flat_map(|key| key.keys())
                    .map(String::as_str)
                    .collect();
                // What `within` is depends on the kind.
                let within = text(&one["within"]);
                let how_long = match text(&one["kind"]) {
                    "aggregate" => format!("every {within}"),
                    "span" => format!("for at most {within}"),
                    "sequence" | "fusion" => format!("within {within}"),
                    _ => format!("over {within}"),
                };
                println!(
                    "         {} of {} by {}, {how_long}; kept as {} (level {})",
                    text(&one["kind"]).replace('_', " "),
                    list(&one["reads"]),
                    key.join(" and "),
                    text(&one["dataset"]),
                    one["level"]
                );
                let counts = &one["counts"];
                let n = |name: &str| counts[name].as_u64().unwrap_or(0);
                println!(
                    "         read {}, took {}, made {}; holds {} of {}",
                    n("read"),
                    n("picked"),
                    n("made"),
                    one["held"],
                    one["most"]
                );
                // What was left out, where anything was: each is something
                // its owner would want to know.
                for (name, what) in [
                    ("late", "received after their window had closed"),
                    (
                        "missed",
                        "in time, and their window closed before they were reached",
                    ),
                    ("over", "left out, with the most groups already held"),
                    ("without_key", "with no value in a column of the key"),
                    ("unmatched", "that would end a span, with none open"),
                    ("outside", "outside every span"),
                    ("learned", "new while it was still learning what there is"),
                    ("failed", "events that could not be written as it says"),
                ] {
                    if n(name) > 0 {
                        println!("         {} {what}", n(name));
                    }
                }
            }
            println!("{} derivations, {running} running", all.len());
        }
        DerivationCommand::Replay {
            derivation,
            instead,
            from,
            to,
            as_it_happened,
            json,
        } => {
            let to = match &to {
                None => chrono::Utc::now().timestamp_micros(),
                Some(given) => time(given)
                    .with_context(|| format!("--to {given} is not a time as RFC 3339"))?,
            };
            let from = match (time(&from), span(&from)) {
                (Some(from), _) => from,
                (None, Some(span)) => to - span,
                (None, None) => bail!(
                    "--from {from} is neither a time as RFC 3339 nor a length of time such as 24h or 7d"
                ),
            };
            let Some((pack, name)) = derivation.split_once('/') else {
                bail!(
                    "{derivation} is not a derivation: one is named by its pack and its name, as sshd/password_guessed"
                );
            };
            let mut asked = json!({"from": rfc3339(from)?, "to": rfc3339(to)?});
            if as_it_happened {
                asked["as_it_happened"] = Value::Bool(true);
            }
            if let Some(path) = &instead {
                asked["derivation"] = Value::String(
                    std::fs::read_to_string(path)
                        .with_context(|| format!("reading {}", path.display()))?,
                );
            }
            let report = client
                .post(&format!("/v1/derivations/{pack}/{name}/replay"), asked)
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                show_replay(&report);
            }
        }
        DerivationCommand::Backfill {
            derivation,
            from,
            to,
            at_a_time,
            by,
            note,
            dry_run,
            json,
        } => {
            let to = time(&to).with_context(|| format!("--to {to} is not a time as RFC 3339"))?;
            let from = match (time(&from), span(&from)) {
                (Some(from), _) => from,
                (None, Some(span)) => to - span,
                (None, None) => bail!(
                    "--from {from} is neither a time as RFC 3339 nor a length of time such as 24h or 30d"
                ),
            };
            let step = span(&at_a_time).filter(|step| *step > 0).with_context(|| {
                format!("--at-a-time {at_a_time} is not a length of time such as 6h or 1d")
            })?;
            if from >= to {
                bail!("--from must be before --to");
            }
            let Some((pack, name)) = derivation.split_once('/') else {
                bail!(
                    "{derivation} is not a derivation: one is named by its pack and its name, as sshd/user_to_host"
                );
            };
            let path = format!("/v1/derivations/{pack}/{name}/backfill");
            let (mut made, mut held, mut new, mut rows, mut read) = (0, 0, 0, 0, 0);
            let mut notes: Vec<String> = Vec::new();
            let mut at = from;
            while at < to {
                let until = (at + step).min(to);
                let asked = json!({
                    "from": rfc3339(at)?,
                    "to": rfc3339(until)?,
                    "by": by,
                    "note": note,
                    "write": !dry_run,
                });
                let loaded = client.post(&path, asked).await.with_context(|| {
                    format!(
                        "taking in {} to {}; what is before it {}",
                        rfc3339(at).unwrap_or_default(),
                        rfc3339(until).unwrap_or_default(),
                        if dry_run || at == from {
                            "was not written"
                        } else {
                            "is written, and asking again from here goes on"
                        }
                    )
                })?;
                if json {
                    println!("{}", serde_json::to_string(&loaded)?);
                } else {
                    if at == from {
                        println!(
                            "{} {}: {}",
                            text(&loaded["kind"]).replace('_', " "),
                            text(&loaded["derivation"]),
                            plain(text(&loaded["title"]))
                        );
                        let beside: Vec<&str> = loaded["names_by"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str)
                            .collect();
                        if !beside.is_empty() {
                            println!("names mean what {} said they did", beside.join(", "));
                        }
                    }
                    let events: u64 = loaded["reads"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|one| count(&one["events"]))
                        .sum();
                    println!(
                        "{} to {}: read {events}, made {}, {} held already, {} new in {} rows{}",
                        text(&loaded["from"]),
                        text(&loaded["to"]),
                        count(&loaded["made"]),
                        count(&loaded["held"]),
                        count(&loaded["new"]),
                        count(&loaded["rows"]),
                        match (dry_run, loaded["written"] == Value::Bool(true)) {
                            (true, _) => "",
                            (false, true) => ", written",
                            (false, false) => ", nothing to write",
                        }
                    );
                    read += events;
                }
                made += count(&loaded["made"]);
                held += count(&loaded["held"]);
                new += count(&loaded["new"]);
                rows += count(&loaded["rows"]);
                for one in loaded["notes"].as_array().into_iter().flatten() {
                    // Said once, however many stretches say it: without
                    // the numbers that differ from one to the next.
                    let said = plain(text(one));
                    let alike = |text: &str| -> String {
                        text.chars().filter(|c| !c.is_ascii_digit()).collect()
                    };
                    if !notes.iter().any(|note| alike(note) == alike(&said)) {
                        notes.push(said);
                    }
                }
                at = until;
            }
            if !json {
                println!(
                    "in all: read {read}, made {made}, {held} held already, {new} new in {rows} rows{}",
                    if dry_run { "; nothing was written" } else { "" }
                );
                for note in notes {
                    println!("note: {note}");
                }
            }
        }
        DerivationCommand::Backfills { json } => {
            let all = client.get("/v1/backfills").await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&all)?);
                return Ok(());
            }
            let all = all["backfills"].as_array().cloned().unwrap_or_default();
            for one in &all {
                println!(
                    "{}  {:<36} {} to {}: {} new in {} rows, by {}{}",
                    text(&one["at"]),
                    text(&one["derivation"]),
                    text(&one["from"]),
                    text(&one["to"]),
                    count(&one["new"]),
                    count(&one["rows"]),
                    plain(text(&one["by"])),
                    match text(&one["note"]) {
                        "" => String::new(),
                        note => format!(": {}", plain(note)),
                    }
                );
            }
            println!("history was taken in {} times", all.len());
        }
    }
    Ok(())
}
