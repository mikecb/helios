//! `helios pattern`: the graph patterns the packs hold, trying one over
//! the edges that are stored, and turning them on and off.

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::proposal::{Client, plain, text};
use crate::replay::{rfc3339, span, time};

#[derive(Args)]
pub struct PatternArgs {
    #[command(subcommand)]
    command: PatternCommand,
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
enum PatternCommand {
    /// Every pattern the packs hold: whether it runs, which edges it is
    /// about, and what it has made of them since Helios started.
    List {
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Try a pattern over the edges that are stored, and see what it would
    /// have found. The trial is kept, and a pattern can be turned on once
    /// it has been tried as it now is.
    Try {
        /// The pattern: its pack and its file, `sshd/let_in_after_refusals`.
        id: String,
        /// The time to try from: a time as RFC 3339
        /// (`2026-12-30T00:00:00Z`), or how long before `--to` (`90m`,
        /// `24h`, `7d`).
        #[arg(long, default_value = "24h")]
        from: String,
        /// The time to try to, and not including. Now, if not given.
        #[arg(long)]
        to: Option<String>,
        /// Who asks. Recorded as given: Helios does not yet know people.
        #[arg(long, env = "USER")]
        by: String,
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Ask a pattern on a schedule now, whenever it was last asked. What
    /// it finds that it did not find the last time is signals, as when
    /// its schedule asks it. It must be on.
    Run {
        /// The pattern: its pack and its file, `sshd/slow_guessing`.
        id: String,
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Turn a pattern on, as the text it now is. It makes signals of the
    /// edges told of from then on, and tells nobody.
    Enable(Decision),
    /// Turn a pattern off.
    Disable(Decision),
}

#[derive(Args)]
struct Decision {
    /// The pattern: its pack and its file, `sshd/let_in_after_refusals`.
    id: String,
    /// Who decides. Recorded as given: Helios does not yet know people.
    #[arg(long, env = "USER")]
    by: String,
    /// Why.
    #[arg(long, default_value = "")]
    note: String,
}

fn named(id: &str) -> Result<(&str, &str)> {
    id.split_once('/').with_context(|| {
        format!(
            "{id} is not a pattern: one is named by its pack and its file, as \
             sshd/let_in_after_refusals"
        )
    })
}

fn line(one: &Value) -> String {
    let state = if one["enabled"] == true {
        "on"
    } else if one["changed_since_enabled"] == true {
        "changed"
    } else {
        "off"
    };
    let mut line = format!(
        "{:<8} {:<40} {:<14} {:>8}  {}",
        state,
        plain(text(&one["id"])),
        text(&one["level"]),
        one["found"].as_u64().unwrap_or(0),
        plain(text(&one["title"])),
    );
    let selects: Vec<String> = ["subject", "predicate", "object", "outcome"]
        .iter()
        .filter(|part| !text(&one["selects"][**part]).is_empty())
        .map(|part| format!("{part} {}", text(&one["selects"][*part])))
        .collect();
    let schedule = &one["schedule"];
    let things = match text(&schedule["about"]) {
        "ring" => "rings".to_string(),
        kind => format!("entities of kind {kind}"),
    };
    line.push_str(&format!(
        "\n         about {}",
        if !schedule.is_null() {
            format!(
                "each {}, every {} hours, over {} days",
                match text(&schedule["about"]) {
                    "ring" => "ring that stands".to_string(),
                    kind => format!("{kind} that did anything"),
                },
                schedule["every_hours"].as_u64().unwrap_or(0),
                schedule["over_days"].as_u64().unwrap_or(0),
            )
        } else if selects.is_empty() {
            "every edge".to_string()
        } else {
            format!("edges of {}", selects.join("; "))
        }
    ));
    if let Some(ran) = schedule["ran"].as_object() {
        line.push_str(&format!(
            "\n         last asked {} about {} {things}: found {}, failed on {}",
            text(&ran["at"]),
            ran["asked"].as_u64().unwrap_or(0),
            ran["found"].as_u64().unwrap_or(0),
            ran["failed"].as_u64().unwrap_or(0),
        ));
    }
    match &one["tried"] {
        tried if one["tried_as_it_is"] == true && !schedule.is_null() => line.push_str(&format!(
            "\n         tried on {} {things}: found {}",
            tried["edges"].as_u64().unwrap_or(0),
            tried["found"].as_u64().unwrap_or(0),
        )),
        tried if one["tried_as_it_is"] == true => line.push_str(&format!(
            "\n         tried over {} edges: found something in {}, and {} were not to be known",
            tried["edges"].as_u64().unwrap_or(0),
            tried["found"].as_u64().unwrap_or(0),
            tried["unknown"].as_u64().unwrap_or(0),
        )),
        _ if one["enabled"] != true => line.push_str("\n         not tried as it now is"),
        _ => {}
    }
    let (judged, unknown, failed) = (
        one["judged"].as_u64().unwrap_or(0),
        one["unknown"].as_u64().unwrap_or(0),
        one["failed"].as_u64().unwrap_or(0),
    );
    if judged > 0 && !schedule.is_null() {
        line.push_str(&format!(
            "\n         since start: asked about {judged} {things}, {failed} failed"
        ));
    } else if judged > 0 {
        line.push_str(&format!(
            "\n         since start: {judged} edges judged, {unknown} not to be known, {failed} failed"
        ));
    }
    if let Some(why) = one["last_failure"].as_str() {
        line.push_str(&format!("\n         it last failed: {}", plain(why)));
    }
    line
}

pub async fn run(args: PatternArgs) -> Result<()> {
    let client = Client {
        url: args.url,
        token: args.token.filter(|t| !t.is_empty()),
    };
    match args.command {
        PatternCommand::List { json } => {
            let all = client.get("/v1/patterns").await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&all)?);
                return Ok(());
            }
            let all = all["patterns"].as_array().cloned().unwrap_or_default();
            if all.is_empty() {
                println!("no pack here has patterns");
            }
            for one in &all {
                println!("{}", line(one));
            }
        }
        PatternCommand::Try {
            id,
            from,
            to,
            by,
            json,
        } => {
            let (pack, pattern) = named(&id)?;
            let to = match &to {
                None => chrono::Utc::now().timestamp_micros(),
                Some(given) => time(given)
                    .with_context(|| format!("--to {given} is not a time as RFC 3339"))?,
            };
            let from = match (time(&from), span(&from)) {
                (Some(from), _) => from,
                (None, Some(span)) => to - span,
                (None, None) => bail!(
                    "--from {from} is neither a time as RFC 3339 nor a length of time such as \
                     24h or 7d"
                ),
            };
            let (from, to) = (rfc3339(from)?, rfc3339(to)?);
            let report = client
                .post(
                    &format!("/v1/patterns/{pack}/{pattern}/try"),
                    json!({"from": from, "to": to, "by": by}),
                )
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }
            if let Some(about) = report["about"].as_str() {
                println!(
                    "{}, version {}\nasked now about each {about}: {} of them",
                    plain(text(&report["pattern"])),
                    text(&report["version"]),
                    report["asked"].as_u64().unwrap_or(0),
                );
                said(&report);
                for example in report["examples"].as_array().into_iter().flatten() {
                    println!(
                        "  {}: {}",
                        plain(text(&example["about"])),
                        plain(text(&example["found"]["reason"]))
                    );
                }
                println!("The trial is kept. `helios pattern enable {id}` turns it on.");
                return Ok(());
            }
            println!(
                "{}, version {}\nover edges from {from} to {to}",
                plain(text(&report["pattern"])),
                text(&report["version"])
            );
            let count = |name: &str| report[name].as_u64().unwrap_or(0);
            println!(
                "{} edges it is about: it found something in {}, nothing in {}",
                count("edges"),
                count("found"),
                count("edges") - count("found") - count("unknown") - count("failed"),
            );
            if count("unknown") > 0 {
                println!(
                    "{} it found nothing in, where that is not a pass:",
                    count("unknown")
                );
                for (why, times) in report["why_unknown"].as_object().into_iter().flatten() {
                    println!("  {} times: {}", times, plain(why));
                }
            }
            if count("failed") > 0 {
                println!(
                    "{} it failed on: {}",
                    count("failed"),
                    plain(text(&report["failure"]))
                );
            }
            if let Some(most) = report["stopped_at"].as_u64() {
                println!("it stopped at {most} edges, and there were more");
            }
            for example in report["examples"].as_array().into_iter().flatten() {
                let edge = &example["edge"];
                println!(
                    "  {}  {} {} {} ({})",
                    text(&example["at"]),
                    plain(text(&edge["subject"])),
                    text(&edge["predicate"]),
                    plain(text(&edge["object"])),
                    text(&edge["outcome"]),
                );
                for found in example["found"].as_array().into_iter().flatten() {
                    println!("      {}", plain(text(&found["reason"])));
                }
            }
            println!("The trial is kept. `helios pattern enable {id}` turns it on.");
        }
        PatternCommand::Run { id, json } => {
            let (pack, pattern) = named(&id)?;
            let report = client
                .post(&format!("/v1/patterns/{pack}/{pattern}/run"), json!({}))
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }
            println!(
                "{}, version {}\nasked about {}",
                plain(text(&report["pattern"])),
                text(&report["version"]),
                report["asked"].as_u64().unwrap_or(0),
            );
            said(&report);
            println!(
                "{} of what it found it had not found the last time, and are signals",
                report["new"].as_u64().unwrap_or(0)
            );
        }
        PatternCommand::Enable(decision) => switch(&client, decision, true).await?,
        PatternCommand::Disable(decision) => switch(&client, decision, false).await?,
    }
    Ok(())
}

/// What asking a pattern on a schedule came to, in a few lines.
fn said(report: &Value) {
    let count = |name: &str| report[name].as_u64().unwrap_or(0);
    println!("it found {}", count("found"));
    if count("failed") > 0 {
        println!(
            "{} it failed on: {}",
            count("failed"),
            plain(text(&report["failure"]))
        );
    }
    if let Some(most) = report["more_than"].as_u64() {
        println!("there were more than {most}, and the rest were not asked about");
    }
}

async fn switch(client: &Client, decision: Decision, on: bool) -> Result<()> {
    let (pack, pattern) = named(&decision.id)?;
    let path = format!(
        "/v1/patterns/{pack}/{pattern}/{}",
        if on { "enable" } else { "disable" }
    );
    let said = client
        .post(&path, json!({"by": decision.by, "note": decision.note}))
        .await?;
    println!("{}", line(&said));
    Ok(())
}
