//! `helios indicator`: what somebody says is bad, told to a running
//! Helios, which looks for it in every event from then on (DESIGN 9.4).

use std::io::Read;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::proposal::{Client, plain, text};

#[derive(Args)]
pub struct IndicatorArgs {
    #[command(subcommand)]
    command: IndicatorCommand,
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
enum IndicatorCommand {
    /// Tell Helios of indicators: addresses and networks, domains, hashes
    /// of files and fingerprints of certificates. A line each, which is a
    /// value alone or a JSON object with `value` and any of `kind`,
    /// `source`, `from`, `until`, `level` and `note`. Ones known already
    /// are said as they now are.
    Add {
        /// The file to read them from, or `-` for what is typed or piped
        /// in.
        file: PathBuf,
        /// Who says they are bad, for the lines that do not say.
        #[arg(long)]
        source: Option<String>,
        /// What they are, for the lines that do not say: address, domain,
        /// hash or certificate. A value alone is otherwise taken for what
        /// it looks like, and a fingerprint looks like a hash.
        #[arg(long)]
        kind: Option<String>,
        /// How severe a signal of one is, for the lines that do not say:
        /// informational, low, medium, high or critical. Medium, if not
        /// given.
        #[arg(long)]
        level: Option<String>,
    },
    /// The indicators held, the most lately learned of first.
    List {
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        source: Option<String>,
        /// How many at most. A thousand is the most given.
        #[arg(long, default_value_t = 50)]
        most: usize,
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Whether a value is marked: by an indicator of it, of a network it
    /// is in, or of a domain it is under.
    Check {
        value: String,
        #[arg(long)]
        kind: Option<String>,
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Say that a value is no longer held bad. It is given an end and not
    /// deleted: an event from before the end still names it.
    Withdraw {
        value: String,
        #[arg(long)]
        kind: Option<String>,
        /// Who no longer holds it bad. Everyone who did, if not given.
        #[arg(long)]
        source: Option<String>,
        /// From when, as RFC 3339. Now, if not given.
        #[arg(long)]
        at: Option<String>,
    },
}

fn line(one: &Value) -> String {
    let until = match one["until"].as_str() {
        Some(until) => format!("to {until}"),
        None => "still".to_string(),
    };
    let mut line = format!(
        "{:<11} {:<40} {:<8} by {}, from {} {until}",
        text(&one["kind"]),
        plain(text(&one["value"])),
        text(&one["level"]),
        plain(text(&one["source"])),
        text(&one["from"]),
    );
    if one["held_now"] == Value::Bool(false) {
        line.push_str(" (not held now)");
    }
    match one["note"].as_str() {
        Some(note) if !note.is_empty() => line.push_str(&format!("  {}", plain(note))),
        _ => {}
    }
    line
}

pub async fn run(args: IndicatorArgs) -> Result<()> {
    let client = Client {
        url: args.url,
        token: args.token.filter(|t| !t.is_empty()),
    };
    match args.command {
        IndicatorCommand::Add {
            file,
            source,
            kind,
            level,
        } => {
            let lines = if file.as_os_str() == "-" {
                let mut lines = String::new();
                std::io::stdin()
                    .read_to_string(&mut lines)
                    .context("reading what was piped in")?;
                lines
            } else {
                std::fs::read_to_string(&file)
                    .with_context(|| format!("reading {}", file.display()))?
            };
            let mut said = Vec::new();
            for (name, value) in [("source", &source), ("kind", &kind), ("level", &level)] {
                if let Some(value) = value {
                    said.push((name, value.as_str()));
                }
            }
            let taken = client.post_text("/v1/indicators", &said, lines).await?;
            println!(
                "read {}: {} new, {} changed, {} as they were; {} held",
                taken["read"], taken["new"], taken["changed"], taken["same"], taken["held"]
            );
            let to_search_for = taken["to_search_for"].as_u64().unwrap_or(0);
            if to_search_for > 0 {
                println!(
                    "what is stored is being searched for {to_search_for} of them: \
                     what it finds are signals that say they were found later"
                );
            }
            let not_read = taken["not_read"].as_u64().unwrap_or(0);
            if not_read > 0 {
                println!("{not_read} lines could not be read:");
                for refused in taken["refused"].as_array().into_iter().flatten() {
                    println!(
                        "  line {}: {}",
                        refused["line"],
                        plain(text(&refused["why"]))
                    );
                }
            }
            if taken["read"] == 0 {
                bail!("nothing was read");
            }
        }
        IndicatorCommand::List {
            kind,
            source,
            most,
            json,
        } => {
            let most = most.to_string();
            let mut asked = vec![("most", most.as_str())];
            for (name, value) in [("source", &source), ("kind", &kind)] {
                if let Some(value) = value {
                    asked.push((name, value.as_str()));
                }
            }
            let found = client.get_with("/v1/indicators", &asked).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&found)?);
                return Ok(());
            }
            for one in found["indicators"].as_array().into_iter().flatten() {
                println!("{}", line(one));
            }
            let held = &found["held"];
            println!(
                "{} held, {} of them held bad now{}",
                held["indicators"],
                held["held_now"],
                if found["more"] == Value::Bool(true) {
                    "; there are more than are shown"
                } else {
                    ""
                }
            );
        }
        IndicatorCommand::Check { value, kind, json } => {
            let mut asked = vec![("value", value.as_str())];
            if let Some(kind) = &kind {
                asked.push(("kind", kind.as_str()));
            }
            let found = client.get_with("/v1/indicators", &asked).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&found)?);
                return Ok(());
            }
            let marks = found["indicators"].as_array().cloned().unwrap_or_default();
            if marks.is_empty() {
                println!(
                    "no indicator marks the {} {}",
                    text(&found["kind"]),
                    plain(&value)
                );
            }
            for one in &marks {
                println!("{}", line(one));
            }
        }
        IndicatorCommand::Withdraw {
            value,
            kind,
            source,
            at,
        } => {
            let mut asked = json!({ "value": value });
            for (name, given) in [("kind", kind), ("source", source), ("at", at)] {
                if let Some(given) = given {
                    asked[name] = Value::String(given);
                }
            }
            let ended = client.post("/v1/indicators/withdraw", asked).await?;
            println!(
                "{} {} is no longer held bad by {} who held it so",
                text(&ended["kind"]),
                plain(text(&ended["value"])),
                ended["ended"]
            );
        }
    }
    Ok(())
}
