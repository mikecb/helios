//! `helios derivation`: the derivations the packs hold, and how each is
//! doing.

use anyhow::Result;
use clap::{Args, Subcommand};
use serde_json::Value;

use crate::proposal::{Client, plain, text};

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
    }
    Ok(())
}
