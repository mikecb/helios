//! `helios attack`: the planted attacks the packs hold, and what sees them.

use anyhow::Result;
use clap::{Args, Subcommand};
use serde_json::Value;

use crate::proposal::{Client, plain, text};

#[derive(Args)]
pub struct AttackArgs {
    #[command(subcommand)]
    command: AttackCommand,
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
enum AttackCommand {
    /// Every planted attack the packs hold, and the detections that would
    /// see it: those that are on, and those that would if they were.
    List {
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
}

fn names(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

pub async fn run(args: AttackArgs) -> Result<()> {
    let client = Client {
        url: args.url,
        token: args.token.filter(|t| !t.is_empty()),
    };
    match args.command {
        AttackCommand::List { json } => {
            let all = client.get("/v1/attacks").await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&all)?);
                return Ok(());
            }
            let all = all["attacks"].as_array().cloned().unwrap_or_default();
            let (mut caught, mut gaps) = (0, 0);
            for one in &all {
                let (on, off) = (names(&one["caught_by"]), names(&one["would_be_caught_by"]));
                let state = match (on.is_empty(), off.is_empty(), &one["out_of_reach"]) {
                    (false, _, _) => "caught",
                    (true, false, _) => "UNSEEN",
                    (true, true, Value::String(_)) => "beyond",
                    (true, true, _) => "MISSED",
                };
                match state {
                    "caught" => caught += 1,
                    "beyond" => {}
                    _ => gaps += 1,
                }
                println!(
                    "{state:<7} {:<48} {}",
                    text(&one["id"]),
                    plain(text(&one["title"]))
                );
                if !on.is_empty() {
                    println!("        caught by {}", on.join(", "));
                }
                if !off.is_empty() {
                    println!(
                        "        {} {}, which {} off",
                        if on.is_empty() {
                            "would be caught by"
                        } else {
                            "and would be by"
                        },
                        off.join(", "),
                        if off.len() == 1 { "is" } else { "are" }
                    );
                }
                match (state, one["out_of_reach"].as_str()) {
                    ("beyond", Some(why)) => println!("        out of reach: {}", plain(why)),
                    ("MISSED", _) => println!("        no detection there is fires on any of it"),
                    _ => {}
                }
            }
            println!(
                "{} planted attacks: {caught} caught by a detection that is on, {gaps} that \
                 one could catch and none does",
                all.len()
            );
        }
    }
    Ok(())
}
