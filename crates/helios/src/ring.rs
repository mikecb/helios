//! `helios ring`: the rings a running Helios has found, who is in each
//! and what ties them.

use anyhow::Result;
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::proposal::{Client, plain};

#[derive(Args)]
pub struct RingArgs {
    #[command(subcommand)]
    command: RingCommand,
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
enum RingCommand {
    /// The rings that stand, the latest changed first.
    List {
        /// Those that are gone too.
        #[arg(long)]
        all: bool,
        /// Those an entity is or was in, as user:deploy.
        #[arg(long, conflicts_with = "all")]
        entity: Option<String>,
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
    /// One ring: who is and was in it, what ties them, and its marks.
    Show {
        id: i64,
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Look for rings now, and not at the next time they would be.
    Find {
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
}

fn listed(value: &Value) -> String {
    let all: Vec<String> = value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(plain)
        .collect();
    all.join(", ")
}

fn headline(ring: &Value) -> String {
    let state = match (ring["state"].as_str(), ring["gone_into"].as_i64()) {
        (Some("gone"), Some(into)) => format!("gone into ring {into}"),
        (Some("gone"), None) => "gone".to_string(),
        _ => "standing".to_string(),
    };
    let found = ring["found_at"].as_str().unwrap_or("");
    format!(
        "ring {}  {state}  found {}  {}",
        ring["ring"],
        plain(found),
        listed(&ring["entities"])
    )
}

/// Why two are tied, in words.
fn why(one: &Value) -> String {
    let text = |name: &str| plain(one[name].as_str().unwrap_or(""));
    match one["because"].as_str() {
        Some("shares") => format!("both used {} ({} do)", text("observable"), one["carriers"]),
        Some("each_did") => format!("each {} the other", text("predicate")),
        Some("takes_turns") => format!("take turns over {} days", one["days"]),
        Some("acts_alike") => "act alike".to_string(),
        _ => "tied".to_string(),
    }
}

fn show(ring: &Value) {
    println!("{}", headline(ring));
    let all = |name: &str| ring[name].as_array().map_or(&[][..], Vec::as_slice);
    println!("\nmembers:");
    for member in all("members") {
        let until = match member["until"].as_str() {
            Some(until) => format!(" until {}", plain(until)),
            None => String::new(),
        };
        println!(
            "  {}  since {}{until}",
            plain(member["entity"].as_str().unwrap_or("")),
            plain(member["since"].as_str().unwrap_or("")),
        );
    }
    if !all("bonds").is_empty() {
        println!("\ntied by:");
    }
    for bond in all("bonds") {
        let whys: Vec<String> = bond["why"]
            .as_array()
            .into_iter()
            .flatten()
            .map(why)
            .collect();
        println!(
            "  {} and {}  {:.2}  {}",
            plain(bond["a"].as_str().unwrap_or("")),
            plain(bond["b"].as_str().unwrap_or("")),
            bond["weight"].as_f64().unwrap_or(0.0),
            whys.join("; ")
        );
    }
    // The edges the ties rest on, to check them by.
    if !all("edges").is_empty() {
        println!("\nresting on:");
    }
    for edge in all("edges") {
        for did in edge["did"].as_array().into_iter().flatten() {
            println!(
                "  {} {} {}  {}  {} times, last {}",
                plain(edge["subject"].as_str().unwrap_or("")),
                plain(did["predicate"].as_str().unwrap_or("")),
                plain(edge["object"].as_str().unwrap_or("")),
                plain(did["outcome"].as_str().unwrap_or("")),
                did["count_ever"],
                plain(did["last_ever"].as_str().unwrap_or("")),
            );
        }
    }
    let marks: Vec<String> = all("marks")
        .iter()
        .filter(|mark| mark["until"].is_null())
        .filter_map(|mark| mark["observable"].as_str())
        .map(plain)
        .collect();
    if !marks.is_empty() {
        println!("\nmarked by: {}", marks.join(", "));
    }
}

pub async fn run(args: RingArgs) -> Result<()> {
    let client = Client {
        url: args.url.trim_end_matches('/').to_string(),
        token: args.token,
    };
    match args.command {
        RingCommand::List { all, entity, json } => {
            let path = match (all, entity) {
                // An entity's name has nothing in it a query needs escaped
                // but what `plain` would not print either.
                (_, Some(entity)) => format!("/v1/rings?entity={}", entity.replace('&', "%26")),
                (true, None) => "/v1/rings?state=all".to_string(),
                (false, None) => "/v1/rings".to_string(),
            };
            let found = client.get(&path).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&found)?);
                return Ok(());
            }
            let rings = found["rings"].as_array().map_or(&[][..], Vec::as_slice);
            if rings.is_empty() {
                println!("no rings");
            }
            for ring in rings {
                println!("{}", headline(ring));
            }
        }
        RingCommand::Show { id, json } => {
            let ring = client.get(&format!("/v1/rings/{id}")).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&ring)?);
                return Ok(());
            }
            show(&ring);
        }
        RingCommand::Find { json } => {
            let found = client.post("/v1/rings/find", json!({})).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&found)?);
                return Ok(());
            }
            let count = |name: &str| found[name].as_array().map_or(0, Vec::len);
            println!(
                "{} standing: {} new, {} grew, {} shrank, {} gone",
                found["standing"],
                count("new"),
                count("grew"),
                count("shrank"),
                count("gone")
            );
            if found["too_large"].as_u64().unwrap_or(0) > 0 {
                println!(
                    "  {} sets were joined that were too many to be a ring",
                    found["too_large"]
                );
            }
        }
    }
    Ok(())
}
