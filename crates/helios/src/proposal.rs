//! `helios proposal`: reading and deciding what agents have proposed.

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use serde_json::{Value, json};

#[derive(Args)]
pub struct ProposalArgs {
    #[command(subcommand)]
    command: ProposalCommand,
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
enum ProposalCommand {
    /// Every proposal, the newest first.
    List,
    /// One proposal: what trying it found, and the pack it holds.
    Show {
        id: String,
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Accept a proposal that is waiting. Its pack is put among the packs
    /// and records go by it from then on.
    Accept(Decision),
    /// Reject a proposal that is waiting.
    Reject(Decision),
}

#[derive(Args)]
struct Decision {
    id: String,
    /// Who decides. Recorded as given: Helios does not yet know people.
    #[arg(long, env = "USER")]
    by: String,
    /// Why.
    #[arg(long, default_value = "")]
    note: String,
}

struct Client {
    url: String,
    token: Option<String>,
}

impl Client {
    async fn send(&self, request: reqwest::RequestBuilder) -> Result<Value> {
        let request = match &self.token {
            Some(token) => request.bearer_auth(token),
            None => request,
        };
        let response = request
            .send()
            .await
            .with_context(|| format!("reaching {}", self.url))?;
        let status = response.status();
        let body = response.text().await?;
        let value: Value = serde_json::from_str(&body).unwrap_or(Value::String(body));
        if !status.is_success() {
            bail!(
                "{status}: {}",
                value["error"].as_str().unwrap_or("it failed")
            );
        }
        Ok(value)
    }

    async fn get(&self, path: &str) -> Result<Value> {
        self.send(reqwest::Client::new().get(format!("{}{path}", self.url)))
            .await
    }

    async fn post(&self, path: &str, body: Value) -> Result<Value> {
        let request = reqwest::Client::new()
            .post(format!("{}{path}", self.url))
            .header("content-type", "application/json")
            .body(body.to_string());
        self.send(request).await
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("-")
}

fn line(proposal: &Value) -> String {
    format!(
        "{}  {:<9} {:<8} {:<24} by {}  {}",
        text(&proposal["id"]),
        text(&proposal["state"]),
        text(&proposal["tier"]),
        text(&proposal["dataset"]),
        text(&proposal["by"]),
        text(&proposal["proposed_at"]),
    )
}

pub async fn run(args: ProposalArgs) -> Result<()> {
    let client = Client {
        url: args.url,
        token: args.token.filter(|t| !t.is_empty()),
    };
    match args.command {
        ProposalCommand::List => {
            let all = client.get("/v1/proposals").await?;
            for proposal in all.as_array().into_iter().flatten() {
                println!("{}", line(proposal));
            }
        }
        ProposalCommand::Show { id, json } => {
            let proposal = client.get(&format!("/v1/proposals/{id}")).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&proposal)?);
            } else {
                show(&proposal);
            }
        }
        ProposalCommand::Accept(decision) => decide(&client, decision, "accept").await?,
        ProposalCommand::Reject(decision) => decide(&client, decision, "reject").await?,
    }
    Ok(())
}

async fn decide(client: &Client, decision: Decision, which: &str) -> Result<()> {
    let decided = client
        .post(
            &format!("/v1/proposals/{}/{which}", decision.id),
            json!({"by": decision.by, "note": decision.note}),
        )
        .await?;
    println!("{}", line(&decided));
    if let Some(applied) = decided["applied"].as_str() {
        println!("applied: {applied}");
    }
    Ok(())
}

/// A proposal as a person reads it: what it is, what trying it found, and
/// the mapping itself.
fn show(proposal: &Value) {
    println!("{}", line(proposal));
    println!(
        "pack {} version {}",
        text(&proposal["pack"]),
        text(&proposal["version"])
    );
    println!("\n{}", text(&proposal["why"]));
    println!(
        "\nThe proposer's own words, which are not evidence:\n  {}",
        text(&proposal["untrusted_rationale"]).replace('\n', "\n  ")
    );
    if let Some(by) = proposal["decided_by"].as_str() {
        println!(
            "\ndecided by {by} at {}: {}",
            text(&proposal["decided_at"]),
            text(&proposal["note"])
        );
    }
    for tried in proposal["trial"]["datasets"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let recent = &tried["recent"];
        println!(
            "\nOf the dataset's {} records of the last day: {} events in a class, {} Base Events, \
             {} with something noted wrong, {} with values that had no column",
            recent["records"],
            recent["events"],
            recent["base_events"],
            recent["with_notes"],
            recent["unplaced"]
        );
        for (class, count) in recent["classes"].as_object().into_iter().flatten() {
            println!("  class {class}: {count}");
        }
        for (note, count) in recent["notes"].as_object().into_iter().flatten() {
            println!("  {count} × {note}");
        }
        let change = &tried["change"];
        if change.is_object() {
            println!(
                "\nAgainst the mapping there is, over {} records: {} the same, {} newly events, \
                 {} no longer events",
                change["records"],
                change["same"],
                change["newly_events"],
                change["no_longer_events"]
            );
            for (what, key) in [
                ("adds", "added"),
                ("ALTERS", "altered"),
                ("EMPTIES", "dropped"),
            ] {
                for (column, count) in change[key].as_object().into_iter().flatten() {
                    println!("  {what} {column} in {count}");
                }
            }
            for example in change["examples"].as_array().into_iter().flatten() {
                println!(
                    "  e.g. {}: {} -> {}\n       {}",
                    text(&example["column"]),
                    example["was"],
                    example["now"],
                    text(&example["record"])
                );
            }
        }
        println!("\nSamples:");
        for sample in tried["samples"].as_array().into_iter().flatten() {
            let verdict = if sample["mapped"] == true {
                format!("class {}", sample["event"]["class_uid"])
            } else {
                "Base Event".to_string()
            };
            println!("  {verdict:<12} {}", text(&sample["name"]));
        }
    }
    let files = &proposal["pack_files"];
    println!("\n--- pack.toml\n{}", text(&files["pack.toml"]));
    println!("--- mapping.vrl\n{}", text(&files["mapping.vrl"]));
    println!(
        "The samples and the events they become: helios proposal show {} --json",
        text(&proposal["id"])
    );
}
