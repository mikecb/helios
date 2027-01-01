//! `helios agent`: what a running Helios's own agents are and have done.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::proposal::{Client, plain, text};

#[derive(Args)]
pub struct AgentArgs {
    #[command(subcommand)]
    command: AgentCommand,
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
enum AgentCommand {
    /// The roles: who each proposes as, and the tools it may call.
    Roles {
        /// Print also what each is told before its task.
        #[arg(long)]
        instructions: bool,
    },
    /// Every run, the newest first.
    List,
    /// One run: what started it, every tool it called with what it sent and
    /// was told, and what it said at the end.
    Show {
        id: String,
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Ask for a run now. It reads and proposes; it decides nothing.
    Run {
        /// `schema`, for a dataset's mapping; `onboarding`, for what a
        /// source is; `detection`, for a rule to watch a dataset with;
        /// `triage`, to read a case and say what it found; or `tuning`,
        /// to narrow a detection whose cases were not what it looks for.
        role: String,
        /// The dataset: the one to map or to watch, or the one the source
        /// is heard in. Not for triage, and tuning may leave it out.
        dataset: Option<String>,
        /// The case to read. For triage.
        #[arg(long)]
        case: Option<i64>,
        /// The detection whose cases to read, as `pack/rule`. For tuning.
        #[arg(long)]
        detection: Option<String>,
        /// The source, as coverage names it. For onboarding.
        #[arg(long)]
        source: Option<String>,
        /// A file for the detection role to go by: a report of a threat, or
        /// a rule written for another product. It is given to the model as
        /// text from outside, not as instructions.
        #[arg(long)]
        brief: Option<std::path::PathBuf>,
        /// Return once it is started, and do not wait for it to end.
        #[arg(long)]
        no_wait: bool,
    },
}

fn line(run: &Value) -> String {
    let about = match (
        run["untrusted_source"].as_str(),
        run["case"].as_i64(),
        run["detection"].as_str(),
    ) {
        (Some(source), ..) => format!("{} {:?}", text(&run["dataset"]), plain(source)),
        (None, Some(case), _) => format!("case {case}"),
        (None, None, Some(detection)) => plain(detection),
        (None, None, None) => text(&run["dataset"]).to_string(),
    };
    let outcome = match (run["outcome"].as_str(), run["ended_at"].as_str()) {
        (Some(outcome), _) => outcome,
        (None, Some(_)) => "lost",
        (None, None) => "running",
    };
    let proposals: Vec<&str> = run["proposals"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    format!(
        "{}  {:<10} {:<12} {:<28} {}  {}",
        text(&run["id"]),
        text(&run["role"]),
        outcome,
        about,
        text(&run["started_at"]),
        proposals.join(" "),
    )
}

/// One line of a value, cut to fit a screen.
fn brief(value: &Value) -> String {
    let all = plain(&value.to_string()).replace('\n', " ");
    match all.char_indices().nth(300) {
        Some((at, _)) => format!("{}… ({} bytes)", &all[..at], all.len()),
        None => all,
    }
}

fn show(kept: &Value) {
    println!("{}", line(kept));
    println!("started because: {}", text(&kept["trigger"]));
    let run = &kept["run"];
    if !run.is_object() {
        return;
    }
    println!(
        "as {} on {} at effort {}; answered by {}",
        text(&run["by"]),
        text(&run["model"]),
        text(&run["effort"]),
        run["answered_by"]
    );
    let usage = &run["usage"];
    println!(
        "{} requests, {} tokens in ({} read from cache, {} written to it), {} out",
        usage["requests"],
        usage["input_tokens"],
        usage["cache_read_input_tokens"],
        usage["cache_creation_input_tokens"],
        usage["output_tokens"]
    );
    if let Some(why) = run["why"].as_str().filter(|why| !why.is_empty()) {
        println!("ended {}: {}", text(&run["outcome"]), plain(why));
    }
    println!(
        "\nThe task it was given:\n  {}",
        text(&run["task"]).replace('\n', "\n  ")
    );
    println!("\nWhat it did:");
    for step in run["steps"].as_array().into_iter().flatten() {
        match step["step"].as_str() {
            Some("called") => {
                let failed = if step["failed"] == true {
                    " FAILED"
                } else {
                    ""
                };
                println!(
                    "  {:>2}. {}({})",
                    step["turn"],
                    text(&step["tool"]),
                    brief(&step["input"])
                );
                println!("      ->{failed} {}", brief(&step["result"]));
            }
            _ => println!(
                "  {:>2}. said: {}",
                step["turn"],
                plain(text(&step["untrusted_text"])).replace('\n', "\n      ")
            ),
        }
    }
    println!(
        "\nIts last words, which are not evidence:\n  {}",
        plain(text(&run["untrusted_said"])).replace('\n', "\n  ")
    );
    for id in kept["proposals"].as_array().into_iter().flatten() {
        println!("\nIt proposed {0}: helios proposal show {0}", text(id));
    }
    println!(
        "\nEverything it sent and was told: helios agent show {} --json",
        text(&kept["id"])
    );
}

pub async fn run(args: AgentArgs) -> Result<()> {
    let client = Client {
        url: args.url,
        token: args.token.filter(|t| !t.is_empty()),
    };
    match args.command {
        AgentCommand::Roles { instructions } => {
            let agents = client.get("/v1/agents").await?;
            match &agents["settings"] {
                Value::Null => println!(
                    "This Helios runs no agents. Start it with --agents to have it run them."
                ),
                settings => println!(
                    "On {} at effort {}; Helios looks for work every {} seconds and starts at \
                     most {} runs a day by itself.",
                    text(&settings["model"]),
                    text(&settings["effort"]),
                    settings["looks_every_seconds"],
                    settings["most_runs_a_day"]
                ),
            }
            for role in agents["roles"].as_array().into_iter().flatten() {
                let tools: Vec<&str> = role["tools"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect();
                println!(
                    "\n{}, proposing as {}\n  may call: {}",
                    text(&role["name"]),
                    text(&role["by"]),
                    tools.join(", ")
                );
                if instructions {
                    println!("  is told:\n\n{}", text(&role["system"]));
                }
            }
        }
        AgentCommand::List => {
            let all = client.get("/v1/agents/runs").await?;
            for run in all.as_array().into_iter().flatten() {
                println!("{}", line(run));
            }
        }
        AgentCommand::Show { id, json } => {
            let kept = client.get(&format!("/v1/agents/runs/{id}")).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&kept)?);
            } else {
                show(&kept);
            }
        }
        AgentCommand::Run {
            role,
            dataset,
            case,
            detection,
            source,
            brief,
            no_wait,
        } => {
            let brief = match brief {
                Some(path) => Some(
                    std::fs::read_to_string(&path)
                        .with_context(|| format!("reading {}", path.display()))?,
                ),
                None => None,
            };
            let started = client
                .post(
                    "/v1/agents/runs",
                    json!({
                        "role": role, "dataset": dataset, "source": source, "brief": brief,
                        "case": case, "detection": detection,
                    }),
                )
                .await?;
            let Some(id) = started["id"].as_str() else {
                bail!("Helios did not say what the run is kept as");
            };
            eprintln!("started {id}");
            if no_wait {
                println!("{}", line(&started));
                return Ok(());
            }
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let kept = client.get(&format!("/v1/agents/runs/{id}")).await?;
                if kept["ended_at"].is_string() {
                    show(&kept);
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}
