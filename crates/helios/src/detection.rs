//! `helios detection`: the rules the packs hold, and turning them on and off.

use anyhow::{Result, bail};
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::proposal::{Client, plain, text};

#[derive(Args)]
pub struct DetectionArgs {
    #[command(subcommand)]
    command: DetectionCommand,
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
enum DetectionCommand {
    /// Every detection the packs hold: whether it runs, on what, and how
    /// many signals it has made since Helios started.
    List {
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Turn a detection on, as the text it now is. It makes signals of the
    /// events that arrive from then on, and tells nobody.
    Enable(Decision),
    /// Turn a detection off.
    Disable(Decision),
}

#[derive(Args)]
struct Decision {
    /// The detection: its pack and its rule, `sshd/root_login_accepted`.
    id: String,
    /// Who decides. Recorded as given: Helios does not yet know people.
    #[arg(long, env = "USER")]
    by: String,
    /// Why.
    #[arg(long, default_value = "")]
    note: String,
}

fn line(one: &Value) -> String {
    let list = |value: &Value| -> String {
        let all: Vec<&str> = value
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        all.join(",")
    };
    let state = if one["enabled"] == true {
        "on"
    } else if one["decided"]["enabled"].is_string() {
        // Turned on as another text than it now is.
        "changed"
    } else {
        "off"
    };
    let mut line = format!(
        "{:<8} {:<40} {:<14} {:>8}  {}",
        state,
        plain(text(&one["id"])),
        text(&one["severity"]),
        one["signals"].as_u64().unwrap_or(0),
        plain(text(&one["title"])),
    );
    match &one["replayed"] {
        Value::Null if one["enabled"] != true => {
            line.push_str("\n         not replayed as it now is");
        }
        Value::Null => {}
        // What turning it on rested on, or would rest on.
        replayed => line.push_str(&format!(
            "\n         replayed over {} events: {} signals",
            replayed["events"].as_u64().unwrap_or(0),
            replayed["signals"].as_u64().unwrap_or(0),
        )),
    }
    let runs_on = list(&one["runs_on"]);
    if runs_on.is_empty() {
        line.push_str("\n         runs on nothing here");
    } else {
        line.push_str(&format!("\n         runs on {}", plain(&runs_on)));
    }
    for cannot in one["cannot_run_on"].as_array().into_iter().flatten() {
        line.push_str(&format!(
            "\n         cannot run on {}: {}",
            plain(text(&cannot["dataset"])),
            plain(text(&cannot["why"]))
        ));
    }
    line
}

pub async fn run(args: DetectionArgs) -> Result<()> {
    let client = Client {
        url: args.url,
        token: args.token.filter(|t| !t.is_empty()),
    };
    match args.command {
        DetectionCommand::List { json } => {
            let all = client.get("/v1/detections").await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&all)?);
                return Ok(());
            }
            let all = all["detections"].as_array().cloned().unwrap_or_default();
            if all.is_empty() {
                println!("no pack here has rules");
            }
            for one in &all {
                println!("{}", line(one));
            }
            let changed = all
                .iter()
                .filter(|one| one["enabled"] != true && one["decided"]["enabled"].is_string())
                .count();
            if changed > 0 {
                println!(
                    "{changed} changed since they were turned on, and do not run until turned on again"
                );
            }
        }
        DetectionCommand::Enable(decision) => switch(&client, decision, true).await?,
        DetectionCommand::Disable(decision) => switch(&client, decision, false).await?,
    }
    Ok(())
}

async fn switch(client: &Client, decision: Decision, on: bool) -> Result<()> {
    let Some((pack, rule)) = decision.id.split_once('/') else {
        bail!(
            "{} is not a detection: one is named by its pack and its rule, as sshd/root_login_accepted",
            decision.id
        );
    };
    let path = format!(
        "/v1/detections/{pack}/{rule}/{}",
        if on { "enable" } else { "disable" }
    );
    let said = client
        .post(&path, json!({"by": decision.by, "note": decision.note}))
        .await?;
    println!("{}", line(&said));
    Ok(())
}
