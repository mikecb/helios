//! `helios case`: the cases a running Helios has open, and saying what
//! one was.

use anyhow::{Result, bail};
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::proposal::{Client, plain, text};

#[derive(Args)]
pub struct CaseArgs {
    #[command(subcommand)]
    command: CaseCommand,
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
enum CaseCommand {
    /// The cases, the newest first: those that are open, unless told
    /// otherwise.
    List {
        /// Which: open, closed, merged, or all.
        #[arg(long, default_value = "open")]
        state: String,
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
    /// One case: its alerts, what each is made of, and the signals on its
    /// entities in order.
    Show {
        id: i64,
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Say what a case was. That closes it, and is recorded against every
    /// detection that had a part in it.
    Dispose {
        id: i64,
        /// What it was: true (what it looked like), benign (real, and
        /// harmless), or expected (something known to happen).
        disposition: String,
        /// Who says so. Recorded as given: Helios does not yet know people.
        #[arg(long, env = "USER")]
        by: String,
        /// Why.
        #[arg(long, default_value = "")]
        note: String,
    },
    /// Ask that Horae be asked about a case Helios cannot explain. The
    /// case is published in the `referrals` feed for Horae to read, and
    /// is otherwise as it was.
    Refer {
        id: i64,
        /// What you want to know.
        #[arg(long, default_value = "")]
        question: String,
        /// Who asks. Recorded as given: Helios does not yet know people.
        #[arg(long, env = "USER")]
        by: String,
    },
    /// What became of the cases each detection had a part in.
    Detections {
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
}

fn names(value: &Value) -> String {
    let all: Vec<String> = value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(plain)
        .collect();
    all.join(", ")
}

fn headline(case: &Value) -> String {
    let what = match (case["disposition"].as_str(), case["merged_into"].as_i64()) {
        (Some(disposition), _) => format!("closed, {disposition}"),
        (_, Some(into)) => format!("part of case {into}"),
        _ => text(&case["state"]).to_string(),
    };
    format!(
        "case {}  {what}  score {}  opened {}\n  {}",
        case["case"],
        case["score"],
        text(&case["opened_at"]),
        names(&case["entities"]),
    )
}

fn show(case: &Value) {
    println!("{}", headline(case));
    if let Some(by) = case["disposed_by"].as_str() {
        let note = case["note"].as_str().unwrap_or("");
        println!("  said by {}: {}", plain(by), plain(note));
    }
    // What Horae was asked of it. Nothing reads an answer yet.
    for referral in case["referrals"].as_array().into_iter().flatten() {
        let asked = match referral["why"].as_str() {
            Some("only_conditions") => "no signal in it says what anybody did".to_string(),
            _ => match referral["question"].as_str() {
                Some(question) => format!("asked: {}", plain(question)),
                None => "asked".to_string(),
            },
        };
        let state = match (
            referral["state"].as_str(),
            referral["closed_because"].as_str(),
        ) {
            (Some("open"), _) => "no answer is read yet".to_string(),
            (_, Some("budget")) => "given up for a newer referral".to_string(),
            (_, Some(because)) => format!("ended: {}", plain(because).replace('_', " ")),
            _ => "ended".to_string(),
        };
        println!(
            "\nreferred to Horae by {} at {} ({asked}); {state}",
            plain(text(&referral["by"])),
            text(&referral["at"]),
        );
    }
    // What a reader made of it, the newest first. It decides nothing.
    for assessed in case["assessments"].as_array().into_iter().flatten() {
        println!(
            "\nassessed by {} at {}, proposing {}; not evidence, and no decision",
            plain(text(&assessed["by"])),
            text(&assessed["at"]),
            text(&assessed["proposed_disposition"]),
        );
        for (name, said) in [
            ("what happened", &assessed["summary"]),
            ("what is usual", &assessed["usual"]),
            ("why", &assessed["why"]),
        ] {
            println!("  {name}: {}", plain(text(said)).replace('\n', "\n    "));
        }
    }
    for alert in case["alerts"].as_array().into_iter().flatten() {
        println!(
            "\nalert {} on {}  score {}{}",
            alert["alert"],
            plain(text(&alert["entity"])),
            alert["score"],
            match alert["raised_by"].as_f64() {
                Some(by) if by > 1.0 => format!("  (raised {by} times by its systems)"),
                _ => String::new(),
            }
        );
        for part in alert["detections"].as_array().into_iter().flatten() {
            println!(
                "  {:>6}  {:<13} {:<44} {} signals, last {}",
                part["adds"],
                text(&part["severity"]),
                plain(text(&part["detection"])),
                part["signals"],
                text(&part["last"]),
            );
        }
        for tie in alert["joined"].as_array().into_iter().flatten() {
            println!(
                "  joined alert {} on {}: {}",
                tie["alert"],
                plain(text(&tie["entity"])),
                text(&tie["because"]),
            );
        }
    }
    let signals = case["signals"].as_array().map_or(&[][..], Vec::as_slice);
    if !signals.is_empty() {
        println!("\nsignals:");
    }
    for signal in signals {
        println!(
            "  {}  {:<44} {}",
            text(&signal["time"]),
            plain(text(&signal["detection"])),
            names(&signal["entities"]),
        );
    }
    if case["more_signals"] == true {
        println!("  and more: ask for them with a query of signals");
    }
    if let Some(why) = case["signals_not_read"].as_str() {
        println!("\nthe signals could not be read: {}", plain(why));
    }
}

pub async fn run(args: CaseArgs) -> Result<()> {
    let client = Client {
        url: args.url.trim_end_matches('/').to_string(),
        token: args.token,
    };
    match args.command {
        CaseCommand::List { state, json } => {
            let path = match state.as_str() {
                "all" => "/v1/cases".to_string(),
                "open" | "closed" | "merged" => format!("/v1/cases?state={state}"),
                _ => bail!("--state is one of open, closed, merged, all"),
            };
            let found = client.get(&path).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&found)?);
                return Ok(());
            }
            let cases = found["cases"].as_array().map_or(&[][..], Vec::as_slice);
            if cases.is_empty() {
                println!("there are none");
            }
            for case in cases {
                println!("{}", headline(case));
            }
        }
        CaseCommand::Show { id, json } => {
            let case = client.get(&format!("/v1/cases/{id}")).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&case)?);
            } else {
                show(&case);
            }
        }
        CaseCommand::Dispose {
            id,
            disposition,
            by,
            note,
        } => {
            let body = json!({ "disposition": disposition, "by": by, "note": note });
            let case = client
                .post(&format!("/v1/cases/{id}/dispose"), body)
                .await?;
            println!("{}", headline(&case));
        }
        CaseCommand::Refer { id, question, by } => {
            let body = json!({ "by": by, "question": question });
            let case = client.post(&format!("/v1/cases/{id}/refer"), body).await?;
            println!("{}", headline(&case));
            if let Some(referral) = case["referrals"].get(0) {
                println!(
                    "  referral {} is published for Horae to read",
                    referral["referral"]
                );
            }
        }
        CaseCommand::Detections { json } => {
            let found = client.get("/v1/detections").await?;
            let disposed = &found["disposed"];
            if json {
                println!("{}", serde_json::to_string_pretty(disposed)?);
                return Ok(());
            }
            let Some(all) = disposed.as_object().filter(|all| !all.is_empty()) else {
                println!("no case has been disposed of");
                return Ok(());
            };
            println!(
                "{:<44} {:>6} {:>6} {:>6} {:>8}",
                "detection", "true", "benign", "expected", "signals"
            );
            for (detection, of) in all {
                let count = |name: &str| of[name].as_i64().unwrap_or(0);
                println!(
                    "{:<44} {:>6} {:>6} {:>8} {:>8}",
                    plain(detection),
                    count("true"),
                    count("benign"),
                    count("expected"),
                    count("signals"),
                );
            }
        }
    }
    Ok(())
}
