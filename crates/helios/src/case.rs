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
    /// Where a case could go next: what its entities could get to from
    /// where they are, and how near that is to a system Nomos holds to be
    /// critical. What is possible, and not what happened.
    Next {
        id: i64,
        /// How many steps to follow: 3 unless given, 6 at most.
        #[arg(long)]
        depth: Option<usize>,
        /// What was done since then counts as what can be done again: a
        /// date or a time. Ninety days ago, unless given.
        #[arg(long)]
        from: Option<String>,
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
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
    let mut line = format!(
        "case {}  {what}  score {}  opened {}\n  {}",
        case["case"],
        case["score"],
        text(&case["opened_at"]),
        names(&case["entities"]),
    );
    // How near an open case is to what matters most.
    let near = &case["could_reach"];
    if let Some(steps) = near["critical_in"].as_u64() {
        let system = &near["critical"];
        let name = system["name"].as_str().unwrap_or(text(&system["system"]));
        line.push_str(&format!(
            "\n  {} from {}, which is critical",
            steps_away(steps),
            plain(name)
        ));
    }
    line
}

fn steps_away(steps: u64) -> String {
    match steps {
        0 => "in".to_string(),
        1 => "1 step".to_string(),
        steps => format!("{steps} steps"),
    }
}

/// How a thing was reached, in words.
fn how(reached: &Value) -> String {
    let what = text(&reached["what"]).replace('_', " ");
    let from = plain(text(&reached["from"]));
    let times = match reached["count"].as_u64() {
        Some(1) => ", once".to_string(),
        Some(count) => format!(", {count} times"),
        None => String::new(),
    };
    match text(&reached["how"]) {
        "did" => format!("{from} {what} it{times}, last {}", text(&reached["last"])),
        "left_there" => format!("it logs in to {from}{times}, and is left there"),
        "is" => format!("the same thing as {from}"),
        "rests_on" => format!("Nomos: it {what} {from}"),
        "connects_to" => format!("Nomos: {from} connects to it"),
        other => other.to_string(),
    }
}

fn next(found: &Value) {
    println!("case {}, from {}", found["case"], names(&found["began"]),);
    let unknown = names(&found["not_known"]);
    if !unknown.is_empty() {
        println!("  nothing is known of {unknown}");
    }
    let reached = found["reached"].as_array().map_or(&[][..], Vec::as_slice);
    if reached.is_empty() {
        println!("nothing is within reach, by what Helios holds");
    }
    for one in reached {
        let mut line = format!(
            "  {:<7} {}",
            steps_away(one["steps"].as_u64().unwrap_or(0)),
            plain(text(&one["thing"])),
        );
        if let Some(label) = one["label"].as_str() {
            line.push_str(&format!(" ({})", plain(label)));
        }
        line.push_str(&format!("\n          {}", how(one)));
        for system in one["systems"].as_array().into_iter().flatten() {
            line.push_str(&format!(
                "\n          in {}{}",
                plain(system["name"].as_str().unwrap_or(text(&system["system"]))),
                system["criticality"]
                    .as_str()
                    .map(|tier| format!(", {}", plain(tier)))
                    .unwrap_or_default(),
            ));
        }
        println!("{line}");
    }
    let systems = found["systems"].as_array().map_or(&[][..], Vec::as_slice);
    if !systems.is_empty() {
        println!("systems within reach, the most critical first:");
    }
    for system in systems {
        println!(
            "  {:<7} {}{}  through {}",
            steps_away(system["steps"].as_u64().unwrap_or(0)),
            plain(system["name"].as_str().unwrap_or(text(&system["system"]))),
            system["criticality"]
                .as_str()
                .map(|tier| format!(" ({})", plain(tier)))
                .unwrap_or_default(),
            plain(text(&system["through"])),
        );
    }
    if found["nomos"] != true {
        println!(
            "Nomos is not read, so nothing here says what system anything is in or how \
             critical it is."
        );
    } else if found["nearest_critical"].is_null() {
        println!(
            "no critical system is within {} steps{}",
            found["depth"],
            if found["more"] == true || found["deeper"] == true {
                ", of what was followed: there was more"
            } else {
                ""
            }
        );
    }
    if found["deeper"] == true {
        println!(
            "there is further to go than {} steps (--depth)",
            found["depth"]
        );
    }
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
        CaseCommand::Next {
            id,
            depth,
            from,
            json,
        } => {
            let mut path = format!("/v1/cases/{id}/next");
            let mut asked = Vec::new();
            if let Some(depth) = depth {
                asked.push(format!("depth={depth}"));
            }
            if let Some(from) = from {
                // A time has nothing in it a query needs escaped but `+`.
                asked.push(format!("from={}", from.replace('+', "%2B")));
            }
            if !asked.is_empty() {
                path.push_str(&format!("?{}", asked.join("&")));
            }
            let found = client.get(&path).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&found)?);
            } else {
                next(&found);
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
