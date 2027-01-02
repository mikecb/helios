//! `helios model`: the models the packs hold, trying one against its
//! baseline over what is stored, and turning them on and off.

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::proposal::{Client, plain, text};
use crate::replay::{rfc3339, span, time};

#[derive(Args)]
pub struct ModelArgs {
    #[command(subcommand)]
    command: ModelCommand,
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
enum ModelCommand {
    /// Every model the packs hold: whether it runs, what it reads, and
    /// what it and its baseline came to when last tried and asked.
    List {
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Try a model over what is stored: fitted on what came before, it and
    /// its baseline each say what they would have of what was done over
    /// the last while. No signal is made. The trial is kept, and a model
    /// can be turned on once it has been tried as it now is.
    Try {
        /// The model: its pack and its file, `ai-api/order_of_requests`.
        id: String,
        /// How far back is judged: `24h`, `7d`.
        #[arg(long, default_value = "7d")]
        back: String,
        /// Who asks. Recorded as given.
        #[arg(long, env = "USER")]
        by: String,
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Ask a model now, whenever it was last asked. What it says of
    /// somebody it has found nothing of for a day is a signal, as when
    /// the clock asks it. It must be on.
    Run {
        /// The model: its pack and its file, `ai-api/order_of_requests`.
        id: String,
        /// Print it all as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Turn a model on, as the text it now is. It is asked as often as it
    /// says, makes signals of what it finds, and tells nobody.
    Enable(Decision),
    /// Turn a model off.
    Disable(Decision),
}

#[derive(Args)]
struct Decision {
    /// The model: its pack and its file, `ai-api/order_of_requests`.
    id: String,
    /// Who decides. Recorded as given.
    #[arg(long, env = "USER")]
    by: String,
    /// Why.
    #[arg(long, default_value = "")]
    note: String,
}

/// A time as it was given, to the second.
fn when(at: &Value) -> String {
    time(text(at))
        .and_then(|micros| rfc3339(micros.div_euclid(1_000_000) * 1_000_000).ok())
        .unwrap_or_else(|| text(at).to_string())
}

fn named(id: &str) -> Result<(&str, &str)> {
    id.split_once('/').with_context(|| {
        format!(
            "{id} is not a model: one is named by its pack and its file, as \
             ai-api/order_of_requests"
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
        "{:<8} {:<40} {:<10} {:<8}  {}",
        state,
        plain(text(&one["id"])),
        text(&one["kind"]),
        text(&one["level"]),
        plain(text(&one["title"])),
    );
    let reads = match one["edge"].as_object() {
        Some(edge) => format!(
            "the edges {} makes, {} {} {}",
            plain(text(&edge["derivation"])),
            text(&one["entity"]),
            text(&edge["predicate"]),
            text(&edge["object"]),
        ),
        None => format!("{} by {}", plain(text(&one["reads"])), text(&one["entity"])),
    };
    line.push_str(&format!(
        "\n         reads {reads}, over {}, asked every {}",
        text(&one["over"]),
        text(&one["every"]),
    ));
    let count = |of: &Value| of.as_u64().unwrap_or(0);
    if let Some(tried) = one["tried"].as_object() {
        line.push_str(&format!(
            "\n         last tried by {}: it said something of {}, its baseline of {}, both of {}{}",
            plain(text(&tried["by"])),
            count(&tried["model"]),
            count(&tried["baseline"]),
            count(&tried["both"]),
            if one["tried_as_it_is"] == true {
                ""
            } else {
                " (as another text than it now is)"
            },
        ));
    }
    if let Some(ran) = one["ran"].as_object() {
        line.push_str(&format!(
            "\n         last asked {}: it says something of {}, its baseline of {}",
            when(&ran["at"]),
            count(&ran["found"]),
            count(&ran["baseline_found"]),
        ));
    }
    if let Some(failure) = one["last_failure"].as_str() {
        line.push_str(&format!("\n         it failed: {}", plain(failure)));
    }
    line
}

/// What was found of one entity, in a few lines.
/// What a text was weighed against, in words, by what the model says.
fn against(of: &Value) -> &'static str {
    match of.as_str() {
        Some("all") => "anything anybody had used",
        _ => "anything it had used",
    }
}

fn found(example: &Value) {
    let number = |of: &Value| of.as_f64().unwrap_or(0.0);
    let too = match example["baseline"]["says"] == true {
        true => "; its baseline says so too",
        false => "",
    };
    let about = plain(text(&example["about"]));
    let under = number(&example["under"]) * 100.0;
    if example["model"] == "link" {
        println!(
            "  {about}: new edges that come to {:.1} bits, beyond {under:.2}% of what was usual{too}",
            number(&example["score"]),
        );
        for did in example["run"].as_array().into_iter().flatten() {
            let like = did["followed_this"].as_u64().unwrap_or(0);
            let of = did["of"].as_u64().unwrap_or(0);
            let those = match (did["nearest"].as_str(), of) {
                (_, 0) => "nothing it does it to is done to by any other".to_string(),
                (Some(nearest), _) => format!(
                    "{like} of the {of} like it do, {} the most like",
                    plain(nearest)
                ),
                (None, _) => format!("none of the {of} like it do"),
            };
            println!(
                "      {}  {:<28} {:>5.1} bits, {:>4.1} by how few do; {those}",
                when(&did["at"]),
                plain(text(&did["did"])),
                number(&did["bits"]),
                number(&did["alone"]),
            );
        }
        return;
    }
    if example["model"] != "embedding" {
        println!(
            "  {about}: {:.1} bits a request over its worst run, beyond {under:.2}% of what was usual{too}",
            number(&example["score"]),
        );
        for did in example["run"].as_array().into_iter().flatten() {
            println!(
                "      {}  {:<52} {:>5.1} bits, {:>4.1} by itself; followed this {} times of {}",
                when(&did["at"]),
                plain(text(&did["did"])),
                number(&did["bits"]),
                number(&did["alone"]),
                did["followed_this"].as_u64().unwrap_or(0),
                did["of"].as_u64().unwrap_or(0),
            );
        }
        return;
    }
    let like = example["against"] == "like";
    match like {
        true => println!(
            "  {about}: a text {:.2} like one it is to find, beyond {under:.2}% of what was usual{too}",
            number(&example["score"]),
        ),
        false => println!(
            "  {about}: a text {:.2} from {}, beyond {under:.2}% of what was usual{too}",
            number(&example["score"]),
            against(&example["against"]),
        ),
    }
    for did in example["run"].as_array().into_iter().flatten() {
        let score = number(&did["bits"]);
        let weighed = match (did["nearest"].as_str(), like) {
            (Some(nearest), true) => format!("{score:.2} like {}", plain(nearest)),
            (Some(nearest), false) => format!("{score:.2} from {}", plain(nearest)),
            (None, true) => "like none of them".to_string(),
            (None, false) => "used before".to_string(),
        };
        println!(
            "      {}  {:<44} {weighed}; in {} of its {} events of the period",
            when(&did["at"]),
            plain(text(&did["did"])),
            did["followed_this"].as_u64().unwrap_or(0),
            did["of"].as_u64().unwrap_or(0),
        );
    }
}

pub async fn run(args: ModelArgs) -> Result<()> {
    let client = Client {
        url: args.url,
        token: args.token.filter(|t| !t.is_empty()),
    };
    match args.command {
        ModelCommand::List { json } => {
            let all = client.get("/v1/models").await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&all)?);
                return Ok(());
            }
            let all = all["models"].as_array().cloned().unwrap_or_default();
            if all.is_empty() {
                println!("no pack here has models");
            }
            for one in &all {
                println!("{}", line(one));
            }
        }
        ModelCommand::Try { id, back, by, json } => {
            let (pack, model) = named(&id)?;
            let back = span(&back).with_context(|| {
                format!("--back {back} is not a length of time such as 24h or 7d")
            })?;
            let report = client
                .post(
                    &format!("/v1/models/{pack}/{model}/try"),
                    json!({"by": by, "back_seconds": back / 1_000_000}),
                )
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }
            let count = |name: &str| report[name].as_u64().unwrap_or(0);
            println!(
                "{}, version {}",
                plain(text(&report["model"])),
                text(&report["version"])
            );
            let texts = report["kind"] == "embedding";
            let like = report["against"] == "like";
            let edge = &report["edge"];
            match (texts, like) {
                (false, _) if edge.is_object() => println!(
                    "read {} stretches of edges from {} to {} before it weighed any, to {} \
                     different {}s\nweighs an edge that is new by how many of those like its {} \
                     have it",
                    count("fitted_on"),
                    when(&report["from"]),
                    when(&report["fitted_until"]),
                    count("symbols"),
                    text(&edge["object"]),
                    text(&report["entity"]),
                ),
                (false, _) => println!(
                    "fitted on {} things done from {} to {}, which were {} different things",
                    count("fitted_on"),
                    when(&report["from"]),
                    when(&report["fitted_until"]),
                    count("symbols"),
                ),
                (true, false) => println!(
                    "read {} events from {} to {} before it weighed any, in which were {} \
                     different texts\nweighs a text by how far it is from {}, by {}",
                    count("fitted_on"),
                    when(&report["from"]),
                    when(&report["fitted_until"]),
                    count("symbols"),
                    against(&report["against"]),
                    plain(text(&report["embedder"])),
                ),
                (true, true) => println!(
                    "weighs a text by how like it is to the nearest of {} it is to find, from {}, \
                     by {}",
                    count("symbols"),
                    when(&report["from"]),
                    plain(text(&report["embedder"])),
                ),
            }
            let beyond = report["beyond"].as_f64().unwrap_or(0.0) * 100.0;
            let baseline_line = report["baseline_line"].as_f64().unwrap_or(0.0);
            match report["line"].as_f64() {
                Some(line) if texts => println!(
                    "its line is at {line:.2}, which {beyond}% of {} periods of what was usual \
                     were under; its baseline's, which counts the texts of a period that {}, is \
                     at {baseline_line:.0}",
                    count("usual_periods"),
                    match like {
                        true => "are one of them",
                        false => "were never used before",
                    },
                ),
                Some(line) if edge.is_object() => println!(
                    "its line is at {line:.2} bits, which {beyond}% of {} periods of what was \
                     usual were under; its baseline's, which goes by how few have the edge at \
                     all, is at {baseline_line:.2}",
                    count("usual_periods"),
                ),
                Some(line) => println!(
                    "its line is at {line:.2} bits a thing done, which {beyond}% of {} periods of \
                     what was usual were under; its baseline's is at {baseline_line:.2}",
                    count("usual_periods"),
                ),
                None => println!(
                    "it has no line: {} periods of what was usual are fewer than the {} it wants, \
                     and it says nothing of anybody",
                    count("usual_periods"),
                    count("least"),
                ),
            }
            let entities = &report["entities"];
            println!(
                "since {}: {} periods of an entity's judged\n\
                 the model says something of {} entities, its baseline of {}, both of {}",
                when(&report["since"]),
                count("judged"),
                entities["model"].as_u64().unwrap_or(0),
                entities["baseline"].as_u64().unwrap_or(0),
                entities["both"].as_u64().unwrap_or(0),
            );
            for example in report["examples"].as_array().into_iter().flatten() {
                found(example);
            }
            let only: Vec<&str> = report["only_baseline"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|example| text(&example["about"]))
                .collect();
            if !only.is_empty() {
                println!(
                    "only its baseline says something of: {}",
                    plain(&only.join(", "))
                );
            }
            println!("The trial is kept. `helios model enable {id}` turns it on.");
        }
        ModelCommand::Run { id, json } => {
            let (pack, model) = named(&id)?;
            let report = client
                .post(&format!("/v1/models/{pack}/{model}/run"), json!({}))
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }
            let count = |name: &str| report[name].as_u64().unwrap_or(0);
            println!(
                "{}, version {}\nsince {}: {} periods of an entity's judged\n\
                 it says something of {} entities, its baseline of {}\n\
                 {} of them it had found nothing of for a day, and are signals",
                plain(text(&report["model"])),
                text(&report["version"]),
                when(&report["since"]),
                count("judged"),
                count("found"),
                count("baseline_found"),
                count("new"),
            );
        }
        ModelCommand::Enable(decision) => switch(&client, decision, true).await?,
        ModelCommand::Disable(decision) => switch(&client, decision, false).await?,
    }
    Ok(())
}

async fn switch(client: &Client, decision: Decision, on: bool) -> Result<()> {
    let (pack, model) = named(&decision.id)?;
    let path = format!(
        "/v1/models/{pack}/{model}/{}",
        if on { "enable" } else { "disable" }
    );
    let said = client
        .post(&path, json!({"by": decision.by, "note": decision.note}))
        .await?;
    println!("{}", line(&said));
    Ok(())
}
