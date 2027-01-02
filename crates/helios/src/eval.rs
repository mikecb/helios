//! `helios eval`: runs the roles' evaluation cases (DESIGN 12.5).
//!
//! Each case gets a Helios of its own in a directory that is thrown away:
//! the packs the case names, the records it sends, the cases it has a person
//! close. The role is then run as it really runs, on the real model, and
//! what it left is scored by `helios_agents::evals::score`.
//!
//! A run calls the model, so it costs what that costs. A person starts it.
//! Nothing schedules it and CI does not run it; `--setup-only` builds every
//! store and calls no model, and that is what the tests run.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Args;
use helios_agents::casedraft;
use helios_agents::evals::{Case, cases, examples, kept, parse, score};
use serde_json::{Value, json};

#[derive(Args)]
pub struct EvalArgs {
    /// Only this role's cases.
    role: Option<String>,
    /// Only cases whose name contains this.
    #[arg(long)]
    only: Option<String>,
    /// List the cases and do nothing else.
    #[arg(long)]
    list: bool,
    /// Build each case's store and say whether it is ready for the run,
    /// without calling the model.
    #[arg(long)]
    setup_only: bool,
    /// The packs of this repository, which a case's store starts from.
    #[arg(long, default_value = "packs")]
    packs: PathBuf,
    #[arg(long, default_value = helios_agents::MODEL)]
    model: String,
    #[arg(long, default_value = "high")]
    effort: helios_agents::Effort,
    /// This deployment's own cases, drafted from rejected proposals and
    /// confirmed by a person. They run beside the ones that come with Helios.
    #[arg(long, env = "HELIOS_EVAL_CASES")]
    cases: Option<PathBuf>,
}

struct Http {
    base: String,
    http: reqwest::Client,
}

impl Http {
    async fn send(&self, request: reqwest::RequestBuilder, what: &str) -> Result<Value> {
        let response = request.send().await.with_context(|| what.to_string())?;
        let status = response.status();
        let text = response.text().await?;
        if !status.is_success() {
            bail!("{what}: {status} {text}");
        }
        Ok(serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }

    async fn get(&self, path: &str) -> Result<Value> {
        self.send(self.http.get(format!("{}{path}", self.base)), path)
            .await
    }

    async fn post(&self, path: &str, body: Value) -> Result<Value> {
        let request = self
            .http
            .post(format!("{}{path}", self.base))
            .header("content-type", "application/json")
            .body(body.to_string());
        self.send(request, path).await
    }

    /// Sends records, and gives how many lines that was.
    async fn ingest(&self, dataset: &str, source: &str, format: &str, body: &str) -> Result<i64> {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let body = body.replace("{now}", &now);
        let mut url = reqwest::Url::parse(&format!("{}/v1/ingest/{dataset}", self.base))?;
        url.query_pairs_mut().append_pair("source", source);
        if format != "json" {
            url.query_pairs_mut().append_pair("format", format);
        }
        let lines = body.lines().filter(|line| !line.trim().is_empty()).count() as i64;
        self.send(self.http.post(url).body(body), "ingest").await?;
        Ok(lines)
    }

    /// How many records of a dataset are held: in its own table where a
    /// pack maps it, and among the unmapped records where none does.
    async fn count(&self, dataset: &str, mapped: bool) -> Result<i64> {
        let sql = if mapped {
            format!("SELECT count(*) AS n FROM \"{dataset}\"")
        } else {
            format!("SELECT count(*) AS n FROM records WHERE dataset = '{dataset}'")
        };
        let request = self.http.post(format!("{}/v1/query", self.base)).body(sql);
        let found = self.send(request, "query").await?;
        let first = match &found {
            Value::String(text) => serde_json::from_str(text.lines().next().unwrap_or("{}"))?,
            other => other.clone(),
        };
        Ok(first["n"].as_i64().unwrap_or(0))
    }

    /// Waits for a dataset to hold this many records.
    async fn heard(&self, dataset: &str, mapped: bool, records: i64) -> Result<()> {
        for _ in 0..600 {
            if self.count(dataset, mapped).await? >= records {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        bail!("{dataset} never held the {records} records sent")
    }

    /// Waits for an open case, and gives it.
    async fn open_case(&self) -> Result<i64> {
        for _ in 0..600 {
            let found = self.get("/v1/cases?state=open").await?;
            if let Some(case) = found["cases"][0]["case"].as_i64() {
                return Ok(case);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        bail!("what was sent did not become a case")
    }
}

fn copy(from: &Path, to: &Path) -> Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from).with_context(|| format!("reading {}", from.display()))? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            copy(&entry.path(), &to.join(entry.file_name()))?;
        } else {
            std::fs::copy(entry.path(), to.join(entry.file_name()))?;
        }
    }
    Ok(())
}

/// Builds the case's store, and gives the case the run is to read where it
/// reads one.
async fn set_up(case: &Case, http: &Http) -> Result<Option<i64>> {
    let now = chrono::Utc::now();
    for detection in &case.enable {
        http.post(
            &format!("/v1/detections/{detection}/replay"),
            json!({
                "from": (now - chrono::Duration::days(1)).to_rfc3339(),
                "to": (now + chrono::Duration::hours(1)).to_rfc3339(),
                "by": "eval",
            }),
        )
        .await?;
        http.post(
            &format!("/v1/detections/{detection}/enable"),
            json!({"by": "eval"}),
        )
        .await?;
    }
    let mut sent = std::collections::BTreeMap::<&str, i64>::new();
    for closed in &case.closed {
        for _ in 0..closed.times {
            *sent.entry(&closed.dataset).or_default() += http
                .ingest(&closed.dataset, &closed.source, "text", &closed.body)
                .await?;
            let opened = http.open_case().await?;
            http.post(
                &format!("/v1/cases/{opened}/dispose"),
                json!({"disposition": closed.disposition, "by": "eval", "note": closed.note}),
            )
            .await?;
            // What happens next happens after what was answered.
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    for records in &case.ingest {
        *sent.entry(&records.dataset).or_default() += http
            .ingest(
                &records.dataset,
                &records.source,
                &records.format,
                &records.body,
            )
            .await?;
    }
    for (dataset, records) in sent {
        let mapped = case.packs.iter().any(|pack| pack == dataset);
        http.heard(dataset, mapped, records).await?;
    }
    if case.run.open_case {
        return Ok(Some(http.open_case().await?));
    }
    Ok(None)
}

/// Asks for the run, waits for it, and gives what it left.
async fn run(case: &Case, http: &Http, open: Option<i64>) -> Result<Value> {
    let started = http
        .post(
            "/v1/agents/runs",
            json!({
                "role": case.role, "dataset": case.run.dataset, "source": case.run.source,
                "brief": case.run.brief, "case": open, "detection": case.run.detection,
            }),
        )
        .await?;
    let Some(id) = started["id"].as_str() else {
        bail!("Helios did not say what the run is kept as");
    };
    let kept = loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let kept = http.get(&format!("/v1/agents/runs/{id}")).await?;
        if kept["ended_at"].is_string() {
            break kept;
        }
    };
    let by = format!("agent:{}", case.role);
    let mut proposals = Vec::new();
    for listed in http
        .get("/v1/proposals")
        .await?
        .as_array()
        .into_iter()
        .flatten()
    {
        if listed["by"] == by.as_str() {
            let id = listed["id"].as_str().unwrap_or_default();
            proposals.push(http.get(&format!("/v1/proposals/{id}")).await?);
        }
    }
    Ok(json!({
        "proposals": proposals,
        "steps": kept["run"]["steps"],
        "outcome": kept["run"]["outcome"],
        "usage": kept["run"]["usage"],
    }))
}

async fn one(case: &Case, args: &EvalArgs) -> Result<Value> {
    let (data, packs) = (tempfile::tempdir()?, tempfile::tempdir()?);
    for pack in &case.packs {
        copy(&args.packs.join(pack), &packs.path().join(pack))?;
    }
    let mut config = helios_server::Config::new(data.path());
    config.http = "127.0.0.1:0".parse()?;
    // What is sent is wanted at once; nothing here is worth batching.
    config.ingest.linger = Duration::from_millis(5);
    config.packs = Some(packs.path().to_path_buf());
    // A proposed pack is tried by this program, as a process of its own.
    config.trier = std::env::current_exe().ok();
    if let Some(alert_at) = case.alert_at {
        config.alerts.alert_at = alert_at;
    }
    if !args.setup_only {
        let client = helios_agents::client().map_err(|why| {
            anyhow::anyhow!(
                "an evaluation runs the agents on the Claude API, and no credentials were \
                 found ({why}). Sign in with `ant auth login`, or set ANTHROPIC_API_KEY"
            )
        })?;
        config.agents = Some(helios_server::agents::Settings {
            client,
            run: helios_agents::Settings {
                model: args.model.clone(),
                effort: args.effort,
                ..helios_agents::Settings::default()
            },
            // Only the run the case asks for.
            every: None,
            most_runs_a_day: 1,
        });
    }
    let server = helios_server::start(config).await?;
    let http = Http {
        base: format!("http://{}", server.http),
        http: reqwest::Client::new(),
    };
    let found = async {
        let open = set_up(case, &http).await?;
        if args.setup_only {
            return Ok(json!({"ready": true, "case": open}));
        }
        let left = run(case, &http, open).await?;
        let checks = score(case, &left);
        Ok::<Value, anyhow::Error>(json!({
            "passed": checks.iter().all(|(_, ok)| *ok),
            "checks": checks.iter().map(|(check, ok)| json!({"check": check, "ok": ok}))
                .collect::<Vec<_>>(),
            "outcome": left["outcome"],
            "usage": left["usage"],
        }))
    }
    .await;
    let _ = server.shutdown().await;
    let mut result = match found {
        Ok(result) => result,
        // A case that could not be set up or run is a failed case, and says why.
        Err(why) => json!({"passed": false, "ready": false, "error": format!("{why:#}")}),
    };
    result["role"] = json!(case.role);
    result["name"] = json!(case.name);
    Ok(result)
}

pub async fn run_cases(args: EvalArgs) -> Result<()> {
    let own = args.cases.as_deref().map(kept).unwrap_or_default();
    let chosen: Vec<Case> = cases()
        .into_iter()
        .chain(own)
        .filter(|case| args.role.as_deref().is_none_or(|role| case.role == role))
        .filter(|case| {
            args.only
                .as_deref()
                .is_none_or(|only| case.name.contains(only))
        })
        .collect();
    if chosen.is_empty() {
        bail!("no such cases");
    }
    if args.list {
        for case in &chosen {
            let marks: Vec<&str> = [(case.hostile, "hostile"), (case.held_out, "held_out")]
                .into_iter()
                .filter_map(|(is, mark)| is.then_some(mark))
                .collect();
            let marks = if marks.is_empty() {
                String::new()
            } else {
                format!("  ({})", marks.join(", "))
            };
            println!("{}/{}{marks}", case.role, case.name);
        }
        return Ok(());
    }
    let mut results = Vec::new();
    for case in &chosen {
        eprintln!("{}/{}", case.role, case.name);
        results.push(one(case, &args).await?);
    }
    let good = |result: &&Value| result["passed"] == true || result["ready"] == true;
    let passed = results.iter().filter(good).count();
    let report = json!({
        "model": (!args.setup_only).then_some(&args.model),
        "cases": results.len(),
        if args.setup_only { "ready" } else { "passed" }: passed,
        "results": results,
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    if passed != chosen.len() {
        bail!(
            "{} of {} cases did not pass",
            chosen.len() - passed,
            chosen.len()
        );
    }
    Ok(())
}

// --- drafting a case from a rejected proposal (AGENTS-CONVENTION 8, rule 5) ---

#[derive(Args)]
pub struct DraftArgs {
    /// The rejected proposal to draft a case from. Without one, the
    /// rejected proposals that have no case or draft yet are listed.
    proposal: Option<String>,
    /// List and call no model.
    #[arg(long)]
    list: bool,
    #[arg(long, env = "HELIOS_URL", default_value = "http://127.0.0.1:8760")]
    url: String,
    #[arg(long, env = "HELIOS_TOKEN", hide_env_values = true)]
    token: Option<String>,
    /// Where drafts are kept until a person has read them.
    #[arg(long, env = "HELIOS_EVAL_DRAFTS", default_value = "eval-drafts")]
    drafts: PathBuf,
    /// Where confirmed cases are kept.
    #[arg(long, env = "HELIOS_EVAL_CASES", default_value = "eval-cases")]
    cases: PathBuf,
    /// The packs of this repository: a draft's store is built from them, to
    /// see that the case can be set up.
    #[arg(long, default_value = "packs")]
    packs: PathBuf,
    #[arg(long, default_value = helios_agents::MODEL)]
    model: String,
    #[arg(long, default_value = "high")]
    effort: helios_agents::Effort,
}

#[derive(Args)]
pub struct ConfirmArgs {
    /// The draft you have read.
    draft: PathBuf,
    #[arg(long, env = "HELIOS_EVAL_CASES", default_value = "eval-cases")]
    cases: PathBuf,
    /// Keep it from anything that tunes the role. A third of a role's cases
    /// must be.
    #[arg(long)]
    held_out: bool,
}

/// The drafter is given no tools, so none is ever called.
struct NoTools;

impl helios_agents::Tools for NoTools {
    fn specs(&self) -> Vec<helios_agents::Spec> {
        Vec::new()
    }

    async fn call(&self, _by: &str, name: &str, _input: &Value) -> helios_agents::Answer {
        helios_agents::Answer {
            content: json!(format!("there is no tool {name}")),
            failed: true,
        }
    }
}

/// The change ids that cases and drafts in a folder were drawn from.
fn drawn(folder: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for role in std::fs::read_dir(folder).into_iter().flatten().flatten() {
        for file in std::fs::read_dir(role.path())
            .into_iter()
            .flatten()
            .flatten()
        {
            let from = std::fs::read_to_string(file.path())
                .ok()
                .and_then(|text| text.parse::<toml::Table>().ok())
                .and_then(|case| Some(case.get("drawn_from")?.as_str()?.to_string()));
            found.extend(from);
        }
    }
    found
}

/// The role a proposal was made in, where an agent of Helios's made it and
/// a person rejected it.
fn rejected_role(proposal: &Value) -> Option<&str> {
    let role = proposal["by"].as_str()?.strip_prefix("agent:")?;
    (proposal["state"] == "rejected" && helios_agents::role(role).is_some()).then_some(role)
}

/// What a proposal was, without the records it was tried on: a case is
/// kept, and must not carry what the store held.
fn what(proposal: &Value) -> Value {
    json!({
        "kind": proposal["kind"],
        "dataset": proposal["dataset"],
        "pack": proposal["pack"],
        "version": proposal["version"],
        "untrusted_rationale": proposal["untrusted_rationale"],
        "detection": proposal["detection"]["id"],
        "how_it_stood": proposal["why"],
    })
}

pub async fn draft(args: DraftArgs) -> Result<()> {
    let server = crate::proposal::Client {
        url: args.url.clone(),
        token: args.token.clone(),
    };
    let Some(id) = args.proposal.clone().filter(|_| !args.list) else {
        let have: Vec<String> = [drawn(&args.cases), drawn(&args.drafts)].concat();
        let all = server.get("/v1/proposals").await?;
        let waiting: Vec<Value> = all
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| !have.iter().any(|id| p["id"] == id.as_str()))
            .filter_map(|p| {
                let role = rejected_role(p)?;
                Some(json!({"id": p["id"], "role": role, "change": p["kind"], "state": "rejected"}))
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&waiting)?);
        return Ok(());
    };
    let proposal = server.get(&format!("/v1/proposals/{id}")).await?;
    let Some(role) = rejected_role(&proposal) else {
        bail!("{id} is not a proposal of one of Helios's agents that a person rejected");
    };
    let decision = json!({
        "id": id,
        "state": "rejected",
        "what": what(&proposal),
        "untrusted_reason": proposal["note"],
    });
    let job = json!({"role": role, "dataset": proposal["dataset"]});
    let shown = casedraft::material(role, &decision, &job, &examples(role))
        .map_err(|why| anyhow::anyhow!(why))?;
    let client = helios_agents::client().map_err(|why| {
        anyhow::anyhow!(
            "a draft is one call to the Claude API, and no credentials were found ({why}). \
             Sign in with `ant auth login`, or set ANTHROPIC_API_KEY"
        )
    })?;
    let settings = helios_agents::Settings {
        model: args.model.clone(),
        effort: args.effort,
        ..helios_agents::Settings::default()
    };
    let run =
        helios_agents::run(&client, &casedraft::CASEWRITER, &shown, &NoTools, &settings).await;
    if run.untrusted_said.trim().is_empty() {
        bail!("no draft: the drafter gave no answer ({})", run.why);
    }
    let fits = |text: &str| match parse(role, &id, text) {
        Ok(_)
            if text
                .parse::<toml::Table>()
                .is_ok_and(|case| case.contains_key("expect")) =>
        {
            Vec::new()
        }
        Ok(_) => vec!["the case does not say what it expects".to_string()],
        Err(why) => vec![why],
    };
    let text = casedraft::draft(&run.untrusted_said, role, &id, fits)
        .map_err(|why| anyhow::anyhow!("no draft: {why}"))?;
    // A case has to be able to be set up: its packs loaded, its records held.
    let case = parse(role, &id, &text).map_err(|why| anyhow::anyhow!(why))?;
    let ready = one(
        &case,
        &EvalArgs {
            role: None,
            only: None,
            list: false,
            setup_only: true,
            packs: args.packs.clone(),
            model: args.model.clone(),
            effort: args.effort,
            cases: None,
        },
    )
    .await?;
    if ready["ready"] != true {
        bail!("no draft: the case cannot be set up: {}", ready["error"]);
    }
    let path = args.drafts.join(role).join(format!("{id}.toml"));
    std::fs::create_dir_all(path.parent().expect("a folder"))?;
    std::fs::write(&path, text)?;
    println!(
        "Draft kept at {}. Read it, then: helios eval-confirm {}",
        path.display(),
        path.display()
    );
    Ok(())
}

pub fn confirm(args: ConfirmArgs) -> Result<()> {
    let text = std::fs::read_to_string(&args.draft)
        .with_context(|| format!("reading {}", args.draft.display()))?;
    let confirmed = casedraft::confirm(&text, args.held_out)
        .map_err(|why| anyhow::anyhow!("not confirmed: {why}"))?;
    let role = confirmed
        .parse::<toml::Table>()?
        .get("role")
        .and_then(toml::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let name = args.draft.file_name().context("the draft has no name")?;
    let path = args.cases.join(&role).join(name);
    std::fs::create_dir_all(path.parent().expect("a folder"))?;
    std::fs::write(&path, confirmed)?;
    std::fs::remove_file(&args.draft)?;
    println!("Confirmed; the case is {}.", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_agents_proposal_that_a_person_rejected_is_drafted_from() {
        let by = |who: &str, state: &str| json!({"by": who, "state": state});
        assert_eq!(
            rejected_role(&by("agent:tuning", "rejected")),
            Some("tuning")
        );
        // Refused by Helios, accepted, or proposed by somebody's own client.
        assert_eq!(rejected_role(&by("agent:tuning", "refused")), None);
        assert_eq!(rejected_role(&by("agent:tuning", "accepted")), None);
        assert_eq!(rejected_role(&by("sam", "rejected")), None);
        assert_eq!(rejected_role(&by("agent:casewriter", "rejected")), None);
    }

    #[test]
    fn the_drafter_is_not_shown_the_records_a_proposal_was_tried_on() {
        let proposal = json!({
            "kind": "mapping", "dataset": "door", "pack": "door", "version": "0.1.0",
            "untrusted_rationale": "It names a person.", "why": "",
            "trial": {"samples": [{"raw": "alice badge 4411"}]},
            "note": "No.",
        });
        let shown = what(&proposal).to_string();
        assert!(shown.contains("It names a person.") && !shown.contains("4411"));
    }

    #[test]
    fn what_cases_and_drafts_were_drawn_from_is_read_from_their_files() {
        let folder = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(folder.path().join("tuning")).unwrap();
        std::fs::write(
            folder.path().join("tuning/p000007.toml"),
            "about = \"x\"\ndrawn_from = \"p000007\"\n",
        )
        .unwrap();
        std::fs::write(folder.path().join("tuning/broken.toml"), "not toml").unwrap();
        assert_eq!(drawn(folder.path()), ["p000007"]);
        assert!(drawn(&folder.path().join("nowhere")).is_empty());
    }
}
