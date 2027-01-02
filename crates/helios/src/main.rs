mod agent;
mod attack;
mod bench;
mod case;
mod derivation;
mod detection;
mod eval;
mod indicator;
mod madeup;
mod model;
mod pack;
mod pattern;
mod proposal;
mod replay;
mod ring;
mod rule;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use helios_server::Config;

#[derive(Parser)]
#[command(
    name = "helios",
    version,
    about = "A security event store and detection engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run Helios: receive records, store them, answer queries.
    Serve(Box<Serve>),
    /// Run one SQL query against a running Helios and print the rows as JSON Lines.
    Query(Query),
    /// Load a running Helios with made-up records and measure it.
    Bench(bench::Bench),
    /// Work with packs: a source's mappings and the samples that test them.
    Pack(pack::PackArgs),
    /// Work with detection rules: read Sigma rules against packs.
    Rule(rule::RuleArgs),
    /// Read and decide what agents have proposed to a running Helios.
    Proposal(proposal::ProposalArgs),
    /// See the rules a running Helios's packs hold, and turn them on and
    /// off.
    Detection(detection::DetectionArgs),
    /// See the graph patterns a running Helios's packs hold, try one over
    /// the edges that are stored, and turn them on and off.
    Pattern(pattern::PatternArgs),
    /// See the models a running Helios's packs hold, try one against its
    /// baseline over what is stored, and turn them on and off.
    Model(model::ModelArgs),
    /// See the cases a running Helios has open, and say what one was.
    Case(case::CaseArgs),
    /// Tell a running Helios what somebody says is bad (addresses,
    /// domains, hashes, certificates), and see what it has been told.
    Indicator(indicator::IndicatorArgs),
    /// See the rings a running Helios has found: who is in each and what
    /// ties them.
    Ring(ring::RingArgs),
    /// See the planted attacks a running Helios's packs hold, and which
    /// detections would see each.
    Attack(attack::AttackArgs),
    /// See the derivations a running Helios's packs hold, and how each is
    /// doing.
    Derivation(derivation::DerivationArgs),
    /// Run a detection over what a running Helios has stored, and see what
    /// it would have found.
    Replay(replay::ReplayArgs),
    /// See what a running Helios's own agents are and have done, and ask
    /// one for a run.
    Agent(agent::AgentArgs),
    /// Run the agents' evaluation cases, each on a store of its own. A
    /// run calls the model and costs what that costs: a person starts it.
    Eval(eval::EvalArgs),
    /// Draft an evaluation case from a proposal a person rejected on a
    /// running Helios. One call to the model, at that cost: a person
    /// starts it, and Helios never does.
    EvalDraft(eval::DraftArgs),
    /// Confirm a drafted case you have read, so that it counts.
    EvalConfirm(eval::ConfirmArgs),
}

#[derive(Args)]
struct Serve {
    /// Where everything is kept: the log, the catalog and the tables.
    #[arg(long, env = "HELIOS_DATA_DIR", default_value = "./data")]
    data_dir: PathBuf,
    /// The database the catalog is kept in, which says what each table is
    /// made of: a PostgreSQL database, as `postgres://user@host/database`.
    /// The tables' files stay in the data directory. Without this the
    /// catalog is a file of SQLite there too. A catalog is one Helios's:
    /// give each its own database. Set it in the environment, where a
    /// password in it is not in the list of what is running.
    #[arg(long, env = "HELIOS_CATALOG", hide_env_values = true)]
    catalog: Option<String>,
    /// Where the tables' files are kept: a bucket in S3, or in anything
    /// that speaks as S3 does, and a prefix in it, as `s3://bucket/prefix`.
    /// What lets Helios in is read from the environment, as every S3
    /// client reads it (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY,
    /// AWS_REGION, AWS_ENDPOINT_URL), or is what the machine was given.
    /// Without this the files are in the data directory. The log and
    /// everything else Helios keeps stay there.
    #[arg(long, env = "HELIOS_FILES")]
    files: Option<String>,
    /// Take the place of the Helios that kept this store and is gone for
    /// good, by the name it had (`node` in its data directory, and in
    /// /v1/stats). Of the nodes that write a store one keeps it: expires
    /// snapshots, removes files nothing refers to, merges small ones. The
    /// first to open a store is its keeper. What the one that is gone had
    /// acknowledged and not yet written to the tables went with its log.
    #[arg(long)]
    take_over: Option<String>,
    /// What this node does, of `ingest` (take records), `query` (answer
    /// queries) and `decide`, with commas between. All three unless said.
    /// Where several nodes write one store, the one that keeps it decides
    /// for all of them: runs the detections and the derivations over what
    /// every node takes, and has the cases. A node without `decide` never
    /// comes to keep a store, whichever starts first.
    #[arg(long, env = "HELIOS_ROLES", default_value = "ingest,query,decide")]
    roles: helios_server::Roles,
    /// This node's part of the deciding, where several nodes of one store
    /// share it: `2/3` is the second of three. Each of them is told a
    /// different part of the same number, and one of them is the node
    /// that keeps the store. Each reads what every node takes, holds its
    /// part of what the derivations count and runs the rules over its
    /// part of what nodes that do not decide took; the one that keeps
    /// the store has the graph and the cases, and is where detections
    /// are turned on. Changing the number begins the derivations' counts
    /// again. The whole, unless said.
    #[arg(long, env = "HELIOS_SHARE", default_value = "1/1")]
    share: helios_server::Share,
    /// Seconds after it happened that an event another node took may reach
    /// the node that decides: the derivations wait this long for it while
    /// other nodes write the store. Unless said, the flush interval and
    /// thirty seconds, which is right where every node flushes as often as
    /// this one.
    #[arg(long)]
    follow_slack: Option<u64>,
    /// Days back that an indicator is taken to have been bad where its
    /// source does not say since when. What is stored is searched that
    /// far back for it when Helios learns of it; 0 looks back for none
    /// but those that say.
    #[arg(long, env = "HELIOS_INDICATORS_LOOK_BACK", default_value_t = 30)]
    indicators_look_back: u64,
    /// A directory of packs. Each dataset one of them has a mapping for is
    /// kept as OCSF events in a table of its own. Their mappings run inside
    /// Helios, so put here only packs you have read: `helios pack test`
    /// tries one out in a process of its own.
    #[arg(long, env = "HELIOS_PACKS")]
    packs: Option<PathBuf>,
    /// Apply a proposed mapping without waiting for a person where Helios
    /// finds that it only adds sight: the dataset had no mapping, or the
    /// new one alters and empties nothing the old one filled. One that
    /// changes or takes away what is seen waits for a person regardless.
    #[arg(long)]
    apply_what_only_adds: bool,
    /// Run Helios's own agents: the onboarding agent, which says what a
    /// source is, and the schema agent, which writes mappings. They read
    /// records and propose; they decide nothing. Each run sends what it
    /// reads of your logs to the Claude API, under the credentials found in
    /// the environment (ANTHROPIC_API_KEY) or a profile `ant auth login`
    /// made, and is paid for there.
    #[arg(long)]
    agents: bool,
    /// The model the agents run on.
    #[arg(long, default_value = helios_agents::MODEL)]
    agent_model: String,
    /// How hard the model is asked to think: low, medium, high, xhigh or max.
    #[arg(long, default_value = "high")]
    agent_effort: helios_agents::Effort,
    /// How often Helios looks for work for its agents, in minutes. 0: only
    /// when asked, with `helios agent run`.
    #[arg(long, default_value_t = 15)]
    agents_every: u64,
    /// The most runs Helios starts by itself in a day. Whoever can send it
    /// records can make work for an agent, and this is the most that costs.
    #[arg(long, default_value_t = 12)]
    agent_runs_a_day: u32,
    /// Turn on the counting baselines: a signal for something done for the
    /// first time where few have done it or to few, and for something done
    /// at an hour of the day it is not usually done at. They count either
    /// way; this says to tell.
    #[arg(long)]
    baselines: bool,
    /// A file of JSON that says what this deployment's graph patterns
    /// should know of it, which they read as `data.deployment`: its
    /// decoys, as `{"decoys": ["host:files-old", "user:svc-backup"]}`.
    #[arg(long, env = "HELIOS_PATTERN_DATA")]
    pattern_data: Option<PathBuf>,
    /// What the signals on one entity add up to before it is an alert. A
    /// signal counts 1, 5, 20, 60 or 100 by its severity and half that a
    /// day later, and one detection never for more than twice one signal.
    #[arg(long, default_value_t = 100.0)]
    alert_at: f64,
    /// The most cases Horae is asked about at once, in the `referrals`
    /// feed. A new one past that takes the place of the oldest. None, and
    /// nothing is referred.
    #[arg(long, default_value_t = 20)]
    most_referrals: usize,
    /// Where Nomos is, as https://nomos.example. Helios reads its feeds of
    /// what the estate is, and says of what it has seen which item of
    /// Nomos's it is. Helios writes nothing there.
    #[arg(long, env = "HELIOS_NOMOS_URL")]
    nomos_url: Option<String>,
    /// Where to say that the `requests` feed has something to read now,
    /// when a request to contain something is made or withdrawn. The
    /// message carries nothing of the request. May be given more than
    /// once, with commas between in the environment.
    #[arg(long, env = "HELIOS_NUDGE", value_delimiter = ',')]
    nudge: Vec<String>,
    /// The token Nomos lets Helios read its `catalog`, `structure` and
    /// `inventory-changes` feeds by.
    #[arg(long, env = "HELIOS_NOMOS_TOKEN", hide_env_values = true)]
    nomos_token: Option<String>,
    /// How often Nomos is asked what is new, in seconds.
    #[arg(long, default_value_t = 300)]
    nomos_every: u64,
    /// Where an embedder is, as http://gpu.example:11434: what models that
    /// weigh texts are asked by, and it is asked as Ollama is. The texts of
    /// the column such a model names are sent there, and nothing else of
    /// any event. Without one, such models go by how texts are spelled,
    /// which needs nothing outside Helios.
    #[arg(long, env = "HELIOS_EMBEDDER_URL", requires = "embedder_model")]
    embedder_url: Option<String>,
    /// Which of the embedder's models is asked, as all-minilm.
    #[arg(long, env = "HELIOS_EMBEDDER_MODEL")]
    embedder_model: Option<String>,
    /// A token to send the embedder as a bearer, where something in front
    /// of it wants one.
    #[arg(long, env = "HELIOS_EMBEDDER_TOKEN", hide_env_values = true)]
    embedder_token: Option<String>,
    /// The address for ingest and queries over HTTP.
    #[arg(long, default_value = "127.0.0.1:8760")]
    http: SocketAddr,
    /// Listen for syslog over UDP here, such as 0.0.0.0:5514.
    #[arg(long)]
    syslog_udp: Option<SocketAddr>,
    /// Listen for syslog over TCP here.
    #[arg(long)]
    syslog_tcp: Option<SocketAddr>,
    /// The dataset syslog messages are put in.
    #[arg(long, default_value = "syslog")]
    syslog_dataset: String,
    /// A token every request must carry. Without one, Helios listens only on
    /// this machine unless --allow-unauthenticated is given.
    #[arg(long, env = "HELIOS_TOKEN", hide_env_values = true)]
    token: Option<String>,
    /// The people Helios knows, each with a token of their own: a file of
    /// JSON, as `{"people": [{"name": "ana", "token_sha256": "<the
    /// SHA-256 of her token, in hex>", "is": ["user:ana"], "assigns":
    /// true}]}`. With it, a case about people is read by those it is
    /// assigned to, and never by anybody it names; what somebody decides
    /// is recorded under their own name. Whoever holds --token reads
    /// everything. Read once, when Helios starts.
    #[arg(long, env = "HELIOS_PEOPLE")]
    people: Option<PathBuf>,
    /// Let HTTP listen beyond this machine with no token. Syslog never has
    /// one: whoever can reach its port can write records.
    #[arg(long)]
    allow_unauthenticated: bool,
    /// Commit what is buffered to the tables this often, in seconds.
    #[arg(long, default_value_t = 60)]
    flush_interval: u64,
    /// Keep a snapshot of a table this many hours after a newer one has
    /// replaced it, for whatever is still reading it.
    #[arg(long, default_value_t = 6)]
    snapshot_hours: u64,
    /// Commit sooner once this many megabytes are buffered.
    #[arg(long, default_value_t = 128)]
    flush_mb: usize,
    /// How long a record may wait for others before it is written to the log
    /// and acknowledged, in milliseconds.
    #[arg(long, default_value_t = 50)]
    linger_ms: u64,
    /// The most memory one query may hold, in megabytes.
    #[arg(long, default_value_t = 1024)]
    query_memory_mb: usize,
    /// How far in the past a record's own time may be and still be used, in days.
    #[arg(long, default_value_t = 400)]
    max_event_age_days: i64,
}

#[derive(Args)]
struct Query {
    /// The SQL to run. The tables are `events`, one for each dataset that
    /// has a mapping, and `records` for the rest.
    sql: String,
    #[arg(long, env = "HELIOS_URL", default_value = "http://127.0.0.1:8760")]
    url: String,
    #[arg(long, env = "HELIOS_TOKEN", hide_env_values = true)]
    token: Option<String>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    // Packs are worked on in this thread alone, so that a pack being tried
    // out is tried in a process that has started nothing else.
    let command = match cli.command {
        Command::Pack(args) => return pack::run(args),
        Command::Rule(args) => return rule::run(args),
        other => other,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        match command {
            Command::Serve(args) => serve(*args).await,
            Command::Query(args) => query(args).await,
            Command::Bench(args) => bench::run(args).await,
            Command::Proposal(args) => proposal::run(args).await,
            Command::Detection(args) => detection::run(args).await,
            Command::Pattern(args) => pattern::run(args).await,
            Command::Model(args) => model::run(args).await,
            Command::Case(args) => case::run(args).await,
            Command::Indicator(args) => indicator::run(args).await,
            Command::Ring(args) => ring::run(args).await,
            Command::Attack(args) => attack::run(args).await,
            Command::Derivation(args) => derivation::run(args).await,
            Command::Replay(args) => replay::run(args).await,
            Command::Agent(args) => agent::run(args).await,
            Command::Eval(args) => eval::run_cases(args).await,
            Command::EvalDraft(args) => eval::draft(args).await,
            Command::EvalConfirm(args) => eval::confirm(args),
            Command::Pack(_) | Command::Rule(_) => unreachable!("run above"),
        }
    })
}

async fn serve(args: Serve) -> Result<()> {
    let mut config = Config::new(args.data_dir);
    config.catalog = args.catalog;
    config.files = args.files;
    config.take_over = args.take_over;
    config.roles = args.roles;
    config.share = args.share;
    config.indicators_look_back = Duration::from_secs(args.indicators_look_back * 86_400);
    config.follow_slack =
        Duration::from_secs(args.follow_slack.unwrap_or(args.flush_interval.max(1) + 30));
    config.packs = args.packs;
    // A proposed pack is tried by this program, as a process of its own.
    config.trier = std::env::current_exe().ok();
    config.apply_what_only_adds = args.apply_what_only_adds;
    if args.agents {
        let client = helios_agents::client().map_err(|why| {
            anyhow::anyhow!(
                "--agents needs credentials for the Claude API, and none were found ({why}). \
                 Sign in with `ant auth login`, or set ANTHROPIC_API_KEY"
            )
        })?;
        config.agents = Some(helios_server::agents::Settings {
            client,
            run: helios_agents::Settings {
                model: args.agent_model,
                effort: args.agent_effort,
                ..helios_agents::Settings::default()
            },
            every: (args.agents_every > 0).then(|| Duration::from_secs(args.agents_every * 60)),
            most_runs_a_day: args.agent_runs_a_day,
        });
    }
    config.baselines = args.baselines.then(Default::default);
    config.pattern_data = args.pattern_data;
    config.nudge = args.nudge.into_iter().filter(|to| !to.is_empty()).collect();
    if args.alert_at.is_nan() || args.alert_at <= 0.0 {
        anyhow::bail!("--alert-at is more than nothing");
    }
    config.alerts = helios_server::cases::Settings {
        alert_at: args.alert_at,
        most_referrals: args.most_referrals,
    };
    if let Some(url) = args.nomos_url.filter(|url| !url.is_empty()) {
        let settings = helios_server::nomos::Settings {
            url,
            token: args.nomos_token.filter(|t| !t.is_empty()),
            every: Duration::from_secs(args.nomos_every.max(10)),
        };
        settings.check()?;
        config.nomos = Some(settings);
    }
    if let Some(url) = args.embedder_url.filter(|url| !url.is_empty()) {
        let settings = helios_server::embedder::Settings {
            url,
            model: args.embedder_model.unwrap_or_default(),
            token: args.embedder_token.filter(|t| !t.is_empty()),
        };
        settings.check()?;
        config.embedder = Some(settings);
    }
    config.http = args.http;
    config.syslog_udp = args.syslog_udp;
    config.syslog_tcp = args.syslog_tcp;
    config.syslog_dataset = args.syslog_dataset;
    config.token = args.token.filter(|t| !t.is_empty());
    config.people = args.people;
    config.allow_unauthenticated = args.allow_unauthenticated;
    config.flush_interval = Duration::from_secs(args.flush_interval.max(1));
    config.retention.snapshots = Duration::from_secs(args.snapshot_hours * 3600);
    config.flush_bytes = args.flush_mb.max(1) << 20;
    config.ingest.linger = Duration::from_millis(args.linger_ms);
    config.query.memory_bytes = args.query_memory_mb.max(16) << 20;
    config.time_bounds.max_age_micros = args.max_event_age_days.max(1) * 86_400_000_000;

    let server = helios_server::start(config).await?;
    tracing::info!(http = %server.http, syslog_udp = ?server.syslog_udp, syslog_tcp = ?server.syslog_tcp, "helios is listening");
    stop_signal().await;
    tracing::info!("stopping; flushing what is buffered");
    server.shutdown().await
}

async fn stop_signal() {
    let interrupt = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate()).expect("installing a signal handler");
        tokio::select! {
            _ = interrupt => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = interrupt.await;
}

async fn query(args: Query) -> Result<()> {
    let mut request = reqwest::Client::new()
        .post(format!("{}/v1/query", args.url))
        .body(args.sql);
    if let Some(token) = args.token.filter(|t| !t.is_empty()) {
        request = request.bearer_auth(token);
    }
    let response = request
        .send()
        .await
        .with_context(|| format!("reaching {}", args.url))?;
    let status = response.status();
    let truncated = response
        .headers()
        .get("x-helios-truncated")
        .is_some_and(|v| v == "true");
    let body = response.text().await?;
    if !status.is_success() {
        let message = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_string))
            .unwrap_or(body);
        bail!("{status}: {message}");
    }
    print!("{body}");
    if truncated {
        eprintln!("helios: the result was cut short by the server's row or size limit");
    }
    Ok(())
}
