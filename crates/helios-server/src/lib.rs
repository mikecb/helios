//! Helios as one process: every role of DESIGN 5 wired together.
//!
//! ```text
//! receivers ─► log writer ─► processor ─► buffer ─► flusher ─► Iceberg table
//!                  │                         ▲                      │
//!                  ▼                         └──── queries ─────────┘
//!           write-ahead log ◄── removed once a commit covers it
//! ```

pub mod agents;
pub mod agentwork;
mod api;
pub mod cases;
pub mod coverage;
pub mod derive;
pub mod detect;
pub mod feeds;
mod follow;
mod said;

pub use helios_types::Share;
pub mod embedder;
pub mod graph;
pub mod indicators;
pub mod lookback;
mod mcp;
pub mod models;
pub mod nomos;
pub mod nudge;
pub mod patterns;
pub mod people;
mod process;
pub mod proposals;
pub mod queries;
pub mod rederive;
pub mod replay;
pub mod rings;
mod route;
pub mod sources;
pub mod tools;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use helios_ingest::{Ingest, IngestConfig};
pub use helios_store::{Compacted, Compaction, Retention, Tidied};
use helios_store::{Store, TimeBounds};
use helios_wal::Wal;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;

use crate::coverage::Coverage;

pub use process::ServerStats;

/// What the counting baselines judge by.
pub use helios_graph::baseline::Settings as Baselines;

#[derive(Debug, Clone)]
pub struct Config {
    /// Everything Helios keeps lives under here.
    pub data_dir: PathBuf,
    /// The database the catalog is kept in, as a `postgres://` URL
    /// (DESIGN 8.5). `None`: a file of SQLite in the data directory.
    pub catalog: Option<String>,
    /// Where the tables' files are kept, as `s3://bucket/prefix` (DESIGN
    /// 8.1). `None`: in the data directory.
    pub files: Option<String>,
    /// The name of a Helios that kept this store and is gone for good,
    /// whose place this one takes.
    pub take_over: Option<String>,
    /// What this node does of all that Helios does.
    pub roles: Roles,
    /// This node's part of the deciding, where several nodes of a store
    /// share it: all of it unless told. Every node that decides is told
    /// a different part of the same number of parts.
    pub share: helios_types::Share,
    /// How long after it happened an event another node took may reach
    /// this one: as long as that node may hold it before committing, and
    /// a little. The derivations wait this long for it, while other nodes
    /// write the store.
    pub follow_slack: Duration,
    /// How far back an indicator is taken to have been bad where its
    /// source does not say since when, which is how far back what is
    /// stored is searched for it (DESIGN 9.4).
    pub indicators_look_back: Duration,
    /// A directory of packs: the mappings that make events of records. Each
    /// dataset one of them maps has a table of its own. They are compiled
    /// and run in this process, so what is put here is what whoever runs
    /// Helios has read and approved (DESIGN 5.2).
    pub packs: Option<PathBuf>,
    /// The program that tries a proposed pack out, in a process of its own:
    /// Helios itself. Without one nothing can be proposed.
    pub trier: Option<PathBuf>,
    /// How long such a trial may take.
    pub trial_timeout: Duration,
    /// Apply a proposal that only adds sight without waiting for a person
    /// (DESIGN 12.3). One that changes or takes away what is seen waits
    /// whatever this says.
    pub apply_what_only_adds: bool,
    /// Helios's own agents: the model they run on and how often Helios
    /// looks for work for them (DESIGN 12). `None`: there are none.
    pub agents: Option<agents::Settings>,
    /// What the counting baselines judge by (DESIGN 9.3). `None`: they
    /// are off, and count all the same, so that they have something to
    /// judge by when they are turned on.
    pub baselines: Option<Baselines>,
    /// What the deployment says of itself for the graph patterns to read
    /// as `data.deployment` (DESIGN 9.2): a file of JSON. Its decoys, for
    /// one, until Nomos says which they are.
    pub pattern_data: Option<PathBuf>,
    /// Where to say that a feed has something to read now, when a request
    /// to contain something is made or withdrawn (DESIGN 13.4).
    pub nudge: Vec<String>,
    /// Where Nomos is, for reading what the estate is (DESIGN 13.1).
    /// `None`: it is not read, and what was read before is still held.
    pub nomos: Option<nomos::Settings>,
    /// The embedder that models which weigh texts are asked by. Nothing,
    /// and it is the one that is here (DESIGN 9.3).
    pub embedder: Option<embedder::Settings>,
    /// What alerts are judged by (DESIGN 9.5).
    pub alerts: cases::Settings,
    pub http: SocketAddr,
    pub syslog_udp: Option<SocketAddr>,
    pub syslog_tcp: Option<SocketAddr>,
    /// The dataset syslog messages are put in.
    pub syslog_dataset: String,
    /// If set, every request but `/healthz` must carry it.
    pub token: Option<String>,
    /// Allow listening beyond this machine with no token.
    pub allow_unauthenticated: bool,
    /// The buffer is flushed to the table this often,
    pub flush_interval: Duration,
    /// How often small files are merged, snapshots expired and unreferenced
    /// files removed.
    pub tidy_interval: Duration,
    /// How often the catalog is asked what other nodes have written, where
    /// there can be others (DESIGN 15): what they commit is queried here
    /// this long after, at most.
    pub refresh_interval: Duration,
    /// How often Helios looks for sources that have gone silent, and writes
    /// down what it knows of each.
    pub coverage_interval: Duration,
    /// How often rings are looked for (DESIGN 7.3). Nothing, and they are
    /// looked for only when asked.
    pub rings_interval: Duration,
    /// The people Helios knows, each with a token of their own: a file
    /// of JSON (DESIGN 14). Nothing, and it knows nobody, and a case
    /// about people is read by whoever may read any.
    pub people: Option<PathBuf>,
    /// How often the patterns on a schedule are looked at for any that
    /// are due (DESIGN 9.7). Nothing, and they are asked only when told.
    pub slow_interval: Duration,
    /// When an hour's small files are merged.
    pub compaction: Compaction,
    /// What is kept that the tables no longer need.
    pub retention: Retention,
    /// or as soon as it holds this much. At twice this, processing waits for
    /// the flush, which in turn slows the receivers.
    pub flush_bytes: usize,
    pub ingest: IngestConfig,
    pub time_bounds: TimeBounds,
    /// The largest request body taken.
    pub max_body_bytes: usize,
    pub query: QueryLimits,
}

#[derive(Debug, Clone)]
pub struct QueryLimits {
    pub concurrent: usize,
    pub timeout: Duration,
    pub max_rows: usize,
    pub max_bytes: usize,
    /// The most memory one query's operators may hold.
    pub memory_bytes: usize,
}

impl Default for QueryLimits {
    fn default() -> Self {
        Self {
            concurrent: 4,
            timeout: Duration::from_secs(60),
            max_rows: 100_000,
            max_bytes: 64 << 20,
            memory_bytes: 1 << 30,
        }
    }
}

impl Config {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            catalog: None,
            files: None,
            take_over: None,
            roles: Roles::default(),
            share: helios_types::Share::WHOLE,
            follow_slack: Duration::from_secs(90),
            indicators_look_back: Duration::from_micros(indicators::LOOK_BACK as u64),
            packs: None,
            trier: None,
            trial_timeout: Duration::from_secs(60),
            apply_what_only_adds: false,
            agents: None,
            baselines: None,
            pattern_data: None,
            nudge: Vec::new(),
            nomos: None,
            embedder: None,
            alerts: cases::Settings::default(),
            http: SocketAddr::from(([127, 0, 0, 1], 8760)),
            syslog_udp: None,
            syslog_tcp: None,
            syslog_dataset: "syslog".to_string(),
            token: None,
            allow_unauthenticated: false,
            flush_interval: Duration::from_secs(60),
            tidy_interval: Duration::from_secs(600),
            refresh_interval: Duration::from_secs(5),
            coverage_interval: Duration::from_secs(60),
            rings_interval: Duration::from_secs(3600),
            people: None,
            slow_interval: Duration::from_secs(300),
            compaction: Compaction::default(),
            retention: Retention::default(),
            flush_bytes: 128 << 20,
            ingest: IngestConfig::default(),
            time_bounds: TimeBounds::default(),
            max_body_bytes: 32 << 20,
            query: QueryLimits::default(),
        }
    }
}

/// A running Helios.
/// What a node does of all that Helios does (DESIGN 15). All of it, unless
/// told otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Roles {
    /// Takes records: listens for them, makes them events and commits them.
    pub ingest: bool,
    /// Answers queries.
    pub query: bool,
    /// Decides: runs the rules, the indicators and the derivations, if it
    /// is the node that keeps the store or was given a share of the
    /// deciding; and the one that keeps the store has the graph and the
    /// cases. A node without this never comes to keep a store others
    /// write.
    pub decide: bool,
}

impl Default for Roles {
    fn default() -> Self {
        Roles {
            ingest: true,
            query: true,
            decide: true,
        }
    }
}

impl std::str::FromStr for Roles {
    type Err = anyhow::Error;

    /// From their names, with commas between: `ingest,query`.
    fn from_str(names: &str) -> Result<Self> {
        let mut roles = Roles {
            ingest: false,
            query: false,
            decide: false,
        };
        for name in names.split(',').map(str::trim).filter(|n| !n.is_empty()) {
            match name {
                "ingest" => roles.ingest = true,
                "query" => roles.query = true,
                "decide" => roles.decide = true,
                other => bail!("{other:?} is not a role: they are ingest, query and decide"),
            }
        }
        if roles
            == (Roles {
                ingest: false,
                query: false,
                decide: false,
            })
        {
            bail!("a node with no role does nothing: they are ingest, query and decide");
        }
        Ok(roles)
    }
}

pub struct Running {
    pub http: SocketAddr,
    pub syslog_udp: Option<SocketAddr>,
    pub syslog_tcp: Option<SocketAddr>,
    core: Arc<process::Core>,
    api: api::Api,
    ingest: Ingest,
    stop: watch::Sender<bool>,
    listeners: Vec<JoinHandle<()>>,
    writer: JoinHandle<()>,
    processor: JoinHandle<()>,
    flusher: JoinHandle<()>,
    tidier: JoinHandle<()>,
    watcher: JoinHandle<()>,
    compaction: Compaction,
    retention: Retention,
}

/// Writes rows of the table of edges into a data directory that no
/// Helios is running on, and says how many. For what is made up to try
/// a model of the graph on: edges are made of events as they arrive, so
/// a month of them cannot be had by sending a month of events today.
pub async fn write_edges(
    data_dir: &std::path::Path,
    batches: Vec<arrow::array::RecordBatch>,
) -> Result<u64> {
    let store = Store::open(data_dir).await?;
    let fields = helios_graph::fields();
    let schema = store
        .ensure_edges(&fields)
        .await
        .context("the table of edges")?;
    let mut rows = 0;
    for batch in batches {
        let batch = helios_store::conform(&fields, batch.columns(), &schema)?;
        rows += batch.num_rows() as u64;
        store.append(None, vec![(helios_graph::EDGES.to_string(), batch)])?;
    }
    store.flush().await?;
    Ok(rows)
}

/// Opens the data directory, replays whatever the log holds that the table
/// does not, and starts listening.
pub async fn start(mut config: Config) -> Result<Running> {
    if !config.share.is_whole() && !config.roles.decide {
        bail!(
            "a share of the deciding ({}) is for a node that decides, and this one's roles \
             do not say it does",
            config.share
        );
    }
    if !config.roles.ingest {
        config.syslog_udp = None;
        config.syslog_tcp = None;
    }
    let people = people::People::open(config.people.as_deref())?;
    if config.token.is_none()
        && people.is_empty()
        && !config.allow_unauthenticated
        && !config.http.ip().is_loopback()
    {
        bail!(
            "refusing to listen on {} with no token: anyone who can reach it could read and \
             write every event. Set HELIOS_TOKEN, or pass --allow-unauthenticated",
            config.http
        );
    }
    if !helios_types::valid_dataset(&config.syslog_dataset) {
        bail!(
            "syslog dataset {:?} is not a valid dataset name",
            config.syslog_dataset
        );
    }

    // The log first: what it still holds says whether a commit that did not
    // reach the disk can be made up for.
    let wal_dir = config.data_dir.join("wal");
    let wal = tokio::task::spawn_blocking(move || Wal::open(wal_dir)).await??;
    let held = {
        let wal = wal.clone();
        tokio::task::spawn_blocking(move || wal.segments()).await??
    };
    let store = Arc::new(
        Store::open_kept(
            &config.data_dir,
            &helios_store::Kept {
                catalog: config.catalog.clone(),
                files: config.files.clone(),
                take_over: config.take_over.clone(),
                never_keeps: !config.roles.decide,
            },
            Some(&held),
        )
        .await
        .context("opening the store")?,
    );
    // Of the nodes that write a store, the one that keeps it decides, and
    // so does any that was given a share of the deciding. The one that
    // does both leads.
    let share = config.share;
    if !share.is_whole() && !store.shared() {
        bail!(
            "a share of the deciding ({share}) is a share among the nodes of one store, and              this store's files are on this node's disk, where no other node can reach them"
        );
    }
    let leads = config.roles.decide && store.keeps();
    let decides = config.roles.decide && (store.keeps() || !share.is_whole());
    store.deciding(decides);
    tracing::info!(
        node = store.node(),
        keeps = store.keeps(),
        decides,
        leads,
        share = %share,
        catalog = store.catalog(),
        files = store.files().unwrap_or("the data directory"),
        "the store"
    );
    let stats = ServerStats::default();
    for back in store.stepped_back() {
        stats.stepped_back.fetch_add(1, Ordering::Relaxed);
        tracing::error!(
            table = back.table,
            why = back.why,
            from = back.from,
            to = back.to,
            "a commit had not reached the disk when Helios stopped; the table is back at the one before it, and the log gives its rows again"
        );
    }
    let route::Packs {
        wanted,
        rules,
        attacks,
        derivations: derived,
        patterns: kept_patterns,
        models: kept_models,
    } = match config.packs.clone() {
        Some(dir) => tokio::task::spawn_blocking(move || route::load_packs(&dir))
            .await?
            .context("loading the packs")?,
        None => route::Packs::default(),
    };
    // Before the log is replayed: what it holds may be signals too.
    store
        .ensure_signals(&helios_detect::signal::fields())
        .await
        .context("the table of signals")?;
    store
        .ensure_edges(&helios_graph::fields())
        .await
        .context("the table of edges")?;
    // What is asked is kept where there is somebody to have asked it.
    if !people.is_empty() {
        store
            .ensure_queries(&queries::fields())
            .await
            .context("the table of what was asked")?;
    }
    store
        .ensure_bindings(&helios_graph::bindings::fields())
        .await
        .context("the table of bindings")?;
    let detections = detect::Detections::open(&config.data_dir)?;
    let patterns = patterns::Patterns::open(&config.data_dir, config.pattern_data.as_deref())?;
    patterns.take_up(kept_patterns)?;
    let embedder = embedder::Embedder::open(config.embedder.clone())?;
    let models = models::Models::open(&config.data_dir, embedder.name())?;
    models.take_up(kept_models);
    // First the tables there are, each taking what it took: the log is
    // replayed by the routes its records were first sent by.
    for damaged in store.damaged() {
        stats.damaged_tables.fetch_add(1, Ordering::Relaxed);
        tracing::error!(
            table = damaged.table,
            why = damaged.why,
            "a table has files missing that the log cannot give again; it is left as it is, takes rows as before, and a query that needs what is missing will fail"
        );
    }
    let mut routes = route::of_tables(&store, &wanted).await?;
    // Then what the packs now ask for, if that differs. Where the log
    // holds nothing, as at a first start and after any stop that wrote
    // everything, nothing in it was sent by the old routes, and the new
    // tables and routes are made here: before the derivations and the
    // rules, which are then taken up once, against the tables they read.
    // Where it holds something, that is replayed first (below).
    if held.is_empty() && route::changes(&store, &wanted) {
        routes = route::of_packs(&store, &routes, &wanted).await?;
    }
    // The derivations that read the tables there are, each with what it
    // held when Helios stopped: the log is replayed into that.
    let derivations = Arc::new(derive::Derivations::open(&config.data_dir)?);
    derivations.sharing(share, leads);
    derivations.take_up(&store, &derived, &routes).await?;
    // Rules after them: a rule may be for what a derivation makes.
    detections.take_up(&rules, &attacks, &routes, &derivations.places());
    let ocsf = helios_ocsf::schema(helios_ocsf::CURRENT).context("the current OCSF")?;
    let core = Arc::new(process::Core {
        store,
        routes: RwLock::new(Arc::new(routes)),
        packs: config.packs.clone(),
        gate: tokio::sync::Mutex::new(()),
        flushing: tokio::sync::Mutex::new(()),
        routed: std::sync::Mutex::new(None),
        every_event: helios_map::Columns::base(ocsf).fields(),
        wal,
        coverage: Coverage::open(&config.data_dir, helios_types::now_micros()),
        detections,
        patterns,
        models,
        embedder,
        model_memory_bytes: config.query.memory_bytes,
        derivations,
        feeds: Arc::new(feeds::Feeds::open(&config.data_dir).await?),
        graph: graph::Edges::new(config.baselines),
        cases: cases::Cases::open(&config.data_dir, config.alerts).await?,
        nomos: Arc::new(nomos::Nomos::open(&config.data_dir)?),
        nudges: nudge::Nudges::new(&config.nudge)?,
        rings: Arc::new(rings::Rings::open(&config.data_dir).await?),
        indicators: Arc::new(indicators::Indicators::open(&config.data_dir).await?),
        people: Arc::new(people),
        stats,
        time_bounds: config.time_bounds,
        flush_bytes: config.flush_bytes,
        flush_now: Notify::new(),
        roles: config.roles,
        decides,
        leads,
        share,
        said: said::Said::default(),
        parts: std::sync::atomic::AtomicU32::new(match decides {
            true => share.of(),
            false => 1,
        }),
        leader: std::sync::atomic::AtomicU32::new(match leads {
            true => share.which(),
            false => 0,
        }),
        followed: follow::Followed::open(&config.data_dir)?,
        follow_slack: config.follow_slack.as_micros() as i64,
        others: std::sync::atomic::AtomicBool::new(false),
        taken_through: std::sync::atomic::AtomicI64::new(0),
    });
    // Which detections find conditions is the detections' to say, as they
    // are when asked.
    core.cases.conditions_are({
        let core = Arc::downgrade(&core);
        move |detection| {
            core.upgrade()
                .is_some_and(|core| core.detections.condition(detection))
        }
    });
    // A signal on a member of a ring is a signal on the ring.
    core.cases.rings_are({
        let rings = core.rings.clone();
        move |entity| rings.of(entity)
    });
    // The graph is what the table of edges says, read before the log is
    // given again: what the log adds is added as it is stored.
    let edges = core
        .graph
        .load(&core.store, &core.every_event, helios_types::now_micros())
        .await?;
    tracing::info!(rows = edges, "the graph was read from the table of edges");
    // And what signals add up to is what the table of signals says.
    let (signals, lines) = core
        .cases
        .load(
            &core.store,
            &core.every_event,
            &core.graph,
            &core.nomos,
            helios_types::now_micros(),
        )
        .await?;
    if let Err(e) = core.feeds.publish(&lines, helios_types::now_micros()).await {
        tracing::error!("cases could not be published in the feeds: {e:#}");
    }
    tracing::info!(signals, "the signals that still count were read");
    // A node that decides a share goes by what was decided at the node
    // that leads, and by nothing it holds itself; and that one says it.
    // Before the log is given again, so that what it holds is decided on
    // as what comes after it will be.
    if decides && !leads {
        core.detections.decided_elsewhere(&Default::default());
        core.indicators.given(Vec::new());
    }
    // An indicator takes effect on what arrives a moment after it is
    // learned of. Where others decide too, not before they have heard
    // of it, which they do when they next ask what is on.
    let takes_effect = match core.store.shared() && !config.share.is_whole() {
        true => 1_000_000 + 3 * config.refresh_interval.as_micros() as i64,
        false => indicators::TAKES_EFFECT,
    };
    core.indicators
        .timing(takes_effect, config.indicators_look_back.as_micros() as i64);
    core.agree().await;
    let next_seq = core
        .recover()
        .await
        .context("replaying the write-ahead log")?;
    core.derivations.resume(helios_types::now_micros());
    // Where the log held something and the packs ask for what differs:
    // that now, once nothing in the log was sent by the old routes. If the
    // log cannot be emptied (a table that cannot be written to), Helios
    // runs as it did, by the routes the tables record, and tries again at
    // its next start: a new pack waiting is better than no records taken.
    if route::changes(&core.store, &wanted) {
        match core.empty_the_log().await {
            Ok(()) => {
                let before = core.routes.read().unwrap().clone();
                let routes = route::of_packs(&core.store, &before, &wanted).await?;
                core.derivations
                    .take_up(&core.store, &derived, &routes)
                    .await?;
                let made = core.derivations.places();
                core.detections.take_up(&rules, &attacks, &routes, &made);
                *core.routes.write().unwrap() = Arc::new(routes);
            }
            Err(e) => tracing::error!(
                "the packs ask for tables or routes that are not there, and they cannot be \
                 made until what the log holds is written: {e:#}. Carrying on as before; \
                 it is tried again at the next start"
            ),
        }
    }
    // Only now is it known which derivations cannot run: one whose dataset
    // had no table when the log was given again may have one since.
    core.derivations.say_which_cannot_run();
    for target in &core.routes.read().unwrap().targets {
        tracing::info!(
            dataset = target.dataset,
            table = target.table,
            columns = target.columns.paths().len(),
            "events"
        );
    }

    core.begin_following()?;
    let (segments_tx, segments_rx) = mpsc::channel(4);
    let (ingest, writer) = helios_ingest::start(
        core.wal.clone(),
        next_seq,
        config.ingest.clone(),
        segments_tx,
    );
    let processor = tokio::spawn(core.clone().process(segments_rx));
    let (stop, stopped) = watch::channel(false);
    let flusher = tokio::spawn(
        core.clone()
            .flush_periodically(config.flush_interval, stopped.clone()),
    );
    let tidier = tokio::spawn(core.clone().tidy_periodically(
        config.tidy_interval,
        config.compaction.clone(),
        config.retention.clone(),
        stopped.clone(),
    ));
    let watcher = tokio::spawn(
        core.clone()
            .watch_sources(config.coverage_interval, stopped.clone()),
    );

    let mut listeners = Vec::new();
    // Only where other nodes can write the store is there anything to
    // learn from the catalog that this one did not put there.
    if core.store.shared() {
        listeners.push(tokio::spawn(core.clone().refresh_periodically(
            config.refresh_interval,
            ingest.clone(),
            stopped.clone(),
        )));
    }
    if leads && !config.rings_interval.is_zero() {
        listeners.push(tokio::spawn(
            core.clone()
                .find_rings_periodically(config.rings_interval, stopped.clone()),
        ));
    }
    if leads && !config.slow_interval.is_zero() {
        listeners.push(tokio::spawn(
            core.clone()
                .run_scheduled_periodically(config.slow_interval, stopped.clone()),
        ));
    }
    if leads && !config.slow_interval.is_zero() {
        listeners.push(tokio::spawn(
            core.clone()
                .run_models_periodically(config.slow_interval, stopped.clone()),
        ));
    }
    if leads {
        listeners.push(tokio::spawn(
            core.clone()
                .look_back_periodically(config.query.memory_bytes, stopped.clone()),
        ));
    }
    let listener = TcpListener::bind(config.http)
        .await
        .with_context(|| format!("listening on {}", config.http))?;
    let http = listener.local_addr()?;
    let proposals = Arc::new(proposals::Proposals::open(proposals::Settings {
        dir: config.data_dir.join("proposals"),
        packs: config.packs.clone(),
        trier: config.trier.clone(),
        trial_timeout: config.trial_timeout,
        apply_what_only_adds: config.apply_what_only_adds,
    })?);
    let sources = Arc::new(sources::Sources::open(&config.data_dir)?);
    let agents = match config.agents.clone() {
        Some(settings) => Some(Arc::new(agents::Agents::open(
            config.data_dir.join("agents"),
            settings,
            stopped.clone(),
        )?)),
        None => None,
    };
    let api = api::api(
        core.clone(),
        ingest.clone(),
        proposals,
        sources,
        agents.clone(),
        &config,
    );
    if let Some(agents) = agents
        && let Some(every) = agents.settings().every
        && leads
    {
        listeners.push(tokio::spawn(agents.look_periodically(
            api.clone(),
            every,
            stopped.clone(),
        )));
    }
    if let Some(settings) = config.nomos.clone() {
        listeners.push(core.nomos.clone().start(settings, stopped.clone())?);
    }
    let app = api::router(api.clone(), &config);
    let mut until = stopped.clone();
    listeners.push(tokio::spawn(async move {
        let serve = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = until.changed().await;
        });
        if let Err(e) = serve.await {
            tracing::error!(error = %e, "the http listener failed");
        }
    }));

    let mut syslog_udp = None;
    if let Some(addr) = config.syslog_udp {
        let socket = UdpSocket::bind(addr)
            .await
            .with_context(|| format!("syslog udp on {addr}"))?;
        syslog_udp = Some(socket.local_addr()?);
        listeners.push(tokio::spawn(helios_ingest::syslog::serve_udp(
            socket,
            config.syslog_dataset.clone(),
            ingest.clone(),
            stopped.clone(),
        )));
    }
    let mut syslog_tcp = None;
    if let Some(addr) = config.syslog_tcp {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("syslog tcp on {addr}"))?;
        syslog_tcp = Some(listener.local_addr()?);
        listeners.push(tokio::spawn(helios_ingest::syslog::serve_tcp(
            listener,
            config.syslog_dataset.clone(),
            ingest.clone(),
            stopped.clone(),
        )));
    }

    Ok(Running {
        http,
        syslog_udp,
        syslog_tcp,
        core,
        api,
        ingest,
        stop,
        listeners,
        writer,
        processor,
        flusher,
        tidier,
        watcher,
        compaction: config.compaction,
        retention: config.retention,
    })
}

impl Running {
    /// Stops taking records, lets what was taken finish, and flushes it to the
    /// table, so that a clean stop leaves nothing in the log.
    pub async fn shutdown(self) -> Result<()> {
        let _ = self.stop.send(true);
        for mut listener in self.listeners {
            if tokio::time::timeout(Duration::from_secs(10), &mut listener)
                .await
                .is_err()
            {
                listener.abort();
            }
        }
        // With the listeners gone this is the last handle the server itself
        // holds; the writer ends once any connection still handing in is done.
        drop(self.api);
        drop(self.ingest);
        if tokio::time::timeout(Duration::from_secs(30), self.writer)
            .await
            .is_err()
        {
            bail!("the log writer did not stop; what it holds will be replayed at the next start");
        }
        self.processor.await?;
        self.flusher.await?;
        self.tidier.await?;
        self.watcher.await?;
        self.core.flush().await?;
        self.core.check_sources(helios_types::now_micros()).await;
        Ok(())
    }

    /// Stops at once, flushing nothing, as a crash would. For tests.
    pub fn abort(self) {
        for task in self.listeners {
            task.abort();
        }
        self.writer.abort();
        self.processor.abort();
        self.flusher.abort();
        self.tidier.abort();
        self.watcher.abort();
    }

    /// Who is being heard from, as of `now` (microseconds since 1970): what
    /// a look then finds, and the rows `coverage` would hold.
    pub async fn coverage(&self, now: i64) -> (coverage::Checked, Vec<coverage::Row>) {
        let found = self.core.check_sources(now).await;
        (found, self.core.coverage.report(now).1)
    }

    /// Looks for work for the agents now, as Helios does every so often, and
    /// gives the id of the run it started, if it started one.
    pub async fn look_for_work(&self, now: i64) -> Result<Option<String>> {
        let Some(agents) = &self.api.agents else {
            return Ok(None);
        };
        Ok(agents.look(&self.api, now).await?.map(|kept| kept.id))
    }

    /// Merges the small files of settled hours now.
    pub async fn compact(&self) -> Result<Compacted> {
        self.core.compact(&self.compaction).await
    }

    /// Expires old snapshots and removes unreferenced files now.
    pub async fn tidy(&self) -> Result<Tidied> {
        self.core.tidy(&self.retention).await
    }

    /// Flushes the buffer to the table now.
    pub async fn flush(&self) -> Result<()> {
        self.core.flush().await
    }

    /// Asks the catalog now what other nodes have written, and takes what
    /// they have committed if this node decides for them.
    pub async fn refresh(&self) -> Result<usize> {
        let moved = self.core.refresh().await?;
        self.core.agree().await;
        self.core.follow(&self.ingest).await?;
        Ok(moved)
    }

    pub fn stats(&self) -> &ServerStats {
        &self.core.stats
    }
}
