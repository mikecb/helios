//! `helios bench`: loads a running Helios with made-up records and measures
//! the things DESIGN 17 step 1 asks for: ingest rate, bytes for each core,
//! the time from receipt to a queryable event, and needle search.
//!
//! The load generator runs on the same machine as whatever it is pointed at
//! unless told otherwise, and takes CPU of its own. The server's CPU time is
//! read from the server, so "per core" is the server's alone, but the rate the
//! pair reaches together is lower than the server could take from elsewhere.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::Args;
use serde_json::Value;

#[derive(Args)]
pub struct Bench {
    #[arg(long, env = "HELIOS_URL", default_value = "http://127.0.0.1:8760")]
    url: String,
    #[arg(long, env = "HELIOS_TOKEN", hide_env_values = true)]
    token: Option<String>,
    /// How many records to send.
    #[arg(long, default_value_t = 2_000_000)]
    records: u64,
    /// Records in each request.
    #[arg(long, default_value_t = 2_000)]
    batch: u64,
    /// Requests in flight at once.
    #[arg(long, default_value_t = 8)]
    concurrency: usize,
    /// Single records sent one at a time afterwards, to time receipt to queryable.
    #[arg(long, default_value_t = 30)]
    probes: usize,
    /// Send what sshd writes to syslog, to the dataset `sshd`, in place of
    /// the cloud-audit records. Run the server with `--packs` and the sshd
    /// pack and this measures mapping to OCSF on the way in; without, the
    /// same lines kept as records.
    #[arg(long)]
    sshd: bool,
    /// Measure nothing: send a made-up month of an AI model's API, as so
    /// many accounts of a few kinds might use one, to the dataset `ai.api`
    /// in the records the `ai-api` pack reads. It is for trying that
    /// pack's models on, and is the same requests for the same `--seed`
    /// on the same day.
    #[arg(long, value_name = "ACCOUNTS")]
    ai_api: Option<u64>,
    /// With `--ai-api`: how many days back the made-up requests begin.
    #[arg(long, default_value_t = 30)]
    days: u64,
    /// With `--ai-api`: what the made-up requests are made up from.
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// With `--ai-api`: how many of the accounts have their key taken and
    /// used by somebody else over the last day, from another address and
    /// by another program. Which they were is printed.
    #[arg(long, default_value_t = 0)]
    leaked: u64,
    /// Measure nothing: send a made-up month of logins over SSH, as so
    /// many accounts in teams of ten might log in to their teams' hosts,
    /// to the dataset `sshd`. Sent today it is a month late, and nothing
    /// is made of it until `helios derivation backfill` takes it in. With
    /// `--into`, nothing is sent: the edges the month would have made are
    /// written there, the lines put through the `sshd` pack under
    /// `--packs` as if each were received when it says it happened. It is
    /// for trying that pack's model on, and takes `--days` and `--seed`.
    #[arg(long, value_name = "ACCOUNTS")]
    logins: Option<u64>,
    /// With `--logins`: a data directory to write in place of sending,
    /// which is to be empty or not there. Start Helios on it afterwards.
    #[arg(long, value_name = "DIR")]
    into: Option<std::path::PathBuf>,
    /// With `--logins`: where the packs are.
    #[arg(long, value_name = "DIR", default_value = "packs")]
    packs: std::path::PathBuf,
    /// With `--logins`: how many of the accounts are taken over the last
    /// day and used to log in to hosts of other teams. Which they were is
    /// printed.
    #[arg(long, default_value_t = 0)]
    moved: u64,
}

#[derive(Clone)]
struct Target {
    url: Arc<str>,
    token: Option<Arc<str>>,
    http: reqwest::Client,
}

impl Target {
    fn post(&self, path: &str, body: impl Into<reqwest::Body>) -> reqwest::RequestBuilder {
        let request = self.http.post(format!("{}{path}", self.url)).body(body);
        match &self.token {
            Some(token) => request.bearer_auth(&**token),
            None => request,
        }
    }

    async fn stats(&self) -> Result<Value> {
        let mut request = self.http.get(format!("{}/v1/stats", self.url));
        if let Some(token) = &self.token {
            request = request.bearer_auth(&**token);
        }
        Ok(request.send().await?.error_for_status()?.json().await?)
    }

    /// Runs a query and returns how long it took and what came back.
    async fn query(&self, sql: &str) -> Result<(Duration, String)> {
        let started = Instant::now();
        let response = self.post("/v1/query", sql.to_string()).send().await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            bail!("{sql}: {status} {body}");
        }
        Ok((started.elapsed(), body))
    }
}

pub async fn run(args: Bench) -> Result<()> {
    if let (Some(accounts), Some(_)) = (args.logins, &args.into) {
        return made_up_logins(&args, accounts).await;
    }
    let target = Target {
        url: args.url.trim_end_matches('/').into(),
        token: args.token.clone().filter(|t| !t.is_empty()).map(Into::into),
        http: reqwest::Client::new(),
    };
    if let Some(accounts) = args.logins {
        return send_made_up_logins(&target, &args, accounts).await;
    }
    let before = target
        .stats()
        .await
        .with_context(|| format!("reaching {}", target.url))?;
    if let Some(accounts) = args.ai_api {
        return made_up_ai_api(&target, accounts, args.days, args.seed, args.leaked).await;
    }
    let needle = format!("needle-{:016x}", Rng::seeded().next());
    println!("helios bench against {}", target.url);
    println!(
        "  {} records, {} to a request, {} requests in flight, {} logical cores here",
        args.records,
        args.batch,
        args.concurrency,
        std::thread::available_parallelism().map_or(0, |n| n.get())
    );

    // ---- ingest ----
    let batches = args.records.div_ceil(args.batch.max(1));
    let needle_batch = batches / 2;
    let next = Arc::new(AtomicU64::new(0));
    let raw_bytes = Arc::new(AtomicU64::new(0));
    let retries = Arc::new(AtomicU64::new(0));
    let started = Instant::now();
    let mut workers = Vec::new();
    for worker in 0..args.concurrency.max(1) {
        let (target, next, raw_bytes, retries, needle) = (
            target.clone(),
            next.clone(),
            raw_bytes.clone(),
            retries.clone(),
            needle.clone(),
        );
        let (batch_size, total, sshd) = (args.batch.max(1), args.records, args.sshd);
        workers.push(tokio::spawn(async move {
            let mut rng = Rng::seeded_with(worker as u64);
            let mut latencies = Vec::new();
            loop {
                let n = next.fetch_add(1, Ordering::Relaxed);
                if n >= batches {
                    return anyhow::Ok(latencies);
                }
                let count = batch_size.min(total - n * batch_size);
                let needle = (n == needle_batch).then_some(&needle);
                let (path, body) = if sshd {
                    (
                        SSHD_PATH.to_string(),
                        generate_sshd(&mut rng, count, needle),
                    )
                } else {
                    let dataset = DATASETS[(n % DATASETS.len() as u64) as usize];
                    (
                        format!("/v1/ingest/{dataset}?source=bench"),
                        generate(&mut rng, count, needle),
                    )
                };
                raw_bytes.fetch_add(body.len() as u64, Ordering::Relaxed);
                let body = bytes::Bytes::from(body);
                loop {
                    let sent = Instant::now();
                    let response = target.post(&path, body.clone()).send().await?;
                    match response.status().as_u16() {
                        200 => {
                            latencies.push(sent.elapsed());
                            break;
                        }
                        429 => {
                            retries.fetch_add(1, Ordering::Relaxed);
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                        other => bail!("ingest answered {other}: {}", response.text().await?),
                    }
                }
            }
        }));
    }
    let mut latencies = Vec::new();
    for worker in workers {
        latencies.extend(worker.await??);
    }
    let acknowledged = started.elapsed();

    // Acknowledged means durable. Queryable follows once each segment is parsed.
    let want = number(&before, "processed_records") + args.records as f64;
    let after = loop {
        let stats = target.stats().await?;
        if number(&stats, "processed_records") >= want {
            break stats;
        }
        if started.elapsed() > acknowledged + Duration::from_secs(300) {
            bail!("the server did not finish processing what it acknowledged");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let queryable = started.elapsed();

    let raw = raw_bytes.load(Ordering::Relaxed) as f64;
    let mb = raw / 1e6;
    let secs = queryable.as_secs_f64();
    latencies.sort();
    println!("\ningest");
    println!(
        "  raw data sent           {:.1} MB, {:.0} bytes a record",
        mb,
        raw / args.records as f64
    );
    println!(
        "  all acknowledged after  {:.2} s",
        acknowledged.as_secs_f64()
    );
    println!("  all queryable after     {:.2} s", secs);
    println!(
        "  rate                    {:.0} records/s, {:.1} MB/s",
        args.records as f64 / secs,
        mb / secs
    );
    println!(
        "  request round trip      p50 {:.0} ms, p99 {:.0} ms, max {:.0} ms",
        ms(percentile(&latencies, 0.50)),
        ms(percentile(&latencies, 0.99)),
        ms(percentile(&latencies, 1.0))
    );
    println!(
        "  told to come back (429) {}",
        retries.load(Ordering::Relaxed)
    );
    println!(
        "  parse errors            {}",
        number(&after, "parse_errors") - number(&before, "parse_errors")
    );
    // Whether the lines were mapped is the server's to say: it is if it was
    // started with the pack.
    let mapped = &after["datasets"]["sshd"];
    let table = match (args.sshd, mapped.is_object()) {
        (true, true) => "sshd",
        _ => "records",
    };
    if args.sshd && mapped.is_object() {
        let was = &before["datasets"]["sshd"];
        let since = |key: &str| number(mapped, key) - number(was, key);
        println!(
            "  mapped to OCSF          {} events, {} kept as Base Events, {} with something noted",
            since("mapped"),
            since("base_events"),
            since("with_notes")
        );
    } else if args.sshd {
        println!("  mapped to OCSF          no: the server has no mapping for sshd");
    }
    let cpu = number(&after, "process_cpu_seconds") - number(&before, "process_cpu_seconds");
    if cpu > 0.0 {
        println!("\nserver CPU while ingesting (includes any flushes that fell in the run)");
        println!(
            "  CPU time                {:.2} core-seconds ({:.2} cores busy on average)",
            cpu,
            cpu / secs
        );
        println!(
            "  raw bytes for each core {:.1} MB/s, which is {:.2} TB/day",
            mb / cpu,
            mb / cpu * 86_400.0 / 1e6
        );
        println!(
            "  20 TB/day mean would take {:.0} cores at this cost; at the 3x peak, {:.0}",
            231.5 / (mb / cpu),
            3.0 * 231.5 / (mb / cpu)
        );
    }

    println!("\nreceipt to queryable");
    let segments = number(&after, "processed_segments") - number(&before, "processed_segments");
    if segments > 0.0 {
        let sum = number(&after, "sum_receipt_to_queryable_micros")
            - number(&before, "sum_receipt_to_queryable_micros");
        println!(
            "  under load, by the server's clock: mean {:.0} ms over {} log segments, worst {:.0} ms since it started",
            sum / segments / 1000.0,
            segments,
            number(&after, "max_receipt_to_queryable_micros") / 1000.0
        );
    }

    // ---- flush ----
    let flush_started = Instant::now();
    target
        .post("/v1/flush", "")
        .send()
        .await?
        .error_for_status()?;
    let flushed = target.stats().await?;
    let stored = number(&flushed, "flushed_bytes") - number(&before, "flushed_bytes");
    let files = number(&flushed, "flushed_files") - number(&before, "flushed_files");
    println!("\nstore");
    println!(
        "  final flush             {:.2} s",
        flush_started.elapsed().as_secs_f64()
    );
    if stored > 0.0 {
        println!(
            "  Parquet written         {:.1} MB in {} files, {:.1}x smaller than raw",
            stored / 1e6,
            files,
            raw / stored
        );
    }

    // ---- probes: one record at a time, idle ----
    if args.probes > 0 {
        let mut seen = Vec::new();
        let mut missed = 0;
        let mut rng = Rng::seeded();
        for _ in 0..args.probes {
            let marker = format!("probe-{:016x}", rng.next());
            // Asked of the table as anybody would ask. The marker is a
            // word no file has, so the files' word filters keep all but a
            // few of them shut and what is timed is the half in memory.
            let raw = if table == "sshd" { "raw_data" } else { "raw" };
            let sql = format!("SELECT count(*) AS n FROM {table} WHERE {raw} LIKE '%{marker}%'");
            let (path, body) = if args.sshd {
                let line = sshd_line(micros_now(), "Accepted password for", &marker, 1);
                (SSHD_PATH, format!("{line}\n"))
            } else {
                (
                    "/v1/ingest/probe?source=bench",
                    format!("{{\"marker\":\"{marker}\"}}\n"),
                )
            };
            let sent = Instant::now();
            target.post(path, body).send().await?.error_for_status()?;
            let acked = sent.elapsed();
            loop {
                let (_, body) = target.query(&sql).await?;
                if body.contains("\"n\":1") {
                    seen.push((sent.elapsed(), acked));
                    break;
                }
                if sent.elapsed() > Duration::from_secs(5) {
                    missed += 1;
                    break;
                }
            }
        }
        seen.sort();
        let visible: Vec<Duration> = seen.iter().map(|(v, _)| *v).collect();
        let mut acked: Vec<Duration> = seen.iter().map(|(_, a)| *a).collect();
        acked.sort();
        println!(
            "  idle, one record, seen from here: sent to acknowledged p50 {:.0} ms; sent to found by a query p50 {:.0} ms, max {:.0} ms ({} probes{})",
            ms(percentile(&acked, 0.5)),
            ms(percentile(&visible, 0.5)),
            ms(percentile(&visible, 1.0)),
            seen.len(),
            if missed > 0 {
                format!(", {missed} not found within 5 s")
            } else {
                String::new()
            }
        );
    }

    // ---- queries over the committed table ----
    let total = number(&count(&target, table).await?, "n");
    println!("\nqueries over {total} rows of {table} (each run three times, milliseconds)");
    let now = micros_now();
    let hour_ago = rfc3339(now - 3_600_000_000);
    let user = "user-000042";
    let queries = if table == "sshd" {
        vec![
            (
                "needle, by user",
                format!("SELECT raw_data FROM sshd WHERE \"user\".name = '{needle}'"),
            ),
            (
                "needle, last hour",
                format!(
                    "SELECT raw_data FROM sshd WHERE time >= '{hour_ago}' AND \"user\".name = '{needle}'"
                ),
            ),
            (
                "needle, as a word",
                format!("SELECT raw_data FROM sshd WHERE has_word(raw_data, '{needle}')"),
            ),
            (
                "needle, in the text",
                format!("SELECT raw_data FROM sshd WHERE raw_data LIKE '%{needle}%'"),
            ),
            ("count all", "SELECT count(*) FROM sshd".to_string()),
            (
                "count all events",
                "SELECT dataset, count(*) FROM events GROUP BY dataset".to_string(),
            ),
            (
                "one user's failures",
                format!(
                    "SELECT count(*) FROM sshd WHERE \"user\".name = '{user}' AND status_id = 2"
                ),
            ),
            (
                "most failures, by address",
                "SELECT src_endpoint.ip, count(*) AS n FROM sshd WHERE status_id = 2 \
                 GROUP BY 1 ORDER BY n DESC LIMIT 10"
                    .to_string(),
            ),
            (
                "events a minute",
                "SELECT date_trunc('minute', time) AS m, count(*) FROM sshd GROUP BY m ORDER BY m"
                    .to_string(),
            ),
        ]
    } else {
        vec![
            (
                "needle, a word",
                format!("SELECT raw FROM records WHERE has_word(raw, '{needle}')"),
            ),
            (
                "needle, anywhere",
                format!("SELECT raw FROM records WHERE raw LIKE '%{needle}%'"),
            ),
            (
                "needle, last hour",
                format!(
                    "SELECT raw FROM records WHERE time >= '{hour_ago}' AND raw LIKE '%{needle}%'"
                ),
            ),
            (
                "needle, one dataset",
                format!(
                    "SELECT raw FROM records WHERE dataset = '{}' AND raw LIKE '%{needle}%'",
                    if args.sshd {
                        "sshd"
                    } else {
                        DATASETS[(needle_batch % DATASETS.len() as u64) as usize]
                    }
                ),
            ),
            ("count all", "SELECT count(*) FROM records".to_string()),
            (
                "count by dataset",
                "SELECT dataset, count(*) FROM records GROUP BY dataset".to_string(),
            ),
            (
                "one user's failures",
                format!(
                    "SELECT count(*) FROM records WHERE json_get(raw, 'user.name') = '{user}' \
                     AND json_get(raw, 'outcome') = 'Failure'"
                ),
            ),
            (
                "events a minute",
                "SELECT date_trunc('minute', time) AS m, count(*) FROM records GROUP BY m ORDER BY m"
                    .to_string(),
            ),
        ]
    };
    for (name, sql) in &queries {
        let mut times = Vec::new();
        let mut rows = 0;
        for _ in 0..3 {
            let (took, body) = target.query(sql).await?;
            times.push(format!("{:>7.0}", ms(took)));
            rows = body.lines().count();
        }
        println!("  {name:<22} {}   ({rows} rows)", times.join(" "));
        if name.starts_with("needle") && rows != 1 {
            bail!("the needle was found {rows} times by: {sql}");
        }
    }
    Ok(())
}

/// Sends a made-up month of an AI model's API: each account's requests
/// from so many days back until now.
async fn made_up_ai_api(
    target: &Target,
    accounts: u64,
    days: u64,
    seed: u64,
    leaked: u64,
) -> Result<()> {
    let until = micros_now();
    let from = until - days.min(366) as i64 * 86_400_000_000;
    let started = Instant::now();
    let mut sent = 0;
    let mut body = String::new();
    let victims = crate::madeup::victims(accounts, leaked);
    let mut taken = 0;
    for account in 0..accounts {
        sent += crate::madeup::account(seed, account, from, until, &mut body);
        if victims.contains(&account) {
            taken += crate::madeup::taken(seed, account, until, &mut body);
        }
        if body.len() < 1 << 20 && account + 1 < accounts {
            continue;
        }
        let lines = bytes::Bytes::from(std::mem::take(&mut body));
        loop {
            let response = target
                .post("/v1/ingest/ai.api?source=made-up", lines.clone())
                .send()
                .await?;
            match response.status().as_u16() {
                200 => break,
                429 => tokio::time::sleep(Duration::from_millis(50)).await,
                other => bail!("ingest answered {other}: {}", response.text().await?),
            }
        }
    }
    println!(
        "sent {sent} made-up requests of {accounts} accounts over {days} days to ai.api, in {:.1} s",
        started.elapsed().as_secs_f64()
    );
    if !victims.is_empty() {
        let names: Vec<String> = victims
            .iter()
            .map(|account| format!("acct_u{account:04}"))
            .collect();
        println!(
            "and {taken} more with the keys of {} of them, as if taken, over the last day: {}",
            names.len(),
            names.join(" ")
        );
    }
    Ok(())
}

/// Writes what a made-up month of logins over SSH would have made of
/// the graph into a data directory no Helios is running on.
///
/// Edges are made of events as they arrive, and a month sent today is a
/// month late: nothing would be made of it. So the lines are put through
/// the pack's own mapping and derivations here, each as if received when
/// it says it happened, and the rows of edges that makes are written
/// where a Helios started on the directory finds them.
async fn made_up_logins(args: &Bench, accounts: u64) -> Result<()> {
    let Some(into) = &args.into else {
        bail!("--logins writes a data directory: say which with --into");
    };
    if std::fs::read_dir(into).is_ok_and(|mut entries| entries.next().is_some()) {
        bail!("{} has something in it already", into.display());
    }
    let started = Instant::now();
    let Month {
        lines,
        usual,
        victims,
        hosts,
        ..
    } = month_of_logins(args, accounts);

    let pack = helios_map::Pack::load(&args.packs.join("sshd"))?;
    let derivations = helios_derive::pack::load(&pack).map_err(|why| anyhow::anyhow!(why))?;
    let sources = helios_derive::pack::sources(&pack, &derivations);
    let (compiled, refused) = helios_derive::compile(&sources, &helios_derive::pack::mapped(&pack));
    if let Some(refused) = refused.first() {
        bail!("the derivation {} cannot be: {}", refused.name, refused.why);
    }
    let records: Vec<(i64, helios_derive::pack::CaseRecord)> = lines
        .into_iter()
        .map(|(at, line)| {
            let record = helios_derive::pack::CaseRecord {
                dataset: None,
                record: Value::String(line),
                format: None,
                received_at: None,
            };
            (at, record)
        })
        .collect();
    let made = tokio::task::spawn_blocking(move || {
        helios_derive::pack::run_as_it_happened(&pack, &compiled, &records, 5_000)
    })
    .await?
    .map_err(|why| anyhow::anyhow!(why))?;
    let edges: Vec<_> = made
        .into_iter()
        .filter(|made| made.dataset == helios_graph::EDGES)
        .map(|made| made.batch)
        .collect();
    let rows = helios_server::write_edges(into, edges).await?;
    println!(
        "made {rows} rows of edges of {usual} made-up logins of {accounts} accounts over {} \
         days, and wrote them to {}, in {:.1} s",
        args.days,
        into.display(),
        started.elapsed().as_secs_f64()
    );
    say_taken(&victims, hosts);
    Ok(())
}

/// A made-up month of logins: sshd's lines in the order they happened.
struct Month {
    lines: Vec<(i64, String)>,
    /// How many of them are the accounts' own.
    usual: usize,
    /// The accounts taken, and how many hosts they were used on.
    victims: Vec<u64>,
    hosts: u64,
    /// When it ends.
    until: i64,
}

fn month_of_logins(args: &Bench, accounts: u64) -> Month {
    let until = micros_now();
    let from = until - args.days.min(366) as i64 * 86_400_000_000;
    let month = crate::madeup::Logins::new(args.seed, accounts, from, until);
    let mut lines = Vec::new();
    for account in 0..accounts {
        month.account(account, &mut lines);
    }
    let usual = lines.len();
    let victims = crate::madeup::victims(accounts, args.moved);
    let mut hosts = 0;
    for account in &victims {
        hosts += month.moved(*account, &mut lines);
    }
    lines.sort();
    Month {
        lines,
        usual,
        victims,
        hosts,
        until,
    }
}

fn say_taken(victims: &[u64], hosts: u64) {
    if victims.is_empty() {
        return;
    }
    let names: Vec<String> = victims
        .iter()
        .map(|account| format!("u{account:04}"))
        .collect();
    println!(
        "and {} of them were taken and used to log in to {hosts} hosts of other teams between \
         them, over the last day: {}",
        names.len(),
        names.join(" ")
    );
}

/// Sends a made-up month of logins over SSH to a running Helios, to the
/// dataset `sshd`, as old logs are sent: today, and saying when they
/// happened. They are kept, and too late for anything to be made of them
/// as they arrive: `helios derivation backfill` takes them in.
async fn send_made_up_logins(target: &Target, args: &Bench, accounts: u64) -> Result<()> {
    let started = Instant::now();
    let Month {
        lines,
        usual,
        victims,
        hosts,
        until,
    } = month_of_logins(args, accounts);
    let mut body = String::new();
    let last = lines.len().saturating_sub(1);
    for (at, (_, line)) in lines.iter().enumerate() {
        body.push_str(line);
        body.push('\n');
        if body.len() < 1 << 20 && at < last {
            continue;
        }
        let lines = bytes::Bytes::from(std::mem::take(&mut body));
        loop {
            let response = target
                .post("/v1/ingest/sshd?source=made-up", lines.clone())
                .send()
                .await?;
            match response.status().as_u16() {
                200 => break,
                429 => tokio::time::sleep(Duration::from_millis(50)).await,
                other => bail!("ingest answered {other}: {}", response.text().await?),
            }
        }
    }
    println!(
        "sent {usual} made-up logins of {accounts} accounts over {} days to sshd, in {:.1} s; \
         the last is of {}",
        args.days,
        started.elapsed().as_secs_f64(),
        rfc3339(until)
    );
    say_taken(&victims, hosts);
    Ok(())
}

async fn count(target: &Target, table: &str) -> Result<Value> {
    let (_, body) = target
        .query(&format!("SELECT count(*) AS n FROM {table}"))
        .await?;
    Ok(serde_json::from_str(body.lines().next().unwrap_or("{}"))?)
}

fn number(stats: &Value, key: &str) -> f64 {
    stats[key].as_f64().unwrap_or(0.0)
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    sorted[((sorted.len() - 1) as f64 * p).round() as usize]
}

// ---- made-up records ----

const DATASETS: [&str; 4] = ["cloud_audit", "idp", "proxy", "endpoint"];
const EVENTS: [&str; 8] = [
    "ConsoleLogin",
    "AssumeRole",
    "GetObject",
    "PutObject",
    "ListBuckets",
    "CreateAccessKey",
    "DescribeInstances",
    "GetSecretValue",
];
const REGIONS: [&str; 5] = [
    "us-east-1",
    "us-west-2",
    "eu-west-1",
    "eu-central-1",
    "ap-southeast-2",
];
const AGENTS: [&str; 4] = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "aws-cli/2.17.4 Python/3.12.4 Linux/6.8.0 exe/x86_64 prompt/off command/s3.cp",
    "Boto3/1.34.131 md/Botocore#1.34.131 ua/2.0 os/linux#6.1.0 lang/python#3.11.9",
    "terraform-provider-aws/5.60.0 (+https://registry.terraform.io/providers/hashicorp/aws)",
];

/// Builds a request body of JSON Lines: cloud-audit-like events of about 500
/// bytes, each with fields that repeat (event names, regions, agents), fields
/// drawn from a few thousand values (users, addresses) and fields that never
/// repeat (request and session ids), since it is the last kind that decides how
/// well real logs compress.
fn generate(rng: &mut Rng, count: u64, needle: Option<&String>) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(count as usize * 520);
    let needle_at = needle.map(|_| rng.next() % count);
    let mut now = micros_now();
    for i in 0..count {
        now += (rng.next() % 50) as i64;
        let r = rng.next();
        let user = r % 5000;
        let request_id = match (needle, needle_at) {
            (Some(needle), Some(at)) if at == i => needle.clone(),
            _ => format!("{:016x}{:016x}", rng.next(), rng.next()),
        };
        let _ = writeln!(
            out,
            "{{\"time\":\"{time}\",\"event\":\"{event}\",\"user\":{{\"name\":\"user-{user:06}\",\"id\":\"AIDA{uid:016X}\",\"type\":\"IAMUser\"}},\
             \"src_ip\":\"10.{a}.{b}.{c}\",\"user_agent\":\"{agent}\",\"request_id\":\"{request_id}\",\
             \"session\":\"{session:016x}\",\"region\":\"{region}\",\"outcome\":\"{outcome}\",\
             \"resource\":\"arn:aws:s3:::bucket-{bucket:04}/path/to/object-{object:08}\",\
             \"bytes\":{bytes},\"duration_ms\":{duration}}}",
            time = rfc3339(now),
            event = EVENTS[(r >> 16) as usize % EVENTS.len()],
            uid = user.wrapping_mul(0x9E37_79B9_7F4A_7C15),
            a = (r >> 24) % 16,
            b = (r >> 32) % 256,
            c = (r >> 40) % 256,
            agent = AGENTS[(r >> 48) as usize % AGENTS.len()],
            session = rng.next(),
            region = REGIONS[(r >> 52) as usize % REGIONS.len()],
            outcome = if (r >> 56).is_multiple_of(20) {
                "Failure"
            } else {
                "Success"
            },
            bucket = (r >> 8) % 200,
            object = rng.next() % 100_000_000,
            bytes = rng.next() % 1_000_000,
            duration = rng.next() % 2_000,
        );
    }
    out
}

const SSHD_PATH: &str = "/v1/ingest/sshd?source=bench&format=text";
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// One line as sshd writes it to syslog.
fn sshd_line(micros: i64, what: &str, user: &str, r: u64) -> String {
    // 2026-12-31T05:53:00.000000Z, as syslog's older form has it.
    let t = rfc3339(micros);
    let month = MONTHS[t[5..7].parse::<usize>().unwrap_or(1) - 1];
    let day: u32 = t[8..10].parse().unwrap_or(1);
    format!(
        "<38>{month} {day:>2} {clock} web-{host} sshd[{pid}]: {what} {user} from 10.{a}.{b}.{c} port {port} ssh2",
        clock = &t[11..19],
        host = r % 40,
        pid = 1000 + (r >> 8) % 60_000,
        a = (r >> 24) % 16,
        b = (r >> 32) % 256,
        c = (r >> 40) % 256,
        port = 1024 + (r >> 48) % 60_000,
    )
}

/// Builds a request body of sshd's lines: three in four a login, the rest
/// failures, a third of those for a user the machine does not have.
fn generate_sshd(rng: &mut Rng, count: u64, needle: Option<&String>) -> String {
    let mut out = String::with_capacity(count as usize * 110);
    let needle_at = needle.map(|_| rng.next() % count);
    let mut now = micros_now();
    for i in 0..count {
        now += (rng.next() % 50) as i64;
        let r = rng.next();
        let user = match (needle, needle_at) {
            (Some(needle), Some(at)) if at == i => needle.clone(),
            _ => format!("user-{:06}", r % 5000),
        };
        let what = match r % 12 {
            0..=8 => "Accepted password for",
            9 | 10 => "Failed password for",
            _ => "Failed password for invalid user",
        };
        out.push_str(&sshd_line(now, what, &user, rng.next()));
        out.push('\n');
    }
    out
}

fn micros_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_micros() as i64)
}

/// Microseconds since 1970 as an RFC 3339 time in UTC.
pub(crate) fn rfc3339(micros: i64) -> String {
    let secs = micros.div_euclid(1_000_000);
    let frac = micros.rem_euclid(1_000_000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Days to a civil date, after Howard Hinnant's algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{frac:06}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// xorshift64*: quick, and good enough to make records that do not repeat.
struct Rng(u64);

impl Rng {
    fn seeded() -> Self {
        Self::seeded_with(0)
    }

    fn seeded_with(extra: u64) -> Self {
        let seed =
            micros_now() as u64 ^ (extra.wrapping_add(1)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        Self(seed | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_written_as_rfc3339() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000000Z");
        assert_eq!(
            rfc3339(1_798_632_000_500_000),
            "2026-12-30T12:00:00.500000Z"
        );
        assert_eq!(rfc3339(951_782_399_999_999), "2000-02-28T23:59:59.999999Z");
        assert_eq!(rfc3339(951_782_400_000_000), "2000-02-29T00:00:00.000000Z");
        assert_eq!(rfc3339(-1), "1969-12-31T23:59:59.999999Z");
    }

    #[test]
    fn generated_records_are_json_of_about_the_size_claimed() {
        let mut rng = Rng::seeded();
        let needle = "needle-x".to_string();
        let body = generate(&mut rng, 1000, Some(&needle));
        assert_eq!(body.lines().count(), 1000);
        assert_eq!(body.matches("needle-x").count(), 1);
        for line in body.lines() {
            let v: Value = serde_json::from_str(line).unwrap();
            assert!(v["user"]["name"].as_str().unwrap().starts_with("user-"));
        }
        let mean = body.len() / 1000;
        assert!((430..=570).contains(&mean), "{mean} bytes a record");
    }
}
