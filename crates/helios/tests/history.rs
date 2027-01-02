//! Taking history in end to end: logs sent days after they happened, of
//! which nothing is made as they arrive, and a derivation run over them
//! as they happened with what it makes written.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use helios_server::{Config, Running, start};
use serde_json::{Value, json};

const HELIOS: &str = env!("CARGO_BIN_EXE_helios");
const OPERATOR: &str = "operator-token-0123456789";
const ANA: &str = "ana-token-0123456789";
const BEN: &str = "ben-token-0123456789";

fn config(data: &Path, packs: &Path) -> Config {
    let mut config = Config::new(data);
    config.http = "127.0.0.1:0".parse().unwrap();
    config.ingest.linger = Duration::from_millis(5);
    config.flush_interval = Duration::from_secs(3600);
    config.packs = Some(packs.to_path_buf());
    config
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// The packs for sshd and dhcp as they are shipped, and with sshd's two
/// derivations of this test's own: a burst of failed logins, and a login
/// that follows one, which reads the burst's events.
fn packs(dir: &Path) -> PathBuf {
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs");
    copy_dir(&shipped.join("sshd"), &dir.join("sshd"));
    copy_dir(&shipped.join("dhcp"), &dir.join("dhcp"));
    std::fs::write(
        dir.join("sshd/derivations/burst.yml"),
        "title: Failed logins to one account from one address\nkind: aggregate\n\
         dataset: sshd.burst\nreads: sshd\n\
         where:\n  failed:\n    class_uid: 3002\n    activity_id: 1\n    status_id: 2\n  condition: failed\n\
         key:\n  user: user.name\n  address: src_endpoint.ip\nwithin: 1s\nwait: 3s\n\
         when:\n  count:\n    gte: 3\n\
         emit: |\n  .class_uid = 3002\n  .activity_id = 1\n  .status_id = 2\n  \
         .user.name = .record.key.user\n  .src_endpoint.ip = .record.key.address\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("sshd/derivations/then_in.yml"),
        "title: A login after a burst of failed ones\nkind: sequence\ndataset: sshd.then_in\n\
         reads: [sshd.burst, sshd]\ntakes: first\n\
         key:\n  user: user.name\n  address: src_endpoint.ip\nwithin: 30m\nwait: 2s\n\
         steps:\n  - name: guessed\n    in: sshd.burst\n    where:\n      burst:\n        class_uid: 3002\n      condition: burst\n  \
         - name: logged_in\n    in: sshd\n    where:\n      accepted:\n        class_uid: 3002\n        activity_id: 1\n        status_id: 1\n      condition: accepted\n\
         emit: |\n  .class_uid = 3002\n  .activity_id = 1\n  .status_id = 1\n  \
         .user.name = .record.key.user\n  .src_endpoint.ip = .record.key.address\n",
    )
    .unwrap();
    dir.to_path_buf()
}

/// Runs `helios derivation` against a server, as somebody.
async fn helios(server: &Running, token: Option<&str>, args: &[&str]) -> (bool, String, String) {
    let url = format!("http://{}", server.http);
    let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
    let token = token.map(str::to_string);
    tokio::task::spawn_blocking(move || {
        let mut command = Command::new(HELIOS);
        command.arg("derivation").args(&args).args(["--url", &url]);
        match token {
            Some(token) => command.env("HELIOS_TOKEN", token),
            None => command.env_remove("HELIOS_TOKEN"),
        };
        let output = command.output().unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    })
    .await
    .unwrap()
}

type Time = chrono::DateTime<chrono::Utc>;

fn rfc3339(when: &Time) -> String {
    when.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// A line of syslog said to be of then.
fn line(when: &Time, from: &str, said: &str) -> String {
    format!("<38>{} {from}: {said}", when.format("%b %e %H:%M:%S"))
}

async fn send(server: &Running, token: Option<&str>, dataset: &str, lines: &[String]) {
    let request = reqwest::Client::new().post(format!(
        "http://{}/v1/ingest/{dataset}?format=text",
        server.http
    ));
    let request = match token {
        Some(token) => request.bearer_auth(token),
        None => request,
    };
    let response = request
        .body(format!("{}\n", lines.join("\n")))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
}

async fn rows_as(server: &Running, token: Option<&str>, sql: &str) -> Vec<Value> {
    let request = reqwest::Client::new().post(format!("http://{}/v1/query", server.http));
    let request = match token {
        Some(token) => request.bearer_auth(token),
        None => request,
    };
    let text = request
        .body(sql.to_string())
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    text.lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|_| panic!("{text}")))
        .collect()
}

async fn rows(server: &Running, sql: &str) -> Vec<Value> {
    rows_as(server, None, sql).await
}

async fn count(server: &Running, table: &str) -> u64 {
    let rows = rows(server, &format!("SELECT count(*) AS n FROM {table}")).await;
    rows[0]["n"].as_u64().unwrap()
}

async fn wait_count(server: &Running, table: &str, n: u64) {
    let until = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let found = count(server, table).await;
        if found == n {
            return;
        }
        assert!(
            std::time::Instant::now() < until,
            "expected {n} in {table}, found {found}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn get(server: &Running, path: &str) -> Value {
    let response = reqwest::get(format!("http://{}{path}", server.http))
        .await
        .unwrap();
    let text = response.text().await.unwrap();
    serde_json::from_str(&text).unwrap_or(Value::String(text))
}

async fn post_as(server: &Running, token: Option<&str>, path: &str, body: Value) -> (u16, Value) {
    let request = reqwest::Client::new().post(format!("http://{}{path}", server.http));
    let request = match token {
        Some(token) => request.bearer_auth(token),
        None => request,
    };
    let response = request.body(body.to_string()).send().await.unwrap();
    let status = response.status().as_u16();
    let text = response.text().await.unwrap();
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

/// What `helios derivation backfill` says of one stretch, as JSON.
async fn backfilled(server: &Running, name: &str, span: (&Time, &Time), more: &[&str]) -> Value {
    let (from, to) = (rfc3339(span.0), rfc3339(span.1));
    let mut args = vec![
        "backfill",
        name,
        "--from",
        &from,
        "--to",
        &to,
        "--at-a-time",
        "30d",
        "--by",
        "ada",
        "--json",
    ];
    args.extend(more);
    let (ok, out, err) = helios(server, None, &args).await;
    assert!(ok, "{out}{err}");
    serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}"))
}

/// How often each kind of edge between two was ever seen.
fn ever(between: &Value) -> Vec<u64> {
    between["between"]
        .as_array()
        .unwrap()
        .iter()
        .map(|one| one["count_ever"].as_u64().unwrap())
        .collect()
}

fn counted(report: &Value) -> (u64, u64, u64, bool) {
    (
        report["made"].as_u64().unwrap(),
        report["held"].as_u64().unwrap(),
        report["new"].as_u64().unwrap(),
        report["written"].as_bool().unwrap(),
    )
}

/// Three days ago: a lease, a burst of failed logins for root from one
/// address and the login that followed, two failures for jo, and a login
/// from the leased address.
fn three_days_ago(then: &Time) -> (Vec<String>, Vec<String>) {
    let sshd = |after: i64, said: &str| {
        line(
            &(*then + chrono::Duration::seconds(after)),
            "web-1 sshd[814]",
            said,
        )
    };
    let failed = |user: &str| format!("Failed password for {user} from 203.0.113.9 port 4242 ssh2");
    let mut lines: Vec<String> = (0..3).map(|_| sshd(0, &failed("root"))).collect();
    lines.extend((0..2).map(|_| sshd(0, &failed("jo"))));
    lines.push(sshd(
        10,
        "Accepted password for root from 203.0.113.9 port 4243 ssh2",
    ));
    lines.push(sshd(
        20,
        "Accepted publickey for deploy from 10.0.4.17 port 51000 ssh2",
    ));
    let lease = line(
        &(*then - chrono::Duration::hours(1)),
        "gw dnsmasq-dhcp[1310]",
        "DHCPACK(br0) 10.0.4.17 AA:BB:CC:00:11:22 web-9",
    );
    (lines, vec![lease])
}

#[tokio::test(flavor = "multi_thread")]
async fn logs_sent_late_make_nothing_until_their_history_is_taken_in_and_then_once() {
    let data = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let server = start(config(data.path(), &packs(dir.path())))
        .await
        .unwrap();

    let then = chrono::Utc::now() - chrono::Duration::days(3);
    let (sshd, dhcp) = three_days_ago(&then);
    send(&server, None, "dhcp", &dhcp).await;
    send(&server, None, "sshd", &sshd).await;
    wait_count(&server, "sshd", 7).await;
    wait_count(&server, "dhcp", 1).await;

    // They are kept under the time they say, and were too late for
    // anything to be made of them.
    let kept = rows(&server, "SELECT min(time) AS first FROM sshd").await;
    assert!(
        kept[0]["first"]
            .as_str()
            .unwrap()
            .starts_with(&rfc3339(&then)[..13]),
        "{kept:?}"
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    let listed = get(&server, "/v1/derivations").await;
    let one = |name: &str| {
        listed["derivations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|one| one["name"] == name)
            .unwrap_or_else(|| panic!("{listed:#}"))
            .clone()
    };
    assert_eq!(one("sshd/burst")["counts"]["late"], 5, "{listed:#}");
    assert_eq!(one("sshd/user_to_host")["counts"]["made"], 0, "{listed:#}");
    assert_eq!(count(&server, "sshd_burst").await, 0);
    assert_eq!(count(&server, "edges").await, 0);
    let signals = count(&server, "signals").await;

    let span = (
        &(then - chrono::Duration::hours(2)),
        &(then + chrono::Duration::hours(2)),
    );

    // Deriving again, as they were received, makes nothing of them either.
    let (ok, out, err) = helios(
        &server,
        None,
        &[
            "replay",
            "sshd/burst",
            "--from",
            &rfc3339(span.0),
            "--to",
            &rfc3339(span.1),
            "--json",
        ],
    )
    .await;
    assert!(ok, "{out}{err}");
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["made"], 0, "{report:#}");

    // Asked what taking them in would write: the burst, and nothing is
    // written.
    let would = backfilled(&server, "sshd/burst", span, &["--dry-run"]).await;
    assert_eq!(counted(&would), (1, 0, 1, false), "{would:#}");
    assert_eq!(would["reads"][0], json!({"dataset": "dhcp", "events": 1}));
    assert_eq!(would["reads"][1], json!({"dataset": "sshd", "events": 7}));
    assert_eq!(would["names_by"], json!(["dhcp/lease"]), "{would:#}");
    assert_eq!(count(&server, "sshd_burst").await, 0);
    assert_eq!(get(&server, "/v1/backfills").await["backfills"], json!([]));

    // Taken in: root's three are a burst that began when they happened,
    // told of as the live one would have told of it.
    let wrote = backfilled(&server, "sshd/burst", span, &["--note", "the old logs"]).await;
    assert_eq!(counted(&wrote), (1, 0, 1, true), "{wrote:#}");
    let stored = rows(
        &server,
        "SELECT time, count, \"user\".name AS who, metadata.logged_time AS told, \
         helios.is_open AS open FROM sshd_burst ORDER BY helios.revision",
    )
    .await;
    assert_eq!(
        stored.len() as u64,
        wrote["rows"].as_u64().unwrap(),
        "{stored:?}"
    );
    let last = stored.last().unwrap();
    assert_eq!((&last["who"], &last["count"]), (&json!("root"), &json!(3)));
    assert_eq!(last["open"], false, "{stored:?}");
    let day = &rfc3339(&then)[..13];
    assert!(last["time"].as_str().unwrap().starts_with(day), "{last}");
    assert!(last["told"].as_str().unwrap().starts_with(day), "{last}");

    // Asked again, it is held, and nothing is written.
    let again = backfilled(&server, "sshd/burst", span, &[]).await;
    assert_eq!(counted(&again), (1, 1, 0, false), "{again:#}");
    assert_eq!(count(&server, "sshd_burst").await, stored.len() as u64);

    // What was made as its events arrived is held too, and left as it is.
    let now = chrono::Utc::now();
    let live: Vec<String> = (0..3)
        .map(|_| {
            let said = "Failed password for liv from 203.0.113.9 port 4242 ssh2";
            line(&now, "web-1 sshd[814]", said)
        })
        .collect();
    send(&server, None, "sshd", &live).await;
    wait_count(&server, "sshd_burst", stored.len() as u64 + 2).await;
    tokio::time::sleep(Duration::from_secs(7)).await;
    let lately = (
        &(now - chrono::Duration::hours(1)),
        &(chrono::Utc::now() - chrono::Duration::seconds(9)),
    );
    let arrived = backfilled(&server, "sshd/burst", lately, &[]).await;
    assert_eq!(counted(&arrived), (1, 1, 0, false), "{arrived:#}");
    assert_eq!(count(&server, "sshd_burst").await, stored.len() as u64 + 2);

    // Deriving again as they happened makes the event the table now has.
    let (ok, out, err) = helios(
        &server,
        None,
        &[
            "replay",
            "sshd/burst",
            "--from",
            &rfc3339(span.0),
            "--to",
            &rfc3339(span.1),
            "--as-it-happened",
            "--json",
        ],
    )
    .await;
    assert!(ok, "{out}{err}");
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["as_it_happened"], true, "{report:#}");
    assert_eq!(
        (&report["made"], &report["stored"], &report["same"]),
        (&json!(1), &json!(1), &json!(1)),
        "{report:#}"
    );

    // What reads the burst is loaded after it: it reads what was written,
    // by when that was told of, and root's login followed the burst.
    let wrote = backfilled(&server, "sshd/then_in", span, &[]).await;
    assert_eq!(counted(&wrote), (1, 0, 1, true), "{wrote:#}");
    let stored = rows(&server, "SELECT \"user\".name AS who FROM sshd_then_in").await;
    assert_eq!(stored[0]["who"], "root");

    // An edge is made of each login and of each failure, and the graph
    // holds them at once: root got in once, after failing three times.
    let wrote = backfilled(&server, "sshd/user_to_host", span, &[]).await;
    assert_eq!(wrote["dataset"], "edges", "{wrote:#}");
    assert_eq!(counted(&wrote), (4, 0, 4, true), "{wrote:#}");
    let between = get(
        &server,
        "/v1/graph/between?subject=user:root&object=host:web-1",
    )
    .await;
    assert_eq!(ever(&between), [1, 3], "{between:#}");

    // A name in what is made means what it meant then: the address was
    // lent to an interface an hour before it logged in.
    let wrote = backfilled(&server, "sshd/address_to_host", span, &[]).await;
    assert_eq!(counted(&wrote), (3, 0, 3, true), "{wrote:#}");
    let edges = rows(
        &server,
        "SELECT subject_kind, subject, subject_was FROM edges \
         WHERE derivation = 'sshd/address_to_host' AND outcome = 'succeeded' ORDER BY subject",
    )
    .await;
    let leased = edges
        .iter()
        .find(|edge| edge["subject_kind"] == "interface")
        .unwrap_or_else(|| panic!("{edges:?}"));
    assert_eq!(leased["subject"], "aa:bb:cc:00:11:22", "{edges:?}");

    // Nothing was said of any of it.
    assert_eq!(count(&server, "signals").await, signals);

    // What a name means is not history to take in, and neither is what
    // may still be made as its events arrive.
    let (ok, out, err) = helios(
        &server,
        None,
        &[
            "backfill",
            "dhcp/lease",
            "--from",
            &rfc3339(span.0),
            "--to",
            &rfc3339(span.1),
            "--by",
            "ada",
        ],
    )
    .await;
    assert!(!ok && err.contains("what a name means"), "{out}{err}");
    let now = chrono::Utc::now();
    let (ok, out, err) = helios(
        &server,
        None,
        &[
            "backfill",
            "sshd/burst",
            "--from",
            "1h",
            "--to",
            &rfc3339(&now),
            "--by",
            "ada",
        ],
    )
    .await;
    assert!(!ok && err.contains("not history yet"), "{out}{err}");
    // Whoever writes must say who they are.
    let (status, said) = post_as(
        &server,
        None,
        "/v1/derivations/sshd/burst/backfill",
        json!({"from": rfc3339(span.0), "to": rfc3339(span.1)}),
    )
    .await;
    assert_eq!(status, 400, "{said}");

    // That it was taken in is kept, and read in a line each.
    let kept = get(&server, "/v1/backfills").await;
    let kept = kept["backfills"].as_array().unwrap();
    let names: Vec<&str> = kept
        .iter()
        .map(|one| one["derivation"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "sshd/burst",
            "sshd/then_in",
            "sshd/user_to_host",
            "sshd/address_to_host"
        ]
    );
    assert_eq!(kept[0]["by"], "ada");
    assert_eq!(kept[0]["note"], "the old logs");
    let (ok, out, err) = helios(&server, None, &["backfills"]).await;
    assert!(ok, "{out}{err}");
    assert!(out.contains("by ada: the old logs"), "{out}");
    assert!(out.contains("history was taken in 4 times"), "{out}");

    // Started again, the graph is read from the table the edges were
    // written to, and the account of it is still there.
    server.shutdown().await.unwrap();
    let server = start(config(data.path(), dir.path())).await.unwrap();
    let between = get(
        &server,
        "/v1/graph/between?subject=user:root&object=host:web-1",
    )
    .await;
    assert_eq!(ever(&between), [1, 3], "{between:#}");
    let kept = get(&server, "/v1/backfills").await;
    assert_eq!(kept["backfills"].as_array().unwrap().len(), 4);
    server.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn history_is_taken_in_by_somebody_who_may_read_what_it_reads_and_writes() {
    let data = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let people = dir.path().join("people.json");
    std::fs::write(
        &people,
        r#"{"people": [
          {"name": "ana", "token_sha256": "4d9fb633a40bd967e2bd2f53eda8e8dd37ee6d079f10a73ee6f9f1c2b1f32238"},
          {"name": "ben", "token_sha256": "756581d42b75df83b36d39dc2634fff3d368bb318b08826b8fe8d56d9f7fdbce"}
         ],
         "datasets": {"sshd": ["ana", "ben"], "sshd.burst": ["ana", "ben"], "graph": ["ben"]}}"#,
    )
    .unwrap();
    let mut config = config(data.path(), &packs(&dir.path().join("packs")));
    config.token = Some(OPERATOR.to_string());
    config.people = Some(people);
    let server = start(config).await.unwrap();

    let then = chrono::Utc::now() - chrono::Duration::days(3);
    let (sshd, _) = three_days_ago(&then);
    send(&server, Some(OPERATOR), "sshd", &sshd).await;
    let until = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let found = rows_as(&server, Some(OPERATOR), "SELECT count(*) AS n FROM sshd").await;
        if found[0]["n"] == 7 {
            break;
        }
        assert!(std::time::Instant::now() < until, "{found:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let asked = json!({
        "from": rfc3339(&(then - chrono::Duration::hours(2))),
        "to": rfc3339(&(then + chrono::Duration::hours(2))),
        "by": "somebody else",
    });

    // Edges are the graph's, which ana may not read.
    let edges = "/v1/derivations/sshd/user_to_host/backfill";
    let (status, said) = post_as(&server, Some(ANA), edges, asked.clone()).await;
    assert_eq!(status, 403, "{said}");
    assert!(said["error"].as_str().unwrap().contains("graph"), "{said}");
    // The burst is of a dataset she may read, and she is recorded as
    // herself, whoever she says she is.
    let burst = "/v1/derivations/sshd/burst/backfill";
    let (status, said) = post_as(&server, Some(ANA), burst, asked.clone()).await;
    assert_eq!(status, 200, "{said}");
    assert_eq!((&said["new"], &said["by"]), (&json!(1), &json!("ana")));
    let (status, said) = post_as(&server, Some(BEN), edges, asked.clone()).await;
    assert_eq!(status, 200, "{said}");
    assert_eq!((&said["new"], &said["by"]), (&json!(4), &json!("ben")));

    // And each is told of what they may read.
    let listed = |token: &'static str| {
        let server = &server;
        async move {
            let response = reqwest::Client::new()
                .get(format!("http://{}/v1/backfills", server.http))
                .bearer_auth(token)
                .send()
                .await
                .unwrap();
            let said: Value = response.json().await.unwrap();
            said["backfills"].as_array().unwrap().len()
        }
    };
    assert_eq!(listed(ANA).await, 1);
    assert_eq!(listed(BEN).await, 2);
    assert_eq!(listed(OPERATOR).await, 2);
    server.shutdown().await.unwrap();
}
