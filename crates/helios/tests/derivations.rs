//! Derived events end to end: records sent to a running Helios, the events
//! a pack's derivations make of them in tables of their own, and what the
//! derivations hold kept across a stop and a crash.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use helios_server::{Config, Running, start};
use serde_json::{Value, json};

const HELIOS: &str = env!("CARGO_BIN_EXE_helios");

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

/// A directory of packs holding the one for sshd, with two derivations of
/// this test's own: one whose windows close within seconds, and one whose
/// windows outlast the test.
fn packs_with_sshd(dir: &Path) -> PathBuf {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs/sshd");
    let sshd = dir.join("sshd");
    copy_dir(&from, &sshd);
    let derivation = |dataset: &str, within: &str, wait: &str| {
        format!(
            "title: Failed logins to one account\nkind: aggregate\ndataset: {dataset}\n\
             reads: sshd\nwhere:\n  failed:\n    class_uid: 3002\n    activity_id: 1\n    status_id: 2\n  condition: failed\n\
             key:\n  user: user.name\nwithin: {within}\nwait: {wait}\nwhen:\n  count:\n    gte: 3\n\
             emit: |\n  .class_uid = 3002\n  .activity_id = 1\n  .status_id = 2\n  .user.name = .record.key.user\n"
        )
    };
    std::fs::write(
        sshd.join("derivations/quick.yml"),
        derivation("sshd.quick", "1s", "5s"),
    )
    .unwrap();
    std::fs::write(
        sshd.join("derivations/slow.yml"),
        derivation("sshd.slow", "1d", "1h"),
    )
    .unwrap();
    // And the pack's own sessions, with a wait short enough to watch.
    let session = std::fs::read_to_string(sshd.join("derivations/session.yml")).unwrap();
    std::fs::write(
        sshd.join("derivations/brief.yml"),
        session
            .replace("dataset: sshd.session", "dataset: sshd.brief")
            .replace("within: 1d", "within: 1d\nwait: 1s"),
    )
    .unwrap();
    sshd
}

async fn helios(server: &Running, args: &[&str]) -> (bool, String, String) {
    let url = format!("http://{}", server.http);
    let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
    tokio::task::spawn_blocking(move || {
        let output = Command::new(HELIOS)
            .arg("derivation")
            .args(&args)
            .args(["--url", &url])
            .env_remove("HELIOS_TOKEN")
            .output()
            .unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    })
    .await
    .unwrap()
}

/// A failed login as sshd logs it, at one given second.
fn failed(at: &chrono::DateTime<chrono::Utc>, user: &str) -> String {
    format!(
        "<38>{} web-1 sshd[814]: Failed password for {user} from 203.0.113.9 port 4242 ssh2",
        at.format("%b %e %H:%M:%S")
    )
}

async fn send(server: &Running, lines: &[String]) {
    let response = reqwest::Client::new()
        .post(format!("http://{}/v1/ingest/sshd?format=text", server.http))
        .body(format!("{}\n", lines.join("\n")))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
}

async fn rows(server: &Running, sql: &str) -> Vec<Value> {
    let response = reqwest::Client::new()
        .post(format!("http://{}/v1/query", server.http))
        .body(sql.to_string())
        .send()
        .await
        .unwrap();
    let text = response.text().await.unwrap();
    text.lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|_| panic!("{text}")))
        .collect()
}

const TOLD: &str = "SELECT \"count\" AS n, helios.revision AS revision, helios.is_open AS open, \
                    metadata.uid AS id, \"user\".name AS who";

async fn wait_for(server: &Running, table: &str, n: usize, within: Duration) -> Vec<Value> {
    let sql = format!("{TOLD} FROM {table} ORDER BY helios.revision");
    let until = std::time::Instant::now() + within;
    loop {
        let found = rows(server, &sql).await;
        if found.len() == n {
            return found;
        }
        if std::time::Instant::now() > until {
            panic!("expected {n} in {table}, found {found:#?}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Waits until a table has just so many rows.
async fn wait_rows(server: &Running, table: &str, n: usize) {
    let sql = format!("SELECT 1 FROM {table}");
    for _ in 0..300 {
        if rows(server, &sql).await.len() == n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "expected {n} in {table}, found {}",
        rows(server, &sql).await.len()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_is_told_of_when_it_is_met_and_again_when_its_window_closes() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    packs_with_sshd(packs.path());
    let server = start(config(data.path(), packs.path())).await.unwrap();

    let now = chrono::Utc::now();
    send(&server, &[failed(&now, "root"), failed(&now, "root")]).await;
    // Two are not three, and another's are another's.
    send(&server, &[failed(&now, "jo")]).await;
    send(&server, &[failed(&now, "root"), failed(&now, "root")]).await;

    // Told of at the third, while its window is open: at once.
    let told = wait_for(&server, "sshd_quick", 1, Duration::from_secs(3)).await;
    assert_eq!(told[0]["who"], "root");
    assert_eq!(told[0]["open"], true);
    assert_eq!(told[0]["revision"], 1);
    assert!(told[0]["n"].as_i64().unwrap() >= 3, "{told:#?}");

    // And again when the window has closed, with everything it came to.
    let told = wait_for(&server, "sshd_quick", 2, Duration::from_secs(20)).await;
    assert_eq!(told[1]["open"], false);
    assert_eq!(told[1]["revision"], 2);
    assert_eq!(told[1]["n"], 4);
    assert_eq!(told[0]["id"], told[1]["id"]);

    // A derived event is an event: in its own table, with the columns any
    // has, and saying what made it.
    let event = &rows(
        &server,
        "SELECT class_name, metadata.product.name AS product, \
         metadata.product.feature.name AS derivation, helios.kind AS kind, helios.level AS level, \
         helios.key AS key, metadata.log_source AS source, start_time = end_time AS instant \
         FROM sshd_quick WHERE NOT helios.is_open",
    )
    .await[0];
    assert_eq!(event["class_name"], "Authentication");
    assert_eq!(event["product"], "Helios");
    assert_eq!(event["derivation"], "sshd/quick");
    assert_eq!(event["kind"], "aggregate");
    assert_eq!(event["level"], 1);
    assert_eq!(event["key"], r#"{"user":"root"}"#);
    assert_eq!(event["source"], "helios");
    assert_eq!(event["instant"], true);

    // The longer window has met its bound too and has not closed.
    let slow = wait_for(&server, "sshd_slow", 1, Duration::from_secs(3)).await;
    assert_eq!(slow[0]["open"], true);

    let (ok, out, err) = helios(&server, &["list"]).await;
    assert!(ok, "{out}{err}");
    assert!(out.contains("running  sshd/quick"), "{out}");
    assert!(
        out.contains("aggregate of sshd by user, every 1s; kept as sshd.quick (level 1)"),
        "{out}"
    );
    assert!(
        out.contains("read 5, took 5, made 2; holds 0 of 100000"),
        "{out}"
    );
    assert!(out.contains("running  sshd/names_tried"), "{out}");
    assert!(out.contains("running  sshd/session"), "{out}");
    assert!(
        out.contains(
            "span of sshd by address and port and user, for at most 1d; kept as sshd.session"
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "state change of sshd by address and user, over 30d; kept as sshd.new_address"
        ),
        "{out}"
    );
    // A Sigma correlation among the pack's rules is one of them.
    assert!(
        out.contains("running  sshd/root_from_several_addresses"),
        "{out}"
    );
    assert!(out.contains("running  sshd/guessed_then_in"), "{out}");
    assert!(
        out.contains(
            "sequence of sshd.password_guessed, sshd by address and user, within 30m; \
             kept as sshd.guessed_then_in (level 2)"
        ),
        "{out}"
    );
    assert!(out.contains("10 derivations, 10 running"), "{out}");

    // What a derivation makes is not somewhere records are sent.
    let response = reqwest::Client::new()
        .post(format!(
            "http://{}/v1/ingest/sshd.quick?format=text",
            server.http
        ))
        .body("not an event\n")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(rows(&server, "SELECT 1 FROM sshd_quick").await.len(), 2);
    server.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn what_a_derivation_holds_is_kept_across_a_stop_and_a_crash() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    packs_with_sshd(packs.path());
    let now = chrono::Utc::now();

    // Two failed logins, and a stop.
    let server = start(config(data.path(), packs.path())).await.unwrap();
    send(&server, &[failed(&now, "root"), failed(&now, "root")]).await;
    wait_rows(&server, "sshd", 2).await;
    server.shutdown().await.unwrap();
    assert!(data.path().join("derivations.json").is_file());

    // The third, after the start, is the third: the group is told of.
    let server = start(config(data.path(), packs.path())).await.unwrap();
    assert!(rows(&server, "SELECT 1 FROM sshd_slow").await.is_empty());
    send(&server, &[failed(&now, "root")]).await;
    let told = wait_for(&server, "sshd_slow", 1, Duration::from_secs(3)).await;
    assert_eq!(
        (&told[0]["n"], &told[0]["revision"]),
        (&3.into(), &1.into())
    );

    // Another account's two, and a crash: nothing was flushed, so they are
    // only in the log.
    send(&server, &[failed(&now, "jo"), failed(&now, "jo")]).await;
    wait_rows(&server, "sshd", 5).await;
    server.abort();

    // The log gives them again, to the tables and to the derivation, which
    // is where it was at the last flush: the third for that account is its
    // third, and root's group is not told of a second time.
    let server = start(config(data.path(), packs.path())).await.unwrap();
    send(&server, &[failed(&now, "jo")]).await;
    let told = wait_for(&server, "sshd_slow", 2, Duration::from_secs(3)).await;
    let who: Vec<&str> = told.iter().map(|t| t["who"].as_str().unwrap()).collect();
    assert!(who.contains(&"root") && who.contains(&"jo"), "{told:#?}");
    assert!(
        told.iter().all(|t| t["n"] == 3 && t["revision"] == 1),
        "{told:#?}"
    );
    wait_rows(&server, "sshd", 6).await;

    // A crash after a flush: the tables have the segments and so does what
    // the derivation kept, and nothing is counted or told of twice.
    reqwest::Client::new()
        .post(format!("http://{}/v1/flush", server.http))
        .send()
        .await
        .unwrap();
    server.abort();
    let server = start(config(data.path(), packs.path())).await.unwrap();
    send(&server, &[failed(&now, "jo")]).await;
    wait_rows(&server, "sshd", 7).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(rows(&server, "SELECT 1 FROM sshd_slow").await.len(), 2);
    server.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_begun_before_a_stop_is_ended_after_it() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    packs_with_sshd(packs.path());
    let at = |when: chrono::DateTime<chrono::Utc>| when.format("%b %e %H:%M:%S").to_string();

    let server = start(config(data.path(), packs.path())).await.unwrap();
    let began = chrono::Utc::now();
    send(
        &server,
        &[format!(
            "<38>{} web-1 sshd[700]: Accepted publickey for deploy from 10.0.0.5 port 51000 ssh2",
            at(began)
        )],
    )
    .await;
    // A span takes its events in order, so it is told of once the clock is
    // its wait past the login, and not before.
    let open = wait_for(&server, "sshd_brief", 1, Duration::from_secs(15)).await;
    assert_eq!(open[0]["open"], true);
    assert_eq!(open[0]["who"], "deploy");
    server.shutdown().await.unwrap();

    let server = start(config(data.path(), packs.path())).await.unwrap();
    send(
        &server,
        &[format!(
            "<38>{} web-1 sshd[700]: Disconnected from user deploy 10.0.0.5 port 51000",
            at(chrono::Utc::now())
        )],
    )
    .await;
    let told = wait_for(&server, "sshd_brief", 2, Duration::from_secs(15)).await;
    assert_eq!(told[1]["open"], false);
    assert_eq!(told[1]["revision"], 2);
    assert_eq!(told[1]["n"], 2);
    assert_eq!(told[0]["id"], told[1]["id"]);
    let ended = &rows(
        &server,
        "SELECT status_detail, helios.kind AS kind FROM sshd_brief WHERE NOT helios.is_open",
    )
    .await[0];
    assert_eq!(ended["status_detail"], "ended");
    assert_eq!(ended["kind"], "span");
    server.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rule_on_what_a_derivation_makes_fires_as_it_is_made_and_replays_over_what_was() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    packs_with_sshd(packs.path());
    let server = start(config(data.path(), packs.path())).await.unwrap();
    let now = chrono::Utc::now();
    let from = |address: &str| -> Vec<String> {
        ["admin", "test", "oracle", "postgres", "ubuntu"]
            .iter()
            .map(|user| failed(&now, user).replace("203.0.113.9", address))
            .collect()
    };
    let post = |path: &'static str, body: Value| {
        let url = format!("http://{}{path}", server.http);
        async move {
            let response = reqwest::Client::new()
                .post(url)
                .header("content-type", "application/json")
                .body(body.to_string())
                .send()
                .await
                .unwrap();
            let status = response.status().as_u16();
            let body: Value = response.json().await.unwrap();
            (status, body)
        }
    };

    // Five names from one address, before any rule is on: an event, and
    // no signal.
    send(&server, &from("198.51.100.44")).await;
    wait_rows(&server, "sshd_names_tried", 1).await;
    assert!(rows(&server, "SELECT 1 FROM signals").await.is_empty());

    // The rule on that event replays over the table the events are in.
    let (status, report) = post(
        "/v1/detections/sshd/many_names_tried/replay",
        json!({"from": "2000-01-01T00:00:00Z", "to": "2100-01-01T00:00:00Z", "by": "sam"}),
    )
    .await;
    assert_eq!(status, 200, "{report}");
    assert_eq!(report["signals"], 1, "{report}");
    let (status, on) = post(
        "/v1/detections/sshd/many_names_tried/enable",
        json!({"by": "sam", "note": ""}),
    )
    .await;
    assert_eq!(status, 200, "{on}");
    assert_eq!(on["runs_on"], json!(["sshd.names_tried"]), "{on}");

    // And once on, fires when the next such event is made.
    send(&server, &from("198.51.100.45")).await;
    wait_rows(&server, "signals", 1).await;
    let signal = &rows(
        &server,
        "SELECT detection, dataset, severity, event FROM signals",
    )
    .await[0];
    assert_eq!(signal["detection"], "sshd/many_names_tried");
    assert_eq!(signal["dataset"], "sshd.names_tried");
    assert_eq!(signal["severity"], "Medium");
    let event: Value = serde_json::from_str(signal["event"].as_str().unwrap()).unwrap();
    assert_eq!(event["src_endpoint"]["ip"], "198.51.100.45");
    assert_eq!(event["helios"]["revision"], 1);
    server.shutdown().await.unwrap();
}
