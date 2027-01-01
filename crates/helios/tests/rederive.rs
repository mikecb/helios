//! Deriving again end to end: a derivation run over what a running Helios
//! has stored, and what it makes set beside what it made as the events
//! arrived.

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

/// A burst of failed logins to one account from one address, whose window
/// closes within seconds. `least` is how many make one, and `more` is
/// added to what it writes.
fn burst(least: u32, more: &str) -> String {
    format!(
        "title: Failed logins to one account from one address\nkind: aggregate\n\
         dataset: sshd.burst\nreads: sshd\n\
         where:\n  failed:\n    class_uid: 3002\n    activity_id: 1\n    status_id: 2\n  condition: failed\n\
         key:\n  user: user.name\n  address: src_endpoint.ip\nwithin: 1s\nwait: 3s\n\
         when:\n  count:\n    gte: {least}\n\
         emit: |\n  .class_uid = 3002\n  .activity_id = 1\n  .status_id = 2\n  \
         .user.name = .record.key.user\n  .src_endpoint.ip = .record.key.address\n{more}"
    )
}

/// The pack for sshd, with two derivations of this test's own: the burst,
/// and a login that follows one, which reads the burst's events.
fn packs_with_sshd(dir: &Path) -> PathBuf {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs/sshd");
    let sshd = dir.join("sshd");
    copy_dir(&from, &sshd);
    std::fs::write(sshd.join("derivations/burst.yml"), burst(3, "")).unwrap();
    std::fs::write(
        sshd.join("derivations/then_in.yml"),
        "title: A login after a burst of failed ones\nkind: sequence\ndataset: sshd.then_in\n\
         reads: [sshd.burst, sshd]\ntakes: first\n\
         key:\n  user: user.name\n  address: src_endpoint.ip\nwithin: 30m\nwait: 2s\n\
         steps:\n  - name: guessed\n    in: sshd.burst\n    where:\n      burst:\n        class_uid: 3002\n      condition: burst\n  \
         - name: logged_in\n    in: sshd\n    where:\n      accepted:\n        class_uid: 3002\n        activity_id: 1\n        status_id: 1\n      condition: accepted\n\
         emit: |\n  .class_uid = 3002\n  .activity_id = 1\n  .status_id = 1\n  \
         .user.name = .record.key.user\n  .src_endpoint.ip = .record.key.address\n",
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

/// What `helios derivation replay` says of one, as JSON.
async fn replayed(server: &Running, args: &[&str]) -> Value {
    let mut all = vec!["replay"];
    all.extend(args);
    all.extend(["--from", "1h", "--json"]);
    let (ok, out, err) = helios(server, &all).await;
    assert!(ok, "{out}{err}");
    serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}"))
}

fn at(when: &chrono::DateTime<chrono::Utc>) -> String {
    when.format("%b %e %H:%M:%S").to_string()
}

fn failed(when: &chrono::DateTime<chrono::Utc>, user: &str) -> String {
    format!(
        "<38>{} web-1 sshd[814]: Failed password for {user} from 203.0.113.9 port 4242 ssh2",
        at(when)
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

async fn wait_rows(server: &Running, table: &str, n: usize, within: Duration) {
    let sql = format!("SELECT 1 FROM {table}");
    let until = std::time::Instant::now() + within;
    loop {
        let found = rows(server, &sql).await.len();
        if found == n {
            return;
        }
        if std::time::Instant::now() > until {
            panic!("expected {n} in {table}, found {found}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_derivation_run_again_makes_what_it_made_and_a_changed_one_says_what_changes() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    packs_with_sshd(packs.path());
    let server = start(config(data.path(), packs.path())).await.unwrap();

    // Three failures for root are a burst, and two for jo are not.
    let now = chrono::Utc::now();
    let mut lines: Vec<String> = (0..3).map(|_| failed(&now, "root")).collect();
    lines.extend((0..2).map(|_| failed(&now, "jo")));
    send(&server, &lines).await;
    // Told of as it is met, and again as its window closes.
    wait_rows(&server, "sshd_burst", 2, Duration::from_secs(20)).await;
    // And then root logs in from the same address.
    let later = chrono::Utc::now();
    send(
        &server,
        &[format!(
            "<38>{} web-1 sshd[815]: Accepted password for root from 203.0.113.9 port 4243 ssh2",
            at(&later)
        )],
    )
    .await;
    wait_rows(&server, "sshd_then_in", 1, Duration::from_secs(20)).await;

    // As the pack has it, over the same events: the same event.
    let report = replayed(&server, &["sshd/burst"]).await;
    assert_eq!(report["derivation"], "sshd/burst", "{report:#}");
    assert_eq!(report["as_the_pack_has_it"], true, "{report:#}");
    assert_eq!(report["reads"], json!([{"dataset": "sshd", "events": 6}]));
    assert_eq!(
        (&report["made"], &report["stored"], &report["same"]),
        (&json!(1), &json!(1), &json!(1)),
        "{report:#}"
    );
    assert_eq!(
        (
            &report["changed"],
            &report["only_now"],
            &report["only_stored"]
        ),
        (&json!(0), &json!(0), &json!(0)),
        "{report:#}"
    );
    let version = report["version"].as_str().unwrap();
    assert_eq!(report["stored_versions"], json!({version: 1}), "{report:#}");

    // One that reads what another made reads the telling it takes, and
    // makes the same of it.
    let report = replayed(&server, &["sshd/then_in"]).await;
    assert_eq!(
        report["reads"],
        json!([{"dataset": "sshd.burst", "events": 1}, {"dataset": "sshd", "events": 6}]),
        "{report:#}"
    );
    assert_eq!(
        (&report["made"], &report["stored"], &report["same"]),
        (&json!(1), &json!(1), &json!(1)),
        "{report:#}"
    );

    // A text in its place that asks for less: jo's two are an event now,
    // and were not then.
    let texts = tempfile::tempdir().unwrap();
    let text = |name: &str, text: String| {
        let path = texts.path().join(name);
        std::fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_string()
    };
    let less = text("less.yml", burst(2, ""));
    let report = replayed(&server, &["sshd/burst", "--as", &less]).await;
    assert_eq!(report["as_the_pack_has_it"], false, "{report:#}");
    assert_eq!(
        (&report["made"], &report["same"], &report["only_now"]),
        (&json!(2), &json!(1), &json!(1)),
        "{report:#}"
    );
    let new = &report["samples"]["only_now"][0];
    assert_eq!(new["user"]["name"], "jo", "{report:#}");
    assert_eq!(new["count"], 2, "{report:#}");

    // One that asks for more: root's three were an event then, and are
    // not now.
    let more = text("more.yml", burst(4, ""));
    let report = replayed(&server, &["sshd/burst", "--as", &more]).await;
    assert_eq!(
        (&report["made"], &report["stored"], &report["only_stored"]),
        (&json!(0), &json!(1), &json!(1)),
        "{report:#}"
    );
    assert_eq!(
        report["samples"]["only_stored"][0]["user"]["name"], "root",
        "{report:#}"
    );

    // One that writes the event otherwise: the same event, changed, and
    // where.
    let other = text("other.yml", burst(3, "  .severity_id = 4\n"));
    let report = replayed(&server, &["sshd/burst", "--as", &other]).await;
    assert_eq!(
        (&report["made"], &report["same"], &report["changed"]),
        (&json!(1), &json!(0), &json!(1)),
        "{report:#}"
    );
    let changed = &report["samples"]["changed"][0];
    let differs: Vec<&str> = changed["differs_in"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(differs.contains(&"severity_id"), "{report:#}");
    assert_eq!(changed["stored"]["severity_id"], 0, "{report:#}");
    assert_eq!(changed["now"]["severity_id"], 4, "{report:#}");

    // And as a person reads it.
    let (ok, out, err) = helios(
        &server,
        &["replay", "sshd/burst", "--as", &other, "--from", "1h"],
    )
    .await;
    assert!(ok, "{out}{err}");
    assert!(out.contains("run as the text given has it"), "{out}");
    assert!(out.contains("read 6 of sshd"), "{out}");
    assert!(out.contains("makes 1; the table holds 1"), "{out}");
    assert!(out.contains("1 changed"), "{out}");
    assert!(out.contains("severity_id: was 0, now 4"), "{out}");

    // What cannot be compared is refused, and says why.
    let elsewhere = text(
        "elsewhere.yml",
        burst(3, "").replace("dataset: sshd.burst", "dataset: sshd.other"),
    );
    let (ok, _, err) = helios(
        &server,
        &["replay", "sshd/burst", "--as", &elsewhere, "--from", "1h"],
    )
    .await;
    assert!(!ok);
    assert!(err.contains("the text makes sshd.other"), "{err}");
    let (ok, _, err) = helios(&server, &["replay", "sshd/user_to_host", "--from", "1h"]).await;
    assert!(!ok);
    assert!(err.contains("and not events"), "{err}");
    let (ok, _, err) = helios(&server, &["replay", "sshd/nothing", "--from", "1h"]).await;
    assert!(!ok);
    assert!(
        err.contains("no pack has a derivation sshd/nothing"),
        "{err}"
    );

    // A replay is a question: the tables are as they were.
    assert_eq!(rows(&server, "SELECT 1 FROM sshd_burst").await.len(), 2);
    assert_eq!(rows(&server, "SELECT 1 FROM sshd_then_in").await.len(), 1);
    server.shutdown().await.unwrap();
}
