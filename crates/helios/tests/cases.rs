//! Alerts and cases end to end: logins as root become signals on the
//! address, the host and the account, the signals add up to alerts, the
//! alerts are one case, and a person says what it was.

use std::path::Path;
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
    // Two signals of one detection of medium severity are an alert: one
    // is twenty, and two are thirty.
    config.alerts = helios_server::cases::Settings {
        alert_at: 30.0,
        ..Default::default()
    };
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

/// Runs the program against a server, off the runtime's threads.
async fn helios(server: &Running, args: &[&str]) -> (bool, String, String) {
    let url = format!("http://{}", server.http);
    let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
    tokio::task::spawn_blocking(move || {
        let output = Command::new(HELIOS)
            .args(&args)
            .args(["--url", &url])
            .env("USER", "ada")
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

async fn root_logs_in(server: &Running) {
    let now = chrono::Utc::now().format("%b %e %H:%M:%S");
    let line = "Accepted publickey for root from 198.51.100.7 port 50112 ssh2";
    let response = reqwest::Client::new()
        .post(format!("http://{}/v1/ingest/sshd?format=text", server.http))
        .body(format!("<38>{now} Web-1 sshd[700]: {line}\n"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
}

async fn get(server: &Running, path: &str) -> Value {
    let response = reqwest::get(format!("http://{}{path}", server.http))
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{path}");
    let text = response.text().await.unwrap();
    serde_json::from_str(&text).unwrap_or(Value::String(text))
}

async fn signals(server: &Running) -> Vec<Value> {
    let response = reqwest::Client::new()
        .post(format!("http://{}/v1/query", server.http))
        .body("SELECT detection, entities FROM signals ORDER BY detected_at")
        .send()
        .await
        .unwrap();
    let text = response.text().await.unwrap();
    text.lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|_| panic!("{text}")))
        .collect()
}

async fn wait_for_signals(server: &Running, wanted: usize) -> Vec<Value> {
    let started = std::time::Instant::now();
    loop {
        let found = signals(server).await;
        if found.len() == wanted {
            return found;
        }
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "{wanted} signals were waited for, and there are {found:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn open_cases(server: &Running) -> Vec<Value> {
    get(server, "/v1/cases?state=open").await["cases"]
        .as_array()
        .unwrap()
        .clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn logins_as_root_become_one_case_that_a_person_says_was_benign() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs/sshd");
    copy_dir(&from, &packs.path().join("sshd"));
    let server = start(config(data.path(), packs.path())).await.unwrap();
    let rule = "sshd/root_login_accepted";
    let (ok, out, err) = helios(&server, &["replay", rule, "--from", "1d"]).await;
    assert!(ok, "{out}{err}");
    let (ok, out, err) = helios(&server, &["detection", "enable", rule]).await;
    assert!(ok, "{out}{err}");
    let (ok, out, _) = helios(&server, &["case", "list"]).await;
    assert!(ok);
    assert_eq!(out, "there are none\n");

    // One login as root is a signal on the three it names, and no alert.
    root_logs_in(&server).await;
    let found = wait_for_signals(&server, 1).await;
    let named = json!(["address:198.51.100.7", "host:web-1", "user:root"]);
    assert_eq!(found[0]["entities"], named);
    assert!(open_cases(&server).await.is_empty());
    let stats = get(&server, "/v1/stats").await;
    assert_eq!(stats["cases"]["alert_at"], 30.0);
    assert_eq!(stats["cases"]["entities_with_signals"], 3);

    // A second is an alert on each, and the three are one case.
    root_logs_in(&server).await;
    wait_for_signals(&server, 2).await;
    let cases = open_cases(&server).await;
    assert_eq!(cases.len(), 1, "{cases:?}");
    let id = cases[0]["case"].as_i64().unwrap();
    assert_eq!(cases[0]["entities"], named);
    assert_eq!(cases[0]["score"], 30.0);
    let alerts = cases[0]["alerts"].as_array().unwrap();
    assert_eq!(alerts.len(), 3);
    assert_eq!(alerts[0]["detections"][0]["detection"], rule);
    assert_eq!(alerts[0]["detections"][0]["signals"], 2);
    assert_eq!(alerts[0]["detections"][0]["severity"], "Medium");
    assert_eq!(alerts[0]["joined"], json!([]));
    assert_eq!(alerts[1]["joined"][0]["because"], "one signal named both");
    let case = get(&server, &format!("/v1/cases/{id}")).await;
    let on_it = case["signals"].as_array().unwrap();
    assert_eq!(on_it.len(), 2, "{case}");
    assert_eq!(on_it[0]["detection"], rule);
    assert_eq!(on_it[0]["event"]["user"]["name"], "root");
    assert_eq!(case["more_signals"], false);
    // Where it could go next. The edges of these logins are told of when
    // their minute is over, so the graph knows none of the three yet, and
    // Nomos is not read: nothing is within reach, and that is said to be
    // for want of knowing.
    assert_eq!(case["could_reach"]["nomos"], false, "{case}");
    assert_eq!(case["could_reach"]["critical_in"], Value::Null);
    let next = get(&server, &format!("/v1/cases/{id}/next")).await;
    assert_eq!(next["case"], id);
    assert_eq!(next["not_known"], named, "{next}");
    assert_eq!(next["reached"], json!([]));
    assert_eq!(next["nearest_critical"], Value::Null);
    let (ok, out, err) = helios(&server, &["case", "next", &id.to_string()]).await;
    assert!(ok, "{err}");
    assert!(
        out.contains("nothing is known of address:198.51.100.7"),
        "{out}"
    );
    assert!(out.contains("nothing is within reach"), "{out}");
    assert!(out.contains("Nomos is not read"), "{out}");
    let published = get(&server, "/feeds/v1/detections/snapshot").await;
    let published = published.as_str().unwrap();
    let lines: Vec<Value> = published
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 2, "{published}");
    assert_eq!(lines[0]["op"], "upsert");
    assert_eq!(lines[0]["key"], json!({"case": id}));
    assert_eq!(lines[0]["record"]["entities"], named);
    assert_eq!(lines[0]["record"]["detections"], json!([rule]));
    assert_eq!(lines[0]["record"]["severity"], "Medium");
    assert_eq!(lines[1]["trailer"], true);

    // After a crash it is the case it was, and not another.
    server.abort();
    let server = start(config(data.path(), packs.path())).await.unwrap();
    let cases = open_cases(&server).await;
    assert_eq!(cases.len(), 1);
    assert_eq!(cases[0]["case"], id);
    assert_eq!(cases[0]["alerts"].as_array().unwrap().len(), 3);
    assert_eq!(
        get(&server, "/v1/alerts").await["alerts"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    // A person reads it and says what it was.
    let (ok, out, err) = helios(&server, &["case", "list"]).await;
    assert!(ok, "{err}");
    assert!(
        out.starts_with(&format!("case {id}  open  score 30.0")),
        "{out}"
    );
    let (ok, out, err) = helios(&server, &["case", "show", &id.to_string()]).await;
    assert!(ok, "{err}");
    assert!(out.contains("on user:root  score 30.0"), "{out}");
    assert!(
        out.contains("Medium        sshd/root_login_accepted"),
        "{out}"
    );
    assert!(out.contains("one signal named both"), "{out}");
    assert!(out.contains("\nsignals:\n"), "{out}");
    let (ok, _, err) = helios(&server, &["case", "dispose", &id.to_string(), "fine"]).await;
    assert!(!ok);
    assert!(
        err.contains("409") && err.contains("true, benign, expected"),
        "{err}"
    );
    let said = [
        "case",
        "dispose",
        &id.to_string(),
        "benign",
        "--note",
        "the admin, as arranged",
    ];
    let (ok, out, err) = helios(&server, &said).await;
    assert!(ok, "{err}");
    assert!(
        out.starts_with(&format!("case {id}  closed, benign")),
        "{out}"
    );
    let (ok, _, err) = helios(&server, &said).await;
    assert!(!ok);
    assert!(err.contains("disposed of already"), "{err}");
    assert!(open_cases(&server).await.is_empty());
    let closed = get(&server, &format!("/v1/cases/{id}")).await;
    assert_eq!(closed["disposition"], "benign");
    assert_eq!(closed["disposed_by"], "ada");
    assert_eq!(closed["note"], "the admin, as arranged");

    // Which is recorded against the detection, and published.
    let detections = get(&server, "/v1/detections").await;
    assert_eq!(
        detections["disposed"][rule],
        json!({"cases": 1, "signals": 2, "benign": 1})
    );
    let (ok, out, _) = helios(&server, &["case", "detections"]).await;
    assert!(ok);
    assert!(out.contains("sshd/root_login_accepted"), "{out}");
    let changes = get(&server, "/feeds/v1/detections/changes?after=0").await;
    let ops: Vec<String> = changes
        .as_str()
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|line| line["trailer"] != true)
        .map(|line| line["op"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ops.first().map(String::as_str), Some("upsert"));
    assert_eq!(ops.last().map(String::as_str), Some("retire"));

    // What was answered is spent: one more login, in a later second than
    // it was answered in, is one signal again.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    root_logs_in(&server).await;
    wait_for_signals(&server, 3).await;
    assert!(open_cases(&server).await.is_empty());
    let stats = get(&server, "/v1/stats").await;
    assert_eq!(stats["cases"]["open_alerts"], 0);
    assert_eq!(stats["cases"]["entities_with_signals"], 3);
    // And it is so after another start, when the signals not yet written
    // down are found again from the log.
    server.abort();
    let server = start(config(data.path(), packs.path())).await.unwrap();
    let open = open_cases(&server).await;
    assert!(open.is_empty(), "{open:#?}");
    assert_eq!(
        get(&server, "/v1/cases?state=closed").await["cases"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

/// The feed's lines, without its trailer.
async fn feed(server: &Running, path: &str) -> Vec<Value> {
    let response = reqwest::get(format!("http://{}{path}", server.http))
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{path}");
    let published = response.text().await.unwrap();
    published
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap_or_else(|_| panic!("{published}")))
        .filter(|line| line["trailer"] != true)
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_case_is_referred_to_horae_and_what_root_did_is_published_as_usage() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs/sshd");
    let sshd = packs.path().join("sshd");
    copy_dir(&from, &sshd);
    // Edges are told of when their stretch is over: a second here, and
    // two to wait, since sshd's time has no fraction.
    for file in ["address_to_host.yml", "user_to_host.yml"] {
        let path = sshd.join("derivations").join(file);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, format!("{text}within: 1s\nwait: 2s\n")).unwrap();
    }
    let server = start(config(data.path(), packs.path())).await.unwrap();
    let rule = "sshd/root_login_accepted";
    let (ok, out, err) = helios(&server, &["replay", rule, "--from", "1d"]).await;
    assert!(ok, "{out}{err}");
    let (ok, out, err) = helios(&server, &["detection", "enable", rule]).await;
    assert!(ok, "{out}{err}");
    root_logs_in(&server).await;
    root_logs_in(&server).await;
    wait_for_signals(&server, 2).await;
    let cases = open_cases(&server).await;
    assert_eq!(cases.len(), 1, "{cases:?}");
    let id = cases[0]["case"].as_i64().unwrap();
    // A signal in it says what somebody did, so Helios asks nothing by
    // itself.
    assert!(
        feed(&server, "/feeds/v1/referrals/snapshot")
            .await
            .is_empty()
    );
    assert_eq!(cases[0]["referrals"], json!([]));

    // A person asks.
    let asked = [
        "case",
        "refer",
        &id.to_string(),
        "--question",
        "Is this the backup job?",
    ];
    let (ok, out, err) = helios(&server, &asked).await;
    assert!(ok, "{err}");
    assert!(
        out.contains("referral 1 is published for Horae to read"),
        "{out}"
    );
    let (ok, _, err) = helios(&server, &asked).await;
    assert!(!ok);
    assert!(
        err.contains("409") && err.contains("already, as referral 1"),
        "{err}"
    );
    let referred = feed(&server, "/feeds/v1/referrals/snapshot").await;
    assert_eq!(referred.len(), 1, "{referred:?}");
    assert_eq!(referred[0]["op"], "upsert");
    assert_eq!(referred[0]["key"], json!({"referral": 1}));
    let record = &referred[0]["record"];
    assert_eq!(record["case"], id);
    assert_eq!(record["asked_by"], "ada");
    assert_eq!(record["why"], "asked");
    assert_eq!(record["question"], "Is this the backup job?");
    assert_eq!(
        record["entities"],
        json!(["address:198.51.100.7", "host:web-1", "user:root"])
    );
    assert_eq!(record["conditions"], json!([]));
    assert_eq!(record["actions"][0]["detection"], rule);
    assert_eq!(record["actions"][0]["signals"], 2);
    assert!(
        record["from"].is_string() && record["to"].is_string(),
        "{record}"
    );
    assert!(record["candidates"].is_array(), "{record}");
    let (ok, out, err) = helios(&server, &["case", "show", &id.to_string()]).await;
    assert!(ok, "{err}");
    assert!(
        out.contains("referred to Horae by ada at ")
            && out.contains("(asked: Is this the backup job?); no answer is read yet"),
        "{out}"
    );
    let stats = get(&server, "/v1/stats").await;
    assert_eq!(stats["cases"]["open_referrals"], 1);
    assert_eq!(stats["cases"]["most_referrals"], 20);

    // What root did, by the day and no finer, and nothing of the address
    // it came from.
    let started = std::time::Instant::now();
    let used = loop {
        let used = feed(&server, "/feeds/v1/usage/snapshot").await;
        if !used.is_empty() {
            break used;
        }
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "no usage was published: {}",
            get(&server, "/v1/stats").await
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(used.len(), 1, "{used:?}");
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    assert_eq!(
        used[0]["key"],
        json!({"principal": "user:root", "did": "authenticated_to", "on": "host:web-1"})
    );
    assert_eq!(
        used[0]["record"],
        json!({
            "principal": "user:root", "did": "authenticated_to", "on": "host:web-1",
            "used": today, "refused": null, "unknown": null,
        })
    );

    // The case is disposed of, and the question with it.
    let (ok, _, err) = helios(&server, &["case", "dispose", &id.to_string(), "expected"]).await;
    assert!(ok, "{err}");
    let ops: Vec<String> = feed(&server, "/feeds/v1/referrals/changes?after=0")
        .await
        .iter()
        .map(|line| line["op"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ops, ["upsert", "retire"]);
    let closed = get(&server, &format!("/v1/cases/{id}")).await;
    assert_eq!(closed["referrals"][0]["closed_because"], "case_closed");
    let (ok, _, err) = helios(&server, &asked).await;
    assert!(!ok);
    assert!(err.contains("disposed of"), "{err}");
}
