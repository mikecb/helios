//! Proposed detections end to end, with the real program trying each one: a
//! rule is proposed over MCP with its cases, Helios runs it over those and
//! over what is stored, a person accepts it, and it is on. And what a
//! proposed mapping does to the rules its pack already has.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use helios_server::{Config, Running, start};
use serde_json::{Value, json};

/// This program, built: what Helios runs to try a pack.
const HELIOS: &str = env!("CARGO_BIN_EXE_helios");

fn config(data: &Path, packs: &Path) -> Config {
    let mut config = Config::new(data);
    config.http = "127.0.0.1:0".parse().unwrap();
    config.ingest.linger = Duration::from_millis(5);
    config.flush_interval = Duration::from_secs(3600);
    config.packs = Some(packs.to_path_buf());
    config.trier = Some(PathBuf::from(HELIOS));
    config
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &to.join(entry.file_name()));
        } else {
            std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
}

/// A directory of packs holding the one for sshd, whole: its rules too.
fn packs_with_sshd(dir: &Path) -> PathBuf {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs/sshd");
    copy_dir(&from, &dir.join("sshd"));
    dir.join("sshd")
}

struct Client {
    base: String,
    http: reqwest::Client,
}

impl Client {
    fn new(server: &Running) -> Self {
        Self {
            base: format!("http://{}", server.http),
            http: reqwest::Client::new(),
        }
    }

    async fn send(&self, request: reqwest::RequestBuilder) -> (u16, Value) {
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        let text = response.text().await.unwrap();
        (
            status,
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        )
    }

    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        let request = self
            .http
            .post(format!("{}{path}", self.base))
            .header("content-type", "application/json")
            .body(body.to_string());
        self.send(request).await
    }

    async fn get(&self, path: &str) -> (u16, Value) {
        self.send(self.http.get(format!("{}{path}", self.base)))
            .await
    }

    /// Sends what sshd wrote, each line with the time it is sent at.
    async fn sshd(&self, source: &str, messages: &[&str]) {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let lines: String = messages
            .iter()
            .map(|message| format!("<38>1 {now} {source} sshd 77 - - {message}\n"))
            .collect();
        let request = self
            .http
            .post(format!(
                "{}/v1/ingest/sshd?format=text&source={source}",
                self.base
            ))
            .body(lines);
        assert_eq!(self.send(request).await.0, 200);
    }

    async fn query(&self, sql: &str) -> Vec<Value> {
        let request = self
            .http
            .post(format!("{}/v1/query", self.base))
            .body(sql.to_string());
        let response = request.send().await.unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        assert!(status.is_success(), "{sql}: {status} {text}");
        text.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    async fn wait_for(&self, table: &str, n: i64) {
        let sql = format!("SELECT count(*) AS n FROM {table}");
        let mut found = -1;
        for _ in 0..500 {
            found = self.query(&sql).await[0]["n"].as_i64().unwrap();
            if found == n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{table}: expected {n}, found {found}");
    }

    /// Calls a tool over MCP. Gives what it gave, and whether it failed.
    async fn tool(&self, name: &str, arguments: Value) -> (Value, bool) {
        let message = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        });
        let (status, answer) = self.post("/mcp", message).await;
        assert_eq!(status, 200, "{answer}");
        let result = &answer["result"];
        assert!(result.is_object(), "{name}: {answer}");
        (
            result["structuredContent"].clone(),
            result["isError"].as_bool().unwrap(),
        )
    }

    async fn propose(&self, name: &str, rule: &str, cases: Value) -> Value {
        let (gave, failed) = self
            .tool(
                "propose_detection",
                json!({
                    "dataset": "sshd",
                    "name": name,
                    "rule": rule,
                    "cases": cases,
                    "rationale": "Guessing at names is how a way in is looked for.",
                }),
            )
            .await;
        assert!(!failed, "{gave}");
        gave
    }

    async fn decide(&self, id: &str, which: &str) -> (u16, Value) {
        let body = json!({"by": "sam", "note": "read it"});
        self.post(&format!("/v1/proposals/{id}/{which}"), body)
            .await
    }

    async fn detection(&self, id: &str) -> Value {
        let (status, all) = self.get("/v1/detections").await;
        assert_eq!(status, 200, "{all}");
        all["detections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|one| one["id"] == id)
            .cloned()
            .unwrap_or(Value::Null)
    }
}

/// A login tried for a user there is not.
const NO_SUCH_USER: &str = "title: A login was tried for a user that does not exist
logsource:
  product: helios
  service: sshd
detection:
  selection:
    class_uid: 3002
    status_detail: no such user
  condition: selection
tags:
  - attack.t1110
level: low
";

const TRIED: &str = "<38>Dec 31 03:00:02 web-1 sshd[814]: Failed password for invalid user admin \
                     from 203.0.113.9 port 4242 ssh2";
const WRONG: &str =
    "<38>Dec 31 03:00:02 web-1 sshd[814]: Failed password for root from 203.0.113.9 port 4242 ssh2";

fn cases() -> Value {
    json!([
        {"name": "a password for a user there is not", "record": TRIED, "fires": true},
        {"name": "a wrong password for a user there is", "record": WRONG, "fires": false},
    ])
}

const LINES: [&str; 4] = [
    "Accepted password for root from 203.0.113.9 port 4242 ssh2",
    "Accepted password for jo from 10.0.0.5 port 51234 ssh2",
    "Failed password for invalid user admin from 203.0.113.9 port 4243 ssh2",
    "Failed password for root from 203.0.113.9 port 4244 ssh2",
];

#[tokio::test]
async fn a_detection_is_proposed_tried_replayed_accepted_and_turned_on() {
    let (data, packs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let pack = packs_with_sshd(packs.path());
    let server = start(config(data.path(), packs.path())).await.unwrap();
    let client = Client::new(&server);
    client.sshd("web-1", &LINES).await;
    client.wait_for("sshd", 4).await;

    // What there is to watch with, and what nothing watches.
    let (listed, failed) = client.tool("list_detections", json!({})).await;
    assert!(!failed, "{listed}");
    let ids: Vec<&str> = listed["detections"]
        .as_array()
        .unwrap()
        .iter()
        .map(|one| one["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["sshd/root_login_accepted", "sshd/too_many_attempts"]);
    assert_eq!(listed["detections"][0]["on"], false);
    assert_eq!(listed["datasets_no_detection_is_on_for"], json!(["sshd"]));
    let (one, failed) = client
        .tool("get_detection", json!({"id": "sshd/root_login_accepted"}))
        .await;
    assert!(!failed, "{one}");
    assert!(one["rule"].as_str().unwrap().contains("user.name: root"));
    assert!(one["cases"].as_u64().unwrap() >= 2);
    let (none, failed) = client
        .tool("get_detection", json!({"id": "sshd/nothing"}))
        .await;
    assert!(failed);
    assert_eq!(none["error"], "not_found");

    // A rule is tried over what is stored before it is proposed. What a
    // sender chose is under names that say so.
    let (replayed, failed) = client
        .tool("replay_rule", json!({"rule": NO_SUCH_USER}))
        .await;
    assert!(!failed, "{replayed}");
    assert_eq!(
        (&replayed["events"], &replayed["signals"]),
        (&json!(4), &json!(1))
    );
    assert_eq!(replayed["sources"][0]["untrusted_source"], "web-1");
    assert_eq!(
        replayed["untrusted_samples"][0]["untrusted_event"]["user"]["name"],
        "admin"
    );
    assert!(replayed["samples"].is_null());
    // One written for fields this dataset has not is told so.
    let (cannot, failed) = client
        .tool(
            "replay_rule",
            json!({"rule": NO_SUCH_USER.replace("status_detail", "EventID")}),
        )
        .await;
    assert!(failed);
    assert_eq!(cannot["error"], "cannot_run");
    assert!(
        cannot["message"].as_str().unwrap().contains("EventID"),
        "{cannot}"
    );

    // What is refused, and why: what cannot be read, what cannot run, and
    // what does not do as its own cases say.
    let refused = client.propose("no_such_user", "title: [", cases()).await;
    assert_eq!(refused["state"], "refused", "{refused}");
    assert!(refused["next"].as_str().unwrap().contains("propose again"));
    let refused = client
        .propose(
            "no_such_user",
            &NO_SUCH_USER.replace("status_detail", "EventID"),
            cases(),
        )
        .await;
    assert_eq!(refused["state"], "refused");
    assert!(
        refused["why"].as_str().unwrap().contains("EventID"),
        "{refused}"
    );
    let wrong = json!([
        {"name": "a password for a user there is not", "record": TRIED, "fires": true},
        {"name": "said to fire, and does not", "record": WRONG, "fires": true},
    ]);
    let refused = client.propose("no_such_user", NO_SUCH_USER, wrong).await;
    assert_eq!(refused["state"], "refused");
    let why = refused["why"].as_str().unwrap();
    assert!(why.contains("said to fire, and does not"), "{why}");
    assert!(
        why.contains("no case is a record the rule does not fire on"),
        "{why}"
    );
    for (name, wrong) in [("No-Such", "a rule's name"), ("../x", "a rule's name")] {
        let (said, failed) = client
            .tool(
                "propose_detection",
                json!({"dataset": "sshd", "name": name, "rule": NO_SUCH_USER, "cases": cases(),
                    "rationale": ""}),
            )
            .await;
        assert!(failed);
        assert!(said["message"].as_str().unwrap().contains(wrong), "{said}");
    }
    let (said, failed) = client
        .tool(
            "propose_detection",
            json!({"dataset": "door", "name": "x", "rule": NO_SUCH_USER, "cases": cases(),
                "rationale": ""}),
        )
        .await;
    assert!(failed);
    assert_eq!(said["error"], "not_found", "{said}");

    // One that does: it waits, with what its cases and its replay found.
    let proposed = client.propose("no_such_user", NO_SUCH_USER, cases()).await;
    assert_eq!(proposed["state"], "waiting", "{proposed}");
    assert_eq!(proposed["kind"], "detection");
    assert_eq!(proposed["tier"], "adds");
    assert_eq!(proposed["by"], "mcp");
    let id = proposed["id"].as_str().unwrap().to_string();
    let detection = &proposed["detection"];
    assert_eq!(detection["id"], "sshd/no_such_user");
    assert_eq!(detection["severity"], "Low");
    assert_eq!(detection["techniques"], json!(["T1110"]));
    assert_eq!(detection["replaces"], false);
    assert_eq!(detection["cases"], 2);
    assert_eq!(
        (&detection["replay_events"], &detection["replay_signals"]),
        (&json!(4), &json!(1))
    );
    assert_eq!(detection["replay"]["days"][0]["signals"], 1);
    assert_eq!(
        detection["replay"]["untrusted_samples"][0]["untrusted_source"],
        "web-1"
    );
    // Proposing changes nothing: the pack is as it was, and nothing is on.
    assert!(!pack.join("rules/no_such_user.yml").exists());
    assert_eq!(client.detection("sshd/no_such_user").await, Value::Null);
    let (_, full) = client.get(&format!("/v1/proposals/{id}")).await;
    assert_eq!(full["pack_files"]["rule"], NO_SUCH_USER);
    assert_eq!(full["pack_files"]["cases"][1]["fires"], false);
    let (_, all) = client.get("/v1/proposals").await;
    assert_eq!(all[0]["detection"], "sshd/no_such_user");

    // As a person reads it.
    let url = format!("http://{}", server.http);
    let shown = {
        let id = id.clone();
        tokio::task::spawn_blocking(move || {
            let output = Command::new(HELIOS)
                .args(["proposal", "show", &id, "--url", &url])
                .env_remove("HELIOS_TOKEN")
                .output()
                .unwrap();
            assert!(output.status.success());
            String::from_utf8_lossy(&output.stdout).into_owned()
        })
        .await
        .unwrap()
    };
    assert!(
        shown.contains(
            "a detection, sshd/no_such_user: A login was tried for a user that does not exist \
             (Low, T1110)"
        ),
        "{shown}"
    );
    assert!(shown.contains("  4 events read, 1 signals\n"), "{shown}");
    assert!(
        shown.contains("Failed password for invalid user admin"),
        "{shown}"
    );
    assert!(
        shown.contains("  fires  a password for a user there is not"),
        "{shown}"
    );
    assert!(
        shown.contains("  quiet  a wrong password for a user there is"),
        "{shown}"
    );
    assert!(shown.contains("status_detail: no such user"), "{shown}");
    assert!(shown.contains("turns the detection on"), "{shown}");

    // Accepted: the rule is in its pack beside the others, and it is on, on
    // the replay the proposal held.
    let (status, accepted) = client.decide(&id, "accept").await;
    assert_eq!(status, 200, "{accepted}");
    assert_eq!(accepted["state"], "accepted");
    assert_eq!(accepted["applied"], "now");
    assert_eq!(
        std::fs::read_to_string(pack.join("rules/no_such_user.yml")).unwrap(),
        NO_SUCH_USER
    );
    assert!(pack.join("rules/no_such_user.json").exists());
    assert!(pack.join("rules/root_login_accepted.yml").exists());
    let on = client.detection("sshd/no_such_user").await;
    assert_eq!(on["enabled"], true, "{on}");
    assert_eq!(on["decided"]["by"], "sam");
    assert_eq!(on["decided"]["note"], format!("the proposal {id}"));
    assert_eq!(on["replayed"]["signals"], 1);
    assert_eq!(on["replayed"]["by"], "mcp");
    assert_eq!(
        client.detection("sshd/root_login_accepted").await["enabled"],
        false
    );
    client.sshd("web-2", &LINES[2..3]).await;
    client.wait_for("signals", 1).await;
    let signals = client.query("SELECT detection, source FROM signals").await;
    assert_eq!(
        signals[0],
        json!({"detection": "sshd/no_such_user", "source": "web-2"})
    );
    let (listed, _) = client
        .tool("list_detections", json!({"dataset": "sshd"}))
        .await;
    assert_eq!(listed["datasets_no_detection_is_on_for"], json!([]));

    // Proposing under a name the pack has is replacing a rule: sight may be
    // lost, so it waits whatever Helios is set to, and says so.
    let narrower = NO_SUCH_USER.replace("class_uid: 3002", "src_endpoint.ip: 203.0.113.9");
    let again = client.propose("no_such_user", &narrower, cases()).await;
    assert_eq!(
        (again["state"].clone(), again["tier"].clone()),
        (json!("waiting"), json!("changes")),
        "{again}"
    );
    assert_eq!(again["detection"]["replaces"], true);
    assert!(
        again["why"]
            .as_str()
            .unwrap()
            .contains("which this would replace")
    );
    // Rejected: the rule there is stays, and stays on.
    let (status, _) = client.decide(again["id"].as_str().unwrap(), "reject").await;
    assert_eq!(status, 200);
    assert_eq!(client.detection("sshd/no_such_user").await["enabled"], true);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_new_detection_is_turned_on_unseen_only_where_its_replay_was_quiet() {
    let (data, packs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    packs_with_sshd(packs.path());
    let mut config = config(data.path(), packs.path());
    config.apply_what_only_adds = true;
    let server = start(config).await.unwrap();
    let client = Client::new(&server);

    // Nothing stored: nothing is known of how often it would fire.
    let unseen = client.propose("unseen", NO_SUCH_USER, cases()).await;
    assert_eq!(unseen["state"], "waiting", "{unseen}");
    assert_eq!(unseen["tier"], "adds");
    assert!(
        unseen["why"].as_str().unwrap().contains("read no events"),
        "{unseen}"
    );

    // Something stored, and it fires on little of it: on at once.
    client.sshd("web-1", &LINES).await;
    client.wait_for("sshd", 4).await;
    let quiet = client.propose("no_such_user", NO_SUCH_USER, cases()).await;
    assert_eq!(quiet["state"], "accepted", "{quiet}");
    assert_eq!(quiet["decided_by"], "helios");
    assert_eq!(quiet["applied"], "now");
    assert!(
        quiet["next"]
            .as_str()
            .unwrap()
            .contains("the detection is on")
    );
    let on = client.detection("sshd/no_such_user").await;
    assert_eq!(on["enabled"], true, "{on}");
    assert_eq!(on["decided"]["by"], "helios");
    client.sshd("web-1", &LINES[2..3]).await;
    client.wait_for("signals", 1).await;

    // One that would have fired more than a thousand times in a day waits
    // for a person.
    let many: Vec<&str> = std::iter::repeat_n(LINES[1], 1100).collect();
    client.sshd("web-1", &many).await;
    client.wait_for("sshd", 1105).await;
    let loud = NO_SUCH_USER.replace("status_detail: no such user", "user.name: jo");
    let cases = json!([
        {"name": "jo logs in", "record": format!("<38>Dec 31 03:00:02 web-1 sshd[814]: {}", LINES[1]), "fires": true},
        {"name": "root logs in", "record": format!("<38>Dec 31 03:00:02 web-1 sshd[814]: {}", LINES[0]), "fires": false},
    ]);
    let loud = client.propose("jo", &loud, cases).await;
    assert_eq!(loud["state"], "waiting", "{loud}");
    assert_eq!(loud["tier"], "adds");
    let why = loud["why"].as_str().unwrap();
    assert!(why.contains("it would have made 1101 signals on"), "{why}");
    assert!(why.contains("more than the 1000 a day"), "{why}");
    assert_eq!(client.detection("sshd/jo").await, Value::Null);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_proposed_mapping_keeps_its_pack_s_rules_and_says_which_it_would_break() {
    let (data, packs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let pack = packs_with_sshd(packs.path());
    let server = start(config(data.path(), packs.path())).await.unwrap();
    let client = Client::new(&server);
    client.sshd("web-1", &LINES).await;
    client.wait_for("sshd", 4).await;
    // A detection of the pack is on.
    let replay = json!({"from": "2000-01-01T00:00:00Z", "to": "2100-01-01T00:00:00Z", "by": "sam"});
    let (status, _) = client
        .post("/v1/detections/sshd/root_login_accepted/replay", replay)
        .await;
    assert_eq!(status, 200);
    let (status, _) = client
        .post(
            "/v1/detections/sshd/root_login_accepted/enable",
            json!({"by": "sam", "note": ""}),
        )
        .await;
    assert_eq!(status, 200);

    let mapping = std::fs::read_to_string(pack.join("sshd.vrl")).unwrap();
    let samples: Vec<Value> =
        serde_json::from_slice(&std::fs::read(pack.join("samples/sshd.json")).unwrap()).unwrap();
    let samples: Vec<Value> = samples
        .into_iter()
        .map(|mut sample| {
            sample.as_object_mut().unwrap().remove("event");
            sample
        })
        .collect();
    let propose = |mapping: String| {
        client.tool(
            "propose_mapping",
            json!({
                "dataset": "sshd",
                "description": "OpenSSH server",
                "rationale": "As it was.",
                "format": "syslog",
                "mapping": mapping,
                "samples": samples,
                "personal": ["user.name", "src_endpoint.ip"],
                "index": ["user.name", "src_endpoint.ip"],
                "syslog_app": ["sshd", "sshd-session"],
            }),
        )
    };

    // A mapping that would stop a rule doing as its cases say is a change,
    // whatever else it does, and says which rule.
    let (breaks, failed) = propose(format!("{mapping}\n.status_id = 99\n")).await;
    assert!(!failed, "{breaks}");
    assert_eq!(breaks["state"], "waiting", "{breaks}");
    assert_eq!(breaks["tier"], "changes");
    let why = breaks["why"].as_str().unwrap();
    assert!(why.contains("rules do not do as their cases say"), "{why}");
    assert!(why.contains("root_login_accepted"), "{why}");

    // The same mapping again: the rules are tried with it, and all pass.
    let (same, failed) = propose(mapping).await;
    assert!(!failed, "{same}");
    assert_eq!(same["state"], "waiting", "{same}");
    assert_eq!(same["tier"], "adds", "{same}");
    let rules = same["trial"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 2);
    assert!(
        rules.iter().all(|rule| rule["failures"] == json!([])),
        "{rules:?}"
    );
    assert_eq!(rules[0]["name"], "root_login_accepted");
    assert_eq!(rules[0]["runs_on"], json!(["sshd"]));

    // Accepted, the pack that takes the old one's place has its rules and
    // what it says of the dataset for rules; and the detection is still on.
    let (status, accepted) = client.decide(same["id"].as_str().unwrap(), "accept").await;
    assert_eq!(status, 200, "{accepted}");
    assert!(pack.join("rules/root_login_accepted.yml").exists());
    assert!(pack.join("rules/too_many_attempts.json").exists());
    let manifest = std::fs::read_to_string(pack.join("pack.toml")).unwrap();
    assert!(manifest.contains("version = \"2\""), "{manifest}");
    assert!(manifest.contains("logsource"), "{manifest}");
    assert!(manifest.contains("service = \"auth\""), "{manifest}");
    let on = client.detection("sshd/root_login_accepted").await;
    assert_eq!(on["enabled"], true, "{on}");
    assert_eq!(on["runs_on"], json!(["sshd"]));
    client.sshd("web-1", &LINES[..1]).await;
    client.wait_for("signals", 1).await;
    server.shutdown().await.unwrap();
}
