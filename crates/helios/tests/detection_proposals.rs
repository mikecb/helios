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
    assert_eq!(
        ids,
        [
            "sshd/many_names_tried",
            "sshd/password_guessed_then_login",
            "sshd/root_from_several_addresses",
            "sshd/root_login_accepted",
            "sshd/too_many_attempts"
        ]
    );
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
    let other = NO_SUCH_USER.replace("    class_uid: 3002\n", "");
    assert_ne!(other, NO_SUCH_USER);
    let again = client.propose("no_such_user", &other, cases()).await;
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
    // Without its planted attacks, which are the next test's: what is shown
    // here is a rule's own cases.
    std::fs::remove_dir_all(pack.join("attacks")).unwrap();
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
    assert_eq!(rules.len(), 5);
    assert!(
        rules.iter().all(|rule| rule["failures"] == json!([])),
        "{rules:?}"
    );
    // One of them is on what a derivation makes, and is tried with the
    // proposed mapping as the others are.
    assert_eq!(rules[0]["name"], "many_names_tried");
    assert_eq!(rules[0]["runs_on"], json!(["sshd.names_tried"]));
    // And one a Sigma correlation, on the count it is read as.
    assert_eq!(rules[2]["name"], "root_from_several_addresses");
    assert_eq!(
        rules[2]["runs_on"],
        json!(["sshd.root_from_several_addresses"])
    );
    // One on a sequence, which reads what another derivation makes.
    assert_eq!(rules[1]["name"], "password_guessed_then_login");
    assert_eq!(rules[1]["runs_on"], json!(["sshd.guessed_then_in"]));
    assert_eq!(rules[3]["name"], "root_login_accepted");
    assert_eq!(rules[3]["runs_on"], json!(["sshd"]));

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

/// The sshd pack's mapping and samples, as `propose_mapping` takes them.
fn sshd_mapping(pack: &Path, mapping: String) -> Value {
    let samples: Vec<Value> =
        serde_json::from_slice(&std::fs::read(pack.join("samples/sshd.json")).unwrap()).unwrap();
    let samples: Vec<Value> = samples
        .into_iter()
        .map(|mut sample| {
            sample.as_object_mut().unwrap().remove("event");
            sample
        })
        .collect();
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
    })
}

#[tokio::test]
async fn what_would_lose_a_planted_attack_is_refused_before_a_person_sees_it() {
    let (data, packs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let pack = packs_with_sshd(packs.path());
    // An attack of this estate's own, which names no rule that must catch
    // it: root gets in with a key, from somewhere else.
    let with_a_key = "<38>Dec 31 05:00:11 web-1 sshd[990]: Accepted publickey for root from \
                      192.0.2.77 port 4250 ssh2: ED25519 SHA256:abc";
    std::fs::write(
        pack.join("attacks/root_with_a_key.json"),
        json!({"title": "Root got in with a key", "techniques": ["T1078.003"],
            "records": [{"record": with_a_key}]})
        .to_string(),
    )
    .unwrap();
    let server = start(config(data.path(), packs.path())).await.unwrap();
    let client = Client::new(&server);
    client.sshd("web-1", &LINES).await;
    client.wait_for("sshd", 4).await;

    // The planted attacks, and what would see each. Nothing is on.
    let (status, all) = client.get("/v1/attacks").await;
    assert_eq!(status, 200, "{all}");
    let attacks = all["attacks"].as_array().unwrap();
    let ids: Vec<&str> = attacks.iter().map(|a| a["id"].as_str().unwrap()).collect();
    assert_eq!(
        ids,
        [
            "sshd/key_used_from_a_new_address",
            "sshd/names_guessed_one_at_a_time",
            "sshd/root_password_guessed",
            "sshd/root_with_a_key",
        ]
    );
    let guessed = &attacks[2];
    assert_eq!(guessed["caught_by"], json!([]));
    // One of the three a rule on a sequence: the failures, then the login.
    assert_eq!(
        guessed["would_be_caught_by"],
        json!([
            "sshd/password_guessed_then_login",
            "sshd/root_login_accepted",
            "sshd/too_many_attempts"
        ])
    );
    assert_eq!(
        (&guessed["records"], &guessed["datasets"]),
        (&json!(7), &json!(["sshd"]))
    );
    assert!(
        attacks[0]["out_of_reach"]
            .as_str()
            .unwrap()
            .contains("usual for each user")
    );
    assert_eq!(attacks[0]["would_be_caught_by"], json!([]));
    // The same over MCP, with the records an attack left under a name that
    // says whose words they are.
    let (listed, failed) = client
        .tool("list_attacks", json!({"dataset": "sshd"}))
        .await;
    assert!(!failed, "{listed}");
    assert_eq!(listed["attacks"].as_array().unwrap().len(), 4);
    let (none, _) = client
        .tool("list_attacks", json!({"dataset": "door"}))
        .await;
    assert_eq!(none["attacks"], json!([]));
    let (one, failed) = client
        .tool("get_attack", json!({"id": "sshd/root_with_a_key"}))
        .await;
    assert!(!failed, "{one}");
    assert_eq!(one["untrusted_records"], json!([with_a_key]));
    assert!(one["records"].is_number());
    let (missing, failed) = client.tool("get_attack", json!({"id": "sshd/none"})).await;
    assert!(failed);
    assert_eq!(missing["error"], "not_found");

    // A replay says what a rule makes of the planted attacks, beside what
    // it found in what is stored.
    let (replayed, failed) = client
        .tool("replay_rule", json!({"rule": NO_SUCH_USER}))
        .await;
    assert!(!failed, "{replayed}");
    let planted = replayed["planted"].as_array().unwrap();
    assert_eq!(planted.len(), 4);
    assert_eq!(
        planted[1],
        json!({"attack": "sshd/names_guessed_one_at_a_time",
            "title": "One address tried a list of user names, one login each",
            "records": 16, "fired": 16})
    );
    assert_eq!(planted[2]["fired"], 0);
    // Stored events and signals do not count the planted ones.
    assert_eq!(
        (&replayed["events"], &replayed["signals"]),
        (&json!(4), &json!(1))
    );

    // A rule put in the place of one that is off loses nothing anyone had:
    // it waits as a change, though it would miss the key.
    let narrower = std::fs::read_to_string(pack.join("rules/root_login_accepted.yml"))
        .unwrap()
        .replace(
            "    user.name: root\n",
            "    user.name: root\n    src_endpoint.ip: 203.0.113.9\n",
        );
    assert!(narrower.contains("203.0.113.9"));
    let root_cases = json!([
        {"name": "root gets in from there", "record": format!("<38>Dec 31 03:00:02 web-1 sshd[814]: {}", LINES[0]), "fires": true},
        {"name": "jo gets in", "record": format!("<38>Dec 31 03:00:02 web-1 sshd[814]: {}", LINES[1]), "fires": false},
    ]);
    let while_off = client
        .propose("root_login_accepted", &narrower, root_cases.clone())
        .await;
    assert_eq!(
        (while_off["state"].clone(), while_off["tier"].clone()),
        (json!("waiting"), json!("changes")),
        "{while_off}"
    );
    assert!(
        while_off["why"].as_str().unwrap().contains(
            "of the 4 planted attacks for what it runs on it catches 1: sshd/root_password_guessed"
        ),
        "{while_off}"
    );
    let (status, _) = client
        .decide(while_off["id"].as_str().unwrap(), "reject")
        .await;
    assert_eq!(status, 200);

    // Turned on, the rule there is sees both attacks, and they are listed
    // as caught.
    let replay = json!({"from": "2000-01-01T00:00:00Z", "to": "2100-01-01T00:00:00Z", "by": "sam"});
    let (status, report) = client
        .post("/v1/detections/sshd/root_login_accepted/replay", replay)
        .await;
    assert_eq!(status, 200, "{report}");
    assert_eq!(
        report["planted"][3],
        json!({"attack": "sshd/root_with_a_key",
        "title": "Root got in with a key", "records": 1, "fired": 1})
    );
    let (status, _) = client
        .post(
            "/v1/detections/sshd/root_login_accepted/enable",
            json!({"by": "sam", "note": ""}),
        )
        .await;
    assert_eq!(status, 200);
    let rows = client
        .query("SELECT attack, caught_by, would_be_caught_by, out_of_reach IS NULL AS in_reach FROM attacks ORDER BY attack")
        .await;
    assert_eq!(
        rows[2],
        json!({"attack": "sshd/root_password_guessed", "caught_by": ["sshd/root_login_accepted"],
            "would_be_caught_by": ["sshd/password_guessed_then_login", "sshd/too_many_attempts"],
            "in_reach": true})
    );
    assert_eq!(rows[3]["caught_by"], json!(["sshd/root_login_accepted"]));
    assert_eq!(rows[0]["in_reach"], false);

    // As a person reads them.
    let url = format!("http://{}", server.http);
    let shown = tokio::task::spawn_blocking(move || {
        let output = Command::new(HELIOS)
            .args(["attack", "list", "--url", &url])
            .env_remove("HELIOS_TOKEN")
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8_lossy(&output.stdout).into_owned()
    })
    .await
    .unwrap();
    assert!(
        shown.contains("caught  sshd/root_password_guessed"),
        "{shown}"
    );
    assert!(
        shown.contains(
            "        caught by sshd/root_login_accepted\n        and would be by \
             sshd/password_guessed_then_login, sshd/too_many_attempts, which are off\n"
        ),
        "{shown}"
    );
    assert!(
        shown.contains("beyond  sshd/key_used_from_a_new_address"),
        "{shown}"
    );
    assert!(
        shown.ends_with(
            "4 planted attacks: 2 caught by a detection that is on, 1 that one could catch \
             and none does\n"
        ),
        "{shown}"
    );

    // Now the same narrower rule would take away sight of the key, which
    // the rule that is on has: refused, and nobody is asked.
    let lost = client
        .propose("root_login_accepted", &narrower, root_cases.clone())
        .await;
    assert_eq!(lost["state"], "refused", "{lost}");
    assert_eq!(
        lost["why"],
        "the planted attack sshd/root_with_a_key would be lost: sshd/root_login_accepted \
         catches it now, and with this no detection that is on would"
    );
    assert!(lost["tier"].is_null());
    // One that stops catching what its pack says it must is refused on
    // that, whatever is on.
    let elsewhere = narrower.replace("203.0.113.9", "192.0.2.77");
    let with_a_key_cases = json!([
        {"name": "root gets in with the key", "record": with_a_key, "fires": true},
        {"name": "jo gets in", "record": format!("<38>Dec 31 03:00:02 web-1 sshd[814]: {}", LINES[1]), "fires": false},
    ]);
    let lost = client
        .propose("root_login_accepted", &elsewhere, with_a_key_cases)
        .await;
    assert_eq!(lost["state"], "refused", "{lost}");
    assert_eq!(
        lost["why"],
        "the planted attack sshd/root_password_guessed would be lost: it is to be caught by \
         root_login_accepted, which fires on none of its records"
    );
    // A new rule beside it loses nothing.
    let beside = client.propose("no_such_user", NO_SUCH_USER, cases()).await;
    assert_eq!(beside["state"], "waiting", "{beside}");

    // A mapping with which the rule no longer sees either attack is
    // refused too. The same mapping again is not, and the pack that takes
    // the old one's place still has its attacks.
    let mapping = std::fs::read_to_string(pack.join("sshd.vrl")).unwrap();
    let (breaks, failed) = client
        .tool(
            "propose_mapping",
            sshd_mapping(&pack, format!("{mapping}\n.status_id = 99\n")),
        )
        .await;
    assert!(!failed, "{breaks}");
    assert_eq!(breaks["state"], "refused", "{breaks}");
    let why = breaks["why"].as_str().unwrap();
    assert!(
        why.contains("the planted attack sshd/root_password_guessed would be lost: it is to be caught by root_login_accepted"),
        "{why}"
    );
    assert!(
        why.contains("the planted attack sshd/root_with_a_key would be lost: sshd/root_login_accepted catches it now"),
        "{why}"
    );
    let (same, failed) = client
        .tool("propose_mapping", sshd_mapping(&pack, mapping))
        .await;
    assert!(!failed, "{same}");
    assert_eq!(same["state"], "waiting", "{same}");
    assert_eq!(same["trial"]["attacks"].as_array().unwrap().len(), 4);
    assert_eq!(
        same["trial"]["attacks"][3],
        json!({"name": "root_with_a_key", "caught_by": ["root_login_accepted"], "failures": []})
    );
    let (status, accepted) = client.decide(same["id"].as_str().unwrap(), "accept").await;
    assert_eq!(status, 200, "{accepted}");
    assert!(pack.join("attacks/root_with_a_key.json").exists());
    assert!(pack.join("attacks/root_password_guessed.json").exists());
    let (_, all) = client.get("/v1/attacks").await;
    assert_eq!(all["attacks"].as_array().unwrap().len(), 4);
    assert_eq!(
        all["attacks"][3]["caught_by"],
        json!(["sshd/root_login_accepted"])
    );
    server.shutdown().await.unwrap();
}
