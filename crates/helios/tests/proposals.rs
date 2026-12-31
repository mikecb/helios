//! Proposals end to end, with the real program trying each one out: an
//! agent proposes a mapping over MCP, Helios tries it in a process of its
//! own, a person decides, and records go by it without a restart.

use std::path::{Path, PathBuf};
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

/// A directory of packs holding the one for sshd, as the repository has it.
fn packs_with_sshd(dir: &Path) {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs/sshd");
    let to = dir.join("sshd");
    std::fs::create_dir_all(to.join("samples")).unwrap();
    for file in ["pack.toml", "sshd.vrl", "samples/sshd.json"] {
        std::fs::copy(from.join(file), to.join(file)).unwrap();
    }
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

    async fn post(&self, path: &str, body: String) -> (u16, Value) {
        let request = self
            .http
            .post(format!("{}{path}", self.base))
            .header("content-type", "application/json")
            .body(body);
        self.send(request).await
    }

    async fn get(&self, path: &str) -> (u16, Value) {
        self.send(self.http.get(format!("{}{path}", self.base)))
            .await
    }

    async fn ingest(&self, dataset: &str, body: &str) {
        let request = self
            .http
            .post(format!("{}/v1/ingest/{dataset}", self.base))
            .body(body.to_string());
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

    /// Waits until a count is what it should be: records are made rows a
    /// moment after they are acknowledged.
    async fn wait_for(&self, sql: &str, n: i64) {
        let mut found = -1;
        for _ in 0..300 {
            found = self.query(sql).await[0]["n"].as_i64().unwrap();
            if found == n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{sql}: expected {n}, found {found}");
    }

    /// Calls a tool over MCP. Gives what it gave, and whether it failed.
    async fn tool(&self, name: &str, arguments: Value) -> (Value, bool) {
        let message = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        });
        let (status, answer) = self.post("/mcp", message.to_string()).await;
        assert_eq!(status, 200, "{answer}");
        let result = &answer["result"];
        assert!(result.is_object(), "{name}: {answer}");
        (
            result["structuredContent"].clone(),
            result["isError"].as_bool().unwrap(),
        )
    }

    async fn propose(&self, dataset: &str, mapping: &str, samples: Value) -> Value {
        let (gave, failed) = self
            .tool(
                "propose_mapping",
                json!({
                    "dataset": dataset,
                    "description": "A door that says who came in",
                    "rationale": "The records name a person and a door.",
                    "mapping": mapping,
                    "samples": samples,
                }),
            )
            .await;
        assert!(!failed, "{gave}");
        gave
    }

    async fn decide(&self, id: &str, which: &str) -> (u16, Value) {
        let body = json!({"by": "sam", "note": "read it"}).to_string();
        self.post(&format!("/v1/proposals/{id}/{which}"), body)
            .await
    }
}

/// Sends syslog messages to the listener, on one connection.
async fn syslog(server: &Running, lines: &str) {
    use tokio::io::AsyncWriteExt;
    let mut tcp = tokio::net::TcpStream::connect(server.syslog_tcp.unwrap())
        .await
        .unwrap();
    tcp.write_all(lines.as_bytes()).await.unwrap();
    tcp.shutdown().await.unwrap();
}

/// Who came in, and nothing else.
const FIRST: &str = r#"
if exists(.record.who) {
    .class_uid = 3002
    .activity_id = 1
    .user.name = del(.record.who)
}
"#;

/// The door too.
const MORE: &str = r#"
if exists(.record.who) {
    .class_uid = 3002
    .activity_id = 1
    .user.name = del(.record.who)
    .dst_endpoint.name = del(.record.door)
}
"#;

/// The name in capitals: what is seen is altered.
const OTHER: &str = r#"
if exists(.record.who) {
    .class_uid = 3002
    .activity_id = 1
    .user.name = upcase(string!(del(.record.who)))
}
"#;

fn samples() -> Value {
    json!([
        {"name": "someone comes in", "record": {"who": "jo", "door": "north"}},
        {"name": "the door reports its battery", "record": {"battery": 71}},
    ])
}

const DOOR_RECORDS: &str = "{\"who\":\"jo\",\"door\":\"north\"}\n\
    {\"who\":\"sam\",\"door\":\"south\"}\n\
    {\"battery\":70}\n";

#[tokio::test]
async fn a_mapping_is_proposed_tried_decided_and_taken_up() {
    let (data, packs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    packs_with_sshd(packs.path());
    let server = start(config(data.path(), packs.path())).await.unwrap();
    let client = Client::new(&server);
    client.ingest("door", DOOR_RECORDS).await;
    client
        .wait_for(
            "SELECT count(*) AS n FROM records WHERE dataset = 'door'",
            3,
        )
        .await;

    // What does not compile is refused, and its author is told why, without
    // being told where Helios keeps things.
    let refused = client.propose("door", ".class_uid = \n", samples()).await;
    assert_eq!(refused["state"], "refused");
    assert_eq!(refused["id"], "p000001");
    let why = refused["why"].as_str().unwrap();
    assert!(why.contains("does not compile"), "{why}");
    assert!(!why.contains(data.path().to_str().unwrap()), "{why}");
    assert!(refused["next"].as_str().unwrap().contains("propose again"));
    // So is what makes an event of none of its samples.
    let refused = client
        .propose("door", ".message = \"seen\"\n", samples())
        .await;
    assert_eq!(refused["state"], "refused");
    assert!(refused["why"].as_str().unwrap().contains("Base Event"));
    // And what is not a proposal at all fails as a call.
    for (arguments, says) in [
        (
            json!({"dataset": "door", "rationale": "", "mapping": FIRST}),
            "samples",
        ),
        (
            json!({"dataset": "Door", "rationale": "", "mapping": FIRST, "samples": samples()}),
            "a dataset's name",
        ),
        (
            json!({"dataset": "records", "rationale": "", "mapping": FIRST, "samples": samples()}),
            "a name Helios keeps",
        ),
        (
            json!({"dataset": "door", "rationale": "", "mapping": FIRST, "samples": []}),
            "1 to 50 samples",
        ),
        (
            json!({"dataset": "door", "rationale": "", "mapping": FIRST, "samples": samples(),
                "syslog_app": ["sshd"]}),
            "the dataset sshd's",
        ),
        (
            json!({"dataset": "door", "rationale": "", "mapping": FIRST, "samples": samples(),
                "tier": "adds"}),
            "tier",
        ),
    ] {
        let (gave, failed) = client.tool("propose_mapping", arguments.clone()).await;
        assert!(failed, "{arguments}");
        assert!(gave["message"].as_str().unwrap().contains(says), "{gave}");
    }

    // A mapping for a dataset that has none: tried on its samples and on
    // what the dataset has lately sent.
    let proposed = client.propose("door", FIRST, samples()).await;
    let id = proposed["id"].as_str().unwrap().to_string();
    assert_eq!(proposed["state"], "waiting", "{proposed}");
    assert_eq!(proposed["tier"], "adds");
    assert_eq!(
        (proposed["pack"].clone(), proposed["version"].clone()),
        (json!("door"), json!("1"))
    );
    assert_eq!(proposed["by"], "mcp");
    let tried = &proposed["trial"]["datasets"][0];
    assert_eq!(tried["samples"][0]["event"]["user"]["name"], "jo");
    assert_eq!(tried["samples"][0]["mapped"], true);
    assert_eq!(tried["samples"][1]["mapped"], false);
    assert_eq!(tried["recent"]["records"], 3);
    assert_eq!(tried["recent"]["events"], 2);
    assert_eq!(tried["recent"]["classes"]["3002"], 2);
    assert!(tried["change"].is_null());
    // Nothing has changed yet.
    assert!(!packs.path().join("door").exists());
    let (gave, _) = client.tool("list_datasets", json!({})).await;
    let door = gave["datasets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["dataset"] == "door")
        .unwrap();
    assert_eq!(door["mapped"], false);

    // It is listed, and read in full with its pack.
    let (gave, _) = client
        .tool("list_proposals", json!({"state": "waiting"}))
        .await;
    assert_eq!(gave["proposals"].as_array().unwrap().len(), 1);
    assert_eq!(gave["proposals"][0]["id"], id.as_str());
    let (gave, _) = client
        .tool("list_proposals", json!({"state": "refused"}))
        .await;
    assert_eq!(gave["proposals"].as_array().unwrap().len(), 2);
    let (full, _) = client.tool("get_proposal", json!({"id": id})).await;
    assert_eq!(full["pack_files"]["mapping.vrl"], FIRST);
    assert!(
        full["pack_files"]["pack.toml"]
            .as_str()
            .unwrap()
            .contains("name = \"door\"")
    );
    assert_eq!(
        full["pack_files"]["samples"][0]["event"]["user"]["name"],
        "jo"
    );
    let (gave, failed) = client
        .tool("get_proposal", json!({"id": "../../etc"}))
        .await;
    assert!(failed);
    assert_eq!(gave["error"], "not_found");
    let (status, listed) = client.get("/v1/proposals").await;
    assert_eq!((status, listed.as_array().unwrap().len()), (200, 3));
    assert!(listed[0]["trial"].is_null());
    // No tool decides.
    let (_, answer) = client
        .post(
            "/mcp",
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string(),
        )
        .await;
    let names: Vec<&str> = answer["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"propose_mapping"));
    assert!(
        !names
            .iter()
            .any(|n| n.contains("accept") || n.contains("decide")),
        "{names:?}"
    );

    // A person accepts it. The pack is among the packs, and passes its own
    // samples as any pack does.
    let (status, decided) = client.decide(&id, "accept").await;
    assert_eq!(status, 200, "{decided}");
    assert_eq!(decided["state"], "accepted");
    assert_eq!(decided["decided_by"], "sam");
    assert_eq!(decided["applied"], "now");
    let tested = std::process::Command::new(HELIOS)
        .args(["pack", "test"])
        .arg(packs.path().join("door"))
        .output()
        .unwrap();
    assert!(
        tested.status.success(),
        "{}",
        String::from_utf8_lossy(&tested.stdout)
    );
    // It is decided once.
    let (status, again) = client.decide(&id, "reject").await;
    assert_eq!((status, again["code"].clone()), (409, json!("not_waiting")));
    let (status, _) = client.decide("p999999", "accept").await;
    assert_eq!(status, 404);

    // Records go by it from now on, with no restart. Those that came
    // before stay where they were.
    client.ingest("door", DOOR_RECORDS).await;
    client.wait_for("SELECT count(*) AS n FROM door", 3).await;
    let rows = client
        .query("SELECT \"user\".name AS who FROM door WHERE class_uid = 3002 ORDER BY who")
        .await;
    assert_eq!(rows, [json!({"who": "jo"}), json!({"who": "sam"})]);
    client
        .wait_for(
            "SELECT count(*) AS n FROM records WHERE dataset = 'door'",
            3,
        )
        .await;
    // And sshd goes on as it did.
    client.ingest("sshd", "<38>Dec 31 03:00:02 web-1 sshd[814]: Failed password for root from 203.0.113.9 port 4242 ssh2\n").await;
    client.wait_for("SELECT count(*) AS n FROM sshd", 1).await;

    // A second mapping that fills more and alters nothing only adds.
    let more = client.propose("door", MORE, samples()).await;
    assert_eq!(
        (more["state"].clone(), more["tier"].clone()),
        (json!("waiting"), json!("adds"))
    );
    assert_eq!(more["version"], "2");
    let change = &more["trial"]["datasets"][0]["change"];
    // The three records since, and the two samples the first was accepted on.
    assert_eq!(change["records"], 5);
    assert_eq!(change["added"]["dst_endpoint.name"], 3);
    assert_eq!(change["altered"], json!({}));
    // One that alters what is seen is said to, and takes the other's place
    // in the queue: one proposer has one proposal waiting for a dataset.
    let other = client.propose("door", OTHER, samples()).await;
    assert_eq!(
        (other["state"].clone(), other["tier"].clone()),
        (json!("waiting"), json!("changes"))
    );
    assert_eq!(
        other["trial"]["datasets"][0]["change"]["altered"]["user.name"],
        3
    );
    assert!(
        other["why"].as_str().unwrap().contains("alters 1 columns"),
        "{}",
        other["why"]
    );
    let (_, replaced) = client
        .get(&format!("/v1/proposals/{}", more["id"].as_str().unwrap()))
        .await;
    assert_eq!(replaced["state"], "replaced");

    // A proposal is good for the pack it was tried against. If that pack
    // changes under it, what the trial found is no longer what would happen.
    let mapping = packs.path().join("door/mapping.vrl");
    let was = std::fs::read_to_string(&mapping).unwrap();
    std::fs::write(&mapping, format!("{was}\n# edited by hand\n")).unwrap();
    let other_id = other["id"].as_str().unwrap();
    let (status, stale) = client.decide(other_id, "accept").await;
    assert_eq!(
        (status, stale["code"].clone()),
        (409, json!("stale")),
        "{stale}"
    );
    std::fs::write(&mapping, was).unwrap();
    let (status, decided) = client.decide(other_id, "accept").await;
    assert_eq!(
        (status, decided["applied"].clone()),
        (200, json!("now")),
        "{decided}"
    );
    client
        .ingest("door", "{\"who\":\"jo\",\"door\":\"north\"}\n")
        .await;
    client.wait_for("SELECT count(*) AS n FROM door", 4).await;
    let rows = client
        .query("SELECT \"user\".name AS who FROM door WHERE \"user\".name = 'JO'")
        .await;
    assert_eq!(rows.len(), 1);
    assert!(
        std::fs::read_to_string(packs.path().join("door/pack.toml"))
            .unwrap()
            .contains("version = \"2\"")
    );
    // Nothing half moved is left among the packs.
    let left: Vec<String> = std::fs::read_dir(packs.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .filter(|name| name.starts_with('.'))
        .collect();
    assert!(left.is_empty(), "{left:?}");

    // A person may say no.
    let third = client.propose("door", MORE, samples()).await;
    let (status, decided) = client.decide(third["id"].as_str().unwrap(), "reject").await;
    assert_eq!((status, decided["state"].clone()), (200, json!("rejected")));

    // Across a stop and a start: the table, the routes and every record
    // once, and the proposals as they stood.
    server.shutdown().await.unwrap();
    let server = start(config(data.path(), packs.path())).await.unwrap();
    let client = Client::new(&server);
    client.wait_for("SELECT count(*) AS n FROM door", 4).await;
    client
        .wait_for(
            "SELECT count(*) AS n FROM records WHERE dataset = 'door'",
            3,
        )
        .await;
    client.wait_for("SELECT count(*) AS n FROM sshd", 1).await;
    let (_, listed) = client.get("/v1/proposals").await;
    let states: Vec<&str> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["state"].as_str().unwrap())
        .collect();
    assert_eq!(
        states,
        [
            "rejected", "accepted", "replaced", "accepted", "refused", "refused"
        ]
    );
    // And the next proposal takes the next number.
    let next = client.propose("door", MORE, samples()).await;
    assert_eq!(next["id"], "p000007");
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn what_only_adds_sight_may_be_applied_without_waiting_and_nothing_else() {
    let (data, packs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut config = config(data.path(), packs.path());
    config.apply_what_only_adds = true;
    let server = start(config).await.unwrap();
    let client = Client::new(&server);

    // A dataset with no mapping gets one at once.
    let proposed = client.propose("door", FIRST, samples()).await;
    assert_eq!(proposed["state"], "accepted", "{proposed}");
    assert_eq!(proposed["decided_by"], "helios");
    assert_eq!(proposed["applied"], "now");
    assert!(
        proposed["next"]
            .as_str()
            .unwrap()
            .contains("without waiting")
    );
    client.ingest("door", DOOR_RECORDS).await;
    client.wait_for("SELECT count(*) AS n FROM door", 3).await;
    // So does one that fills more.
    let more = client.propose("door", MORE, samples()).await;
    assert_eq!(more["state"], "accepted", "{more}");
    // One that alters what is seen waits for a person, whatever Helios is set to.
    let other = client.propose("door", OTHER, samples()).await;
    assert_eq!(
        (other["state"].clone(), other["tier"].clone()),
        (json!("waiting"), json!("changes"))
    );
    assert!(other["decided_by"].is_null());
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_syslog_programs_records_are_what_its_mapping_is_tried_on() {
    let (data, packs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut config = config(data.path(), packs.path());
    config.syslog_tcp = Some("127.0.0.1:0".parse().unwrap());
    let server = start(config).await.unwrap();
    let client = Client::new(&server);
    syslog(
        &server,
        "<38>Dec 31 03:00:00 gate doord[7]: opened by jo\n\
         <38>Dec 31 03:00:01 gate doord[7]: opened by sam\n\
         <38>Dec 31 03:00:02 gate cron[1]: doord is mentioned here and is not the program\n",
    )
    .await;
    client
        .wait_for("SELECT count(*) AS n FROM records", 3)
        .await;
    let mapping = r#"
m, err = parse_regex(string!(.record.message), r'^opened by (?P<who>\S+)$')
if err == null {
    .class_uid = 3002
    .activity_id = 1
    .user.name = m.who
}
"#;
    let (proposed, failed) = client
        .tool(
            "propose_mapping",
            json!({
                "dataset": "door", "rationale": "", "mapping": mapping, "format": "syslog",
                "syslog_app": ["doord"],
                "samples": [{"name": "opened", "record": "<38>Dec 31 03:00:00 gate doord[7]: opened by jo"}],
            }),
        )
        .await;
    assert!(!failed, "{proposed}");
    assert_eq!(proposed["state"], "waiting", "{proposed}");
    // The two doord wrote, and not the one that only names it.
    assert_eq!(proposed["trial"]["datasets"][0]["recent"]["records"], 2);
    assert_eq!(proposed["trial"]["datasets"][0]["recent"]["events"], 2);

    // Accepted, the program's messages go to the dataset's table.
    let (status, decided) = client
        .decide(proposed["id"].as_str().unwrap(), "accept")
        .await;
    assert_eq!(
        (status, decided["applied"].clone()),
        (200, json!("now")),
        "{decided}"
    );
    syslog(&server, "<38>Dec 31 03:00:03 gate doord[7]: opened by jo\n").await;
    client.wait_for("SELECT count(*) AS n FROM door", 1).await;
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn no_record_is_lost_or_kept_twice_when_a_pack_is_taken_up_under_load() {
    let (data, packs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let server = start(config(data.path(), packs.path())).await.unwrap();
    let client = Client::new(&server);
    client.ingest("door", "{\"who\":\"jo\",\"n\":-1}\n").await;
    let proposed = client.propose("door", FIRST, samples()).await;
    let id = proposed["id"].as_str().unwrap().to_string();

    // Records keep arriving, each with a number of its own, while the pack
    // is accepted, and for a while after.
    let sender = {
        let (http, base) = (client.http.clone(), client.base.clone());
        tokio::spawn(async move {
            let mut sent = 0;
            for batch in 0..120 {
                let body: String = (0..25)
                    .map(|i| format!("{{\"who\":\"jo\",\"n\":{}}}\n", batch * 25 + i))
                    .collect();
                let response = http
                    .post(format!("{base}/v1/ingest/door"))
                    .body(body)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), 200);
                sent += 25;
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            sent
        })
    };
    // Once some have been made rows by the routes there were.
    for _ in 0..500 {
        let so_far = client
            .query("SELECT count(*) AS n FROM records WHERE dataset = 'door'")
            .await[0]["n"]
            .as_i64()
            .unwrap();
        if so_far > 25 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let (status, decided) = client.decide(&id, "accept").await;
    assert_eq!(
        (status, decided["applied"].clone()),
        (200, json!("now")),
        "{decided}"
    );
    let sent: i64 = sender.await.unwrap();

    // Every record is in one place or the other, once.
    let everywhere = "SELECT count(*) AS n, count(DISTINCT n) AS d FROM (\
        SELECT json_get(raw, 'n') AS n FROM records WHERE dataset = 'door' \
        UNION ALL SELECT json_get(raw_data, 'n') AS n FROM door)";
    client
        .wait_for(
            &everywhere.replace("count(*) AS n, count(DISTINCT n) AS d", "count(*) AS n"),
            sent + 1,
        )
        .await;
    let counted = client.query(everywhere).await;
    assert_eq!(
        (counted[0]["n"].clone(), counted[0]["d"].clone()),
        (json!(sent + 1), json!(sent + 1))
    );
    // Some went each way: the pack was taken up while they were arriving.
    let before = client
        .query("SELECT count(*) AS n FROM records WHERE dataset = 'door'")
        .await[0]["n"]
        .as_i64()
        .unwrap();
    assert!(
        before > 1 && before < sent,
        "{before} of {sent} came before the pack"
    );

    // And after a stop with no warning, with rows still only in the log.
    server.abort();
    let server = start(config(data.path(), packs.path())).await.unwrap();
    let client = Client::new(&server);
    let counted = client.query(everywhere).await;
    assert_eq!(
        (counted[0]["n"].clone(), counted[0]["d"].clone()),
        (json!(sent + 1), json!(sent + 1))
    );
    let still = client
        .query("SELECT count(*) AS n FROM records WHERE dataset = 'door'")
        .await[0]["n"]
        .as_i64()
        .unwrap();
    assert_eq!(still, before);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn an_accepted_pack_that_cannot_be_gone_by_is_not_left_among_the_packs() {
    let (data, packs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut config = config(data.path(), packs.path());
    config.syslog_tcp = Some("127.0.0.1:0".parse().unwrap());
    let server = start(config).await.unwrap();
    let client = Client::new(&server);
    let propose = |dataset: &'static str| {
        client.tool(
            "propose_mapping",
            json!({
                "dataset": dataset, "rationale": "", "format": "syslog",
                "mapping": ".class_uid = 3002\n.activity_id = 1\n",
                "syslog_app": ["doord"],
                "samples": [{"name": "opened", "record": "<38>Dec 31 03:00:00 gate doord[7]: opened"}],
            }),
        )
    };
    // Two datasets ask for the same program's messages while neither has them.
    let (door, _) = propose("door").await;
    let (gate, _) = propose("gate").await;
    assert_eq!(
        (door["state"].clone(), gate["state"].clone()),
        (json!("waiting"), json!("waiting"))
    );
    let (door, gate) = (door["id"].as_str().unwrap(), gate["id"].as_str().unwrap());

    // While a pack among the packs is broken, none can be taken up. The
    // accepted one is taken back out, and the proposal waits as it did.
    let broken = packs.path().join("broken");
    std::fs::create_dir_all(&broken).unwrap();
    std::fs::write(broken.join("pack.toml"), "name = ").unwrap();
    let (status, said) = client.decide(door, "accept").await;
    assert_eq!(status, 500, "{said}");
    assert!(
        said["error"]
            .as_str()
            .unwrap()
            .contains("the packs are as they were"),
        "{said}"
    );
    assert!(!packs.path().join("door").exists());
    let (_, still) = client.get(&format!("/v1/proposals/{door}")).await;
    assert_eq!(still["state"], "waiting");
    std::fs::remove_dir_all(&broken).unwrap();

    // Mended, it is accepted; and the other, which asked for what is now
    // taken, is not.
    let (status, said) = client.decide(door, "accept").await;
    assert_eq!(
        (status, said["applied"].clone()),
        (200, json!("now")),
        "{said}"
    );
    let (status, said) = client.decide(gate, "accept").await;
    assert_eq!(
        (status, said["code"].clone()),
        (409, json!("stale")),
        "{said}"
    );
    assert!(
        said["error"]
            .as_str()
            .unwrap()
            .contains("the program doord is the dataset door's")
    );
    assert!(!packs.path().join("gate").exists());
    // Helios starts again with what is there.
    server.shutdown().await.unwrap();
    let server = start(self::config(data.path(), packs.path()))
        .await
        .unwrap();
    server.shutdown().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn a_trial_that_does_not_finish_is_a_refusal_and_not_a_wait() {
    use std::os::unix::fs::PermissionsExt;
    let (data, packs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let scripts = tempfile::tempdir().unwrap();
    let script = |name: &str, body: &str| {
        let path = scripts.path().join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    };
    for (trier, says) in [
        (script("slow", "exec /bin/sleep 30"), "ran out of time"),
        (script("dies", "kill -9 $$"), "it was stopped"),
        (script("babbles", "echo not json"), "could not be read"),
        (scripts.path().join("absent"), "could not be started"),
    ] {
        let mut config = config(data.path(), packs.path());
        config.trier = Some(trier);
        config.trial_timeout = Duration::from_millis(500);
        let server = start(config).await.unwrap();
        let client = Client::new(&server);
        let refused = client.propose("door", FIRST, samples()).await;
        assert_eq!(refused["state"], "refused", "{refused}");
        assert!(
            refused["why"].as_str().unwrap().contains(says),
            "{}",
            refused["why"]
        );
        server.shutdown().await.unwrap();
    }
    // With nothing to try a pack with, nothing can be proposed.
    let mut config = config(data.path(), packs.path());
    config.trier = None;
    let server = start(config).await.unwrap();
    let client = Client::new(&server);
    let (gave, failed) = client
        .tool(
            "propose_mapping",
            json!({"dataset": "door", "rationale": "", "mapping": FIRST, "samples": samples()}),
        )
        .await;
    assert!(failed);
    assert_eq!(gave["error"], "unavailable");
    server.shutdown().await.unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn the_trial_holds_itself_to_its_limits() {
    // Asked to try a pack with less memory than it takes to start a thread,
    // the process is stopped, and does not go on without the limit.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("pack.toml"),
        "name = \"door\"\nversion = \"1\"\nocsf = \"1.9.0\"\n[[dataset]]\nname = \"door\"\nmapping = \"m.vrl\"\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("m.vrl"), FIRST).unwrap();
    let run = |memory: &str| {
        std::process::Command::new(HELIOS)
            .args(["pack", "try"])
            .arg(dir.path())
            .args(["--memory-mb", memory])
            .output()
            .unwrap()
    };
    let tried = run("2048");
    assert!(
        tried.status.success(),
        "{}",
        String::from_utf8_lossy(&tried.stderr)
    );
    let said: Value = serde_json::from_slice(&tried.stdout).unwrap();
    assert_eq!(said["trial"]["pack"], "door");
    let starved = run("8");
    assert!(!starved.status.success());
    // What cannot be loaded is an answer, not a failure of the command.
    std::fs::write(dir.path().join("m.vrl"), ".class_uid = \n").unwrap();
    let tried = run("2048");
    assert!(tried.status.success());
    let said: Value = serde_json::from_slice(&tried.stdout).unwrap();
    assert!(
        said["refused"]
            .as_str()
            .unwrap()
            .contains("does not compile")
    );
}
