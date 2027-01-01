//! Access by dataset end to end (DESIGN 14): where the file of people
//! says who reads each dataset, a query, a tool and a question of the
//! graph are answered to those who may read what they read, a derived
//! dataset is read by its own rule and not its source's, and what was
//! asked is a table of who asked what, about whom.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use helios_server::{Config, Running, start};
use serde_json::{Value, json};

const HELIOS: &str = env!("CARGO_BIN_EXE_helios");

const OPERATOR: &str = "operator-token-0123456789";
const ANA: &str = "ana-token-0123456789";
const BEN: &str = "ben-token-0123456789";
const RHEA: &str = "rhea-token-0123456789";

const WHO: &str = r#"
  {"name": "ana", "assigns": true, "is": ["user:ana"],
   "token_sha256": "4d9fb633a40bd967e2bd2f53eda8e8dd37ee6d079f10a73ee6f9f1c2b1f32238"},
  {"name": "ben",
   "token_sha256": "756581d42b75df83b36d39dc2634fff3d368bb318b08826b8fe8d56d9f7fdbce"},
  {"name": "rhea", "is": ["user:root", "user:rhea"],
   "token_sha256": "fa5e4dbe3e479f653c5ca6be31f99987b4eb9c03f9bc5d76c4d13661ecb6d2a7"}
"#;

/// ana leads, and reads everything and what was asked. ben reads what
/// sshd and the VPN sent and the signals. rhea reads what no rule names,
/// and so nothing a rule does name.
const RULES: &str = r#"{
  "sshd": ["ana", "ben"],
  "vpn": ["ana", "ben"],
  "okta": ["ana"],
  "sshd.names_tried": ["ana"],
  "signals": ["*"],
  "graph": ["ana"],
  "queries": ["ana"],
  "*": ["ana", "rhea"]
}"#;

fn config(data: &Path, packs: &Path, people: &Path) -> Config {
    let mut config = Config::new(data);
    config.http = "127.0.0.1:0".parse().unwrap();
    config.ingest.linger = Duration::from_millis(5);
    config.flush_interval = Duration::from_secs(3600);
    config.packs = Some(packs.to_path_buf());
    config.rings_interval = Duration::ZERO;
    config.token = Some(OPERATOR.to_string());
    config.people = Some(people.to_path_buf());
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

/// The sshd pack, with the names an address tried added up over a second
/// and told of two seconds after, and not over ten minutes.
fn packs_with_sshd(dir: &Path) {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs/sshd");
    let sshd = dir.join("sshd");
    copy_dir(&from, &sshd);
    let path = sshd.join("derivations/names_tried.yml");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("within: 10m\n"));
    std::fs::write(
        &path,
        text.replace("within: 10m\n", "within: 1s\nwait: 2s\n"),
    )
    .unwrap();
    // And its edges told of as soon.
    for file in [
        "address_to_host.yml",
        "user_to_host.yml",
        "user_from_address.yml",
    ] {
        let path = sshd.join("derivations").join(file);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, format!("{text}within: 1s\nwait: 2s\n")).unwrap();
    }
}

async fn helios(server: &Running, token: &str, args: &[&str]) -> (bool, String, String) {
    let url = format!("http://{}", server.http);
    let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
    let token = token.to_string();
    tokio::task::spawn_blocking(move || {
        let output = Command::new(HELIOS)
            .args(&args)
            .args(["--url", &url])
            .env("HELIOS_TOKEN", token)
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

async fn send(server: &Running, dataset: &str, format: &str, body: String) {
    let response = reqwest::Client::new()
        .post(format!(
            "http://{}/v1/ingest/{dataset}{format}",
            server.http
        ))
        .bearer_auth(OPERATOR)
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
}

/// What a query answers somebody: the status, and its rows or what it
/// said instead.
async fn ask(server: &Running, token: &str, sql: &str) -> (u16, Vec<Value>) {
    let response = reqwest::Client::new()
        .post(format!("http://{}/v1/query", server.http))
        .bearer_auth(token)
        .body(sql.to_string())
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let text = response.text().await.unwrap();
    let rows = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|_| panic!("{text}")))
        .collect();
    (status, rows)
}

/// How many rows a query gives somebody who may ask it.
async fn count(server: &Running, token: &str, sql: &str) -> usize {
    let (status, rows) = ask(server, token, sql).await;
    assert_eq!(status, 200, "{sql}: {rows:?}");
    rows.len()
}

/// What a query says to somebody it is refused.
async fn refused(server: &Running, token: &str, sql: &str) -> String {
    let (status, rows) = ask(server, token, sql).await;
    assert_eq!(status, 403, "{sql}: {rows:?}");
    rows[0]["error"].as_str().unwrap().to_string()
}

async fn get(server: &Running, token: &str, path: &str) -> (u16, Value) {
    let response = reqwest::Client::new()
        .get(format!("http://{}{path}", server.http))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

async fn post(server: &Running, token: &str, path: &str, body: Value) -> (u16, Value) {
    let response = reqwest::Client::new()
        .post(format!("http://{}{path}", server.http))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

/// One tool, called over MCP: whether it failed, and what it said.
async fn tool(server: &Running, token: &str, name: &str, arguments: Value) -> (bool, Value) {
    let asked = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    });
    let (status, answer) = post(server, token, "/mcp", asked).await;
    assert_eq!(status, 200, "{answer}");
    let result = &answer["result"];
    (
        result["isError"] == true,
        result["structuredContent"].clone(),
    )
}

async fn until_rows(server: &Running, sql: &str, n: usize) {
    let started = std::time::Instant::now();
    loop {
        let (status, rows) = ask(server, OPERATOR, sql).await;
        if status == 200 && rows.len() == n {
            return;
        }
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "{sql} never gave {n}: {status} {rows:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Six failed logins under six names from one address, then root let in.
async fn sshd_sends(server: &Running) {
    let now = chrono::Utc::now().format("%b %e %H:%M:%S");
    let mut lines: Vec<String> = ["ana", "ben", "cy", "dee", "eli", "fay"]
        .iter()
        .map(|user| {
            format!(
                "<38>{now} web-1 sshd[814]: Failed password for {user} from 203.0.113.9 port 4242 ssh2"
            )
        })
        .collect();
    lines.push(format!(
        "<38>{now} web-1 sshd[814]: Accepted publickey for root from 198.51.100.7 port 50112 ssh2"
    ));
    send(
        server,
        "sshd",
        "?format=text",
        format!("{}\n", lines.join("\n")),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dataset_is_read_by_those_its_rule_names_and_what_is_asked_is_kept() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    packs_with_sshd(packs.path());
    let people = data.path().join("people.json");
    std::fs::write(
        &people,
        format!(r#"{{"people": [{WHO}], "datasets": {RULES}}}"#),
    )
    .unwrap();
    let server = start(config(data.path(), packs.path(), &people))
        .await
        .unwrap();

    sshd_sends(&server).await;
    send(
        &server,
        "okta",
        "",
        "{\"actor\": \"root\", \"outcome\": \"FAILURE\"}\n".to_string(),
    )
    .await;
    send(
        &server,
        "vpn",
        "",
        "{\"user\": \"ben\"}\n{\"user\": \"cy\"}\n".to_string(),
    )
    .await;
    until_rows(&server, "SELECT 1 FROM sshd", 7).await;
    until_rows(&server, "SELECT 1 FROM records", 3).await;
    until_rows(
        &server,
        "SELECT 1 FROM sshd_names_tried WHERE helios.is_open = false",
        1,
    )
    .await;
    until_rows(&server, "SELECT 1 FROM edges LIMIT 1", 1).await;

    // ben reads what sshd sent, and not what was made of it: a derived
    // dataset is read by its own rule.
    assert_eq!(count(&server, BEN, "SELECT 1 FROM sshd").await, 7);
    assert_eq!(
        refused(&server, BEN, "SELECT count(*) FROM sshd_names_tried").await,
        "ben may not read sshd.names_tried"
    );
    assert!(count(&server, ANA, "SELECT 1 FROM sshd_names_tried").await >= 1);
    // Nor by way of a join, a subquery, or the halves a table is kept in.
    assert_eq!(
        refused(
            &server,
            BEN,
            "SELECT s.time FROM sshd s WHERE s.time <= \
             (SELECT max(time) FROM sshd_names_tried)"
        )
        .await,
        "ben may not read sshd.names_tried"
    );
    let (status, said) = ask(&server, BEN, "SELECT 1 FROM parts.sshd_committed").await;
    assert_eq!(status, 400, "{said:?}");
    let (status, said) = ask(&server, OPERATOR, "SELECT 1 FROM parts.records_buffered").await;
    assert_eq!(status, 400, "{said:?}");
    // The events are the events of the datasets one may read.
    let all = count(&server, OPERATOR, "SELECT 1 FROM events").await;
    assert!(all > 7, "{all}");
    assert_eq!(count(&server, ANA, "SELECT 1 FROM events").await, all);
    assert_eq!(count(&server, BEN, "SELECT 1 FROM events").await, 7);
    // rhea reads what no rule names: nothing sshd sent, and what was
    // made of it that has no rule of its own.
    assert_eq!(
        refused(&server, RHEA, "SELECT 1 FROM sshd").await,
        "rhea may not read sshd"
    );
    assert_eq!(
        count(&server, RHEA, "SELECT 1 FROM events").await,
        all - 7 - count(&server, ANA, "SELECT 1 FROM sshd_names_tried").await
    );
    // The records are the records of the datasets one may read.
    assert_eq!(count(&server, ANA, "SELECT 1 FROM records").await, 3);
    assert_eq!(count(&server, BEN, "SELECT 1 FROM records").await, 2);
    assert_eq!(
        count(&server, BEN, "SELECT 1 FROM records WHERE dataset = 'okta'").await,
        0
    );
    assert_eq!(
        count(
            &server,
            BEN,
            "SELECT 1 FROM records WHERE raw LIKE '%FAILURE%'"
        )
        .await,
        0
    );
    assert_eq!(count(&server, RHEA, "SELECT 1 FROM records").await, 0);
    // The graph is a dataset of its own, by any way in.
    assert_eq!(
        refused(&server, BEN, "SELECT 1 FROM edges").await,
        "ben may not read graph"
    );
    let (status, said) = get(&server, BEN, "/v1/graph/neighbours?entity=user:root").await;
    assert_eq!(status, 403, "{said}");
    assert_eq!(said["error"], "ben may not read graph");
    let (status, said) = get(&server, ANA, "/v1/graph/neighbours?entity=user:root").await;
    assert_eq!(status, 200, "{said}");
    let (status, _) = get(&server, BEN, "/v1/rings").await;
    assert_eq!(status, 403);
    let graph = json!({"entity": "user:root"});
    let (failed, said) = tool(&server, BEN, "graph_neighbours", graph.clone()).await;
    assert!(failed, "{said}");
    assert_eq!(said["error"], "not_allowed");
    assert_eq!(said["message"], "ben may not read graph");
    let (failed, said) = tool(&server, ANA, "graph_neighbours", graph).await;
    assert!(!failed, "{said}");

    // A tool is given a dataset its caller may read.
    let (failed, said) = tool(&server, BEN, "sample_records", json!({"dataset": "okta"})).await;
    assert!(failed, "{said}");
    assert_eq!(said["message"], "ben may not read okta");
    let (failed, said) = tool(&server, BEN, "sample_records", json!({"dataset": "vpn"})).await;
    assert!(!failed, "{said}");
    let sql = json!({"sql": "SELECT raw FROM records WHERE dataset = 'okta'"});
    let (failed, said) = tool(&server, BEN, "query", sql.clone()).await;
    assert!(!failed, "{said}");
    assert_eq!(said["rows"], 0);
    let (_, said) = tool(&server, ANA, "query", sql).await;
    assert_eq!(said["rows"], 1);
    let (failed, said) = tool(
        &server,
        RHEA,
        "query",
        json!({"sql": "SELECT count(*) FROM sshd"}),
    )
    .await;
    assert!(failed, "{said}");
    assert_eq!(said["error"], "not_allowed");

    // A rule is replayed over what its asker may read, and a derivation
    // run again by whoever may read what it reads and what it makes.
    let rule = "title: A failed login\nlogsource:\n  product: helios\n  service: sshd\n\
                detection:\n  failed:\n    class_uid: 3002\n    status_id: 2\n  \
                condition: failed\n";
    let at = |hours: i64| {
        (chrono::Utc::now() + chrono::Duration::hours(hours))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    };
    let replay = json!({"rule": rule, "by": "whoever", "from": at(-1), "to": at(1)});
    let (status, said) = post(&server, BEN, "/v1/replay", replay.clone()).await;
    assert_eq!(status, 200, "{said}");
    assert_eq!(said["signals"], 6, "{said}");
    let (status, said) = post(&server, RHEA, "/v1/replay", replay).await;
    assert_eq!(status, 403, "{said}");
    assert_eq!(said["error"], "rhea may not read sshd");
    let again = json!({"by": "whoever", "from": at(-1), "to": at(1)});
    let path = "/v1/derivations/sshd/names_tried/replay";
    let (status, said) = post(&server, BEN, path, again.clone()).await;
    assert_eq!(status, 403, "{said}");
    assert_eq!(said["error"], "ben may not read sshd.names_tried");
    let (status, said) = post(&server, ANA, path, again).await;
    assert_eq!(status, 200, "{said}");

    // The feeds are the machine's, where datasets have rules.
    let (status, _) = get(&server, ANA, "/feeds/v1/detections/snapshot").await;
    assert_eq!(status, 403);
    let (status, _) = get(&server, OPERATOR, "/feeds/v1/detections/snapshot").await;
    assert_eq!(status, 200);

    // Who somebody is says what they read.
    let (_, who) = get(&server, BEN, "/v1/whoami").await;
    assert_eq!(who["person"]["reads"]["every_other"], false);
    assert_eq!(who["person"]["reads"]["datasets"]["sshd"], true);
    assert_eq!(who["person"]["reads"]["datasets"]["graph"], false);
    let (ok, out, _) = helios(&server, BEN, &["case", "whoami"]).await;
    assert!(ok);
    assert!(
        out.contains("reads these datasets and no other: signals, sshd, vpn"),
        "{out}"
    );
    let (ok, out, _) = helios(&server, RHEA, &["case", "whoami"]).await;
    assert!(ok);
    assert!(out.contains("reads every dataset but: "), "{out}");
    assert!(out.contains("queries"), "{out}");
    // A query that is refused says so at the keyboard.
    let (ok, _, err) = helios(&server, BEN, &["query", "SELECT 1 FROM edges"]).await;
    assert!(!ok);
    assert!(err.contains("ben may not read graph"), "{err}");

    // ben looks into root, whom the file says rhea is.
    let into = "SELECT time FROM sshd WHERE \"user\".name = 'root'";
    assert_eq!(count(&server, BEN, into).await, 1);

    // What was asked is a table: who, by what way in, what, what it read
    // and whom it named. It is read by those a rule of its own names.
    assert_eq!(
        refused(&server, BEN, "SELECT 1 FROM queries").await,
        "ben may not read queries"
    );
    assert_eq!(
        refused(&server, RHEA, "SELECT 1 FROM queries").await,
        "rhea may not read queries"
    );
    let (status, kept) = ask(
        &server,
        ANA,
        "SELECT \"by\", via, asked, text, read, about, outcome, rows FROM queries \
         WHERE \"by\" <> 'operator' ORDER BY time",
    )
    .await;
    assert_eq!(status, 200, "{kept:?}");
    let one = |by: &str, asked: &str, has: &str| -> &Value {
        kept.iter()
            .find(|row| {
                row["by"] == by
                    && row["asked"] == asked
                    && row["text"].as_str().is_some_and(|text| text.contains(has))
            })
            .unwrap_or_else(|| panic!("nothing kept of {by} asking {asked} {has}: {kept:#?}"))
    };
    let looked = one("ben", "query", "'root'");
    assert_eq!(looked["via"], "http");
    assert_eq!(looked["read"], json!(["sshd"]));
    assert_eq!(looked["about"], json!(["user:root"]));
    assert_eq!(looked["outcome"], "answered");
    assert_eq!(looked["rows"], 1);
    let kept_out = one("ben", "query", "FROM edges");
    assert_eq!(kept_out["outcome"], "refused");
    assert_eq!(kept_out["read"], json!(["graph"]));
    assert_eq!(kept_out["rows"], Value::Null);
    let joined = one("ben", "query", "(SELECT max(time)");
    assert_eq!(joined["outcome"], "refused");
    assert_eq!(joined["read"], json!(["sshd.names_tried"]));
    let of_graph = one("ben", "graph/neighbours", "user:root");
    assert_eq!(of_graph["outcome"], "refused");
    assert_eq!(of_graph["about"], json!(["user:root"]));
    let answered = one("ana", "graph/neighbours", "user:root");
    assert_eq!(answered["outcome"], "answered");
    assert_eq!(answered["read"], json!(["graph"]));
    let by_tool = one("ben", "graph_neighbours", "user:root");
    assert_eq!(by_tool["via"], "mcp");
    assert_eq!(by_tool["outcome"], "refused");
    let sampled = one("ben", "sample_records", "okta");
    assert_eq!(sampled["outcome"], "refused");
    assert_eq!(sampled["read"], json!(["okta"]));
    let of_all = one("ben", "query", "SELECT 1 FROM events");
    assert_eq!(of_all["read"], json!(["sshd"]));
    let by_feed = one("ana", "feeds/v1/detections/snapshot", "");
    assert_eq!(by_feed["outcome"], "refused");
    // As the README asks for it: what named somebody.
    let named = count(
        &server,
        ANA,
        "SELECT time, \"by\", via, asked, read, about, outcome, rows FROM queries \
         WHERE cardinality(about) > 0 ORDER BY time DESC LIMIT 20",
    )
    .await;
    assert!(named >= 4, "{named}");
    // Whoever holds Helios's own token is kept too, and asking what was
    // asked is itself asked.
    let (_, mine) = ask(
        &server,
        OPERATOR,
        "SELECT text FROM queries WHERE \"by\" = 'ana' AND text LIKE '%FROM queries%'",
    )
    .await;
    assert_eq!(mine.len(), 2, "{mine:?}");
    // Asking does not change what is asked about.
    assert_eq!(count(&server, OPERATOR, "SELECT 1 FROM records").await, 3);
    assert_eq!(count(&server, OPERATOR, "SELECT 1 FROM events").await, all);
    server.shutdown().await.unwrap();

    // What was asked is kept across a stop.
    let server = start(config(data.path(), packs.path(), &people))
        .await
        .unwrap();
    let before = "SELECT 1 FROM queries WHERE \"by\" = 'ben' AND outcome = 'refused'";
    assert!(count(&server, ANA, before).await >= 5);
    server.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn where_the_file_says_nothing_of_datasets_everybody_it_names_reads_them() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    packs_with_sshd(packs.path());
    let people = data.path().join("people.json");
    std::fs::write(&people, format!(r#"{{"people": [{WHO}]}}"#)).unwrap();
    let server = start(config(data.path(), packs.path(), &people))
        .await
        .unwrap();
    sshd_sends(&server).await;
    until_rows(&server, "SELECT 1 FROM sshd", 7).await;
    until_rows(&server, "SELECT 1 FROM edges LIMIT 1", 1).await;

    assert_eq!(count(&server, BEN, "SELECT 1 FROM sshd").await, 7);
    assert!(count(&server, BEN, "SELECT 1 FROM edges").await >= 1);
    let (status, _) = get(&server, BEN, "/v1/graph/neighbours?entity=user:root").await;
    assert_eq!(status, 200);
    let (status, _) = get(&server, BEN, "/feeds/v1/detections/snapshot").await;
    assert_eq!(status, 200);
    // What was asked is still kept, and still only the operator's to
    // read: no rule names it.
    assert_eq!(
        refused(&server, BEN, "SELECT 1 FROM queries").await,
        "ben may not read queries"
    );
    let asked = "SELECT 1 FROM queries WHERE \"by\" = 'ben' AND asked = 'graph/neighbours'";
    assert_eq!(count(&server, OPERATOR, asked).await, 1);
    let (ok, out, _) = helios(&server, BEN, &["case", "whoami"]).await;
    assert!(ok);
    assert!(out.contains("reads every dataset but: queries"), "{out}");
    server.shutdown().await.unwrap();

    // A rule that names nobody the file does is refused at the start.
    std::fs::write(
        &people,
        format!(r#"{{"people": [{WHO}], "datasets": {{"sshd": ["zed"]}}}}"#),
    )
    .unwrap();
    let why = match start(config(data.path(), packs.path(), &people)).await {
        Ok(_) => panic!("it started"),
        Err(why) => format!("{why:#}"),
    };
    assert!(
        why.contains("sshd is to be read by zed, and the file names nobody so called"),
        "{why}"
    );
}
