//! Graph patterns end to end: a pattern of a pack is tried over the edges
//! that are stored, turned on by a person, and from then on makes a signal
//! of an edge when the graph around the edge is what the pattern says.

use std::path::Path;
use std::time::Duration;

use helios_server::{Config, Running, start};
use serde_json::{Value, json};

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

/// The sshd pack, with its edges counted by the second and told of two
/// seconds later, so that a test can wait for one (see `graph.rs`).
fn packs_with_sshd(dir: &Path) {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs/sshd");
    let sshd = dir.join("sshd");
    copy_dir(&from, &sshd);
    for file in ["address_to_host.yml", "user_to_host.yml"] {
        let path = sshd.join("derivations").join(file);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, format!("{text}within: 1s\nwait: 2s\n")).unwrap();
    }
}

async fn send(server: &Running, host: &str, line: &str) {
    let now = chrono::Utc::now().format("%b %e %H:%M:%S");
    let response = reqwest::Client::new()
        .post(format!("http://{}/v1/ingest/sshd?format=text", server.http))
        .body(format!("<38>{now} {host} sshd[700]: {line}\n"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
}

async fn get(server: &Running, path: &str) -> Value {
    let response = reqwest::get(format!("http://{}{path}", server.http))
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    response.json().await.unwrap()
}

async fn post(server: &Running, path: &str, body: Value) -> (u16, Value) {
    let response = reqwest::Client::new()
        .post(format!("http://{}{path}", server.http))
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let text = response.text().await.unwrap();
    let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, body)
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

/// Waits until a query gives as many rows as are wanted, and gives them.
async fn wait_for(server: &Running, sql: &str, wanted: usize) -> Vec<Value> {
    let started = std::time::Instant::now();
    loop {
        let found = rows(server, sql).await;
        if found.len() >= wanted {
            return found;
        }
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "{sql} gave {found:?}, and {wanted} rows were waited for"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// An address is refused at three hosts and then let in to a fourth.
async fn goes_from_door_to_door(server: &Running, address: &str) {
    for host in ["db-1", "db-2", "mail-1"] {
        send(
            server,
            host,
            &format!("Failed password for root from {address} port 4242 ssh2"),
        )
        .await;
    }
    send(
        server,
        "web-1",
        &format!("Accepted password for deploy from {address} port 4242 ssh2"),
    )
    .await;
}

fn window() -> Value {
    let now = chrono::Utc::now();
    json!({
        "from": (now - chrono::Duration::hours(1)).to_rfc3339(),
        "to": (now + chrono::Duration::minutes(1)).to_rfc3339(),
        "by": "ana",
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pattern_is_tried_turned_on_and_makes_signals_of_edges() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    packs_with_sshd(packs.path());
    let said = data.path().join("deployment.json");
    std::fs::write(&said, r#"{"decoys": ["host:files-old"]}"#).unwrap();
    let mut config = Config::new(data.path().join("helios"));
    config.http = "127.0.0.1:0".parse().unwrap();
    config.ingest.linger = Duration::from_millis(5);
    config.flush_interval = Duration::from_secs(3600);
    config.packs = Some(packs.path().to_path_buf());
    config.pattern_data = Some(said);
    let server = start(config).await.unwrap();

    // The pack's patterns are there, and off.
    let listed = get(&server, "/v1/patterns").await;
    let ids: Vec<&str> = listed["patterns"]
        .as_array()
        .unwrap()
        .iter()
        .map(|one| {
            assert_eq!(one["enabled"], false, "{one}");
            one["id"].as_str().unwrap()
        })
        .collect();
    assert_eq!(
        ids,
        [
            "sshd/decoy_login",
            "sshd/let_in_after_refusals",
            "sshd/ring_around_the_clock",
            "sshd/slow_guessing"
        ]
    );
    let door = "/v1/patterns/sshd/let_in_after_refusals";
    let decoy = "/v1/patterns/sshd/decoy_login";
    let by = json!({"by": "ana", "note": "looked at what it found"});

    // One is not turned on untried, and one no pack has is not there.
    let (status, why) = post(&server, &format!("{door}/enable"), by.clone()).await;
    assert_eq!(status, 409, "{why}");
    assert!(why.to_string().contains("has not been tried"), "{why}");
    let (status, _) = post(&server, "/v1/patterns/sshd/none/try", window()).await;
    assert_eq!(status, 404);
    let (status, _) = post(&server, &format!("{door}/try"), json!({"from": "x"})).await;
    assert_eq!(status, 400);

    // What happens while it is off makes edges and no signals.
    goes_from_door_to_door(&server, "203.0.113.9").await;
    let let_in = "SELECT subject FROM edges WHERE outcome = 'succeeded' \
                  AND subject_kind = 'address' ORDER BY subject";
    wait_for(&server, let_in, 1).await;
    let signals = "SELECT detection, kind, severity, entities, event FROM signals \
                   WHERE kind = 'pattern' ORDER BY detection, time";
    assert_eq!(rows(&server, signals).await.len(), 0);

    // Tried, it says what it would have found: the one login.
    let (status, tried) = post(&server, &format!("{door}/try"), window()).await;
    assert_eq!(status, 200, "{tried}");
    assert_eq!(tried["edges"], 1, "{tried}");
    assert_eq!(tried["found"], 1, "{tried}");
    assert_eq!(tried["failed"], 0, "{tried}");
    let example = &tried["examples"][0];
    assert_eq!(example["edge"]["subject"], "address:203.0.113.9");
    assert_eq!(example["edge"]["object"], "host:web-1");
    assert_eq!(
        example["found"][0]["refused_at"],
        json!(["host:db-1", "host:db-2", "host:mail-1"])
    );
    let (status, on) = post(&server, &format!("{door}/enable"), by.clone()).await;
    assert_eq!(status, 200, "{on}");
    assert_eq!(on["enabled"], true);
    assert_eq!(on["tried"]["found"], 1);
    assert_eq!(on["decided"]["by"], "ana");
    // The decoy pattern found nothing yet, and is turned on all the same.
    let (status, tried) = post(&server, &format!("{decoy}/try"), window()).await;
    assert_eq!(status, 200, "{tried}");
    assert_eq!(tried["found"], 0, "{tried}");
    let (status, _) = post(&server, &format!("{decoy}/enable"), by.clone()).await;
    assert_eq!(status, 200);

    // From then on an edge is judged as it is told of.
    goes_from_door_to_door(&server, "198.51.100.7").await;
    send(
        &server,
        "files-old",
        "Failed password for root from 192.0.2.44 port 4242 ssh2",
    )
    .await;
    let found = wait_for(&server, signals, 3).await;
    // The try at the decoy is an edge from the address and one from the
    // account, and each is a login to it.
    let detections: Vec<&str> = found
        .iter()
        .map(|signal| signal["detection"].as_str().unwrap())
        .collect();
    assert_eq!(
        detections,
        [
            "sshd/decoy_login",
            "sshd/decoy_login",
            "sshd/let_in_after_refusals"
        ]
    );
    let door_to_door = &found[2];
    assert_eq!(door_to_door["severity"], "High");
    assert_eq!(
        door_to_door["entities"],
        json!(["address:198.51.100.7", "host:web-1"])
    );
    let event: Value = serde_json::from_str(door_to_door["event"].as_str().unwrap()).unwrap();
    assert_eq!(event["subject"], "address:198.51.100.7");
    assert_eq!(event["predicate"], "authenticated_to");
    assert!(
        event["found"]["reason"]
            .as_str()
            .unwrap()
            .contains("refused at 3 other hosts"),
        "{event}"
    );
    let decoys: Vec<Value> = found[..2]
        .iter()
        .map(|signal| serde_json::from_str(signal["event"].as_str().unwrap()).unwrap())
        .collect();
    assert!(
        decoys
            .iter()
            .all(|event| event["object"] == "host:files-old")
    );
    assert!(decoys.iter().all(|event| {
        event["found"]["reason"]
            .as_str()
            .unwrap()
            .contains("did not work")
    }));

    // The signals count toward what the entities add up to, as a rule's do.
    let stats = get(&server, "/v1/stats").await;
    assert_eq!(stats["patterns"]["patterns"], 4, "{stats}");
    assert_eq!(stats["patterns"]["on"], 2, "{stats}");
    assert_eq!(stats["patterns"]["found"], 3, "{stats}");
    assert_eq!(stats["patterns"]["failed"], 0, "{stats}");

    // Turned off, it stops; and what was decided is kept over a restart,
    // as what was found is. (What is only in the log when Helios stops is
    // judged again at the next start, by the patterns that are on then:
    // so it is written to its tables first.)
    let (status, _) = post(&server, "/v1/flush", json!({})).await;
    assert_eq!(status, 200);
    let (status, off) = post(&server, &format!("{decoy}/disable"), by).await;
    assert_eq!(status, 200, "{off}");
    assert_eq!(off["enabled"], false);
    server.shutdown().await.unwrap();
    let mut config = Config::new(data.path().join("helios"));
    config.http = "127.0.0.1:0".parse().unwrap();
    config.packs = Some(packs.path().to_path_buf());
    let server = start(config).await.unwrap();
    let listed = get(&server, "/v1/patterns").await;
    let on: Vec<bool> = listed["patterns"]
        .as_array()
        .unwrap()
        .iter()
        .map(|one| one["enabled"].as_bool().unwrap())
        .collect();
    assert_eq!(on, [false, true, false, false]);
    // What was found before is there, and is not found again.
    assert_eq!(rows(&server, signals).await.len(), 3);
}
