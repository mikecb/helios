//! The graph end to end: logins become edges, a question about an entity
//! is answered from them, and after a crash each is counted once.

use std::path::Path;
use std::time::Duration;

use helios_server::{Config, Running, start};
use serde_json::Value;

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

/// The sshd pack, with its edges counted by the second and told of a
/// second later, and not by the minute, so that a test can wait for one.
fn packs_with_sshd(dir: &Path) {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs/sshd");
    let sshd = dir.join("sshd");
    copy_dir(&from, &sshd);
    for file in ["address_to_host.yml", "user_to_host.yml"] {
        let path = sshd.join("derivations").join(file);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("kind: interaction"));
        std::fs::write(&path, format!("{text}within: 1s\nwait: 1s\n")).unwrap();
    }
}

async fn send(server: &Running, line: &str) {
    let now = chrono::Utc::now().format("%b %e %H:%M:%S");
    let response = reqwest::Client::new()
        .post(format!("http://{}/v1/ingest/sshd?format=text", server.http))
        .body(format!("<38>{now} Web-1 sshd[700]: {line}\n"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
}

async fn get(server: &Running, path: &str) -> (u16, Value) {
    let response = reqwest::get(format!("http://{}{path}", server.http))
        .await
        .unwrap();
    let status = response.status().as_u16();
    let text = response.text().await.unwrap();
    let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, body)
}

/// What was done to the host: `(who, how it went, how many times)`, in
/// the order of who.
async fn done_to_the_host(server: &Running) -> Vec<(String, String, u64)> {
    let (status, found) = get(
        server,
        "/v1/graph/neighbours?entity=host:web-1&direction=in",
    )
    .await;
    assert_eq!(status, 200, "{found}");
    let mut done: Vec<(String, String, u64)> = found["neighbours"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| {
            assert_eq!(n["predicate"], "authenticated_to");
            assert_eq!(n["direction"], "in");
            (
                n["entity"].as_str().unwrap().to_string(),
                n["outcome"].as_str().unwrap().to_string(),
                n["count"].as_u64().unwrap(),
            )
        })
        .collect();
    done.sort();
    done
}

async fn wait_for(server: &Running, wanted: &[(&str, &str, u64)]) {
    let wanted: Vec<(String, String, u64)> = wanted
        .iter()
        .map(|(who, how, n)| (who.to_string(), how.to_string(), *n))
        .collect();
    let started = std::time::Instant::now();
    loop {
        let done = done_to_the_host(server).await;
        if done == wanted {
            return;
        }
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "what was done to the host is {done:?}, and {wanted:?} was waited for"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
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

#[tokio::test(flavor = "multi_thread")]
async fn logins_are_edges_that_can_be_asked_about_and_are_counted_once_after_a_crash() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    packs_with_sshd(packs.path());
    let server = start(config(data.path(), packs.path())).await.unwrap();

    // Before anything: the host is not known, which is said and is no error.
    let (status, nothing) = get(&server, "/v1/graph/neighbours?entity=host:web-1").await;
    assert_eq!(status, 200);
    assert_eq!(nothing["known"], false);

    send(
        &server,
        "Accepted publickey for deploy from 10.0.0.5 port 51000 ssh2",
    )
    .await;
    send(
        &server,
        "Failed password for root from 203.0.113.9 port 4242 ssh2",
    )
    .await;
    send(
        &server,
        "Failed password for root from 203.0.113.9 port 4243 ssh2",
    )
    .await;
    // The host wrote its name with a capital; it is the one host.
    wait_for(
        &server,
        &[
            ("address:10.0.0.5", "succeeded", 1),
            ("address:203.0.113.9", "failed", 2),
            ("user:deploy", "succeeded", 1),
            ("user:root", "failed", 2),
        ],
    )
    .await;

    // From the other end, and only what failed.
    let (_, did) = get(
        &server,
        "/v1/graph/neighbours?entity=address:203.0.113.9&outcome=failed",
    )
    .await;
    assert_eq!(did["neighbours"].as_array().unwrap().len(), 1);
    assert_eq!(did["neighbours"][0]["entity"], "host:web-1");
    assert_eq!(did["neighbours"][0]["direction"], "out");
    assert_eq!(
        did["neighbours"][0]["said_by"][0]["derivation"],
        "sshd/address_to_host"
    );
    assert_eq!(did["first_seen"], did["neighbours"][0]["first_ever"]);

    // Between two: how often, and that the host is tried by few.
    let (_, between) = get(
        &server,
        "/v1/graph/between?subject=address:203.0.113.9&object=host:web-1",
    )
    .await;
    assert_eq!(between["between"].as_array().unwrap().len(), 1);
    assert_eq!(between["between"][0]["outcome"], "failed");
    assert_eq!(between["between"][0]["count_ever"], 2);
    assert_eq!(between["between"][0]["subjects_of_object"], 4);
    assert_eq!(between["between"][0]["objects_of_subject"], 1);

    // The rows are in a table like any other.
    let stored = rows(
        &server,
        "SELECT subject_kind, subject, outcome, sum(\"count\") AS n FROM edges \
         WHERE derivation = 'sshd/user_to_host' GROUP BY 1, 2, 3 ORDER BY 2",
    )
    .await;
    assert_eq!(stored.len(), 2, "{stored:?}");
    assert_eq!(stored[0]["subject"], "deploy");
    assert_eq!(stored[1]["n"], 2);
    // And are not events: `events` has the three logins and nothing else.
    let events = rows(&server, "SELECT count(*) AS n FROM events").await;
    assert_eq!(events[0]["n"], 3);

    // What is refused, and how.
    for (path, says) in [
        ("/v1/graph/neighbours", "entity: which, as host:web-1"),
        ("/v1/graph/neighbours?entity=web-1", "kind:name"),
        (
            "/v1/graph/neighbours?entity=host:web-1&since=1",
            "since is not a parameter of this",
        ),
        (
            "/v1/graph/neighbours?entity=host:web-1&limit=many",
            "limit is a number",
        ),
        (
            "/v1/graph/between?subject=host:web-1",
            "object: which, as host:web-1",
        ),
    ] {
        let (status, body) = get(&server, path).await;
        assert_eq!(status, 400, "{path}");
        assert!(body.to_string().contains(says), "{path}: {body}");
    }

    let (_, stats) = get(&server, "/v1/stats").await;
    assert_eq!(stats["graph"]["edges"], 4);
    assert_eq!(stats["graph"]["entities"], 5);
    assert_eq!(stats["graph"]["edges_not_held"], 0);

    // What is stored so far is committed; one more login is only in the
    // log when Helios is stopped without a word.
    let flushed = reqwest::Client::new()
        .post(format!("http://{}/v1/flush", server.http))
        .send()
        .await
        .unwrap();
    assert_eq!(flushed.status(), 200);
    send(
        &server,
        "Failed password for root from 203.0.113.9 port 4244 ssh2",
    )
    .await;
    wait_for(
        &server,
        &[
            ("address:10.0.0.5", "succeeded", 1),
            ("address:203.0.113.9", "failed", 3),
            ("user:deploy", "succeeded", 1),
            ("user:root", "failed", 3),
        ],
    )
    .await;
    server.abort();

    // The graph is read from the table, the log is given again, and what
    // is told of twice is counted once.
    let server = start(config(data.path(), packs.path())).await.unwrap();
    wait_for(
        &server,
        &[
            ("address:10.0.0.5", "succeeded", 1),
            ("address:203.0.113.9", "failed", 3),
            ("user:deploy", "succeeded", 1),
            ("user:root", "failed", 3),
        ],
    )
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (_, between) = get(
        &server,
        "/v1/graph/between?subject=user:root&object=host:web-1",
    )
    .await;
    assert_eq!(between["between"][0]["count_ever"], 3);
    server.shutdown().await.unwrap();
}
