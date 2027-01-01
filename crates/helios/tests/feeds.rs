//! The feeds end to end: a derived event of a published derivation, read
//! as another system reads it, by a snapshot and then the changes after
//! it; what the endpoints refuse; and a crash publishing nothing twice.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use helios_server::{Config, Running, start};
use serde_json::{Value, json};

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

/// The sshd pack, with its sessions told of two seconds after they happen
/// and not thirty, so that a test can wait for one.
fn packs_with_sshd(dir: &Path) {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs/sshd");
    let sshd = dir.join("sshd");
    copy_dir(&from, &sshd);
    let path = sshd.join("derivations/session.yml");
    let session = std::fs::read_to_string(&path).unwrap();
    assert!(session.contains("publish: true"));
    // Two seconds, and not one: sshd's time has no fraction, so a line sent
    // late in a second is nearly a second old when it arrives, and one that
    // is older than the wait is late and is not counted.
    std::fs::write(&path, session.replace("within: 1d", "within: 1d\nwait: 2s")).unwrap();
}

async fn send(server: &Running, line: &str) {
    let now = chrono::Utc::now().format("%b %e %H:%M:%S");
    let response = reqwest::Client::new()
        .post(format!("http://{}/v1/ingest/sshd?format=text", server.http))
        .body(format!("<38>{now} web-1 sshd[700]: {line}\n"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
}

/// A page of a feed: its lines, and its trailer.
async fn page(server: &Running, path: &str) -> (Vec<Value>, Value) {
    let response = reqwest::get(format!("http://{}/feeds/v1/{path}", server.http))
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{path}");
    assert_eq!(
        response.headers()["content-type"],
        "application/x-ndjson",
        "{path}"
    );
    let text = response.text().await.unwrap();
    let mut lines: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let trailer = lines.pop().expect("a page ends with a trailer");
    assert_eq!(trailer["trailer"], true, "{text}");
    assert_eq!(trailer["count"], lines.len());
    (lines, trailer)
}

async fn refused(server: &Running, path: &str) -> (u16, String) {
    let response = reqwest::get(format!("http://{}/feeds/v1/{path}", server.http))
        .await
        .unwrap();
    (response.status().as_u16(), response.text().await.unwrap())
}

/// Asks for the changes after a cursor until there are `n`.
async fn changes(server: &Running, after: &str, n: usize) -> (Vec<Value>, Value) {
    let started = std::time::Instant::now();
    loop {
        let (lines, trailer) = page(server, &format!("events/changes?after={after}")).await;
        if lines.len() >= n {
            return (lines, trailer);
        }
        if started.elapsed() >= Duration::from_secs(20) {
            // What Helios says of itself, to tell what it was waiting on.
            let said = |path: &'static str| async move {
                reqwest::get(format!("http://{}{path}", server.http))
                    .await
                    .unwrap()
                    .text()
                    .await
                    .unwrap()
            };
            panic!(
                "{} lines after {after}, and {n} were waited for\nstats: {}\nderivations: {}",
                lines.len(),
                said("/v1/stats").await,
                said("/v1/derivations").await,
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// What a reader holds: the record of each key.
fn held(into: &mut BTreeMap<String, Value>, lines: &[Value]) {
    for line in lines {
        into.insert(line["key"].to_string(), line["record"].clone());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_published_event_is_read_by_a_snapshot_and_the_changes_after_it() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    packs_with_sshd(packs.path());
    let server = start(config(data.path(), packs.path())).await.unwrap();

    // Nothing yet: a snapshot of nothing, consistent with the beginning.
    let (lines, trailer) = page(&server, "events/snapshot").await;
    assert!(lines.is_empty());
    assert_eq!(
        trailer,
        json!({"feed": "events", "v": 1, "trailer": true, "cursor": "0", "count": 0, "more": false})
    );

    // A login. The session it begins is told of while it is open.
    send(
        &server,
        "Accepted publickey for deploy from 10.0.0.5 port 51000 ssh2",
    )
    .await;
    let (opened, _) = changes(&server, "0", 1).await;
    let line = &opened[0];
    assert_eq!(
        (&line["feed"], &line["v"], &line["op"]),
        (&json!("events"), &json!(1), &json!("upsert"))
    );
    let record = &line["record"];
    assert_eq!(line["key"], json!({ "uid": record["uid"] }));
    assert_eq!(line["effective_at"], record["start"]);
    assert_eq!(record["derivation"], "sshd/session");
    assert_eq!(record["dataset"], "sshd.session");
    assert_eq!(record["title"], "An SSH session");
    assert_eq!(record["kind"], "span");
    assert_eq!(record["class_uid"], 3002);
    assert_eq!(
        (&record["open"], &record["revision"]),
        (&json!(true), &json!(1))
    );
    assert_eq!(record["key"]["user"], "deploy");
    // Absent is said: every field is on every line.
    for absent in ["end", "outcome", "entities", "system"] {
        assert!(
            record.get(absent).is_some_and(Value::is_null),
            "{absent}: {record}"
        );
    }
    assert_eq!(record.as_object().unwrap().len(), 20);

    // A reader takes a snapshot, and follows changes from its cursor.
    let (snapshot, trailer) = page(&server, "events/snapshot").await;
    assert_eq!(snapshot, opened);
    let cursor = trailer["cursor"].as_str().unwrap().to_string();
    assert_eq!(cursor, line["cursor"].as_str().unwrap());

    // The disconnect ends the session: the same key, as it now is.
    send(&server, "Disconnected from user deploy 10.0.0.5 port 51000").await;
    let (after, trailer) = changes(&server, &cursor, 1).await;
    assert_eq!(after.len(), 1);
    assert_eq!(after[0]["key"], line["key"]);
    let ended = &after[0]["record"];
    assert_eq!(
        (&ended["open"], &ended["revision"]),
        (&json!(false), &json!(2))
    );
    assert_eq!(ended["outcome"], "ended");
    assert_eq!(ended["count"], 2);
    assert!(ended["end"].is_string());
    assert_eq!(trailer["cursor"], after[0]["cursor"]);
    assert_eq!(trailer["more"], false);

    // The snapshot and the changes after it are the later snapshot.
    let mut reader = BTreeMap::new();
    held(&mut reader, &snapshot);
    held(&mut reader, &after);
    let (later, _) = page(&server, "events/snapshot").await;
    let mut wanted = BTreeMap::new();
    held(&mut wanted, &later);
    assert_eq!(reader, wanted);
    assert_eq!(later.len(), 1);

    // As it was before the end, by recorded time; and by pages.
    let then = after[0]["recorded_at"].as_str().unwrap();
    let before = chrono::DateTime::parse_from_rfc3339(then).unwrap() - Duration::from_micros(1);
    let as_of = before.format("%Y-%m-%dT%H:%M:%S%.6fZ");
    let (was, trailer) = page(&server, &format!("events/snapshot?as_of={as_of}")).await;
    assert_eq!(was, snapshot);
    assert_eq!(trailer["cursor"], cursor.as_str());
    let (first, trailer) = page(&server, "events/changes?after=0&limit=1").await;
    assert_eq!(first, snapshot);
    assert_eq!(trailer["more"], true);

    // The other feed has its own lines, and the one sequence of cursors.
    let (series, trailer) = page(&server, "series/snapshot").await;
    assert!(series.is_empty());
    assert_eq!(trailer["cursor"], after[0]["cursor"]);

    // What is refused, and how.
    for (path, status, says) in [
        (
            "events/snapshot?since=1",
            400,
            "since is not a parameter of this",
        ),
        (
            "events/snapshot?as_of=yesterday",
            400,
            "as_of is a date or a time",
        ),
        (
            "events/changes",
            400,
            "after: a cursor, or 0 for everything",
        ),
        (
            "events/changes?after=x",
            400,
            "after is a cursor a trailer gave, or 0",
        ),
        (
            "events/changes?after=-1",
            400,
            "after is a cursor a trailer gave, or 0",
        ),
        (
            "events/changes?after=0&limit=0",
            400,
            "limit is from 1 to 10000",
        ),
        (
            "events/changes?after=0&limit=10001",
            400,
            "limit is from 1 to 10000",
        ),
        (
            "events/changes?after=0&after=1",
            400,
            "after is given twice",
        ),
        (
            "events/changes?after=0&as_of=2026-01-01",
            400,
            "as_of is not a parameter of this",
        ),
        (
            "referrals/snapshot",
            404,
            "there is no feed \\\"referrals\\\"",
        ),
    ] {
        let (was, text) = refused(&server, path).await;
        assert_eq!(was, status, "{path}: {text}");
        assert!(text.contains(says), "{path}: {text}");
    }
    // Nothing is accepted.
    let posted = reqwest::Client::new()
        .post(format!("http://{}/feeds/v1/events/snapshot", server.http))
        .send()
        .await
        .unwrap();
    assert_eq!(posted.status(), 405);

    // A crash: the log gives the records again, the session is told of
    // again, and no line is published twice.
    let (all, _) = page(&server, "events/changes?after=0").await;
    server.abort();
    let server = start(config(data.path(), packs.path())).await.unwrap();
    send(
        &server,
        "Accepted publickey for ops from 10.0.0.6 port 52000 ssh2",
    )
    .await;
    let (more, _) = changes(&server, "0", 3).await;
    assert_eq!(more[..2], all[..]);
    assert_eq!(more.len(), 3);
    assert_eq!(more[2]["record"]["key"]["user"], "ops");
    let stats: Value = reqwest::get(format!("http://{}/v1/stats", server.http))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats["feed_lines"], 1);
    assert_eq!(stats["feed_failures"], 0);
    server.shutdown().await.unwrap();
}
