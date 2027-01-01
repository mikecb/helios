//! Indicators end to end: told to a running Helios, looked for in the
//! events that arrive after, joined to the ones that arrived before, and
//! kept across a stop.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use helios_server::{Config, Running, start};
use serde_json::Value;

const HELIOS: &str = env!("CARGO_BIN_EXE_helios");

fn config(data: &Path) -> Config {
    let mut config = Config::new(data);
    config.http = "127.0.0.1:0".parse().unwrap();
    config.ingest.linger = Duration::from_millis(5);
    config.flush_interval = Duration::from_secs(3600);
    config.packs = Some(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs"));
    config
}

async fn helios(server: &Running, args: &[&str]) -> (bool, String, String) {
    let url = format!("http://{}", server.http);
    let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
    tokio::task::spawn_blocking(move || {
        let output = Command::new(HELIOS)
            .arg("indicator")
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

/// A failed login as sshd logs it, now, from an address.
fn failed(user: &str, address: &str) -> String {
    format!(
        "<38>{} web-1 sshd[814]: Failed password for {user} from {address} port 4242 ssh2",
        chrono::Utc::now().format("%b %e %H:%M:%S")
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

async fn wait_rows(server: &Running, table: &str, n: usize) {
    let sql = format!("SELECT 1 FROM {table}");
    for _ in 0..500 {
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

const NAMED: &str = "SELECT detection, severity, dataset, event, entities FROM signals \
                     WHERE kind = 'indicator' ORDER BY detected_at";

#[tokio::test(flavor = "multi_thread")]
async fn an_event_that_names_what_an_indicator_marks_is_told_of_as_it_arrives() {
    let data = tempfile::tempdir().unwrap();
    let server = start(config(data.path())).await.unwrap();

    // Before anything is known, an event from an address nobody marks.
    send(&server, &[failed("root", "192.0.2.5")]).await;
    wait_rows(&server, "sshd", 1).await;

    // A feed: a network, a domain, an address its source let go of
    // yesterday, and a line that is none of these.
    let feeds = tempfile::tempdir().unwrap();
    let feed = feeds.path().join("feed.txt");
    let day = |days: i64| {
        (chrono::Utc::now() + chrono::Duration::days(days))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    };
    std::fs::write(
        &feed,
        format!(
            "# what a feed said\n\
             {{\"value\": \"203.0.113.0/24\", \"from\": \"{}\", \"level\": \"high\", \"note\": \"scanners\"}}\n\
             {{\"value\": \"evil.example\", \"from\": \"{}\"}}\n\
             {{\"value\": \"198.51.100.7\", \"from\": \"{}\", \"until\": \"{}\"}}\n\
             not an indicator\n",
            day(-7),
            day(-7),
            day(-7),
            day(-1)
        ),
    )
    .unwrap();
    let (ok, out, err) = helios(
        &server,
        &["add", feed.to_str().unwrap(), "--source", "a-feed"],
    )
    .await;
    assert!(ok, "{out}{err}");
    assert!(
        out.contains("read 3: 3 new, 0 changed, 0 as they were; 3 held"),
        "{out}"
    );
    assert!(out.contains("1 lines could not be read"), "{out}");
    assert!(out.contains("line 5:"), "{out}");
    // Told again, it is as it was.
    let (ok, out, _) = helios(
        &server,
        &["add", feed.to_str().unwrap(), "--source", "a-feed"],
    )
    .await;
    assert!(ok);
    assert!(out.contains("0 new, 0 changed, 3 as they were"), "{out}");
    // A line that does not say who says so, and nobody said for it.
    std::fs::write(feeds.path().join("bare.txt"), "203.0.113.200\n").unwrap();
    let bare = feeds.path().join("bare.txt");
    let (ok, out, err) = helios(&server, &["add", bare.to_str().unwrap()]).await;
    assert!(!ok, "{out}");
    assert!(out.contains("it does not say who says so"), "{out}{err}");

    // Three more events: one from the network, one from an address nobody
    // marks, and one from the address that is no longer held.
    send(
        &server,
        &[
            failed("root", "203.0.113.9"),
            failed("jo", "192.0.2.77"),
            failed("deploy", "198.51.100.7"),
        ],
    )
    .await;
    wait_rows(&server, "sshd", 4).await;
    let named = rows(&server, NAMED).await;
    assert_eq!(named.len(), 1, "{named:#?}");
    let signal = &named[0];
    assert_eq!(signal["detection"], "helios/indicator");
    assert_eq!(signal["severity"], "High");
    assert_eq!(signal["dataset"], "sshd");
    let event: Value = serde_json::from_str(signal["event"].as_str().unwrap()).unwrap();
    assert_eq!(event["src_endpoint"]["ip"], "203.0.113.9");
    let marks = event["helios"]["indicators"].as_array().unwrap();
    assert_eq!(marks.len(), 1, "{event:#}");
    assert_eq!(marks[0]["value"], "203.0.113.0/24");
    assert_eq!(marks[0]["source"], "a-feed");
    assert_eq!(marks[0]["note"], "scanners");
    assert_eq!(marks[0]["seen_in"], "src_endpoint.ip");
    assert_eq!(marks[0]["seen_as"], "203.0.113.9");
    // As the README asks for it.
    let asked = rows(
        &server,
        "SELECT json_get(event, 'helios.indicators') AS named FROM signals \
         WHERE kind = 'indicator'",
    )
    .await;
    assert!(
        asked[0]["named"]
            .as_str()
            .is_some_and(|named| named.contains("203.0.113.0/24")),
        "{asked:#?}"
    );
    // It lands on what the event is about.
    let entities: Vec<&str> = signal["entities"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(entities.contains(&"address:203.0.113.9"), "{entities:?}");
    assert!(entities.contains(&"user:root"), "{entities:?}");

    // What arrived before Helios knew is found by a join, which says so:
    // the indicator was learned of after the event happened.
    std::fs::write(
        feeds.path().join("late.txt"),
        format!("{{\"value\": \"192.0.2.5\", \"from\": \"{}\"}}\n", day(-7)),
    )
    .unwrap();
    let late = feeds.path().join("late.txt");
    let (ok, out, err) = helios(
        &server,
        &["add", late.to_str().unwrap(), "--source", "another"],
    )
    .await;
    assert!(ok, "{out}{err}");
    let joined = rows(
        &server,
        "SELECT e.\"user\".name AS who, i.source AS source, i.learned_at > e.time AS after \
         FROM sshd e JOIN indicators i ON i.kind = 'address' AND i.value = e.src_endpoint.ip \
         WHERE e.time >= i.since AND (i.until IS NULL OR e.time < i.until)",
    )
    .await;
    assert_eq!(joined.len(), 1, "{joined:#?}");
    assert_eq!(joined[0]["who"], "root");
    assert_eq!(joined[0]["source"], "another");
    assert_eq!(joined[0]["after"], true);
    assert_eq!(rows(&server, NAMED).await.len(), 1);

    // What marks a value, and what is held.
    let (ok, out, _) = helios(&server, &["check", "203.0.113.77"]).await;
    assert!(ok);
    assert!(out.contains("203.0.113.0/24"), "{out}");
    assert!(out.contains("by a-feed"), "{out}");
    let (ok, out, _) = helios(&server, &["check", "www.evil.example"]).await;
    assert!(ok);
    assert!(out.contains("evil.example"), "{out}");
    let (ok, out, _) = helios(&server, &["check", "198.51.100.7"]).await;
    assert!(ok);
    assert!(out.contains("(not held now)"), "{out}");
    let (ok, out, _) = helios(&server, &["check", "192.0.2.99"]).await;
    assert!(ok);
    assert!(
        out.contains("no indicator marks the address 192.0.2.99"),
        "{out}"
    );
    let (ok, out, _) = helios(&server, &["list"]).await;
    assert!(ok);
    assert!(out.contains("4 held, 3 of them held bad now"), "{out}");

    // The network is let go of as of an hour ago: an event from it now
    // names nothing.
    let hour_ago = (chrono::Utc::now() - chrono::Duration::hours(1))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let (ok, out, err) = helios(&server, &["withdraw", "203.0.113.0/24", "--at", &hour_ago]).await;
    assert!(ok, "{out}{err}");
    assert!(out.contains("no longer held bad by 1"), "{out}");
    let (ok, _, err) = helios(&server, &["withdraw", "203.0.113.0/24"]).await;
    assert!(!ok);
    assert!(err.contains("no indicator that is still held"), "{err}");
    send(&server, &[failed("root", "203.0.113.10")]).await;
    wait_rows(&server, "sshd", 5).await;
    assert_eq!(rows(&server, NAMED).await.len(), 1);

    let stats: Value = reqwest::get(format!("http://{}/v1/stats", server.http))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats["indicators"]["indicators"], 4, "{stats:#}");
    assert_eq!(stats["indicators"]["held_now"], 2, "{stats:#}");
    assert_eq!(stats["indicators"]["signals"], 1, "{stats:#}");
    server.shutdown().await.unwrap();

    // They are kept across a stop, and looked for again after it.
    let server = start(config(data.path())).await.unwrap();
    let (ok, out, _) = helios(&server, &["list", "--source", "another"]).await;
    assert!(ok);
    assert!(out.contains("192.0.2.5"), "{out}");
    assert!(out.contains("4 held, 2 of them held bad now"), "{out}");
    send(&server, &[failed("jo", "192.0.2.5")]).await;
    wait_rows(&server, "sshd", 6).await;
    let named = rows(&server, NAMED).await;
    assert_eq!(named.len(), 2, "{named:#?}");
    assert_eq!(named[1]["severity"], "Medium");
    server.shutdown().await.unwrap();
}
