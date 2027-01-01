//! Rings end to end: two accounts that come from one address are found to
//! be a ring, what was already known of one of them counts on the ring,
//! somebody new at the ring's address is a signal on it, and the ring's
//! alert is a case that shows who is in it and why.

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
    // Rings are looked for when the test asks, and not by the clock.
    config.rings_interval = Duration::ZERO;
    // One signal of medium severity is twenty, and two of one detection
    // are thirty: so one is not an alert, and two that agree are.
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

/// The sshd pack, with its edges told of two seconds after their second
/// is over and not a minute after their minute.
fn packs_with_sshd(dir: &Path) {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs/sshd");
    let sshd = dir.join("sshd");
    copy_dir(&from, &sshd);
    for file in [
        "address_to_host.yml",
        "user_to_host.yml",
        "user_from_address.yml",
    ] {
        let path = sshd.join("derivations").join(file);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("kind: interaction"));
        std::fs::write(&path, format!("{text}within: 1s\nwait: 2s\n")).unwrap();
    }
}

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

async fn logs_in(server: &Running, host: &str, user: &str, address: &str) {
    let now = chrono::Utc::now().format("%b %e %H:%M:%S");
    let line = format!("Accepted publickey for {user} from {address} port 50112 ssh2");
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
    assert_eq!(response.status(), 200, "{path}");
    response.json().await.unwrap()
}

async fn until(server: &Running, path: &str, wanted: impl Fn(&Value) -> bool) -> Value {
    let started = std::time::Instant::now();
    loop {
        let found = get(server, path).await;
        if wanted(&found) {
            return found;
        }
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "{path} never was as wanted: {found}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn find(server: &Running) -> Value {
    let response = reqwest::Client::new()
        .post(format!("http://{}/v1/rings/find", server.http))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    response.json().await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn accounts_from_one_address_are_a_ring_that_signals_add_up_on() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    packs_with_sshd(packs.path());
    let server = start(config(data.path(), packs.path())).await.unwrap();
    let rule = "sshd/root_login_accepted";
    let (ok, out, err) = helios(&server, &["replay", rule, "--from", "1d"]).await;
    assert!(ok, "{out}{err}");
    let (ok, out, err) = helios(&server, &["detection", "enable", rule]).await;
    assert!(ok, "{out}{err}");

    // Nothing yet.
    let found = find(&server).await;
    assert_eq!(found["standing"], 0);
    let (ok, out, _) = helios(&server, &["ring", "list"]).await;
    assert!(ok);
    assert_eq!(out, "no rings\n");

    // root logs in, which is a signal on root and on nothing of a ring:
    // there is none. Then another account comes from the same address.
    logs_in(&server, "Web-1", "root", "198.51.100.7").await;
    logs_in(&server, "Web-1", "svc", "198.51.100.7").await;
    until(&server, "/v1/graph/shares?entity=user:root", |found| {
        found["shares"][0]["with"] == "user:svc"
    })
    .await;
    assert_eq!(
        get(&server, "/v1/cases?state=open").await["cases"],
        json!([])
    );

    // The two are a ring, marked by the address.
    let found = find(&server).await;
    assert_eq!(found["new"], json!([1]), "{found}");
    assert_eq!(found["standing"], 1);
    assert_eq!(found["signals_not_added_up"], Value::Null);
    let rings = get(&server, "/v1/rings").await;
    let ring = &rings["rings"][0];
    assert_eq!(ring["name"], "ring:1");
    assert_eq!(ring["entities"], json!(["user:root", "user:svc"]));
    assert_eq!(ring["marks"][0]["observable"], "address:198.51.100.7");
    assert_eq!(ring["bonds"][0]["weight"], 1.0);
    assert_eq!(ring["bonds"][0]["why"][0]["because"], "shares");
    assert_eq!(ring["bonds"][0]["why"][0]["carriers"], 2);
    assert_eq!(rings["search"]["standing"], 1);
    let of_svc = get(&server, "/v1/rings?entity=user:svc").await;
    assert_eq!(of_svc["rings"][0]["ring"], 1);
    // One signal is not an alert, on the ring or on anybody.
    assert_eq!(
        get(&server, "/v1/cases?state=open").await["cases"],
        json!([])
    );

    // Somebody new comes from the ring's address, to another host. That
    // is a signal on them, on the address and on the ring: and with what
    // was known of root before the ring was, the ring has enough.
    logs_in(&server, "Web-2", "eve", "198.51.100.7").await;
    let cases = until(&server, "/v1/cases?state=open", |found| {
        found["cases"][0]["entities"]
            .as_array()
            .is_some_and(|entities| entities.contains(&json!("ring:1")))
    })
    .await;
    let case = cases["cases"][0]["case"].as_i64().unwrap();
    let shown = get(&server, &format!("/v1/cases/{case}")).await;
    assert_eq!(
        shown["entities"],
        json!(["address:198.51.100.7", "ring:1"]),
        "{shown}"
    );
    let on_ring = shown["alerts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|alert| alert["entity"] == "ring:1")
        .unwrap();
    assert_eq!(on_ring["score"], 40.0);
    let detections: Vec<&str> = on_ring["detections"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|part| part["detection"].as_str())
        .collect();
    assert_eq!(detections, ["ring/mark_used", "sshd/root_login_accepted"]);
    // The case says what the ring is, and shows its members' signals.
    assert_eq!(shown["rings"][0]["ring"], 1);
    assert_eq!(
        shown["rings"][0]["entities"],
        json!(["user:root", "user:svc"])
    );
    let signals = shown["signals"].as_array().unwrap();
    assert_eq!(signals.len(), 2, "{shown}");
    let mark = signals
        .iter()
        .find(|signal| signal["detection"] == "ring/mark_used")
        .unwrap();
    assert_eq!(mark["kind"], "indicator");
    assert_eq!(
        mark["entities"],
        json!(["user:eve", "address:198.51.100.7", "ring:1"])
    );
    assert_eq!(mark["event"]["ring"], 1);
    assert_eq!(mark["event"]["members"], json!(["user:root", "user:svc"]));
    let stats = get(&server, "/v1/stats").await;
    assert_eq!(stats["rings"]["marks_used"], 1);
    assert_eq!(stats["rings"]["marks"], 1);

    // Looked for again, the newcomer is of the ring: three share the
    // address, which is a half between each two.
    let (ok, out, err) = helios(&server, &["ring", "find"]).await;
    assert!(ok, "{out}{err}");
    assert_eq!(out, "1 standing: 0 new, 1 grew, 0 shrank, 0 gone\n");
    let (ok, out, _) = helios(&server, &["ring", "show", "1"]).await;
    assert!(ok);
    assert!(out.starts_with("ring 1  standing  found "), "{out}");
    assert!(out.contains("user:eve, user:root, user:svc"), "{out}");
    assert!(
        out.contains("  user:eve and user:root  0.50  both used address:198.51.100.7 (3 do)"),
        "{out}"
    );
    assert!(out.contains("\nmarked by: address:198.51.100.7\n"), "{out}");
    let (ok, out, _) = helios(&server, &["ring", "list", "--entity", "user:eve"]).await;
    assert!(ok);
    assert!(out.starts_with("ring 1  standing"), "{out}");
    // eve comes again, and it is no news: she is one of them.
    logs_in(&server, "Web-2", "eve", "198.51.100.7").await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    let stats = get(&server, "/v1/stats").await;
    assert_eq!(stats["rings"]["marks_used"], 1);

    // It is all there after a stop and a start.
    server.shutdown().await.unwrap();
    let server = start(config(data.path(), packs.path())).await.unwrap();
    let ring = get(&server, "/v1/rings/1").await;
    assert_eq!(
        ring["entities"],
        json!(["user:eve", "user:root", "user:svc"])
    );
    let shown = get(&server, &format!("/v1/cases/{case}")).await;
    assert_eq!(shown["state"], "open");
    let response = reqwest::get(format!("http://{}/v1/rings/9", server.http))
        .await
        .unwrap();
    assert_eq!(response.status(), 404);
    server.shutdown().await.unwrap();
}
