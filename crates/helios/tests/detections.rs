//! `helios detection`, as a person runs it against a running Helios: the
//! rules of the packs listed, turned on, making signals, and turned off by
//! being changed.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use helios_server::{Config, Running, start};
use serde_json::Value;

const HELIOS: &str = env!("CARGO_BIN_EXE_helios");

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

/// A directory of packs holding the one for sshd, rules and all.
fn packs_with_sshd(dir: &Path) -> PathBuf {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs/sshd");
    copy_dir(&from, &dir.join("sshd"));
    dir.join("sshd")
}

/// Runs `helios detection …` against a server.
async fn helios(server: &Running, args: &[&str]) -> (bool, String, String) {
    run(server, "detection", args).await
}

/// Runs `helios replay …` against a server.
async fn replay(server: &Running, args: &[&str]) -> (bool, String, String) {
    run(server, "replay", args).await
}

/// Runs the program against a server, off the runtime's threads.
async fn run(server: &Running, command: &'static str, args: &[&str]) -> (bool, String, String) {
    let url = format!("http://{}", server.http);
    let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
    tokio::task::spawn_blocking(move || {
        let output = Command::new(HELIOS)
            .arg(command)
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

async fn send(server: &Running, lines: &[&str]) {
    let response = reqwest::Client::new()
        .post(format!("http://{}/v1/ingest/sshd?format=text", server.http))
        .body(format!("{}\n", lines.join("\n")))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
}

async fn count(server: &Running, table: &str) -> i64 {
    let response = reqwest::Client::new()
        .post(format!("http://{}/v1/query", server.http))
        .body(format!("SELECT count(*) AS n FROM {table}"))
        .send()
        .await
        .unwrap();
    let text = response.text().await.unwrap();
    let row: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    row["n"].as_i64().unwrap()
}

async fn wait_for(server: &Running, table: &str, n: i64) {
    for _ in 0..300 {
        if count(server, table).await == n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "expected {n} in {table}, found {}",
        count(server, table).await
    );
}

const ROOT_IN: &str = "<38>Dec 31 03:00:09 web-1 sshd[815]: Accepted password for root from 203.0.113.9 port 4243 ssh2";

#[tokio::test(flavor = "multi_thread")]
async fn a_detection_is_listed_turned_on_and_off_and_stops_when_its_rule_changes() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    let sshd = packs_with_sshd(packs.path());
    // A rule for these logs that names a field they do not have.
    std::fs::write(
        sshd.join("rules/never.yml"),
        "title: Never\nlogsource:\n  product: linux\n  service: sshd\n\
         detection:\n  selection:\n    NoSuchField: x\n  condition: selection\n",
    )
    .unwrap();
    let server = start(config(data.path(), packs.path())).await.unwrap();

    let (ok, out, err) = helios(&server, &["list"]).await;
    assert!(ok, "{out}{err}");
    assert!(out.contains("off      sshd/root_login_accepted"), "{out}");
    assert!(
        out.contains("A login as root over SSH was accepted"),
        "{out}"
    );
    assert!(out.contains("runs on sshd"), "{out}");
    assert!(out.contains("off      sshd/never"), "{out}");
    assert!(out.contains("runs on nothing here"), "{out}");
    assert!(out.contains("cannot run on sshd: "), "{out}");
    assert!(out.contains("NoSuchField"), "{out}");

    // One that could never fire is not turned on, and the reason is given.
    let (ok, out, err) = helios(&server, &["enable", "sshd/never"]).await;
    assert!(!ok, "{out}");
    assert!(err.contains("409") && err.contains("NoSuchField"), "{err}");
    let (ok, _, err) = helios(&server, &["enable", "root_login_accepted"]).await;
    assert!(!ok);
    assert!(err.contains("named by its pack and its rule"), "{err}");
    let (ok, _, err) = helios(&server, &["enable", "sshd/nothing"]).await;
    assert!(!ok);
    assert!(err.contains("404") && err.contains("sshd/nothing"), "{err}");

    // It has not been replayed, so it is not turned on.
    let on = [
        "enable",
        "sshd/root_login_accepted",
        "--note",
        "watching root",
    ];
    let (ok, _, err) = helios(&server, &on).await;
    assert!(!ok);
    assert!(err.contains("has not been replayed"), "{err}");
    assert!(
        err.contains("helios replay sshd/root_login_accepted"),
        "{err}"
    );
    send(&server, &[ROOT_IN, &ROOT_IN.replace("for root", "for jo")]).await;
    wait_for(&server, "sshd", 2).await;
    let (ok, out, err) = replay(&server, &["sshd/root_login_accepted", "--from", "90d"]).await;
    assert!(ok, "{out}{err}");
    assert!(
        out.starts_with(
            "sshd/root_login_accepted (A login as root over SSH was accepted), version "
        ),
        "{out}"
    );
    assert!(out.contains("  2 events read, 1 signals\n"), "{out}");
    assert!(out.contains("  sshd: 2 events, 1 signals\n"), "{out}");
    assert!(
        out.contains("sources: 1 sent these events, 1 of them had signals"),
        "{out}"
    );
    assert!(
        out.contains("Accepted password for root from 203.0.113.9"),
        "{out}"
    );
    assert!(
        out.contains("`helios detection enable sshd/root_login_accepted` turns it on."),
        "{out}"
    );
    // Over a time with nothing in it, it says that nothing was seen.
    let (ok, out, err) = replay(
        &server,
        &[
            "sshd/root_login_accepted",
            "--from",
            "2001-01-01T00:00:00Z",
            "--to",
            "2001-01-02T00:00:00Z",
        ],
    )
    .await;
    assert!(ok, "{out}{err}");
    assert!(
        out.contains("  sshd: no events in this time, so nothing could be found"),
        "{out}"
    );
    let (ok, _, err) = replay(&server, &["sshd/root_login_accepted", "--from", "soon"]).await;
    assert!(!ok);
    assert!(
        err.contains("neither a time as RFC 3339 nor a length of time"),
        "{err}"
    );
    // A rule of one's own, from a file.
    let own = packs.path().join("own.yml");
    std::fs::write(
        &own,
        "title: Anyone let in\nlogsource:\n  product: helios\n  service: sshd\n\
         detection:\n  selection:\n    status_id: 1\n  condition: selection\n",
    )
    .unwrap();
    let (ok, out, err) = replay(&server, &["--rule", own.to_str().unwrap(), "--from", "90d"]).await;
    assert!(ok, "{out}{err}");
    assert!(
        out.starts_with("a rule in no pack (Anyone let in), version "),
        "{out}"
    );
    assert!(out.contains("  2 events read, 2 signals\n"), "{out}");
    assert!(!out.contains("turns it on"), "{out}");

    let (ok, out, err) = helios(&server, &on).await;
    assert!(ok, "{out}{err}");
    assert!(
        out.starts_with("on       sshd/root_login_accepted"),
        "{out}"
    );
    send(&server, &[ROOT_IN]).await;
    wait_for(&server, "signals", 1).await;
    let (_, out, _) = helios(&server, &["list", "--json"]).await;
    let listed: Value = serde_json::from_str(&out).unwrap();
    let one = listed["detections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|one| one["id"] == "sshd/root_login_accepted")
        .unwrap();
    assert_eq!(one["signals"], 1);
    assert_eq!(one["decided"]["by"], "ada");
    assert_eq!(one["decided"]["note"], "watching root");
    assert_eq!(one["decided"]["enabled"], one["version"]);
    let version = one["version"].as_str().unwrap().to_string();

    // What was decided is a file beside the data, and is there at the next
    // start.
    server.shutdown().await.unwrap();
    let kept = std::fs::read_to_string(data.path().join("detections.json")).unwrap();
    assert!(kept.contains(&version), "{kept}");

    // The rule is changed. What was agreed to is not what would now run,
    // so it does not run.
    let path = sshd.join("rules/root_login_accepted.yml");
    let rule = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, rule.replace("level: medium", "level: high")).unwrap();
    let server = start(config(data.path(), packs.path())).await.unwrap();
    let (ok, out, err) = helios(&server, &["list"]).await;
    assert!(ok, "{out}{err}");
    assert!(out.contains("changed  sshd/root_login_accepted"), "{out}");
    assert!(
        out.contains("1 changed since they were turned on, and do not run until turned on again"),
        "{out}"
    );
    assert!(out.contains("not replayed as it now is"), "{out}");
    send(&server, &[ROOT_IN]).await;
    wait_for(&server, "sshd", 4).await;
    assert_eq!(count(&server, "signals").await, 1);

    // Turned on again, as it now is: which asks for a replay of it as it
    // now is. The one there was is of another text.
    let (ok, _, err) = helios(&server, &["enable", "sshd/root_login_accepted"]).await;
    assert!(!ok);
    assert!(err.contains("has not been replayed as it now is"), "{err}");
    let (ok, out, err) = replay(&server, &["sshd/root_login_accepted", "--from", "90d"]).await;
    assert!(ok, "{out}{err}");
    assert!(out.contains("  4 events read, 3 signals\n"), "{out}");
    let (ok, out, err) = helios(&server, &["enable", "sshd/root_login_accepted"]).await;
    assert!(ok, "{out}{err}");
    assert!(out.contains("High"), "{out}");
    send(&server, &[ROOT_IN]).await;
    wait_for(&server, "signals", 2).await;

    let (ok, out, err) = helios(&server, &["disable", "sshd/root_login_accepted"]).await;
    assert!(ok, "{out}{err}");
    assert!(
        out.starts_with("off      sshd/root_login_accepted"),
        "{out}"
    );
    send(&server, &[ROOT_IN]).await;
    wait_for(&server, "sshd", 6).await;
    assert_eq!(count(&server, "signals").await, 2);
    server.shutdown().await.unwrap();

    // A file of decisions that cannot be read stops Helios starting: going
    // on without it would turn everything off and say nothing.
    std::fs::write(data.path().join("detections.json"), "{ not json").unwrap();
    let error = match start(config(data.path(), packs.path())).await {
        Ok(_) => panic!("started"),
        Err(error) => format!("{error:#}"),
    };
    assert!(error.contains("detections.json"), "{error}");
}
