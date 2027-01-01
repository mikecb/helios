//! Patterns on a schedule end to end (DESIGN 9.7): one asked of every
//! address and one asked of every ring are tried, turned on, asked, and
//! say what they find once, while it goes on being so and across a
//! restart.
//!
//! The patterns here look back a day and are the test's own. Those the
//! sshd pack ships look back a month, and a month of edges cannot be
//! made here: an event that arrives after its minute is over makes no
//! edge. What those find of a month is what their cases say, in the
//! pack.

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
    // Rings are looked for, and patterns asked, when the test says.
    config.rings_interval = Duration::ZERO;
    config.slow_interval = Duration::ZERO;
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
    std::fs::write(sshd.join("patterns/refused_today.rego"), REFUSED_TODAY).unwrap();
    std::fs::write(sshd.join("patterns/ring_of_two.rego"), RING_OF_TWO).unwrap();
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

const REFUSED_TODAY: &str = r#"# METADATA
# title: An address was refused three times or more in a day
# custom:
#   helios:
#     about: address
#     over: 1d
#     every: 1h
#     severity: medium
#     techniques: [T1110]
package helios.patterns.sshd.refused_today

signal contains found if {
	input.profile.refused >= 3
	found := {"reason": sprintf("%s was refused %v times", [input.entity, input.profile.refused])}
}
"#;

const RING_OF_TWO: &str = r#"# METADATA
# title: A ring of two or more shares something
# custom:
#   helios:
#     about: ring
#     over: 1d
#     every: 1h
#     severity: medium
package helios.patterns.sshd.ring_of_two

signal contains found if {
	count(input.ring.members) >= 2
	count(input.ring.marks) > 0
	found := {
		"reason": sprintf("%v of %s share %s", [count(input.ring.members), input.ring.name, concat(", ", input.ring.marks)]),
		"entities": [member.entity | some member in input.ring.members],
	}
}
"#;

/// A line of sshd's, as of now.
async fn said(server: &Running, line: &str) {
    let at = chrono::Utc::now().format("%b %e %H:%M:%S");
    let response = reqwest::Client::new()
        .post(format!("http://{}/v1/ingest/sshd?format=text", server.http))
        .body(format!("<38>{at} web-1 sshd[700]: {line}\n"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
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

async fn signals(server: &Running, detection: &str) -> Vec<Value> {
    let response = reqwest::Client::new()
        .post(format!("http://{}/v1/query", server.http))
        .body(format!(
            "SELECT detection, kind, entities, event FROM signals WHERE detection = '{detection}'"
        ))
        .send()
        .await
        .unwrap();
    let text = response.text().await.unwrap();
    text.lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|_| panic!("{text}")))
        .collect()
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
async fn what_a_month_adds_up_to_is_found_by_patterns_asked_by_the_clock() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    packs_with_sshd(packs.path());
    let server = start(config(data.path(), packs.path())).await.unwrap();
    let (guesser, farm) = ("203.0.113.9", "198.51.100.23");

    // An address is refused three times, and two accounts come from
    // another.
    for _ in 0..3 {
        let line = format!("Failed password for root from {guesser} port 4242 ssh2");
        said(&server, &line).await;
    }
    for user in ["ana", "ben"] {
        let line = format!("Accepted publickey for {user} from {farm} port 50112 ssh2");
        said(&server, &line).await;
    }
    let known = |entity: &str| format!("/v1/graph/profile?entity={entity}");
    until(&server, &known(&format!("address:{guesser}")), |profile| {
        profile["refused"] == 3
    })
    .await;
    for entity in ["user:ana", "user:ben", &format!("address:{farm}")] {
        until(&server, &known(entity), |profile| profile["known"] == true).await;
    }

    // Patterns on a schedule say what they are asked about: the pack's
    // two over a month, and the two here.
    let listed = get(&server, "/v1/patterns").await;
    let schedule = |id: &str| {
        listed["patterns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|one| one["id"] == id)
            .unwrap_or_else(|| panic!("{id} is not in {listed}"))["schedule"]
            .clone()
    };
    assert_eq!(schedule("sshd/let_in_after_refusals"), Value::Null);
    let slow = schedule("sshd/slow_guessing");
    assert_eq!(slow["about"], "address", "{slow}");
    assert_eq!(slow["over_days"], 30, "{slow}");
    assert_eq!(slow["every_hours"], 24, "{slow}");
    assert_eq!(slow["ran"], Value::Null, "{slow}");
    assert_eq!(schedule("sshd/ring_around_the_clock")["about"], "ring");
    let today = schedule("sshd/refused_today");
    assert_eq!(
        (&today["over_days"], &today["every_hours"]),
        (&json!(1), &json!(1))
    );

    // One that is off is not asked, one on no schedule cannot be, and
    // one is not turned on untried.
    let guessing = "/v1/patterns/sshd/refused_today";
    let by = json!({"by": "ada", "note": "looked at what it found"});
    let (status, why) = post(&server, &format!("{guessing}/run"), json!({})).await;
    assert_eq!(status, 409, "{why}");
    assert!(why.to_string().contains("is not on"), "{why}");
    let (status, why) = post(
        &server,
        "/v1/patterns/sshd/let_in_after_refusals/run",
        json!({}),
    )
    .await;
    assert_eq!(status, 409, "{why}");
    assert!(why.to_string().contains("on no schedule"), "{why}");
    let (status, why) = post(&server, &format!("{guessing}/enable"), by.clone()).await;
    assert_eq!(status, 409, "{why}");

    // Tried, it shows the address and makes no signal.
    let (status, tried) = post(&server, &format!("{guessing}/try"), json!({"by": "ada"})).await;
    assert_eq!(status, 200, "{tried}");
    assert_eq!(tried["about"], "address", "{tried}");
    assert_eq!(tried["asked"], 2, "{tried}");
    assert_eq!(tried["found"], 1, "{tried}");
    let example = &tried["examples"][0];
    assert_eq!(example["about"], format!("address:{guesser}"), "{tried}");
    let reason = example["found"]["reason"].as_str().unwrap();
    assert!(reason.contains("was refused 3 times"), "{reason}");
    assert!(signals(&server, "sshd/refused_today").await.is_empty());

    // Turned on and asked, what it finds is a signal: once, however
    // often it is asked while it goes on being so.
    let (status, on) = post(&server, &format!("{guessing}/enable"), by.clone()).await;
    assert_eq!(status, 200, "{on}");
    let (status, ran) = post(&server, &format!("{guessing}/run"), json!({})).await;
    assert_eq!(status, 200, "{ran}");
    assert_eq!(
        (&ran["found"], &ran["new"]),
        (&json!(1), &json!(1)),
        "{ran}"
    );
    let made = signals(&server, "sshd/refused_today").await;
    assert_eq!(made.len(), 1, "{made:?}");
    assert_eq!(made[0]["kind"], "pattern", "{made:?}");
    assert_eq!(made[0]["entities"], json!([format!("address:{guesser}")]));
    let event: Value = serde_json::from_str(made[0]["event"].as_str().unwrap()).unwrap();
    assert_eq!(event["about"], format!("address:{guesser}"), "{event}");
    assert_eq!(event["over_days"], 1, "{event}");
    let (_, again) = post(&server, &format!("{guessing}/run"), json!({})).await;
    assert_eq!(
        (&again["found"], &again["new"]),
        (&json!(1), &json!(0)),
        "{again}"
    );
    assert_eq!(signals(&server, "sshd/refused_today").await.len(), 1);

    // The other is asked of rings, and there is none until one is found.
    let clock = "/v1/patterns/sshd/ring_of_two";
    let (status, tried) = post(&server, &format!("{clock}/try"), json!({"by": "ada"})).await;
    assert_eq!(status, 200, "{tried}");
    assert_eq!(
        (&tried["asked"], &tried["found"]),
        (&json!(0), &json!(0)),
        "{tried}"
    );
    let found = find(&server).await;
    assert_eq!(found["new"], json!([1]), "{found}");
    let (ok, out, err) = helios(&server, &["pattern", "try", "sshd/ring_of_two"]).await;
    assert!(ok, "{out}{err}");
    assert!(
        out.contains("asked now about each ring: 1 of them"),
        "{out}"
    );
    assert!(out.contains("it found 1"), "{out}");
    assert!(
        out.contains(&format!("ring:1: 2 of ring:1 share address:{farm}")),
        "{out}"
    );
    let (ok, out, err) = helios(
        &server,
        &["pattern", "enable", "sshd/ring_of_two", "--note", "looked"],
    )
    .await;
    assert!(ok, "{out}{err}");
    let (ok, out, err) = helios(&server, &["pattern", "run", "sshd/ring_of_two"]).await;
    assert!(ok, "{out}{err}");
    assert!(out.contains("asked about 1"), "{out}");
    assert!(
        out.contains("1 of what it found it had not found the last time"),
        "{out}"
    );
    let made = signals(&server, "sshd/ring_of_two").await;
    assert_eq!(made.len(), 1, "{made:?}");
    // The ring first, and then whoever the rule named.
    assert_eq!(
        made[0]["entities"],
        json!(["ring:1", "user:ana", "user:ben"]),
        "{made:?}"
    );

    // Listed, each says when it was last asked and what it found.
    let (ok, out, err) = helios(&server, &["pattern", "list"]).await;
    assert!(ok, "{out}{err}");
    assert!(
        out.contains("about each address that did anything, every 24 hours, over 30 days"),
        "{out}"
    );
    assert!(
        out.contains("about each ring that stands, every 24 hours, over 30 days"),
        "{out}"
    );
    assert!(out.contains("about 1 rings: found 1, failed on 0"), "{out}");

    // What stood is kept: started again, neither says again what it said.
    server.shutdown().await.unwrap();
    let server = start(config(data.path(), packs.path())).await.unwrap();
    for path in [guessing, clock] {
        let (status, ran) = post(&server, &format!("{path}/run"), json!({})).await;
        assert_eq!(status, 200, "{ran}");
        assert_eq!(
            (&ran["found"], &ran["new"]),
            (&json!(1), &json!(0)),
            "{ran}"
        );
    }
    assert_eq!(signals(&server, "sshd/refused_today").await.len(), 1);
    assert_eq!(signals(&server, "sshd/ring_of_two").await.len(), 1);
    server.shutdown().await.unwrap();
}
