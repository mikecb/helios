//! Restricted cases end to end (DESIGN 14): where Helios knows people, a
//! case about an account is read by those it is assigned to and never by
//! whoever the account is; the same holds of a ring and whoever is in it;
//! and what somebody decides is recorded under the name their token says.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use helios_server::{Config, Running, start};
use serde_json::{Value, json};

const HELIOS: &str = env!("CARGO_BIN_EXE_helios");

/// Helios's own token, and each person's. The file of people holds the
/// SHA-256 of each and not the token.
const OPERATOR: &str = "operator-token-0123456789";
const ANA: &str = "ana-token-0123456789";
const BEN: &str = "ben-token-0123456789";
const RHEA: &str = "rhea-token-0123456789";
const SAM: &str = "sam-token-0123456789";

/// ana leads and may assign; ben is an analyst; rhea administers, assigns
/// too, and is who logs in as root; sam is who the svc account is.
const PEOPLE: &str = r#"{"people": [
  {"name": "ana", "assigns": true, "is": ["user:ana"],
   "token_sha256": "4d9fb633a40bd967e2bd2f53eda8e8dd37ee6d079f10a73ee6f9f1c2b1f32238"},
  {"name": "ben",
   "token_sha256": "756581d42b75df83b36d39dc2634fff3d368bb318b08826b8fe8d56d9f7fdbce"},
  {"name": "rhea", "assigns": true, "is": ["user:root", "user:rhea"],
   "token_sha256": "fa5e4dbe3e479f653c5ca6be31f99987b4eb9c03f9bc5d76c4d13661ecb6d2a7"},
  {"name": "sam", "is": ["user:svc"],
   "token_sha256": "849a78a52497a41478958f48f371a67d76837536346e5d5e17ef2448af89e5d2"}
]}"#;

fn config(data: &Path, packs: &Path, people: &Path) -> Config {
    let mut config = Config::new(data);
    config.http = "127.0.0.1:0".parse().unwrap();
    config.ingest.linger = Duration::from_millis(5);
    config.flush_interval = Duration::from_secs(3600);
    config.packs = Some(packs.to_path_buf());
    config.rings_interval = Duration::ZERO;
    config.token = Some(OPERATOR.to_string());
    config.people = Some(people.to_path_buf());
    // Two signals of one detection are an alert.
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
            // Whoever the machine says is at the keyboard: not who the
            // token says.
            .env("USER", "somebody")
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

async fn logs_in(server: &Running, host: &str, user: &str, address: &str) {
    let now = chrono::Utc::now().format("%b %e %H:%M:%S");
    let line = format!("Accepted publickey for {user} from {address} port 50112 ssh2");
    let response = reqwest::Client::new()
        .post(format!("http://{}/v1/ingest/sshd?format=text", server.http))
        .bearer_auth(OPERATOR)
        .body(format!("<38>{now} {host} sshd[700]: {line}\n"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
}

/// What a path answers somebody: the status and the body.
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

async fn until(
    server: &Running,
    token: &str,
    path: &str,
    wanted: impl Fn(&Value) -> bool,
) -> Value {
    let started = std::time::Instant::now();
    loop {
        let (status, found) = get(server, token, path).await;
        if status == 200 && wanted(&found) {
            return found;
        }
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "{path} never was as wanted: {status} {found}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_case_about_somebody_is_read_by_those_it_is_assigned_to() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    packs_with_sshd(packs.path());
    let people = data.path().join("people.json");
    std::fs::write(&people, PEOPLE).unwrap();
    let server = start(config(data.path(), packs.path(), &people))
        .await
        .unwrap();

    // A token is asked for, and says who asks.
    let none = reqwest::get(format!("http://{}/v1/cases", server.http))
        .await
        .unwrap();
    assert_eq!(none.status(), 401);
    assert_eq!(get(&server, "nobody's", "/v1/cases").await.0, 401);
    // A token's hash is not a token.
    let hash = "4d9fb633a40bd967e2bd2f53eda8e8dd37ee6d079f10a73ee6f9f1c2b1f32238";
    assert_eq!(get(&server, hash, "/v1/cases").await.0, 401);
    let (_, who) = get(&server, ANA, "/v1/whoami").await;
    assert_eq!(who["who"], "ana");
    assert_eq!(who["person"]["is"], json!(["user:ana"]));
    assert_eq!(who["person"]["assigns"], true);
    assert_eq!(
        get(&server, OPERATOR, "/v1/whoami").await.1["who"],
        "operator"
    );
    let (ok, out, _) = helios(&server, RHEA, &["case", "whoami"]).await;
    assert!(ok);
    assert_eq!(
        out,
        "rhea, who is user:rhea, user:root, and may assign cases\n\
         reads every dataset but: queries\n"
    );
    let (_, known) = get(&server, BEN, "/v1/people").await;
    assert_eq!(known["people"].as_array().unwrap().len(), 4);
    assert!(!known.to_string().contains("token"), "{known}");

    let rule = "sshd/root_login_accepted";
    let (ok, out, err) = helios(&server, OPERATOR, &["replay", rule, "--from", "1d"]).await;
    assert!(ok, "{out}{err}");
    let (ok, out, err) = helios(&server, OPERATOR, &["detection", "enable", rule]).await;
    assert!(ok, "{out}{err}");

    // root logs in twice, which is a case about the account.
    logs_in(&server, "Web-1", "root", "198.51.100.7").await;
    logs_in(&server, "Web-1", "root", "198.51.100.7").await;
    let cases = until(&server, OPERATOR, "/v1/cases?state=open", |found| {
        found["cases"][0]["entities"]
            .as_array()
            .is_some_and(|entities| entities.contains(&json!("user:root")))
    })
    .await;
    let case = cases["cases"][0]["case"].as_i64().unwrap();
    let path = format!("/v1/cases/{case}");
    assert_eq!(cases["cases"][0]["restricted"], true);
    assert_eq!(cases["cases"][0]["assigned"], json!([]));

    // ben, who is an analyst and nobody's lead, is told of no such case.
    assert_eq!(get(&server, BEN, "/v1/cases").await.1["cases"], json!([]));
    let (status, said) = get(&server, BEN, &path).await;
    assert_eq!(status, 404);
    assert_eq!(said["error"], format!("there is no case {case}"));
    assert_eq!(get(&server, BEN, "/v1/alerts").await.1["alerts"], json!([]));
    let (failed, said) = tool(&server, BEN, "get_case", json!({"case": case})).await;
    assert!(failed);
    assert_eq!(said["error"], "not_found");
    let (failed, said) = tool(&server, BEN, "list_cases", json!({})).await;
    assert!(!failed);
    assert_eq!(said["cases"], json!([]));

    // ana, who assigns, knows that it is there and not what it says.
    let (_, listed) = get(&server, ANA, "/v1/cases").await;
    let stub = &listed["cases"][0];
    assert_eq!(stub["case"], case);
    assert_eq!(stub["restricted"], true);
    assert_eq!(stub["entities"], Value::Null, "{stub}");
    assert_eq!(stub["alerts"], Value::Null);
    let (status, said) = get(&server, ANA, &path).await;
    assert_eq!(status, 403, "{said}");
    assert_eq!(said["case"]["case"], case);
    assert!(!said.to_string().contains("user:root"), "{said}");
    // Asked of an account, it is not there: that would say whose it is.
    let (_, listed) = get(&server, ANA, "/v1/cases?entity=user:root").await;
    assert_eq!(listed["cases"], json!([]));
    let (ok, out, _) = helios(&server, ANA, &["case", "list"]).await;
    assert!(ok);
    assert!(
        out.contains("about people, and not assigned to you: assigned to nobody"),
        "{out}"
    );

    // rhea is who root is. She assigns cases, and of this one is told
    // nothing, whatever she asks.
    assert_eq!(get(&server, RHEA, "/v1/cases").await.1["cases"], json!([]));
    assert_eq!(get(&server, RHEA, &path).await.0, 404);
    assert_eq!(
        get(&server, RHEA, "/v1/alerts").await.1["alerts"],
        json!([])
    );
    let to_herself = json!({"to": "rhea"});
    let (status, _) = post(&server, RHEA, &format!("{path}/assign"), to_herself).await;
    assert_eq!(status, 404);
    let closing = json!({"disposition": "expected", "note": "that was me"});
    let (status, _) = post(&server, RHEA, &format!("{path}/dispose"), closing).await;
    assert_eq!(status, 404);
    let (failed, _) = tool(&server, RHEA, "get_case", json!({"case": case})).await;
    assert!(failed);

    // Nobody gives it to her, or to somebody Helios does not know; and
    // ben, who does not assign, gives it to nobody.
    let (status, said) = post(
        &server,
        ANA,
        &format!("{path}/assign"),
        json!({"to": "rhea"}),
    )
    .await;
    assert_eq!(status, 409, "{said}");
    assert!(said["error"].as_str().unwrap().contains("names them"));
    let (status, _) = post(
        &server,
        ANA,
        &format!("{path}/assign"),
        json!({"to": "zed"}),
    )
    .await;
    assert_eq!(status, 400);

    // ana gives it to ben. She still does not read it; he does.
    let (ok, out, err) = helios(&server, ANA, &["case", "assign", &case.to_string(), "ben"]).await;
    assert!(ok, "{out}{err}");
    assert!(
        out.contains("not assigned to you: assigned to ben"),
        "{out}"
    );
    assert_eq!(get(&server, ANA, &path).await.0, 403);
    let (status, shown) = get(&server, BEN, &path).await;
    assert_eq!(status, 200);
    // Under her own name, whoever the machine said she was.
    assert_eq!(shown["assigned"][0]["person"], "ben");
    assert_eq!(shown["assigned"][0]["by"], "ana");
    assert!(
        shown["entities"]
            .as_array()
            .unwrap()
            .contains(&json!("user:root"))
    );
    let (status, said) = post(
        &server,
        BEN,
        &format!("{path}/assign"),
        json!({"to": "ana"}),
    )
    .await;
    assert_eq!(status, 403, "{said}");
    assert_eq!(said["error"], "ben may not assign cases");
    assert_eq!(
        get(&server, BEN, "/v1/cases").await.1["cases"][0]["case"],
        case
    );
    assert!(
        !get(&server, BEN, "/v1/alerts").await.1["alerts"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let (failed, said) = tool(&server, BEN, "get_case", json!({"case": case})).await;
    assert!(!failed, "{said}");
    // That he read it is kept, and shown to whoever reads it next: as
    // is that whoever holds Helios's own token did.
    get(&server, OPERATOR, &path).await;
    let (_, shown) = get(&server, OPERATOR, &path).await;
    let readers: Vec<&str> = shown["read_by"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|one| one["who"].as_str())
        .collect();
    assert!(readers.contains(&"ben"), "{shown}");
    assert!(readers.contains(&"operator"), "{shown}");
    assert!(!readers.contains(&"ana") && !readers.contains(&"rhea"));

    // Another account comes from root's address, and the two are a ring.
    // What was known of root counts on the ring, which joins the case.
    logs_in(&server, "Web-1", "svc", "198.51.100.7").await;
    until(
        &server,
        OPERATOR,
        "/v1/graph/shares?entity=user:root",
        |found| found["shares"][0]["with"] == "user:svc",
    )
    .await;
    let (status, found) = post(&server, OPERATOR, "/v1/rings/find", json!({})).await;
    assert_eq!(status, 200);
    assert_eq!(found["new"], json!([1]), "{found}");
    let cases = until(&server, OPERATOR, "/v1/cases?state=open", |found| {
        found["cases"].as_array().is_some_and(|cases| {
            cases.iter().any(|case| {
                case["entities"]
                    .as_array()
                    .is_some_and(|entities| entities.contains(&json!("ring:1")))
            })
        })
    })
    .await;
    let of_ring = cases["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| {
            case["entities"]
                .as_array()
                .unwrap()
                .contains(&json!("ring:1"))
        })
        .unwrap()["case"]
        .as_i64()
        .unwrap();
    let ring_path = format!("/v1/cases/{of_ring}");

    // sam is who svc is, and svc is in the ring: he reads neither the
    // ring nor the case about it, and it cannot be given to him.
    assert_eq!(get(&server, SAM, "/v1/rings").await.1["rings"], json!([]));
    assert_eq!(
        get(&server, SAM, "/v1/rings?entity=user:svc").await.1["rings"],
        json!([])
    );
    assert_eq!(get(&server, SAM, "/v1/rings/1").await.0, 404);
    assert_eq!(get(&server, RHEA, "/v1/rings/1").await.0, 404);
    assert_eq!(get(&server, SAM, &ring_path).await.0, 404);
    assert_eq!(get(&server, SAM, "/v1/cases").await.1["cases"], json!([]));
    let (failed, said) = tool(&server, SAM, "rings", json!({"ring": 1})).await;
    assert!(!failed);
    assert_eq!(said["rings"], json!([]));
    let (status, said) = post(
        &server,
        ANA,
        &format!("{ring_path}/assign"),
        json!({"to": "sam"}),
    )
    .await;
    assert_eq!(status, 409, "{said}");
    // It is given to ben, if it was not his already, and he sees the ring
    // with the edges it rests on: who came from the address, and when.
    let (status, _) = post(
        &server,
        ANA,
        &format!("{ring_path}/assign"),
        json!({"to": "ben"}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(get(&server, BEN, &ring_path).await.0, 200);
    let (status, ring) = get(&server, BEN, "/v1/rings/1").await;
    assert_eq!(status, 200);
    assert_eq!(ring["entities"], json!(["user:root", "user:svc"]));
    let edges = ring["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 2, "{ring}");
    assert_eq!(edges[0]["subject"], "user:root");
    assert_eq!(edges[0]["object"], "address:198.51.100.7");
    assert_eq!(edges[0]["did"][0]["predicate"], "used");
    assert_eq!(edges[0]["did"][0]["count_ever"], 2);
    assert_eq!(edges[1]["subject"], "user:svc");
    let (ok, out, _) = helios(&server, BEN, &["ring", "show", "1"]).await;
    assert!(ok);
    assert!(out.contains("\nresting on:\n"), "{out}");
    assert!(
        out.contains("  user:svc used address:198.51.100.7  succeeded  1 times, last "),
        "{out}"
    );

    // Nobody decides under another's name: Helios's own token may not
    // say it is ben, and what ben says is his whatever name he gives.
    let as_ben = json!({"disposition": "expected", "by": "ben", "note": "a drill"});
    let (status, said) = post(&server, OPERATOR, &format!("{path}/dispose"), as_ben).await;
    assert_eq!(status, 403, "{said}");
    let (ok, out, err) = helios(
        &server,
        BEN,
        &[
            "case",
            "dispose",
            &case.to_string(),
            "expected",
            "--note",
            "a drill",
        ],
    )
    .await;
    assert!(ok, "{out}{err}");
    let (_, shown) = get(&server, BEN, &path).await;
    assert_eq!(shown["state"], "closed");
    assert_eq!(shown["disposed_by"], "ben");

    // It is all there after a stop and a start.
    server.shutdown().await.unwrap();
    let server = start(config(data.path(), packs.path(), &people))
        .await
        .unwrap();
    assert_eq!(get(&server, RHEA, &path).await.0, 404);
    assert_eq!(get(&server, ANA, &path).await.0, 403);
    let (status, shown) = get(&server, BEN, &path).await;
    assert_eq!(status, 200);
    assert_eq!(shown["assigned"][0]["person"], "ben");
    assert!(
        shown["read_by"]
            .as_array()
            .unwrap()
            .iter()
            .any(|one| one["who"] == "ben" && one["times"].as_i64() >= Some(3)),
        "{shown}"
    );
    // Taken from him, it is his no longer.
    let (status, _) = post(
        &server,
        ANA,
        &format!("{path}/unassign"),
        json!({"to": "ben"}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(get(&server, BEN, &path).await.0, 404);
    server.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn where_helios_knows_nobody_a_case_is_read_as_before() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    packs_with_sshd(packs.path());
    let mut config = config(data.path(), packs.path(), Path::new("unused"));
    config.people = None;
    let server = start(config).await.unwrap();
    let rule = "sshd/root_login_accepted";
    let (ok, out, err) = helios(&server, OPERATOR, &["replay", rule, "--from", "1d"]).await;
    assert!(ok, "{out}{err}");
    let (ok, out, err) = helios(&server, OPERATOR, &["detection", "enable", rule]).await;
    assert!(ok, "{out}{err}");
    logs_in(&server, "Web-1", "root", "198.51.100.7").await;
    logs_in(&server, "Web-1", "root", "198.51.100.7").await;
    let cases = until(&server, OPERATOR, "/v1/cases?state=open", |found| {
        !found["cases"].as_array().unwrap().is_empty()
    })
    .await;
    let case = cases["cases"][0]["case"].as_i64().unwrap();
    // It says it is about people, and is read by whoever has the token.
    assert_eq!(cases["cases"][0]["restricted"], true);
    let (status, said) = post(
        &server,
        OPERATOR,
        &format!("/v1/cases/{case}/assign"),
        json!({"to": "ana", "by": "somebody"}),
    )
    .await;
    assert_eq!(status, 409, "{said}");
    assert!(said["error"].as_str().unwrap().contains("--people"));
    let (ok, out, _) = helios(&server, OPERATOR, &["case", "whoami"]).await;
    assert!(ok);
    assert_eq!(
        out,
        "operator\nHelios knows no people: nothing is kept from anybody with a token\n"
    );
    // A decision is recorded as given, as it always was.
    let (ok, out, err) = helios(
        &server,
        OPERATOR,
        &["case", "dispose", &case.to_string(), "expected"],
    )
    .await;
    assert!(ok, "{out}{err}");
    let (_, shown) = get(&server, OPERATOR, &format!("/v1/cases/{case}")).await;
    assert_eq!(shown["disposed_by"], "somebody");
    server.shutdown().await.unwrap();
}
