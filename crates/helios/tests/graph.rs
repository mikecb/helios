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

/// The sshd pack, with its edges counted by the second and told of two
/// seconds later, and not by the minute, so that a test can wait for one.
/// Two, and not one: sshd's time has no fraction, so a line sent late in a
/// second is nearly a second old when it arrives, and one older than the
/// wait is late and is not counted.
fn packs_with_sshd(dir: &Path) {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs/sshd");
    let sshd = dir.join("sshd");
    copy_dir(&from, &sshd);
    for file in ["address_to_host.yml", "user_to_host.yml"] {
        let path = sshd.join("derivations").join(file);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("kind: interaction"));
        std::fs::write(&path, format!("{text}within: 1s\nwait: 2s\n")).unwrap();
    }
}

async fn send(server: &Running, line: &str) {
    send_as(server, "sshd", "Web-1 sshd[700]", line).await
}

async fn send_as(server: &Running, dataset: &str, from: &str, line: &str) {
    let now = chrono::Utc::now().format("%b %e %H:%M:%S");
    let response = reqwest::Client::new()
        .post(format!(
            "http://{}/v1/ingest/{dataset}?format=text",
            server.http
        ))
        .body(format!("<38>{now} {from}: {line}\n"))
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

    // How the host's logins came about, the latest first: each address
    // is one step behind it, and nothing is behind an address.
    let (status, back) = get(
        &server,
        "/v1/graph/walk?entity=host:web-1&way=backward&predicate=authenticated_to",
    )
    .await;
    assert_eq!(status, 200, "{back}");
    assert_eq!(back["way"], "backward");
    assert_eq!(back["steps"].as_array().unwrap().len(), 4, "{back}");
    assert!(
        back["steps"]
            .as_array()
            .unwrap()
            .iter()
            .all(|step| step["depth"] == 1 && step["object"] == "host:web-1")
    );
    assert_eq!(back["deeper"], false);
    // What followed from the address that was let in, by what worked.
    let (_, forward) = get(
        &server,
        "/v1/graph/walk?entity=address:10.0.0.5&outcome=succeeded,unknown",
    )
    .await;
    assert_eq!(forward["steps"].as_array().unwrap().len(), 1, "{forward}");
    assert_eq!(forward["steps"][0]["object"], "host:web-1");
    assert_eq!(forward["steps"][0]["outcome"], "succeeded");
    // The address that was refused reached the host by nothing that
    // worked, and by something that did not.
    let path = "/v1/graph/path?subject=address:203.0.113.9&object=host:web-1";
    let (_, refused) = get(&server, &format!("{path}&outcome=succeeded")).await;
    assert_eq!(refused["known"], true);
    assert_eq!(refused["found"], false, "{refused}");
    assert_eq!(refused["whole"], true);
    let (_, tried) = get(&server, path).await;
    assert_eq!(tried["found"], true, "{tried}");
    assert_eq!(tried["steps"][0]["outcome"], "failed");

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
        ("/v1/graph/walk?way=forward", "entity: which, as host:web-1"),
        (
            "/v1/graph/walk?entity=host:web-1&way=up",
            "way is forward or backward",
        ),
        (
            "/v1/graph/walk?entity=host:web-1&depth=deep",
            "depth is a number",
        ),
        (
            "/v1/graph/walk?entity=host:web-1&depth=9",
            "depth is from 1 to 8",
        ),
        (
            "/v1/graph/path?subject=host:web-1",
            "object: which, as host:web-1",
        ),
        (
            "/v1/graph/path?subject=host:web-1&object=host:web-1",
            "subject and object are two entities",
        ),
        (
            "/v1/graph/path?subject=host:web-1&object=host:db-1&limit=5",
            "limit is not a parameter of this",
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

#[tokio::test(flavor = "multi_thread")]
async fn a_login_from_a_leased_address_is_the_interface_s_that_had_it() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    packs_with_sshd(packs.path());
    let dhcp = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs/dhcp");
    copy_dir(&dhcp, &packs.path().join("dhcp"));
    let server = start(config(data.path(), packs.path())).await.unwrap();

    // Nothing says yet what the address is.
    let (status, unknown) = get(&server, "/v1/graph/meant?name=address:10.0.4.17").await;
    assert_eq!(status, 200, "{unknown}");
    assert_eq!(unknown["means"], Value::Null);
    assert_eq!(unknown["history"].as_array().unwrap().len(), 0);

    let lease = "DHCPACK(br0) 10.0.4.17 AA:BB:CC:00:11:22 web-1";
    send_as(&server, "dhcp", "gw dnsmasq-dhcp[1310]", lease).await;
    // Said again, it is the same lease.
    send_as(&server, "dhcp", "gw dnsmasq-dhcp[1310]", lease).await;
    let started = std::time::Instant::now();
    loop {
        let (_, meant) = get(&server, "/v1/graph/meant?name=address:10.0.4.17").await;
        if meant["means"] == "interface:aa:bb:cc:00:11:22" {
            assert_eq!(meant["resolves_to"], "interface:aa:bb:cc:00:11:22");
            assert_eq!(meant["history"][0]["said_by"], "dhcp/lease");
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "{meant}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // A login from the address, and one from an address nothing lent.
    send(
        &server,
        "Accepted publickey for deploy from 10.0.4.17 port 51000 ssh2",
    )
    .await;
    send(
        &server,
        "Failed password for root from 203.0.113.9 port 4242 ssh2",
    )
    .await;
    // The client called itself web-1, and is not taken for it.
    wait_for(
        &server,
        &[
            ("address:203.0.113.9", "failed", 1),
            ("interface:aa:bb:cc:00:11:22", "succeeded", 1),
            ("user:deploy", "succeeded", 1),
            ("user:root", "failed", 1),
        ],
    )
    .await;
    let (_, done) = get(
        &server,
        "/v1/graph/neighbours?entity=interface:AA-BB-CC-00-11-22",
    )
    .await;
    assert_eq!(done["neighbours"][0]["entity"], "host:web-1");
    assert_eq!(
        done["neighbours"][0]["written_as"],
        serde_json::json!([]),
        "the host was named as itself"
    );
    let (_, to_host) = get(
        &server,
        "/v1/graph/between?subject=interface:aa:bb:cc:00:11:22&object=host:web-1",
    )
    .await;
    assert_eq!(
        to_host["between"][0]["subject_written_as"],
        serde_json::json!(["address:10.0.4.17"])
    );
    // The address did nothing: what it meant did.
    let (_, address) = get(&server, "/v1/graph/neighbours?entity=address:10.0.4.17").await;
    assert_eq!(address["known"], true);
    assert_eq!(address["neighbours"].as_array().unwrap().len(), 0);

    // Both tables say so.
    let bound = rows(
        &server,
        "SELECT from_kind, \"from\", to_kind, \"to\", derivation FROM bindings",
    )
    .await;
    assert_eq!(bound.len(), 1, "{bound:?}");
    assert_eq!(bound[0]["from"], "10.0.4.17");
    assert_eq!(bound[0]["to_kind"], "interface");
    assert_eq!(bound[0]["to"], "aa:bb:cc:00:11:22");
    let edges = rows(
        &server,
        "SELECT subject_kind, subject, subject_was FROM edges \
         WHERE derivation = 'sshd/address_to_host' ORDER BY subject",
    )
    .await;
    assert_eq!(edges.len(), 2, "{edges:?}");
    assert_eq!(edges[0]["subject_was"], Value::Null);
    assert_eq!(edges[1]["subject_kind"], "interface");
    assert_eq!(edges[1]["subject_was"], "address:10.0.4.17");

    let (_, stats) = get(&server, "/v1/stats").await;
    assert_eq!(stats["bindings"]["names"], 1);
    assert_eq!(stats["bindings"]["renewed"], 1);

    // Given up, the address means nothing from then, and did before.
    send_as(
        &server,
        "dhcp",
        "gw dnsmasq-dhcp[1310]",
        "DHCPRELEASE(br0) 10.0.4.17 aa:bb:cc:00:11:22",
    )
    .await;
    let started = std::time::Instant::now();
    loop {
        let bound = rows(&server, "SELECT \"to\" FROM bindings ORDER BY time").await;
        if bound.len() == 2 {
            assert_eq!(bound[1]["to"], Value::Null);
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "{bound:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Stopped without a word and started again, what the address meant
    // is known as before: from what was kept, and the log given again.
    server.abort();
    let server = start(config(data.path(), packs.path())).await.unwrap();
    let (_, meant) = get(&server, "/v1/graph/meant?name=address:10.0.4.17").await;
    assert_eq!(meant["history"].as_array().unwrap().len(), 1, "{meant}");
    assert_eq!(meant["history"][0]["means"], "interface:aa:bb:cc:00:11:22");
    for (path, says) in [
        ("/v1/graph/meant", "name: which, as address:10.0.4.17"),
        (
            "/v1/graph/meant?name=address:10.0.4.17&at=noon",
            "at is a date or a time",
        ),
    ] {
        let (status, body) = get(&server, path).await;
        assert_eq!(status, 400, "{path}");
        assert!(body.to_string().contains(says), "{path}: {body}");
    }
    server.shutdown().await.unwrap();
}

/// Every signal the baselines have made, the earliest first.
async fn found_by_the_baselines(server: &Running) -> Vec<Value> {
    rows(
        server,
        "SELECT detection, kind, severity, dataset, entities, event FROM signals \
         WHERE kind = 'baseline' ORDER BY time",
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_login_from_somewhere_new_to_a_host_few_log_in_to_is_a_signal() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    packs_with_sshd(packs.path());
    // Long enough to have been seen is two seconds, and not seven days.
    let judged_by = helios_server::Baselines {
        learning: 2_000_000,
        ..Default::default()
    };
    let with_baselines = || {
        let mut config = config(data.path(), packs.path());
        config.baselines = Some(judged_by);
        config
    };
    let server = start(with_baselines()).await.unwrap();
    let (_, stats) = get(&server, "/v1/stats").await;
    assert_eq!(stats["baselines"]["on"], true);
    assert_eq!(stats["baselines"]["few"], 10);

    // The first to log in is new to nothing: nothing was there to be new to.
    send(
        &server,
        "Accepted publickey for deploy from 10.0.0.5 port 51000 ssh2",
    )
    .await;
    wait_for(
        &server,
        &[
            ("address:10.0.0.5", "succeeded", 1),
            ("user:deploy", "succeeded", 1),
        ],
    )
    .await;
    assert_eq!(found_by_the_baselines(&server).await.len(), 0);

    // Later, the same account from another address: the address is new
    // to the host, and the account is not.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    send(
        &server,
        "Accepted publickey for deploy from 203.0.113.9 port 4242 ssh2",
    )
    .await;
    let started = std::time::Instant::now();
    let found = loop {
        let found = found_by_the_baselines(&server).await;
        if !found.is_empty() {
            break found;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "no signal");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(found.len(), 1, "{found:?}");
    let signal = &found[0];
    assert_eq!(signal["detection"], "baseline/new_edge");
    assert_eq!(signal["severity"], "Low");
    assert_eq!(signal["dataset"], "edges");
    assert_eq!(
        signal["entities"],
        serde_json::json!(["address:203.0.113.9", "host:web-1"])
    );
    let event: Value = serde_json::from_str(signal["event"].as_str().unwrap()).unwrap();
    assert_eq!(event["subject"], "address:203.0.113.9");
    assert_eq!(event["predicate"], "authenticated_to");
    assert_eq!(event["outcome"], "succeeded");
    assert_eq!(event["said_by"], "sshd/address_to_host");
    assert_eq!(event["found"]["baseline"], "new_edge");
    assert_eq!(event["found"]["new_to_object"], true);
    assert_eq!(event["found"]["new_for_subject"], false);
    assert_eq!(event["found"]["subjects_of_object"], 1);
    let (_, stats) = get(&server, "/v1/stats").await;
    assert_eq!(stats["baselines"]["new_edges"], 1);
    assert_eq!(stats["baselines"]["unusual_hours"], 0);
    assert_eq!(stats["graph"]["hour_profiles"], 3);

    // The same again is not new, and is not said.
    send(
        &server,
        "Accepted publickey for deploy from 203.0.113.9 port 4243 ssh2",
    )
    .await;
    wait_for(
        &server,
        &[
            ("address:10.0.0.5", "succeeded", 1),
            ("address:203.0.113.9", "succeeded", 2),
            ("user:deploy", "succeeded", 3),
        ],
    )
    .await;
    assert_eq!(found_by_the_baselines(&server).await.len(), 1);

    // Stopped without a word and started again, the log is gone through
    // again and it is found once, as it was.
    server.abort();
    let server = start(with_baselines()).await.unwrap();
    wait_for(
        &server,
        &[
            ("address:10.0.0.5", "succeeded", 1),
            ("address:203.0.113.9", "succeeded", 2),
            ("user:deploy", "succeeded", 3),
        ],
    )
    .await;
    let found = found_by_the_baselines(&server).await;
    assert_eq!(found.len(), 1, "{found:?}");
    server.shutdown().await.unwrap();

    // Stopped with everything kept, and started with the baselines off:
    // what was found is kept, and nothing more is.
    let server = start(config(data.path(), packs.path())).await.unwrap();
    let (_, stats) = get(&server, "/v1/stats").await;
    assert_eq!(stats["baselines"]["on"], false);
    send(
        &server,
        "Accepted publickey for deploy from 198.51.100.7 port 4244 ssh2",
    )
    .await;
    wait_for(
        &server,
        &[
            ("address:10.0.0.5", "succeeded", 1),
            ("address:198.51.100.7", "succeeded", 1),
            ("address:203.0.113.9", "succeeded", 2),
            ("user:deploy", "succeeded", 4),
        ],
    )
    .await;
    assert_eq!(found_by_the_baselines(&server).await.len(), 1);
    server.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn accounts_that_come_from_one_address_few_do_share_it() {
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    packs_with_sshd(packs.path());
    let path = packs.path().join("sshd/derivations/user_from_address.yml");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("predicate: used"));
    std::fs::write(&path, format!("{text}within: 1s\nwait: 2s\n")).unwrap();
    let server = start(config(data.path(), packs.path())).await.unwrap();

    for line in [
        "Accepted publickey for deploy from 10.0.0.5 port 51000 ssh2",
        "Accepted password for ann from 10.0.0.5 port 51001 ssh2",
        // Refused: root has not used the address.
        "Failed password for root from 10.0.0.5 port 51002 ssh2",
        "Accepted password for bob from 10.0.0.9 port 51003 ssh2",
    ] {
        send(&server, line).await;
    }
    let started = std::time::Instant::now();
    let shares = loop {
        let (status, found) = get(&server, "/v1/graph/shares?entity=user:deploy").await;
        assert_eq!(status, 200);
        if found["shares"]
            .as_array()
            .is_some_and(|all| !all.is_empty())
        {
            break found;
        }
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "nothing was shared: {found}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(shares["known"], true);
    assert_eq!(shares["carries"], 1);
    assert_eq!(shares["too_common"], 0);
    assert_eq!(shares["bound"], 5);
    assert_eq!(shares["shares"].as_array().unwrap().len(), 1, "{shares}");
    let with = &shares["shares"][0];
    assert_eq!(with["with"], "user:ann");
    assert_eq!(with["weight"], 1.0);
    assert_eq!(with["through"][0]["observable"], "address:10.0.0.5");
    assert_eq!(with["through"][0]["carriers"], 2);
    assert!(shares["from"].is_string());
    // It is the same from the other end, and the two others share nothing.
    let (_, ann) = get(&server, "/v1/graph/shares?entity=user:ann").await;
    assert_eq!(ann["shares"][0]["with"], "user:deploy");
    for alone in ["user:root", "user:bob"] {
        // Each line is told of when its own second is over, so the last
        // sent may not be yet.
        let started = std::time::Instant::now();
        let found = loop {
            let (_, found) = get(&server, &format!("/v1/graph/shares?entity={alone}")).await;
            if found["known"] == true {
                break found;
            }
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "{alone} was not told of: {found}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        assert_eq!(found["shares"].as_array().unwrap().len(), 0, "{found}");
    }
    let (_, root) = get(&server, "/v1/graph/shares?entity=user:root").await;
    assert_eq!(root["carries"], 0);
    // What is wrong with a question is said.
    let (status, wrong) = get(&server, "/v1/graph/shares?entity=user:ann&bound=1").await;
    assert_eq!(status, 400);
    assert_eq!(wrong["error"], "bound is from 2 to 50");
    let (status, _) = get(&server, "/v1/graph/shares").await;
    assert_eq!(status, 400);

    // What root did, summed up: one thing, to a host and by way of an
    // address, and both were refused. (The edges to the host may not be
    // told of yet.)
    let started = std::time::Instant::now();
    let profile = loop {
        let (status, found) = get(&server, "/v1/graph/profile?entity=user:root").await;
        assert_eq!(status, 200);
        if found["events"] == 2 {
            break found;
        }
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "root's logins were not both told of: {found}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(profile["known"], true);
    assert_eq!(profile["refused"], 2);
    assert_eq!(profile["active_days"], 1);
    assert_eq!(profile["others"], 2);
    assert_eq!(profile["hours_of"], 2);
    assert_eq!(profile["hours"].as_array().unwrap().len(), 24);
    assert_eq!(profile["weekdays"].as_array().unwrap().len(), 7);
    let did: Vec<(&str, &str, &str)> = profile["did"]
        .as_array()
        .unwrap()
        .iter()
        .map(|one| {
            (
                one["predicate"].as_str().unwrap(),
                one["to"].as_str().unwrap(),
                one["outcome"].as_str().unwrap(),
            )
        })
        .collect();
    assert!(
        did.contains(&("authenticated_to", "host", "failed")),
        "{profile}"
    );
    assert!(did.contains(&("used", "address", "failed")), "{profile}");
    assert_eq!(profile["days"].as_array().unwrap().len(), 1);
    // Two logins are too little to compare root with anybody, and that
    // is said and is no error.
    let (status, alike) = get(&server, "/v1/graph/resembles?entity=user:root").await;
    assert_eq!(status, 200);
    assert_eq!(alike["known"], true);
    assert_eq!(alike["enough"], false);
    assert_eq!(alike["events"], 2);
    assert_eq!(alike["resembles"], serde_json::json!([]));
    assert_eq!(alike["usual"], Value::Null);
    let (status, wrong) = get(&server, "/v1/graph/resembles?entity=user:root&limit=0").await;
    assert_eq!(status, 400);
    assert_eq!(wrong["error"], "limit is from 1 to 1000");

    // How an account came is not what it did to anything: it is in the
    // graph, and not in what Nomos is told accounts used.
    let flushed = reqwest::Client::new()
        .post(format!("http://{}/v1/flush", server.http))
        .send()
        .await
        .unwrap();
    assert_eq!(flushed.status(), 200);
    let response = reqwest::get(format!("http://{}/feeds/v1/usage/snapshot", server.http))
        .await
        .unwrap();
    let published = response.text().await.unwrap();
    let lines: Vec<Value> = published
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|line: &Value| line["trailer"] != true)
        .collect();
    assert!(!lines.is_empty(), "{published}");
    assert!(
        lines
            .iter()
            .all(|line| line["record"]["did"] == "authenticated_to"),
        "{published}"
    );
    server.shutdown().await.unwrap();
}
