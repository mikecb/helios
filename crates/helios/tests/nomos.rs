//! Reading Nomos end to end: a stand-in for Nomos serves its feeds as
//! Nomos does, and what Helios has seen happen is said to be the item of
//! Nomos's that it is.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as InPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use helios_server::{Config, Running, nomos, start};
use serde_json::{Value, json};

const TOKEN: &str = "a-token-for-the-feeds";

/// What the stand-in has published, and how it has been asked.
#[derive(Default)]
struct Published {
    /// Every line, in the order of its cursor, which is its place here
    /// and one more.
    log: Vec<Value>,
    /// Answers for this feed are cut off before their trailer.
    cut_short: Option<&'static str>,
    snapshots: usize,
    pages: usize,
    refused: usize,
}

type Stand = Arc<Mutex<Published>>;

impl Published {
    fn publish(&mut self, feed: &str, op: &str, key: Value, record: Value) {
        let cursor = (self.log.len() + 1).to_string();
        self.log.push(json!({
            "feed": feed, "v": 1, "cursor": cursor, "op": op,
            "recorded_at": "2026-12-30T16:40:00Z", "effective_at": "2026-12-30T16:40:00Z",
            "key": key, "record": record,
        }));
    }
}

fn body(lines: Vec<Value>, trailer: Option<Value>) -> String {
    lines
        .into_iter()
        .chain(trailer)
        .map(|line| format!("{line}\n"))
        .collect()
}

async fn serve_feed(
    State(stand): State<Stand>,
    InPath((feed, what)): InPath<(String, String)>,
    Query(asked): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> (StatusCode, String) {
    let mut stand = stand.lock().unwrap();
    let let_in = headers
        .get("authorization")
        .is_some_and(|given| given.as_bytes() == format!("Bearer {TOKEN}").as_bytes());
    if !let_in {
        stand.refused += 1;
        return (StatusCode::UNAUTHORIZED, String::new());
    }
    let of_feed = |line: &&Value| line["feed"] == feed.as_str();
    let cursor = |line: &Value| line["cursor"].as_str().unwrap().parse::<usize>().unwrap();
    let cut = stand.cut_short == Some(feed.as_str());
    match what.as_str() {
        "snapshot" => {
            stand.snapshots += 1;
            // The latest line of each key.
            let mut latest: BTreeMap<String, Value> = BTreeMap::new();
            for line in stand.log.iter().filter(of_feed) {
                latest.insert(line["key"].to_string(), line.clone());
            }
            let mut lines: Vec<Value> = latest.into_values().collect();
            lines.sort_by_key(cursor);
            let trailer = json!({"feed": feed, "v": 1, "trailer": true,
                "cursor": stand.log.len().to_string(), "count": lines.len(), "more": false});
            (StatusCode::OK, body(lines, (!cut).then_some(trailer)))
        }
        "changes" => {
            stand.pages += 1;
            let after: usize = asked["after"].parse().unwrap();
            // Two to a page, so that a reader has to follow `more`.
            let mut lines: Vec<Value> = stand
                .log
                .iter()
                .filter(of_feed)
                .filter(|line| cursor(line) > after)
                .take(3)
                .cloned()
                .collect();
            let more = lines.len() > 2;
            lines.truncate(2);
            let ends = lines.last().map(cursor).unwrap_or(after);
            let trailer = json!({"feed": feed, "v": 1, "trailer": true,
                "cursor": ends.to_string(), "count": lines.len(), "more": more});
            (StatusCode::OK, body(lines, (!cut).then_some(trailer)))
        }
        _ => (StatusCode::NOT_FOUND, String::new()),
    }
}

async fn stand_in() -> (Stand, String) {
    let stand = Stand::default();
    let app = axum::Router::new()
        .route("/feeds/v1/{feed}/{what}", axum::routing::get(serve_feed))
        .with_state(stand.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (stand, url)
}

fn system(name: &str, tier: &str) -> Value {
    json!({"name": name, "status": "active", "confirmed_at": null, "retired_at": null,
        "owner": {"person": "per_1", "email": "someone@example.com"},
        "attributes": {"criticality": {"value": tier, "basis": "asserted"},
            "customer_facing": {"value": false, "basis": "asserted"},
            "data_kinds": {"value": [], "basis": "absent"}},
        "composition": [], "operator_evidence": []})
}

fn hub() -> Value {
    json!({"item": "itm_4KQ2", "class": "Host", "type": "unifi_client",
        "label": "Basement hub", "mac": "AA:BB:CC:00:11:22", "systems": ["sys_07FR"]})
}

fn switch() -> Value {
    json!({"item": "itm_09XD", "class": "NetworkDevice", "type": "unifi_device",
        "label": "USW Pro Max 24", "mac": "aa:bb:cc:00:99:01", "systems": ["sys_1PJ9"]})
}

fn connects(ended: bool) -> Value {
    json!({"verb": "connects_to", "rests_on": "object", "subject": hub(), "object": switch(),
        "sources": ["unifi"], "since": "2026-12-29T08:12:00Z",
        "ended": if ended { json!("2026-12-30T16:00:00Z") } else { Value::Null }})
}

fn connects_key() -> Value {
    json!({"subject": "itm_4KQ2", "verb": "connects_to", "object": "itm_09XD"})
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

fn config(data: &Path, packs: &Path, url: &str, token: Option<&str>) -> Config {
    let mut config = Config::new(data);
    config.http = "127.0.0.1:0".parse().unwrap();
    config.ingest.linger = Duration::from_millis(5);
    config.flush_interval = Duration::from_secs(3600);
    config.packs = Some(packs.to_path_buf());
    config.nomos = Some(nomos::Settings {
        url: url.to_string(),
        token: token.map(str::to_string),
        every: Duration::from_millis(100),
    });
    config
}

async fn get(server: &Running, path: &str) -> Value {
    let response = reqwest::get(format!("http://{}{path}", server.http))
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{path}");
    response.json().await.unwrap()
}

async fn send(server: &Running, dataset: &str, from: &str, line: &str) {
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

/// Asks until the answer is as wanted, and gives it.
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
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn what_logged_in_is_the_item_nomos_says_it_is() {
    let (stand, url) = stand_in().await;
    {
        let mut stand = stand.lock().unwrap();
        stand.publish(
            "catalog",
            "upsert",
            json!({"system": "sys_07FR"}),
            system("Home network", "tier_2"),
        );
        stand.publish("structure", "upsert", connects_key(), connects(false));
        stand.publish(
            "inventory-changes",
            "upsert",
            json!({"event": "evt_1"}),
            json!({"type": "asset.added", "system": "sys_07FR", "subject": hub(),
                "sources": [], "initial": true}),
        );
        // A type of event that came after this reader was written.
        stand.publish(
            "inventory-changes",
            "upsert",
            json!({"event": "evt_2"}),
            json!({"type": "system.merged", "system": "sys_07FR", "into": "sys_1PJ9"}),
        );
    }
    let data = tempfile::tempdir().unwrap();
    let packs = tempfile::tempdir().unwrap();
    for pack in ["sshd", "dhcp"] {
        let from = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packs")
            .join(pack);
        copy_dir(&from, &packs.path().join(pack));
    }
    let edge = packs.path().join("sshd/derivations/address_to_host.yml");
    let text = std::fs::read_to_string(&edge).unwrap();
    std::fs::write(&edge, format!("{text}within: 1s\nwait: 2s\n")).unwrap();

    // A token is not sent in the clear to another machine: Helios does
    // not start to.
    let elsewhere = config(
        data.path(),
        packs.path(),
        "http://nomos.example",
        Some(TOKEN),
    );
    let refused = start(elsewhere).await.err().expect("it started");
    assert!(
        format!("{refused:#}").contains("in the clear"),
        "{refused:#}"
    );

    let server = start(config(data.path(), packs.path(), &url, Some(TOKEN)))
        .await
        .unwrap();
    let stats = until(&server, "/v1/stats", |stats| {
        stats["nomos"]["feeds"]["structure"]["cursor"] == "4"
    })
    .await;
    let read = &stats["nomos"];
    assert_eq!(read["reads"], url);
    assert_eq!(
        (&read["systems"], &read["items"], &read["relations"]),
        (&json!(1), &json!(2), &json!(1))
    );
    assert_eq!(read["lines_not_understood"], 1);
    assert_eq!(read["feeds"]["catalog"]["error"], Value::Null);
    assert_eq!(
        stand.lock().unwrap().snapshots,
        3,
        "a snapshot of each, once"
    );

    // The hub is lent an address, and logs in from it.
    send(
        &server,
        "dhcp",
        "gw dnsmasq-dhcp[1310]",
        "DHCPACK(br0) 10.0.4.17 aa:bb:cc:00:11:22 hub",
    )
    .await;
    until(&server, "/v1/graph/meant?name=address:10.0.4.17", |meant| {
        meant["means"] == "interface:aa:bb:cc:00:11:22"
    })
    .await;
    let meant = get(&server, "/v1/graph/meant?name=address:10.0.4.17").await;
    assert_eq!(meant["resolves_to_nomos"]["item"], "itm_4KQ2");
    send(
        &server,
        "sshd",
        "Web-1 sshd[700]",
        "Accepted publickey for deploy from 10.0.4.17 port 51000 ssh2",
    )
    .await;
    let done = until(
        &server,
        "/v1/graph/neighbours?entity=host:web-1&direction=in",
        |done| {
            done["neighbours"].as_array().is_some_and(|all| {
                all.iter()
                    .any(|n| n["entity"] == "interface:aa:bb:cc:00:11:22")
            })
        },
    )
    .await;
    // The host is in no feed of Nomos's by a key that can be matched.
    assert_eq!(done["nomos"], Value::Null);
    let by = done["neighbours"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["entity"] == "interface:aa:bb:cc:00:11:22")
        .unwrap();
    assert_eq!(by["nomos"]["item"], "itm_4KQ2");
    assert_eq!(by["nomos"]["label"], "Basement hub");
    assert_eq!(by["nomos"]["systems"][0]["name"], "Home network");
    assert_eq!(by["nomos"]["systems"][0]["criticality"], "tier_2");
    assert_eq!(by["nomos"]["rests_on"][0]["label"], "USW Pro Max 24");
    let two = get(
        &server,
        "/v1/graph/between?subject=interface:aa:bb:cc:00:11:22&object=host:web-1",
    )
    .await;
    assert_eq!(two["subject_nomos"]["item"], "itm_4KQ2");
    assert_eq!(two["object_nomos"], Value::Null);

    // Where the interface could go next: it is the hub, which connects to
    // the switch, and it logged in to the host. (The account that logs in
    // to the host is a step beyond it, once its own edge is told of, which
    // this does not wait for.)
    let reach = get(
        &server,
        "/v1/graph/reach?entity=interface:aa:bb:cc:00:11:22",
    )
    .await;
    assert_eq!(reach["nomos"], true, "{reach}");
    assert_eq!(reach["began"], json!(["interface:aa:bb:cc:00:11:22"]));
    let reached: Vec<(&str, u64, &str)> = reach["reached"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["thing"].as_str().unwrap(),
                r["steps"].as_u64().unwrap(),
                r["how"].as_str().unwrap(),
            )
        })
        .filter(|(thing, _, _)| !thing.starts_with("user:"))
        .collect();
    assert_eq!(
        reached,
        [
            ("item:itm_4KQ2", 0, "is"),
            ("host:web-1", 1, "did"),
            ("item:itm_09XD", 1, "connects_to"),
        ],
        "{reach}"
    );
    assert_eq!(reach["reached"][0]["label"], "Basement hub");
    assert_eq!(reach["systems"][0]["name"], "Home network");
    assert_eq!(reach["systems"][0]["steps"], 0);
    assert_eq!(reach["systems"][1]["system"], "sys_1PJ9");
    assert_eq!(reach["systems"][1]["steps"], 1);
    // Nothing Nomos holds to be critical is that near.
    assert_eq!(reach["nearest_critical"], Value::Null);
    assert_eq!(reach["deeper"], false);

    // The system is renamed, made more critical, and renamed twice more:
    // more than a page of changes.
    {
        let mut stand = stand.lock().unwrap();
        for (name, tier) in [
            ("Home net", "tier_2"),
            ("House network", "tier_1"),
            ("House", "tier_1"),
        ] {
            stand.publish(
                "catalog",
                "upsert",
                json!({"system": "sys_07FR"}),
                system(name, tier),
            );
        }
    }
    let by_name = |name: &'static str| {
        move |done: &Value| {
            done["neighbours"]
                .as_array()
                .is_some_and(|all| all.iter().any(|n| n["nomos"]["systems"][0]["name"] == name))
        }
    };
    let done = until(
        &server,
        "/v1/graph/neighbours?entity=host:web-1&direction=in",
        by_name("House"),
    )
    .await;
    let by = &done["neighbours"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| !n["nomos"].is_null())
        .unwrap()["nomos"];
    assert_eq!(by["systems"][0]["criticality"], "tier_1");
    // And so the interface is now in a critical system.
    let reach = get(
        &server,
        "/v1/graph/reach?entity=interface:aa:bb:cc:00:11:22&depth=1",
    )
    .await;
    assert_eq!(reach["nearest_critical"]["name"], "House", "{reach}");
    assert_eq!(reach["nearest_critical"]["steps"], 0);
    assert_eq!(reach["nearest_critical"]["through"], "item:itm_4KQ2");
    let wrong = reqwest::get(format!(
        "http://{}/v1/graph/reach?entity=interface:aa:bb:cc:00:11:22&depth=9",
        server.http
    ))
    .await
    .unwrap();
    assert_eq!(wrong.status(), 400);
    assert!(wrong.text().await.unwrap().contains("depth is from 1 to 6"));

    // The link ends, and the answer saying so is cut off before its end:
    // it is not taken, the link is still held, and the reading says why.
    {
        let mut stand = stand.lock().unwrap();
        stand.cut_short = Some("structure");
        stand.publish("structure", "retire", connects_key(), connects(true));
    }
    let stats = until(&server, "/v1/stats", |stats| {
        !stats["nomos"]["feeds"]["structure"]["error"].is_null()
    })
    .await;
    let why = stats["nomos"]["feeds"]["structure"]["error"]
        .as_str()
        .unwrap();
    assert!(why.contains("cut short"), "{why}");
    assert_eq!(stats["nomos"]["relations"], 1);
    assert_eq!(stats["nomos"]["feeds"]["structure"]["cursor"], "4");
    // Whole, it is taken.
    stand.lock().unwrap().cut_short = None;
    // The lines are applied before the reading is recorded as whole, so wait
    // for both: the link gone, and the error with it.
    let stats = until(&server, "/v1/stats", |stats| {
        stats["nomos"]["relations"] == 0 && stats["nomos"]["feeds"]["structure"]["error"].is_null()
    })
    .await;
    assert_eq!(stats["nomos"]["feeds"]["structure"]["error"], Value::Null);
    assert_eq!(stats["nomos"]["feeds"]["structure"]["cursor"], "8");
    let done = get(
        &server,
        "/v1/graph/neighbours?entity=interface:aa:bb:cc:00:11:22",
    )
    .await;
    assert_eq!(done["nomos"]["rests_on"], json!([]));
    assert_eq!(stand.lock().unwrap().refused, 0);
    server.shutdown().await.unwrap();

    // Started again, it goes on from where it was: no snapshot is asked
    // for, and what it held it holds.
    let server = start(config(data.path(), packs.path(), &url, Some(TOKEN)))
        .await
        .unwrap();
    let done = get(
        &server,
        "/v1/graph/neighbours?entity=interface:aa:bb:cc:00:11:22",
    )
    .await;
    assert_eq!(done["nomos"]["systems"][0]["name"], "House");
    until(&server, "/v1/stats", |stats| {
        !stats["nomos"]["feeds"]["structure"]["read_at"].is_null()
    })
    .await;
    assert_eq!(stand.lock().unwrap().snapshots, 3);
    server.shutdown().await.unwrap();

    // With the wrong token nothing is read, what is held is still held,
    // and the reading says how Nomos answered.
    let server = start(config(
        data.path(),
        packs.path(),
        &url,
        Some("not-the-token"),
    ))
    .await
    .unwrap();
    let stats = until(&server, "/v1/stats", |stats| {
        !stats["nomos"]["feeds"]["structure"]["error"].is_null()
    })
    .await;
    let why = stats["nomos"]["feeds"]["catalog"]["error"]
        .as_str()
        .unwrap();
    assert!(why.contains("401"), "{why}");
    assert_eq!(stats["nomos"]["items"], 2);
    assert!(stand.lock().unwrap().refused > 0);
    server.shutdown().await.unwrap();

    // Told of no Nomos, it says nothing of Nomos's of anything.
    let mut without = config(data.path(), packs.path(), &url, None);
    without.nomos = None;
    let server = start(without).await.unwrap();
    let done = get(
        &server,
        "/v1/graph/neighbours?entity=interface:aa:bb:cc:00:11:22",
    )
    .await;
    assert!(done.get("nomos").is_none(), "{done}");
    assert_eq!(
        get(&server, "/v1/stats").await["nomos"]["reads"],
        Value::Null
    );
    server.shutdown().await.unwrap();
}
