//! Fusion: one event from several datasets' accounts of one thing.

use std::path::{Path, PathBuf};

use helios_map::Pack;
use serde_json::{Value, json};

/// A pack of two datasets that each log connections: a firewall, and a
/// proxy that also knows who asked. And one derivation.
fn pack(dir: &Path, derivation: &str) -> PathBuf {
    let pack = dir.join("edge");
    std::fs::create_dir_all(pack.join("derivations")).unwrap();
    std::fs::write(
        pack.join("pack.toml"),
        r#"name = "edge"
version = "1"
description = "A firewall and a proxy, each with its own account of a connection"
ocsf = "1.9.0"

[[dataset]]
name = "edge.firewall"
format = "json"
mapping = "firewall.vrl"

[[dataset]]
name = "edge.proxy"
format = "json"
mapping = "proxy.vrl"
"#,
    )
    .unwrap();
    let both = r#".class_uid = 4001
.activity_id = 1
.severity_id = 1
.src_endpoint.ip = del(.record.src)
.dst_endpoint.ip = del(.record.dst)
.dst_endpoint.port = del(.record.port)
"#;
    std::fs::write(
        pack.join("firewall.vrl"),
        format!("{both}.metadata.product.name = \"firewall\"\n.action = del(.record.action)\n"),
    )
    .unwrap();
    std::fs::write(
        pack.join("proxy.vrl"),
        format!("{both}.metadata.product.name = \"proxy\"\n.actor.user.name = del(.record.user)\n"),
    )
    .unwrap();
    std::fs::write(pack.join("derivations/connection.yml"), derivation).unwrap();
    std::fs::write(pack.join("derivations/connection.json"), "[]").unwrap();
    pack
}

const CONNECTION: &str = r#"
title: A connection, as the firewall and the proxy each saw it
kind: fusion
dataset: edge.connection
reads: [edge.firewall, edge.proxy]
key:
  from: src_endpoint.ip
  to: dst_endpoint.ip
  port: dst_endpoint.port
within: 5s
wait: 10s
carry:
  product: metadata.product.name
emit: |
  .class_uid = 4001
  .activity_id = 1
  .severity_id = 1
  .src_endpoint.ip = .record.key.from
  .dst_endpoint.ip = .record.key.to
  .dst_endpoint.port = to_int!(.record.key.port)
  .unmapped.said_by = keys!(.record.sources)
  .unmapped.not_by = .record.missing
  .unmapped.first_by = .record.first.product
  .unmapped.proxy_at = .record.sources."edge.proxy".time
"#;

fn seen(dataset: &str, second: u32, from: &str, to: &str, more: Value) -> Value {
    let mut record = json!({
        "time": format!("2025-12-31T03:00:{second:02}Z"),
        "src": from, "dst": to, "port": 443,
    });
    for (name, value) in more.as_object().unwrap() {
        record[name] = value.clone();
    }
    json!({ "dataset": dataset, "record": record })
}

fn made(pack: &Path, records: Value) -> Vec<Value> {
    let pack = Pack::load(pack).unwrap();
    let derived = helios_derive::pack::load(&pack).unwrap();
    let (compiled, refused) = helios_derive::compile(
        &helios_derive::pack::sources(&pack, &derived),
        &helios_derive::pack::mapped(&pack),
    );
    assert!(refused.is_empty(), "{refused:#?}");
    let records: Vec<helios_derive::pack::CaseRecord> = serde_json::from_value(records).unwrap();
    let made = helios_derive::pack::run(&pack, &compiled, &records, None).unwrap();
    helios_derive::pack::closed(&made, "edge.connection").unwrap()
}

#[test]
fn two_accounts_of_one_connection_are_one_event_that_says_who_gave_them() {
    let dir = tempfile::tempdir().unwrap();
    let pack = pack(dir.path(), CONNECTION);
    let (jo, db, mail) = ("10.0.0.7", "192.0.2.10", "192.0.2.25");
    let events = made(
        &pack,
        json!([
            // Both saw the one to the database, the proxy a second later.
            seen("edge.firewall", 1, jo, db, json!({ "action": "allowed" })),
            seen("edge.proxy", 2, jo, db, json!({ "user": "jo" })),
            // Only the firewall saw the one to the mail host: it did not
            // go by the proxy.
            seen("edge.firewall", 3, jo, mail, json!({ "action": "allowed" })),
            // And the same to the database again, a minute on, is another.
            seen("edge.proxy", 59, jo, db, json!({ "user": "jo" })),
        ]),
    );
    assert_eq!(events.len(), 3, "{events:#?}");
    let at = |event: &Value, path: &str| helios_derive::pack::at(event, path).unwrap();
    let by_both = events
        .iter()
        .find(|event| event["count"] == 2)
        .expect("one event of two accounts");
    assert_eq!(at(by_both, "dst_endpoint.ip"), db);
    assert_eq!(at(by_both, "start_time"), "2025-12-31T03:00:01Z");
    assert_eq!(at(by_both, "end_time"), "2025-12-31T03:00:02Z");
    assert_eq!(at(by_both, "helios.kind"), "fusion");
    assert_eq!(at(by_both, "helios.revision"), 1);
    assert_eq!(at(by_both, "helios.is_open"), false);
    let unmapped = |event: &Value| -> Value {
        match &event["unmapped"] {
            Value::String(text) => serde_json::from_str(text).unwrap(),
            other => other.clone(),
        }
    };
    assert_eq!(
        unmapped(by_both),
        json!({
            "said_by": ["edge.firewall", "edge.proxy"],
            "not_by": [],
            "first_by": "firewall",
            "proxy_at": "2025-12-31T03:00:02.000000Z",
        })
    );
    // What only one of them saw is an event too, and says who did not.
    let by_one = events
        .iter()
        .find(|event| at(event, "dst_endpoint.ip") == mail)
        .unwrap();
    assert_eq!(unmapped(by_one)["said_by"], json!(["edge.firewall"]));
    assert_eq!(unmapped(by_one)["not_by"], json!(["edge.proxy"]));
    let later = events
        .iter()
        .find(|event| at(event, "start_time") == "2025-12-31T03:00:59Z")
        .unwrap();
    assert_eq!(unmapped(later)["not_by"], json!(["edge.firewall"]));

    // Asked for both, it is only what both saw.
    let both = CONNECTION.replace("carry:", "when:\n  sources:\n    gte: 2\ncarry:");
    let pack = self::pack(&dir.path().join("both"), &both);
    let events = made(
        &pack,
        json!([
            seen("edge.firewall", 1, jo, db, json!({})),
            seen("edge.proxy", 2, jo, db, json!({ "user": "jo" })),
            seen("edge.firewall", 3, jo, mail, json!({})),
        ]),
    );
    assert_eq!(events.len(), 1, "{events:#?}");
}

#[test]
fn a_fusion_and_a_sequence_say_what_is_wrong_with_how_they_are_written() {
    let refused = |derivation: &str| -> String {
        let dir = tempfile::tempdir().unwrap();
        let pack = Pack::load(&pack(dir.path(), derivation)).unwrap();
        match helios_derive::pack::load(&pack) {
            Err(why) => why,
            Ok(derived) => {
                let (_, refused) = helios_derive::compile(
                    &helios_derive::pack::sources(&pack, &derived),
                    &helios_derive::pack::mapped(&pack),
                );
                refused.first().map(|r| r.why.clone()).unwrap_or_default()
            }
        }
    };
    let why =
        refused(&CONNECTION.replace("reads: [edge.firewall, edge.proxy]", "reads: edge.proxy"));
    assert!(why.contains("it reads two or more"), "{why}");
    let why = refused(&CONNECTION.replace("carry:", "when:\n  count:\n    gte: 2\ncarry:"));
    assert!(why.contains("how many sources gave an account"), "{why}");
    // The firewall has no user to key by.
    let why = refused(&CONNECTION.replace("  port: dst_endpoint.port", "  user: actor.user.name"));
    assert!(why.contains("in edge.firewall"), "{why}");

    let sequence = |steps: &str| {
        CONNECTION
            .replace("kind: fusion", "kind: sequence")
            .replace("carry:", &format!("steps:\n{steps}carry:"))
    };
    let step = |name: &str, more: &str| {
        format!(
            "  - name: {name}\n{more}    where:\n      any:\n        class_uid: 4001\n      condition: any\n"
        )
    };
    let why = refused(&sequence(&step("one", "")));
    assert!(why.contains("from 2 to 8 steps"), "{why}");
    let why = refused(&sequence(&(step("one", "") + &step("one", ""))));
    assert!(why.contains("two steps are called one"), "{why}");
    let why = refused(&sequence(
        &(step("one", "") + &step("two", "    in: edge.dns\n")),
    ));
    assert!(
        why.contains("edge.dns, which the derivation does not read"),
        "{why}"
    );
    let why = refused(&sequence(&(step("one", "") + "  - name: two\n")));
    assert!(why.contains("does not say which events it is"), "{why}");
    let why = refused(&CONNECTION.replace("carry:", "steps:\n  - name: one\ncarry:"));
    assert!(why.contains("steps is not for fusion"), "{why}");
}
