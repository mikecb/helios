//! Trying a pack out: what it does, and what it would change.

use std::path::Path;

use bytes::Bytes;
use helios_map::{Pack, try_pack};
use helios_types::{Format, Record};

const MANIFEST: &str = r#"
name = "door"
version = "1"
ocsf = "1.9.0"

[[dataset]]
name = "door"
mapping = "door.vrl"
syslog_app = ["doord"]
"#;

/// Who came in, and nothing else.
const FIRST: &str = r#"
if exists(.record.who) {
    .class_uid = 3002
    .activity_id = 1
    .user.name = del(.record.who)
}
"#;

const SAMPLES: &str = r#"[
  {"name": "someone comes in", "record": {"who": "jo", "door": "north"}},
  {"name": "the door reports its battery", "record": {"battery": 71}}
]"#;

fn pack(dir: &Path, mapping: &str) -> Pack {
    std::fs::write(dir.join("pack.toml"), MANIFEST).unwrap();
    std::fs::write(dir.join("door.vrl"), mapping).unwrap();
    std::fs::create_dir_all(dir.join("samples")).unwrap();
    std::fs::write(dir.join("samples/door.json"), SAMPLES).unwrap();
    Pack::load(dir).unwrap()
}

fn record(dataset: &str, format: Format, body: &str) -> Record {
    Record {
        dataset: dataset.to_string(),
        source: "north".to_string(),
        received_at: 1_800_000_000_000_000,
        format,
        body: Bytes::from(body.to_string()),
    }
}

fn recent() -> Vec<Record> {
    vec![
        record("door", Format::Json, r#"{"who": "jo", "door": "north"}"#),
        record("door", Format::Json, r#"{"who": "sam", "door": "south"}"#),
        record("door", Format::Json, r#"{"battery": 70}"#),
        record("door", Format::Json, "{not json"),
        // Another dataset's, and a program's this dataset does not claim.
        record("window", Format::Json, r#"{"who": "jo"}"#),
        record(
            "syslog",
            Format::Syslog,
            "<38>Dec 31 03:00:00 gate cron[1]: who",
        ),
    ]
}

#[test]
fn a_trial_says_what_a_mapping_makes_of_its_samples_and_of_recent_records() {
    let dir = tempfile::tempdir().unwrap();
    let trial = try_pack(&pack(dir.path(), FIRST), None, &recent()).unwrap();
    assert_eq!(trial.pack, "door");
    let door = &trial.datasets[0];
    assert!(door.columns.iter().any(|c| c == "user.name"));

    assert_eq!(door.samples.len(), 2);
    assert_eq!(door.samples[0].name, "someone comes in");
    assert!(door.samples[0].mapped);
    assert_eq!(door.samples[0].event["user"]["name"], "jo");
    assert_eq!(door.samples[0].event["unmapped"]["door"], "north");
    // A record the mapping gives no class is kept, as a Base Event.
    assert!(!door.samples[1].mapped);
    assert_eq!(door.samples[1].event["class_uid"], 0);

    // Only this dataset's records are counted.
    let recent = &door.recent;
    assert_eq!(recent.records, 4);
    assert_eq!((recent.events, recent.base_events), (2, 2));
    assert_eq!(recent.classes["3002"], 2);
    assert_eq!(recent.classes["0"], 2);
    assert_eq!(recent.with_notes, 2, "{:?}", recent.notes);
    assert!(door.change.is_none());
}

#[test]
fn a_syslog_message_is_a_datasets_by_the_program_that_wrote_it() {
    let dir = tempfile::tempdir().unwrap();
    let recent = [
        record(
            "syslog",
            Format::Syslog,
            "<38>Dec 31 03:00:00 gate doord[7]: opened",
        ),
        record(
            "syslog",
            Format::Syslog,
            "<38>Dec 31 03:00:00 gate cron[1]: ran",
        ),
    ];
    let trial = try_pack(&pack(dir.path(), FIRST), None, &recent).unwrap();
    assert_eq!(trial.datasets[0].recent.records, 1);
}

#[test]
fn a_mapping_that_only_fills_more_is_said_to_only_add() {
    let (was, now) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let was = pack(was.path(), FIRST);
    // The door too, and the battery reports become events.
    let more = r#"
if exists(.record.who) {
    .class_uid = 3002
    .activity_id = 1
    .user.name = del(.record.who)
    .dst_endpoint.name = del(.record.door)
} else if exists(.record.battery) {
    .class_uid = 6002
    .activity_id = 99
    .message = "battery"
}
"#;
    let now = pack(now.path(), more);
    let trial = try_pack(&now, Some(&was), &recent()).unwrap();
    let door = &trial.datasets[0];
    let change = door.change.as_ref().unwrap();
    // Four recent records and the two samples the old mapping was accepted on.
    assert_eq!(change.records, 6);
    // Two battery reports were Base Events and are events now.
    assert_eq!(change.newly_events, 2);
    assert_eq!(change.added["dst_endpoint.name"], 3);
    assert!(change.altered.is_empty(), "{:?}", change.altered);
    assert!(change.dropped.is_empty(), "{:?}", change.dropped);
    assert_eq!(change.no_longer_events, 0);
    // What could not be read then cannot be read now, and is the same.
    assert_eq!(change.same, 1);
    assert_eq!((change.before.events, door.recent.events), (2, 3));
    assert!(change.only_adds(&door.recent));
    let shown = &change.examples[0];
    assert_eq!(shown.column, "dst_endpoint.name");
    assert_eq!(
        (shown.was.clone(), shown.now.clone()),
        (None, Some("north".into()))
    );
    assert!(shown.record.contains("north"));
}

#[test]
fn a_mapping_that_alters_or_empties_a_column_is_said_to() {
    let (was, now) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let was = pack(was.path(), FIRST);
    // The name in capitals, and no activity.
    let other = r#"
if exists(.record.who) {
    .class_uid = 3002
    .user.name = upcase(string!(del(.record.who)))
}
"#;
    let trial = try_pack(&pack(now.path(), other), Some(&was), &recent()).unwrap();
    let door = &trial.datasets[0];
    let change = door.change.as_ref().unwrap();
    assert_eq!(change.altered["user.name"], 3);
    assert!(
        change.altered.contains_key("activity_id"),
        "{:?}",
        change.altered
    );
    assert!(!change.only_adds(&door.recent));
    let name = change
        .examples
        .iter()
        .find(|e| e.column == "user.name")
        .unwrap();
    assert_eq!(
        (name.was.clone(), name.now.clone()),
        (Some("jo".into()), Some("JO".into()))
    );

    // And one that stops making events of what it made events of.
    let none = tempfile::tempdir().unwrap();
    let trial = try_pack(
        &pack(none.path(), ".message = \"seen\"\n"),
        Some(&was),
        &recent(),
    )
    .unwrap();
    let door = &trial.datasets[0];
    let change = door.change.as_ref().unwrap();
    assert_eq!(change.no_longer_events, 3);
    assert_eq!(change.dropped["user.name"], 3);
    assert!(!change.only_adds(&door.recent));

    // The same mapping changes nothing.
    let same = tempfile::tempdir().unwrap();
    let trial = try_pack(&pack(same.path(), FIRST), Some(&was), &recent()).unwrap();
    let door = &trial.datasets[0];
    let change = door.change.as_ref().unwrap();
    assert_eq!((change.records, change.same), (6, 6));
    assert!(change.only_adds(&door.recent));
}

#[test]
fn a_trial_is_the_same_written_down_and_read_back() {
    let (was, now) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let was = pack(was.path(), FIRST);
    let now = pack(
        now.path(),
        ".class_uid = 3002\n.user.name = del(.record.who)\n",
    );
    let trial = try_pack(&now, Some(&was), &recent()).unwrap();
    let text = serde_json::to_string(&trial).unwrap();
    assert_eq!(
        serde_json::from_str::<helios_map::Trial>(&text).unwrap(),
        trial
    );
}
