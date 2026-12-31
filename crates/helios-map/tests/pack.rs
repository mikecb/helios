//! Reading a pack, and what its samples catch.

use std::path::Path;

use helios_map::Pack;

const MANIFEST: &str = r#"
name = "door"
version = "1"
ocsf = "1.9.0"

[[dataset]]
name = "door"
mapping = "door.vrl"
personal = ["user.name"]
"#;

const MAPPING: &str = r#"
.class_uid = 3002
.activity_id = 1
.user.name = del(.record.who)
"#;

const SAMPLES: &str = r#"[
  {"name": "someone comes in", "record": {"who": "jo", "door": "north"}}
]"#;

fn write(dir: &Path, manifest: &str, mapping: &str, samples: Option<&str>) {
    std::fs::write(dir.join("pack.toml"), manifest).unwrap();
    std::fs::write(dir.join("door.vrl"), mapping).unwrap();
    if let Some(samples) = samples {
        std::fs::create_dir_all(dir.join("samples")).unwrap();
        std::fs::write(dir.join("samples/door.json"), samples).unwrap();
    }
}

fn load_error(manifest: &str, mapping: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), manifest, mapping, None);
    format!("{:#}", Pack::load(dir.path()).unwrap_err())
}

#[test]
fn a_sample_with_no_event_fails_until_it_is_blessed() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), MANIFEST, MAPPING, Some(SAMPLES));
    let pack = Pack::load(dir.path()).unwrap();
    assert_eq!((pack.name.as_str(), pack.datasets.len()), ("door", 1));
    assert_eq!(pack.datasets[0].personal, ["user.name"]);

    let results = pack.test().unwrap();
    assert!(!results[0].passed());
    assert_eq!(results[0].event["user"]["name"], "jo");

    pack.bless().unwrap();
    let pack = Pack::load(dir.path()).unwrap();
    let results = pack.test().unwrap();
    assert!(results[0].passed(), "{:?}", results[0].differences);
    // What was blessed is the whole event, so the file now says what a
    // record becomes.
    let sample = &pack.datasets[0].samples[0];
    assert_eq!(sample.event["class_name"], "Authentication");
    assert_eq!(sample.event["unmapped"]["door"], "north");
    assert_eq!(sample.event["time"], "2026-01-01T00:00:00Z");
    assert!(sample.event.get("raw_data").is_none());
}

#[test]
fn a_change_to_the_mapping_shows_as_a_change_to_events() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), MANIFEST, MAPPING, Some(SAMPLES));
    Pack::load(dir.path()).unwrap().bless().unwrap();

    // The mapping now takes the door too, reads the name differently, and
    // stops saying which activity this is.
    let changed = r#"
        .class_uid = 3002
        .user.name = upcase(string!(del(.record.who)))
        .dst_endpoint.name = del(.record.door)
    "#;
    std::fs::write(dir.path().join("door.vrl"), changed).unwrap();
    let results = Pack::load(dir.path()).unwrap().test().unwrap();
    let mut differences = results[0].differences.clone();
    differences.sort();
    assert_eq!(
        differences,
        [
            r#"event.activity_id: expected 1, got 0"#,
            r#"event.activity_name: expected "Logon", got "Unknown""#,
            r#"event.dst_endpoint: not expected, got {"name":"north"}"#,
            r#"event.type_name: expected "Authentication: Logon", got "Authentication: Unknown""#,
            r#"event.type_uid: expected 300201, got 300200"#,
            r#"event.unmapped: expected {"door":"north"}, got nothing"#,
            r#"event.user.name: expected "jo", got "JO""#,
        ]
    );

    // And one that now fails on the sample says so in the event.
    let fails = ".class_uid = 3002\n.count = to_int!(.record.door)\n.user.name = del(.record.who)";
    std::fs::write(dir.path().join("door.vrl"), fails).unwrap();
    let results = Pack::load(dir.path()).unwrap().test().unwrap();
    assert!(
        results[0]
            .differences
            .iter()
            .any(|d| d.starts_with("event.metadata.debug: not expected, got [\"mapping: "))
    );
}

#[test]
fn a_pack_names_the_columns_to_index() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = format!("{MANIFEST}index = [\"user.name\"]\n");
    write(dir.path(), &manifest, MAPPING, None);
    let pack = Pack::load(dir.path()).unwrap();
    assert_eq!(pack.datasets[0].index, vec!["user.name"]);
}

#[test]
fn a_pack_that_could_not_be_used_does_not_load() {
    assert!(load_error(MANIFEST, ".class_uid = ").contains("door.vrl does not compile"));
    assert!(
        load_error(&MANIFEST.replace("user.name", "user.email_addr"), MAPPING)
            .contains("user.email_addr is marked as identifying a person, and the mapping fills no such column")
    );
    // An object is not a column that holds a value.
    assert!(
        load_error(&MANIFEST.replace("user.name", "user"), MAPPING)
            .contains("fills no such column")
    );
    // What is indexed is a column of text the mapping fills, outside any list.
    let indexing = |columns: &str, mapping: &str| {
        let manifest = format!("{MANIFEST}index = [{columns}]\n");
        load_error(&manifest, mapping)
    };
    assert!(
        indexing(r#""user.uid""#, MAPPING)
            .contains("user.uid is to be indexed, and the mapping fills no such column")
    );
    assert!(
        indexing(r#""activity_id""#, MAPPING)
            .contains("activity_id is to be indexed, and only a column of text can be")
    );
    let with_a_list = format!("{MAPPING}.observables = [{{\"name\": \"who\", \"type_id\": 4}}]\n");
    assert!(
        indexing(r#""observables.name""#, &with_a_list)
            .contains("observables.name is to be indexed, and a column in a list cannot be")
    );
    assert!(
        load_error(&MANIFEST.replace("1.9.0", "0.1.0"), MAPPING)
            .contains("OCSF 0.1.0 is not a version")
    );
    assert!(
        load_error(
            &MANIFEST.replace("name = \"door\"\nmapping", "name = \"Front Door\"\nmapping"),
            MAPPING
        )
        .contains("is not a dataset name")
    );
    assert!(
        load_error(&MANIFEST.replace("door.vrl", "../door.vrl"), MAPPING)
            .contains("a file in the pack's own directory")
    );
    assert!(
        load_error(&MANIFEST.replace("door.vrl", "missing.vrl"), MAPPING).contains("missing.vrl")
    );
    assert!(
        load_error(&format!("{MANIFEST}format = \"csv\"\n"), MAPPING)
            .contains("\"csv\" is not a format")
    );
    assert!(
        load_error(&format!("{MANIFEST}colour = \"blue\"\n"), MAPPING).contains("unknown field")
    );
    let twice = format!("{MANIFEST}\n[[dataset]]\nname = \"door\"\nmapping = \"door.vrl\"\n");
    assert!(load_error(&twice, MAPPING).contains("defined twice"));
    let none = "name = \"door\"\nversion = \"1\"\nocsf = \"1.9.0\"\n";
    assert!(load_error(none, MAPPING).contains("at least one dataset"));

    let empty = tempfile::tempdir().unwrap();
    assert!(format!("{:#}", Pack::load(empty.path()).unwrap_err()).contains("pack.toml"));
}

#[test]
fn a_sample_is_read_as_its_dataset_is() {
    let dir = tempfile::tempdir().unwrap();
    // Syslog lines, whatever they arrive over.
    let manifest = format!("{MANIFEST}format = \"syslog\"\n");
    let mapping =
        ".class_uid = 0\n.message = del(.record.message)\n.device.hostname = del(.record.host)";
    let samples = r#"[
      {"name": "syslog, by the dataset's format", "record": "<13>Dec 31 23:00:00 gate door: opened"},
      {"name": "text, because the sample says so", "format": "text", "record": "<13>Dec 31 23:00:00 gate door: opened"},
      {"name": "received when it says", "received_at": "2024-06-01T00:00:00Z", "source": "gate", "record": "<13>May 31 23:00:00 gate door: opened"}
    ]"#;
    write(
        dir.path(),
        &manifest.replace("personal = [\"user.name\"]\n", ""),
        mapping,
        Some(samples),
    );
    let results = Pack::load(dir.path()).unwrap().test().unwrap();
    assert_eq!(results[0].event["message"], "opened");
    assert_eq!(results[0].event["device"]["hostname"], "gate");
    assert_eq!(results[0].event["time"], "2025-12-31T23:00:00Z");
    // Read as text, there are no fields for the mapping to take.
    assert!(results[1].event.get("message").is_none());
    assert_eq!(results[2].event["time"], "2024-05-31T23:00:00Z");

    let bad = r#"[{"name": "x", "format": "xml", "record": "y"}]"#;
    std::fs::write(dir.path().join("samples/door.json"), bad).unwrap();
    assert!(
        format!("{:#}", Pack::load(dir.path()).unwrap().test().unwrap_err())
            .contains("\"xml\" is not a format")
    );
    let bad = r#"[{"name": "x", "received_at": "noon", "record": "y"}]"#;
    std::fs::write(dir.path().join("samples/door.json"), bad).unwrap();
    assert!(
        format!("{:#}", Pack::load(dir.path()).unwrap().test().unwrap_err())
            .contains("is not a time")
    );
}
