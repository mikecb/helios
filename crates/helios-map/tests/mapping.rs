//! What a mapping does with a record, and what Helios does with a mapping
//! that goes wrong.

use bytes::Bytes;
use helios_map::{Columns, Mapped, Mapper, Mapping, events_as_json};
use helios_ocsf::CURRENT;
use helios_types::{Format, Record, TimeBounds};
use serde_json::{Value as Json, json};

/// 2026-01-01T00:00:00Z, in microseconds.
const RECEIVED: i64 = 1_767_225_600_000_000;

fn record(body: &str) -> Record {
    Record {
        dataset: "t".into(),
        source: "s".into(),
        received_at: RECEIVED,
        format: Format::Json,
        body: Bytes::from(body.to_string()),
    }
}

/// Maps each record and reads the events back as they would be stored.
fn run(source: &str, records: &[Record]) -> (Vec<Json>, Vec<Mapped>) {
    let mapping = Mapping::compile(source, CURRENT).unwrap();
    run_into(&mapping, mapping.columns(), records)
}

fn run_into(mapping: &Mapping, columns: &Columns, records: &[Record]) -> (Vec<Json>, Vec<Mapped>) {
    let mut mapper = Mapper::new(mapping, columns, TimeBounds::default());
    let mapped = records
        .iter()
        .map(|r| mapper.map(r, &helios_parse::parse(r.format, &r.body, r.received_at)))
        .collect();
    (events_as_json(&mut mapper).unwrap(), mapped)
}

fn one(source: &str, body: &str) -> (Json, Mapped) {
    let (mut events, mut mapped) = run(source, &[record(body)]);
    (events.remove(0), mapped.remove(0))
}

const LOGIN: &str = r#"
.class_uid = 3002
.activity_id = 1
.user.name = del(.record.user)
.src_endpoint.ip = del(.record.ip)
"#;

#[test]
fn a_record_becomes_an_event_and_helios_fills_in_what_follows() {
    let (event, mapped) = one(LOGIN, r#"{"user": "jo", "ip": "10.0.0.5", "tty": "pts/0"}"#);
    assert_eq!(
        event,
        json!({
            "class_uid": 3002, "class_name": "Authentication",
            "category_uid": 3, "category_name": "Identity & Access Management",
            "activity_id": 1, "activity_name": "Logon",
            "type_uid": 300201, "type_name": "Authentication: Logon",
            "severity_id": 0, "severity": "Unknown",
            // What Helios knows of the record that the record does not say.
            "metadata": {
                "version": "1.9.0",
                "logged_time": "2026-01-01T00:00:00Z",
                "log_source": "s",
                "log_format": "json"
            },
            // No time in the record or from the mapping: when it was received.
            "time": "2026-01-01T00:00:00Z",
            "user": {"name": "jo"},
            "src_endpoint": {"ip": "10.0.0.5"},
            // What the mapping did not take.
            "unmapped": {"tty": "pts/0"}
        })
    );
    assert_eq!(
        mapped,
        Mapped {
            time: RECEIVED,
            mapped: true,
            unplaced: false,
            error: None
        }
    );
}

#[test]
fn the_columns_are_what_the_program_assigns() {
    let mapping = Mapping::compile(
        r#"
        .class_uid = 6003
        .api.operation = del(.record.op)
        if exists(.record.who) {
            .actor.user.name = del(.record.who)
        }
        .observables = [{"name": "actor.user.name", "type_id": 4}]
        .observables = push(.observables, {"value": "x"})
        # Any JSON: one column, however far in the program writes.
        .api.request.data.bucket = "b"
        # None of these is OCSF.
        .colour = "blue"
        .user.shoe_size = 9
        # An object whose attributes cannot be known until it runs.
        .device = object!(.record.device)
        .unmapped.note = "kept"
        "#,
        CURRENT,
    )
    .unwrap();
    let base = Columns::base(mapping.schema()).paths();
    let added: Vec<String> = mapping
        .columns()
        .paths()
        .into_iter()
        .filter(|p| !base.contains(p))
        .collect();
    assert_eq!(
        added,
        [
            "actor.user.name",
            "api.operation",
            "api.request.data",
            "observables.name",
            "observables.type_id",
            "observables.value"
        ]
    );
    let warnings = mapping.warnings().join("\n");
    assert!(
        warnings.contains(".colour is not an attribute in OCSF 1.9.0"),
        "{warnings}"
    );
    assert!(
        warnings.contains(".user.shoe_size is not an attribute"),
        "{warnings}"
    );
    assert!(
        warnings.contains(".device is given an object whose attributes are not known"),
        "{warnings}"
    );
    assert_eq!(mapping.warnings().len(), 3, "{warnings}");
}

#[test]
fn what_has_no_column_is_kept_and_said_to_be() {
    let (event, mapped) = one(
        r#"
        .class_uid = 3002
        .colour = "blue"
        .device = object!(del(.record.device))
        .src_endpoint.port = "22"
        "#,
        r#"{"device": {"hostname": "web-1"}}"#,
    );
    assert_eq!(
        event["unmapped"],
        json!({"_unplaced": {
            "colour": "blue",
            "device": {"hostname": "web-1"},
            "src_endpoint": {"port": "22"}
        }})
    );
    assert!(mapped.mapped && mapped.unplaced);
    // Only the value of the wrong type is an error. The others are a mapping
    // that has more to say than the table has columns for.
    assert_eq!(
        mapped.error.as_deref(),
        Some("wrong type for src_endpoint.port")
    );
    // And the event says so itself, where a query can find it.
    assert_eq!(
        event["metadata"]["debug"],
        json!(["wrong type for src_endpoint.port"])
    );
}

#[test]
fn a_mapping_that_fails_keeps_the_record_in_no_class() {
    let source = r#"
        .class_uid = 3002
        .user.name = del(.record.user)
        .src_endpoint.port = to_int!(.record.port)
    "#;
    let (events, mapped) = run(
        source,
        &[
            record(r#"{"user": "jo", "port": "22"}"#),
            record(r#"{"user": "jo", "port": "twenty-two"}"#),
        ],
    );
    assert_eq!(events[0]["src_endpoint"]["port"], 22);
    assert!(mapped[0].mapped);

    // Nothing the program did before it failed is kept: the event holds the
    // record as it was parsed, and the reason.
    assert_eq!(events[1]["class_name"], "Base Event");
    assert_eq!(
        events[1]["unmapped"],
        json!({"user": "jo", "port": "twenty-two"})
    );
    assert!(events[1].get("user").is_none());
    assert!(!mapped[1].mapped);
    let error = mapped[1].error.as_deref().unwrap();
    assert!(error.starts_with("mapping: "), "{error}");
    assert!(error.contains("to_int"), "{error}");

    // `abort` is the program saying so itself.
    let (event, mapped) = one("abort", r#"{"a": 1}"#);
    assert_eq!(event["class_uid"], 0);
    assert_eq!(event["unmapped"], json!({"a": 1}));
    assert!(mapped.error.unwrap().starts_with("mapping: aborted"));
}

#[test]
fn a_class_helios_cannot_use_makes_a_base_event_and_says_why() {
    let cases = [
        (".user.name = \"jo\"", "the mapping gave no class_uid"),
        (
            ".class_uid = 424242",
            "class_uid 424242 is not a class in OCSF 1.9.0",
        ),
        (".class_uid = \"3002\"", "class_uid is not a number"),
        (
            ".class_uid = 3002\n.activity_id = 77",
            "activity_id 77 is not one of Authentication's",
        ),
        (
            ".class_uid = 3002\n.activity_id = \"logon\"",
            "activity_id is not a number from 0 to 99",
        ),
        (
            ".class_uid = 3002\n.severity_id = \"high\"",
            "severity_id is not a number",
        ),
        (
            ".class_uid = 3002\n.metadata = \"x\"",
            "metadata is not an object",
        ),
        (
            ".class_uid = 3002\n.unmapped = \"x\"",
            "wrong type for unmapped",
        ),
    ];
    for (source, expected) in cases {
        let (event, mapped) = one(source, "{}");
        assert_eq!(mapped.error.as_deref(), Some(expected), "{source}");
        // Whatever was wrong, the row is whole.
        for always in [
            "class_uid",
            "category_uid",
            "activity_id",
            "type_uid",
            "time",
        ] {
            assert!(!event[always].is_null(), "{source}: {always}");
        }
        assert_eq!(event["metadata"]["version"], "1.9.0", "{source}");
    }
    // A class the mapping chose stays; only the first three had none.
    assert_eq!(
        one(".class_uid = 3002\n.activity_id = 77", "{}").0["type_uid"],
        300277
    );
    // Base Event chosen on purpose is no error, and is not counted as mapped.
    let (_, mapped) = one(".class_uid = 0", "{}");
    assert_eq!(
        mapped,
        Mapped {
            time: RECEIVED,
            mapped: false,
            unplaced: false,
            error: None
        }
    );
}

#[test]
fn what_helios_knows_of_a_record_is_helioss_to_say() {
    // A mapping may add to `metadata`, and may leave notes of its own. It
    // cannot say when or from whom Helios received the record.
    let (event, mapped) = one(
        r#"
        .class_uid = 3002
        .metadata.product.name = "door"
        .metadata.logged_time = 0
        .metadata.log_source = "someone else"
        .metadata.debug = ["the badge reader's clock is wrong"]
        .src_endpoint.port = "22"
        "#,
        "{}",
    );
    assert_eq!(
        event["metadata"],
        json!({
            "version": "1.9.0",
            "product": {"name": "door"},
            "logged_time": "2026-01-01T00:00:00Z",
            "log_source": "s",
            "log_format": "json",
            "debug": ["the badge reader's clock is wrong", "wrong type for src_endpoint.port"]
        })
    );
    assert_eq!(
        mapped.error.as_deref(),
        Some("wrong type for src_endpoint.port")
    );
}

#[test]
fn names_the_mapping_gives_are_kept() {
    let (event, _) = one(
        r#"
        .class_uid = 3002
        .activity_id = 99
        .activity_name = "Session Opened"
        .severity_id = 99
        .severity = "Notice"
        "#,
        "{}",
    );
    assert_eq!(event["activity_name"], "Session Opened");
    assert_eq!(event["severity"], "Notice");
    assert_eq!(event["type_name"], "Authentication: Other");
}

#[test]
fn the_time_is_the_mappings_then_the_records_then_the_receipt() {
    let time = |source: &str, body: &str| {
        let (event, mapped) = one(source, body);
        (event["time"].as_str().unwrap().to_string(), mapped.error)
    };
    let class = ".class_uid = 3002\n";
    // The parser's reading of the record, where the mapping says nothing.
    assert_eq!(
        time(class, r#"{"timestamp": "2025-12-31T23:00:00Z"}"#),
        ("2025-12-31T23:00:00Z".into(), None)
    );
    // The mapping's, as a timestamp or as OCSF's milliseconds.
    let from = |expr: &str| format!("{class}.time = {expr}");
    assert_eq!(
        time(
            &from("parse_timestamp!(.record.at, \"%F %T %z\")"),
            r#"{"at": "2025-12-31 22:00:00 +0000", "timestamp": "2025-12-31T23:00:00Z"}"#
        )
        .0,
        "2025-12-31T22:00:00Z"
    );
    assert_eq!(
        time(&from("1767222000123"), "{}").0,
        "2025-12-31T23:00:00.123Z"
    );
    // The time the parser found is there to be read.
    assert_eq!(
        time(&from("%time"), r#"{"timestamp": "2025-12-31T23:00:00Z"}"#).0,
        "2025-12-31T23:00:00Z"
    );
    assert_eq!(time(&from("%received_at"), "{}").0, "2026-01-01T00:00:00Z");
    // A time written with no zone is UTC, whatever zone this machine is in.
    assert_eq!(
        time(
            &from("parse_timestamp!(.record.at, \"%F %T\")"),
            r#"{"at": "2025-12-31 22:00:00"}"#
        )
        .0,
        "2025-12-31T22:00:00Z"
    );

    // A time that cannot be believed is set aside for the time received.
    let set_aside = Some("event time out of range; time received used".to_string());
    assert_eq!(
        time(&from("0"), "{}"),
        ("2026-01-01T00:00:00Z".into(), set_aside.clone())
    );
    assert_eq!(time(&from("4102444800000"), "{}").1, set_aside);
    assert_eq!(
        time(&from("9223372036854775807"), "{}").1.unwrap(),
        "time is too large to be milliseconds"
    );
    assert_eq!(
        time(&from("\"yesterday\""), "{}").1.unwrap(),
        "time is neither a timestamp nor milliseconds"
    );
}

#[test]
fn what_sits_beside_the_event_can_be_read() {
    let (event, _) = one(
        r#"
        .class_uid = 0
        .message = join!([%dataset, %source, %format, %raw], " | ")
        "#,
        r#"{"a":1}"#,
    );
    assert_eq!(event["message"], r#"t | s | json | {"a":1}"#);
}

#[test]
fn a_record_the_parser_could_not_read_is_still_mapped() {
    let source = ".class_uid = 0\n.message = %raw";
    let (event, mapped) = one(source, "not json at all");
    assert_eq!(event["message"], "not json at all");
    assert!(mapped.error.unwrap().starts_with("not json: "));
    let said = event["metadata"]["debug"][0].as_str().unwrap();
    assert!(said.starts_with("not json: "), "{said}");
    // Bytes that are not text reach the event with the bad ones replaced.
    let bytes = Record {
        body: Bytes::from_static(b"caf\xc3\xa9 \xff\xfe"),
        format: Format::Text,
        ..record("")
    };
    let (events, _) = run(source, &[bytes]);
    assert_eq!(events[0]["message"], "café \u{fffd}\u{fffd}");
    // `raw_data` is text too, so the bytes as they were are kept beside it.
    assert_eq!(
        events[0]["unmapped"],
        json!({"_raw_base64": "Y2Fmw6kg//4="})
    );
}

#[test]
fn a_program_cannot_be_made_to_run_without_end() {
    // The only loops are over the record, so the only way to a long run is a
    // long record. This one has 300,000 elements for the program to visit.
    let big = format!("{{\"list\": [{}0]}}", "0,".repeat(300_000));
    let source = r#"
        .class_uid = 0
        total = 0
        for_each(array!(.record.list)) -> |_index, value| {
            total = total + int!(value)
        }
        .count = total
    "#;
    let (events, mapped) = run(source, &[record(r#"{"list": [1, 2, 3]}"#), record(&big)]);
    assert_eq!(events[0]["count"], 6);
    assert_eq!(
        mapped[1].error.as_deref(),
        Some("mapping: the program took too many steps")
    );
    assert_eq!(events[1]["class_uid"], 0);
}

/// Runs on a thread with the stack a mapper is to be given.
fn on_a_mapping_thread<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(helios_map::STACK_BYTES)
        .spawn(work)
        .unwrap()
        .join()
        .unwrap()
}

#[test]
fn nesting_deeper_than_helios_will_walk_costs_one_record_its_mapping() {
    // Nothing a record holds is nested deeper than the parsers allow, and no
    // function that would nest by what a record says is allowed. That leaves
    // a program that nests in a loop, once for each of a record's elements.
    let nest = |leave: &str| {
        format!(
            r#"
            .class_uid = 0
            nest = {{}}
            for_each(array!(.record.list)) -> |_index, _value| {{
                nest = {{"a": nest}}
            }}
            {leave}
            "#
        )
    };
    let list = |n: usize| record(&format!("{{\"list\": [{}0]}}", "0,".repeat(n - 1)));

    let source = nest(".api.request.data = nest");
    let (events, mapped) = on_a_mapping_thread(move || run(&source, &[list(400), list(3)]));
    assert_eq!(
        mapped[0].error.as_deref(),
        Some("mapping: the program left an event nested too deeply")
    );
    assert_eq!(events[0]["class_uid"], 0);
    // And the next record is mapped as if nothing had happened.
    assert_eq!(mapped[1].error, None);
    assert_eq!(
        events[1]["api"]["request"]["data"],
        r#"{"a":{"a":{"a":{}}}}"#
    );

    // The same where the program fails after nesting, and where it keeps
    // what it nested to itself: neither is kept, and neither may be walked.
    let source = nest(".x = nest\n.count = to_int!(\"x\")");
    let (_, mapped) = on_a_mapping_thread(move || run(&source, &[list(400)]));
    assert!(mapped[0].error.as_deref().unwrap().contains("to_int"));
    let source = nest("");
    let (_, mapped) = on_a_mapping_thread(move || run(&source, &[list(400)]));
    assert_eq!(mapped[0].error, None);
}

#[test]
fn a_loop_that_copies_what_it_built_is_stopped_by_the_clock() {
    // Each turn copies `nest` to nest it once more, so the turns cost more as
    // they go: minutes for this record, if the steps were the only bound.
    let record = record(&format!("{{\"list\": [{}0]}}", "0,".repeat(150_000)));
    let source = r#"
        .class_uid = 0
        nest = {}
        for_each(array!(.record.list)) -> |_index, _value| {
            nest = {"a": nest}
        }
    "#;
    let started = std::time::Instant::now();
    let (events, mapped) = on_a_mapping_thread(move || run(source, &[record]));
    // Which bound a fast machine meets first is its own affair.
    let error = mapped[0].error.as_deref().unwrap();
    assert!(
        error == "mapping: the program took too long"
            || error == "mapping: the program took too many steps",
        "{error}"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
    assert_eq!(events[0]["class_uid"], 0);
}

#[test]
fn what_a_mapping_may_not_call_does_not_compile() {
    for call in [
        ".time = now()",
        ".message = uuid_v4()",
        ".count = random_int(0, 10)",
        ".x = parse_grok!(%raw, \"%{GREEDYDATA:all}\")",
        "log(\"hello\")",
        ".x = get_env_var!(\"HOME\")",
        ".x = get_hostname!()",
        // The year of a date without one, taken from today.
        ".x = parse_syslog!(%raw)",
        ".x = parse_linux_authorization!(%raw)",
        ".x = parse_klog!(%raw)",
        // A few bytes that become gigabytes.
        ".x = decode_gzip!(%raw)",
        ".x = decode_zstd!(%raw)",
        ".x = decode_zlib!(%raw)",
        ".x = decode_snappy!(%raw)",
        ".x = decode_lz4!(%raw)",
        // As deep into the stack as the input is nested.
        ".x = parse_xml!(%raw)",
        ".x = parse_ruby_hash!(%raw)",
        ".x = unflatten(.record)",
        ".x = set!({}, split(%raw, \".\"), 1)",
    ] {
        let error = Mapping::compile(&format!(".class_uid = 0\n{call}"), CURRENT).unwrap_err();
        assert!(error.contains("undefined function"), "{call}: {error}");
    }
    // The compiler's own account of an ordinary mistake, with the line.
    let error =
        Mapping::compile(".class_uid = 3002\n.user.name = to_int(.record.x)", CURRENT).unwrap_err();
    assert!(
        error.contains("unhandled") && error.contains("to_int"),
        "{error}"
    );
    assert!(
        Mapping::compile(".class_uid = 0", "0.0.1")
            .unwrap_err()
            .contains("not a version")
    );
    let long = format!(".class_uid = 0\n{}", "# a comment\n".repeat(30_000));
    assert!(
        Mapping::compile(&long, CURRENT)
            .unwrap_err()
            .contains("the most a mapping may be")
    );
}

#[test]
fn the_same_record_is_always_the_same_event() {
    let records: Vec<Record> = (0..50)
        .map(|n| {
            record(&format!(
                r#"{{"user": "u{n}", "ip": "10.0.0.{n}", "n": {n}}}"#
            ))
        })
        .collect();
    let (first, _) = run(LOGIN, &records);
    let (second, _) = run(LOGIN, &records);
    assert_eq!(first, second);
    assert_eq!(first.len(), 50);
    assert_eq!(first[49]["user"]["name"], "u49");
    assert_eq!(first[49]["unmapped"], json!({"n": 49}));
}

#[test]
fn a_table_may_hold_more_columns_than_the_mapping_fills() {
    let mapping = Mapping::compile(LOGIN, CURRENT).unwrap();
    // A mapping before this one filled `status_id`; the table keeps it.
    let mut table = mapping.columns().clone();
    table.add(mapping.schema(), &["status_id"]).unwrap();
    table.add(mapping.schema(), &["user", "uid"]).unwrap();
    let (events, mapped) = run_into(&mapping, &table, &[record(r#"{"user": "jo"}"#)]);
    assert_eq!(events[0]["user"], json!({"name": "jo"}));
    assert_eq!(mapped[0].error, None);
}

#[test]
fn a_list_built_from_the_records_has_the_columns_its_author_names() {
    // The compiler cannot see into a list whose objects are made as the
    // program runs, so it knows no columns for it, and says so.
    let source = r#"
        .class_uid = 6003
        .resources = map_values(array!(del(.record.things))) -> |thing| {
            { "uid": thing.id, "type": thing.kind, "nonsense": thing.id }
        }
    "#;
    let unseen = Mapping::compile(source, CURRENT).unwrap();
    assert!(unseen.columns().get("resources").is_none());
    assert!(
        unseen.warnings().iter().any(|w| w.contains(".resources")),
        "{:?}",
        unseen.warnings()
    );

    // Named, they are columns, and what the list holds is placed in them.
    // What it holds beside them is kept, as anything with no column is.
    let declared = ["resources.uid".to_string(), "resources.type".to_string()];
    let mapping = Mapping::compile_with(source, CURRENT, &declared).unwrap();
    assert!(mapping.warnings().is_empty(), "{:?}", mapping.warnings());
    let body = r#"{"things": [{"id": "a", "kind": "bucket"}, {"id": "b", "kind": "key"}]}"#;
    let (events, _) = run_into(&mapping, mapping.columns(), &[record(body)]);
    assert_eq!(
        events[0]["resources"],
        serde_json::json!([{"uid": "a", "type": "bucket"}, {"uid": "b", "type": "key"}])
    );
    assert_eq!(
        events[0]["unmapped"]["_unplaced"]["resources"],
        serde_json::json!([{"nonsense": "a"}, {"nonsense": "b"}])
    );

    // A column that OCSF does not have, or one that is an object and not a
    // value, is a mistake to say so about.
    for (wrong, why) in [
        ("resources.colour", "not an attribute in OCSF"),
        ("resources.owner", "is an object"),
    ] {
        let error = Mapping::compile_with(source, CURRENT, &[wrong.to_string()]).unwrap_err();
        assert!(error.contains(wrong) && error.contains(why), "{error}");
    }
}
