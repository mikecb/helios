//! Rules as they are written, run over events as they are stored.

use std::collections::BTreeMap;
use std::sync::Arc;

use arrow::array::RecordBatch;
use arrow::datatypes::{DataType, Field, Fields, Schema};
use helios_detect::{Dataset, Logsource, Matcher, Place, parse};

/// A table something like a dataset's: objects, lists, numbers, the record.
fn schema() -> Arc<Schema> {
    let text = |name: &str| Field::new(name, DataType::Utf8, true);
    let object = |name: &str, fields: Vec<Field>| {
        Field::new(name, DataType::Struct(Fields::from(fields)), true)
    };
    let list = |name: &str, of: DataType| {
        Field::new(
            name,
            DataType::List(Arc::new(Field::new("element", of, true))),
            true,
        )
    };
    Arc::new(Schema::new(vec![
        Field::new("class_uid", DataType::Int32, false),
        Field::new("count", DataType::Int64, true),
        Field::new("is_mfa", DataType::Boolean, true),
        text("status"),
        text("raw_data"),
        object("user", vec![text("name"), text("uid")]),
        object(
            "src_endpoint",
            vec![text("ip"), Field::new("port", DataType::Int32, true)],
        ),
        object("actor", vec![object("user", vec![text("name")])]),
        list(
            "resources",
            DataType::Struct(Fields::from(vec![text("uid"), text("type")])),
        ),
        list("labels", DataType::Utf8),
    ]))
}

fn batch(lines: &[&str]) -> RecordBatch {
    let mut decoder = arrow::json::ReaderBuilder::new(schema())
        .build_decoder()
        .unwrap();
    for line in lines {
        decoder.decode(line.as_bytes()).unwrap();
        decoder.decode(b"\n").unwrap();
    }
    decoder
        .flush()
        .unwrap()
        .unwrap_or_else(|| RecordBatch::new_empty(schema()))
}

fn dataset(json: bool) -> Dataset {
    Dataset {
        name: "door".to_string(),
        logsources: vec![Logsource {
            category: None,
            product: Some("acme".to_string()),
            service: Some("door".to_string()),
        }],
        fields: BTreeMap::from([
            ("User".to_string(), "user.name".to_string()),
            ("SourceIp".to_string(), "src_endpoint.ip".to_string()),
            ("Port".to_string(), "src_endpoint.port".to_string()),
        ]),
        columns: schema().fields().clone(),
        raw_column: "raw_data".to_string(),
        json,
    }
}

/// A rule of the dataset's own columns, from its detection alone.
fn native(detection: &str) -> String {
    let detection = detection.replace('\n', "\n  ");
    format!("title: t\nlogsource:\n  product: helios\n  service: door\ndetection:\n  {detection}\n")
}

/// A rule of the log's own field names.
fn foreign(detection: &str) -> String {
    let detection = detection.replace('\n', "\n  ");
    format!("title: t\nlogsource:\n  product: acme\ndetection:\n  {detection}\n")
}

/// The rows a rule fires on.
fn fires(rule: &str, json: bool, lines: &[&str]) -> Vec<u32> {
    let rule = parse(rule).unwrap().remove(0);
    let mut matcher = Matcher::new(dataset(json));
    assert!(matcher.is_for(&rule));
    let at = matcher.add(&rule).unwrap_or_else(|why| panic!("{why}"));
    let batch = batch(lines);
    let mut together = matcher.matches(&batch);
    // Made together or one at a time, the tests say the same.
    assert_eq!(together, matcher.matches_one_by_one(&batch));
    together.remove(at)
}

fn refused(rule: &str, json: bool) -> String {
    let rule = match parse(rule) {
        Ok(mut rules) => rules.remove(0),
        Err(why) => return why,
    };
    let mut matcher = Matcher::new(dataset(json));
    let why = matcher.add(&rule).unwrap_err();
    // Nothing of a refused rule is left to be tested for.
    assert_eq!((matcher.len(), matcher.tests()), (0, 0));
    why
}

const EVENTS: &[&str] = &[
    r#"{"class_uid":3002,"count":3,"is_mfa":true,"status":"Success","user":{"name":"Jo","uid":"7"},"src_endpoint":{"ip":"10.1.2.3","port":22}}"#,
    r#"{"class_uid":3002,"count":40,"is_mfa":false,"status":"Failure","user":{"name":"root"},"src_endpoint":{"ip":"203.0.113.9","port":4242}}"#,
    r#"{"class_uid":6003,"status":"Failure","actor":{"user":{"name":"svc-backup"}},"resources":[{"uid":"arn:aws:s3:::logs","type":"bucket"},{"uid":"arn:aws:s3:::payroll","type":"bucket"}],"labels":["prod","pci"]}"#,
    r#"{"class_uid":0}"#,
];

#[test]
fn a_field_is_all_of_its_lines_and_any_of_its_values() {
    let rule = native(
        "selection:\n  status: failure\n  user.name:\n    - root\n    - admin\ncondition: selection",
    );
    assert_eq!(fires(&rule, false, EVENTS), [1]);
    let rule = native("selection:\n  - status: success\n  - user.name: ROOT\ncondition: selection");
    assert_eq!(fires(&rule, false, EVENTS), [0, 1]);
}

#[test]
fn a_condition_combines_selections() {
    let rule = native(
        "selection:\n  status: Failure\nfilter_root:\n  user.name: root\nfilter_svc:\n  actor.user.name|startswith: svc-\ncondition: selection and not 1 of filter_*",
    );
    assert_eq!(fires(&rule, false, EVENTS), [] as [u32; 0]);
    let rule = native(
        "selection:\n  status: Failure\nfilter_root:\n  user.name: root\ncondition: selection and not filter_root",
    );
    assert_eq!(fires(&rule, false, EVENTS), [2]);
    let rule = native("a:\n  status: Failure\nb:\n  class_uid: 3002\ncondition: all of them");
    assert_eq!(fires(&rule, false, EVENTS), [1]);
    let rule = native("a:\n  status: Failure\nb:\n  class_uid: 3002\ncondition: 1 of them");
    assert_eq!(fires(&rule, false, EVENTS), [0, 1, 2]);
    // Several conditions are any of them.
    let rule = native("a:\n  user.name: jo\nb:\n  class_uid: 0\ncondition:\n  - a\n  - b");
    assert_eq!(fires(&rule, false, EVENTS), [0, 3]);
    // What is not there is not equal to anything, so its absence is found
    // by `not`.
    let rule = native("a:\n  user.name: jo\ncondition: not a");
    assert_eq!(fires(&rule, false, EVENTS), [1, 2, 3]);
}

#[test]
fn values_are_compared_as_what_they_are() {
    let rows = |detection: &str| fires(&native(detection), false, EVENTS);
    assert_eq!(rows("s:\n  class_uid: 3002\ncondition: s"), [0, 1]);
    assert_eq!(rows("s:\n  class_uid: '3002'\ncondition: s"), [0, 1]);
    assert_eq!(rows("s:\n  class_uid|startswith: 30\ncondition: s"), [0, 1]);
    assert_eq!(rows("s:\n  count|gte: 40\ncondition: s"), [1]);
    assert_eq!(rows("s:\n  count|lt: 40\ncondition: s"), [0]);
    assert_eq!(rows("s:\n  count|gt: 2.5\ncondition: s"), [0, 1]);
    assert_eq!(rows("s:\n  count|lte: 3\ncondition: s"), [0]);
    assert_eq!(rows("s:\n  is_mfa: false\ncondition: s"), [1]);
    assert_eq!(rows("s:\n  is_mfa: true\ncondition: s"), [0]);
    assert_eq!(rows("s:\n  user.uid: 7\ncondition: s"), [0]);
    assert_eq!(rows("s:\n  user.name: null\ncondition: s"), [2, 3]);
    assert_eq!(rows("s:\n  user.name|exists: true\ncondition: s"), [0, 1]);
    assert_eq!(rows("s:\n  count|exists: false\ncondition: s"), [2, 3]);
    assert_eq!(rows("s:\n  status: ''\ncondition: s"), [] as [u32; 0]);
    assert_eq!(rows("s:\n  status: '*'\ncondition: s"), [0, 1, 2]);
    assert_eq!(
        rows("s:\n  user.name|cased: jo\ncondition: s"),
        [] as [u32; 0]
    );
    assert_eq!(rows("s:\n  user.name|cased: Jo\ncondition: s"), [0]);
    assert_eq!(rows("s:\n  user.name|re: '^r.o+t$'\ncondition: s"), [1]);
    assert_eq!(rows("s:\n  user.name|re: '^J'\ncondition: s"), [0]);
    assert_eq!(rows("s:\n  user.name|re|i: '^j'\ncondition: s"), [0]);
    assert_eq!(
        rows("s:\n  src_endpoint.ip|cidr: 10.0.0.0/8\ncondition: s"),
        [0]
    );
    assert_eq!(
        rows("s:\n  src_endpoint.ip|cidr:\n    - 192.168.0.0/16\n    - 203.0.113.9\ncondition: s"),
        [1]
    );
    assert_eq!(
        rows("s:\n  src_endpoint.ip|cidr: '::/0'\ncondition: s"),
        [] as [u32; 0]
    );
    assert_eq!(rows("s:\n  src_endpoint.port: 22\ncondition: s"), [0]);
    assert_eq!(rows("s:\n  src_endpoint.ip: 10.1.?.3\ncondition: s"), [0]);
    assert_eq!(rows("s:\n  src_endpoint.ip: 10.*.3\ncondition: s"), [0]);
}

#[test]
fn a_list_is_any_of_its_elements() {
    let rows = |detection: &str| fires(&native(detection), false, EVENTS);
    assert_eq!(
        rows("s:\n  resources.uid|endswith: ':::payroll'\ncondition: s"),
        [2]
    );
    assert_eq!(rows("s:\n  labels: pci\ncondition: s"), [2]);
    // All of several values: each is some element, not all one element.
    assert_eq!(
        rows("s:\n  labels|all:\n    - pci\n    - prod\ncondition: s"),
        [2]
    );
    assert_eq!(
        rows("s:\n  labels|all:\n    - pci\n    - dev\ncondition: s"),
        [] as [u32; 0]
    );
    assert_eq!(
        rows("s:\n  resources.uid|contains|all:\n    - logs\n    - payroll\ncondition: s"),
        [2]
    );
    assert_eq!(
        rows("s:\n  resources.type|exists: false\ncondition: s"),
        [0, 1, 3]
    );
}

#[test]
fn a_log_s_own_field_names_are_the_columns_its_pack_says_or_the_record_itself() {
    let events = &[
        r#"{"class_uid":3002,"user":{"name":"jo"},"raw_data":"{\"who\":\"jo\",\"door\":\"north\",\"badge\":{\"id\":17,\"tags\":[\"staff\",\"night\"]},\"path\":\"C:\\\\Tools\\\\x.exe\"}"}"#,
        r#"{"class_uid":3002,"user":{"name":"sam"},"raw_data":"{\"who\":\"sam\",\"door\":\"south\",\"badge\":{\"id\":4}}"}"#,
        r#"{"class_uid":0,"raw_data":"not json at all, but it names the north door"}"#,
    ];
    let rows = |detection: &str| fires(&foreign(detection), true, events);
    // A name the pack places is its column.
    assert_eq!(rows("s:\n  User: SAM\ncondition: s"), [1]);
    // One it does not is read from the record.
    assert_eq!(rows("s:\n  door: north\ncondition: s"), [0]);
    assert_eq!(rows("s:\n  badge.id: 17\ncondition: s"), [0]);
    assert_eq!(rows("s:\n  badge.id|gt: 3\ncondition: s"), [0, 1]);
    assert_eq!(rows("s:\n  badge.tags: night\ncondition: s"), [0]);
    assert_eq!(rows("s:\n  badge.tags|exists: false\ncondition: s"), [1, 2]);
    assert_eq!(rows("s:\n  path|endswith: '\\x.exe'\ncondition: s"), [0]);
    // With no field, anywhere in the record: its text, and any value of it
    // if it is JSON.
    assert_eq!(rows("keywords:\n  - NORTH\ncondition: keywords"), [0, 2]);
    assert_eq!(
        rows("keywords:\n  - '\"door\":\"south\"'\ncondition: keywords"),
        [1]
    );
    assert_eq!(rows("keywords:\n  - 'C:\\Tools'\ncondition: keywords"), [0]);
    // The text as it came holds the names of a record's fields too.
    assert_eq!(
        rows("keywords:\n  '|all':\n    - north\n    - door\ncondition: keywords"),
        [0, 2]
    );
    assert_eq!(
        rows("keywords:\n  '|all':\n    - north\n    - names\ncondition: keywords"),
        [2]
    );
    // A field compared with another of the same event.
    assert_eq!(rows("s:\n  who|fieldref: User\ncondition: s"), [0, 1]);
    assert_eq!(
        rows("s:\n  door|fieldref: who\ncondition: s"),
        [] as [u32; 0]
    );
    assert_eq!(
        rows("s:\n  path|fieldref|contains: door\ncondition: s"),
        [] as [u32; 0]
    );

    // Where the records are not JSON there is nowhere to read it from, and
    // the rule is refused instead of never firing.
    let why = refused(&foreign("s:\n  door: north\ncondition: s"), false);
    assert!(why.contains("has nothing by the name door"), "{why}");
    // Keywords need no field, so they run all the same.
    assert_eq!(
        fires(
            &foreign("keywords:\n  - north door\ncondition: keywords"),
            false,
            events
        ),
        [2]
    );
}

#[test]
fn encodings_are_looked_for_as_they_would_appear() {
    // "powershell -enc" then base64 of UTF-16: IEX
    let events = &[
        r#"{"class_uid":1007,"status":"powershell.exe -enc SQBFAFgA"}"#,
        r#"{"class_uid":1007,"status":"echo L2Jpbi9iYXNo | base64 -d"}"#,
        r#"{"class_uid":1007,"status":"echo eCAvYmluL2Jhc2ggLWM= | base64 -d"}"#,
        r#"{"class_uid":1007,"status":"cmd /enc x"}"#,
    ];
    let rows = |detection: &str| fires(&native(detection), false, events);
    assert_eq!(
        rows("s:\n  status|wide|base64|contains: IEX\ncondition: s"),
        [0]
    );
    assert_eq!(
        rows("s:\n  status|base64|contains: /bin/bash\ncondition: s"),
        [1]
    );
    assert_eq!(
        rows("s:\n  status|base64offset|contains: /bin/bash\ncondition: s"),
        [1, 2]
    );
    // What is encoded is found in its own case only.
    assert_eq!(
        rows("s:\n  status|base64offset|contains: /BIN/bash\ncondition: s"),
        [] as [u32; 0]
    );
    assert_eq!(
        rows("s:\n  status|windash|contains: ' -enc '\ncondition: s"),
        [0, 3]
    );
}

#[test]
fn a_rule_that_cannot_be_run_says_why() {
    for (rule, says) in [
        (native("s:\n  nosuch: 1\ncondition: s"), "there is no column nosuch"),
        (native("s:\n  user: jo\ncondition: s"), "user is an object"),
        (native("s:\n  status.x: jo\ncondition: s"), "there is no column status.x"),
        (native("s:\n  status|fuzzy: jo\ncondition: s"), "does not know the modifier `fuzzy`"),
        (native("s:\n  status|expand: '%admins%'\ncondition: s"), "placeholder"),
        (native("s:\n  status|contains|endswith: jo\ncondition: s"), "two of contains"),
        (native("s:\n  status|re|contains: jo\ncondition: s"), "take the value as it is"),
        (native("s:\n  status|i: jo\ncondition: s"), "belongs after `re`"),
        (native("s:\n  status|re: '('\ncondition: s"), "cannot be used"),
        (native("s:\n  status|cidr: tuesday\ncondition: s"), "is not a network"),
        (native("s:\n  status|exists: maybe\ncondition: s"), "exists is true or false"),
        (native("s:\n  count|gt: many\ncondition: s"), "with a number"),
        (native("s:\n  status|utf16le: x\ncondition: s"), "follow it with base64"),
        (native("s:\n  status|base64: 'a*b'\ncondition: s"), "wildcards cannot be encoded"),
        (native("s:\n  status|base64|windash: x\ncondition: s"), "go before base64"),
        (native("s:\n  status|contains: null\ncondition: s"), "nothing cannot be compared"),
        (native("s:\n  status: []\ncondition: s"), "compared with nothing"),
        (native("s:\n  status: x\ncondition: s and t"), "there is no such selection"),
        (native("s:\n  status: x\ncondition: 1 of filter_*"), "no selection is named so"),
        (native("s:\n  status: x\ncondition: s | count() > 3"), "correlation"),
        (native("s:\n  status: x\ntimeframe: 5m\ncondition: s"), "correlation"),
        (native("s:\n  status:\n    a: b\ncondition: s"), "not a value"),
        (native("s:\n  - status: x\n  - plain\ncondition: s"), "mixes plain values"),
        (native("s: {}\ncondition: s"), "is empty"),
        (native("s:\n  status: x"), "no condition"),
        ("title: t\nlogsource:\n  product: helios\n  service: other\ndetection:\n  s:\n    status: x\n  condition: s\n".to_string(), "is not for door"),
        ("title: t\ndetection:\n  s:\n    a: b\n  condition: s\n".to_string(), "no logsource"),
        ("logsource:\n  product: x\ndetection:\n  s:\n    a: b\n  condition: s\n".to_string(), "no title"),
        ("title: t\nlogsource: {}\ndetection:\n  s:\n    a: b\n  condition: s\n".to_string(), "names no category"),
        ("title: t\nlevel: severe\nlogsource:\n  product: x\ndetection:\n  s:\n    a: b\n  condition: s\n".to_string(), "is not informational"),
        ("title: t\ncorrelation:\n  type: event_count\n".to_string(), "correlation"),
        ("title: t\naction: global\n".to_string(), "rule collection"),
        ("- a\n- b\n".to_string(), "a rule is a mapping"),
        ("title: [\n".to_string(), "not YAML"),
        ("".to_string(), "no rule in it"),
    ] {
        let why = refused(&rule, false);
        assert!(why.contains(says), "{rule}\n  said: {why}\n  wanted: {says}");
    }
    // A pack that names a column its table lacks is told so.
    let mut bad = dataset(true);
    bad.fields
        .insert("Host".to_string(), "device.hostname".to_string());
    let rule = parse(&foreign("s:\n  Host: x\ncondition: s"))
        .unwrap()
        .remove(0);
    let why = Matcher::new(bad).add(&rule).unwrap_err();
    assert!(
        why.contains("says Host is its column device.hostname, but there is no column"),
        "{why}"
    );
}

#[test]
fn a_rule_is_for_the_logs_it_names() {
    let matcher = Matcher::new(dataset(true));
    let rule = |logsource: &str| {
        parse(&format!(
            "title: t\nlogsource:\n{logsource}\ndetection:\n  s:\n    a: b\n  condition: s\n"
        ))
        .unwrap()
        .remove(0)
    };
    assert!(matcher.is_for(&rule("  product: acme")));
    assert!(matcher.is_for(&rule("  product: ACME\n  service: door")));
    assert!(matcher.is_for(&rule("  service: door")));
    assert!(!matcher.is_for(&rule("  product: acme\n  service: window")));
    assert!(!matcher.is_for(&rule("  category: process_creation\n  product: acme")));
    assert!(!matcher.is_for(&rule("  product: windows")));
    assert!(matcher.is_for(&rule("  product: helios\n  service: door")));
    assert!(!matcher.is_for(&rule("  product: helios\n  service: sshd")));
}

#[test]
fn rules_that_ask_the_same_thing_ask_it_once() {
    let mut matcher = Matcher::new(dataset(true));
    let mut add = |text: &str| matcher.add(&parse(text).unwrap().remove(0)).unwrap();
    let a = add(&native(
        "s:\n  status: Failure\n  user.name: root\ncondition: s",
    ));
    let b = add(&native(
        "s:\n  status: failure\nf:\n  user.name: ROOT\ncondition: s and not f",
    ));
    let c = add(&foreign("s:\n  User: root\n  door: north\ncondition: s"));
    // status = failure, user.name = root, door = north: three tests for
    // three rules that between them ask five things.
    assert_eq!(matcher.tests(), 3);
    assert_eq!(
        matcher.reads(c),
        [
            (
                "User".to_string(),
                Place::Column(vec!["user".into(), "name".into()])
            ),
            ("door".to_string(), Place::Raw("door".into())),
        ]
    );
    let hits = matcher.matches(&batch(EVENTS));
    assert_eq!(hits[a], [1]);
    assert_eq!(hits[b], [2]);
    assert_eq!(hits[c], [] as [u32; 0]);
    // One expression with and without a flag is two tests, each its own.
    let mut flags = Matcher::new(dataset(true));
    let mut add = |text: &str| flags.add(&parse(text).unwrap().remove(0)).unwrap();
    let cased = add(&native("s:\n  user.name|re: '^j'\ncondition: s"));
    let folded = add(&native("s:\n  user.name|re|i: '^j'\ncondition: s"));
    let wild = add(&native("s:\n  user.name: 'j*o'\ncondition: s"));
    let wild_cased = add(&native("s:\n  user.name|cased: 'j*o'\ncondition: s"));
    assert_eq!(flags.tests(), 4);
    let hits = flags.matches(&batch(EVENTS));
    assert_eq!(hits[cased], [] as [u32; 0]);
    assert_eq!(hits[folded], [0]);
    assert_eq!(hits[wild], [0]);
    assert_eq!(hits[wild_cased], [] as [u32; 0]);

    // A batch that lacks a column a rule reads has no values there.
    let narrow = batch(EVENTS).project(&[0, 3]).unwrap();
    assert_eq!(matcher.matches(&narrow)[b], [1, 2]);
    assert_eq!(matcher.matches(&batch(&[]))[a], [] as [u32; 0]);
}

#[test]
fn a_rule_says_what_it_is() {
    let rule = parse(
        "title: Root login refused\nid: 5f0e7a1c-0000-4000-8000-000000000001\nstatus: test\n\
         level: high\ndescription: Someone tried root.\nauthor: someone\n\
         tags:\n  - attack.credential_access\n  - attack.t1110.001\n  - attack.T1078\n  - cve.2024.1\n\
         falsepositives:\n  - Administrators who forgot\nreferences: https://example.org/a\n\
         logsource:\n  product: linux\n  service: sshd\n\
         detection:\n  selection:\n    User: root\n    Status|contains: fail\n  keywords:\n    - refused\n  condition: selection or keywords\n",
    )
    .unwrap()
    .remove(0);
    assert_eq!(rule.title, "Root login refused");
    assert_eq!(rule.level, helios_detect::Level::High);
    assert_eq!(rule.techniques(), ["T1078", "T1110.001"]);
    // What it finds is something somebody did, unless it says otherwise.
    assert!(!rule.is_condition());
    let condition = parse(&native("s:\n  status: x\ncondition: s").replace(
        "detection:",
        "tags:\n  - attack.t1110\n  - Helios.Condition\ndetection:",
    ))
    .unwrap()
    .remove(0);
    assert!(condition.is_condition());
    assert_eq!(rule.fields(), ["Status", "User"]);
    assert_eq!(rule.references, ["https://example.org/a"]);
    assert_eq!(rule.falsepositives, ["Administrators who forgot"]);
    // Two rules in one file, as documents.
    let two = parse(&format!(
        "{}---\n{}",
        native("s:\n  status: x\ncondition: s"),
        native("s:\n  status: y\ncondition: s")
    ))
    .unwrap();
    assert_eq!(two.len(), 2);
}

#[test]
fn a_rule_that_would_come_to_too_much_is_refused() {
    // Each dash windash rewrites multiplies a value by five.
    let values: String = (0..200)
        .map(|i| format!("    - ' -a{i} -b -c -d'\n"))
        .collect();
    let rule = native(&format!(
        "s:\n  status|windash|contains:\n{values}condition: s"
    ));
    let why = refused(&rule, false);
    assert!(why.contains("more than 50000 tests"), "{why}");
    // A condition that names every selection, many times over.
    let selections: String = (0..200)
        .map(|i| format!("s{i}:\n  status: x{i}\n"))
        .collect();
    let condition = vec!["1 of them"; 100].join(" or ");
    let rule = native(&format!("{selections}condition: {condition}"));
    assert!(refused(&rule, false).contains("more than 10000 terms"));
    // The same selection named often is worked out once, and is no trouble.
    let condition = vec!["s"; 5000].join(" or ");
    let rule = native(&format!("s:\n  status: Failure\ncondition: {condition}"));
    assert_eq!(fires(&rule, false, EVENTS), [1, 2]);
}

/// Many rules of every kind over many events: the tests made together say
/// what the same tests say made one at a time.
#[test]
fn many_rules_together_say_what_each_says_alone() {
    let users = [
        "root",
        "Jo",
        "admin",
        "svc-backup",
        "ROOT",
        "",
        "jo-admin",
        "día",
    ];
    let statuses = ["Success", "Failure", "failure", "Fail", "", "Unknown"];
    let ips = [
        "10.1.2.3",
        "203.0.113.9",
        "192.168.4.4",
        "2001:db8::1",
        "not an address",
    ];
    let doors = ["north", "south", "east"];
    let mut lines = Vec::new();
    for i in 0..600usize {
        let user = users[i % users.len()];
        let status = statuses[(i / 3) % statuses.len()];
        let ip = ips[(i / 7) % ips.len()];
        let raw = serde_json::json!({
            "who": user, "door": doors[i % 3], "n": i,
            "badge": {"id": i % 40, "tags": [format!("t{}", i % 5), "staff"]},
            "path": format!("C:\\Tools\\x{}.exe -enc", i % 9),
        });
        let mut event = serde_json::json!({
            "class_uid": 3002, "count": i % 50, "is_mfa": i % 2 == 0, "status": status,
            "raw_data": raw.to_string(),
            "src_endpoint": {"ip": ip, "port": 20 + i % 5},
            "labels": [format!("l{}", i % 4), "prod"],
        });
        // Some events have no user at all.
        if i % 11 != 0 {
            event["user"] = serde_json::json!({"name": user, "uid": (i % 13).to_string()});
        }
        lines.push(event.to_string());
    }
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    let events = batch(&lines);

    let mut matcher = Matcher::new(dataset(true));
    let mut add = |text: String| {
        matcher
            .add(&parse(&text).unwrap().remove(0))
            .unwrap_or_else(|why| panic!("{why}\n{text}"));
    };
    let first = |text: &str, most: usize| text.chars().take(most).collect::<String>();
    for i in 0..400usize {
        let user = users[i % users.len()].to_lowercase();
        let status = statuses[i % statuses.len()];
        let detection = match i % 16 {
            0 => format!("s:\n  user.name: '{user}'\ncondition: s"),
            1 => format!(
                "s:\n  user.name|cased: '{}'\ncondition: s",
                users[i % users.len()]
            ),
            2 => format!(
                "s:\n  user.name|contains: '{}'\ncondition: s",
                first(&user, 2)
            ),
            3 => format!(
                "s:\n  status|startswith: '{}'\n  count: {}\ncondition: s",
                first(status, 3),
                i % 50
            ),
            4 => format!(
                "s:\n  status|endswith|cased: 'ure'\n  count|gte: {}\ncondition: s",
                i % 50
            ),
            5 => format!(
                "s:\n  user.name: '{}*{}'\ncondition: s",
                first(&user, 1),
                i % 3
            ),
            6 => format!(
                "s:\n  user.name|re: '^[a-z]{{{}}}'\ncondition: s",
                1 + i % 5
            ),
            7 => format!(
                "s:\n  src_endpoint.ip|cidr: 10.{}.0.0/16\nf:\n  user.name: root\ncondition: s and not f",
                i % 3
            ),
            8 => format!("s:\n  door: north\n  badge.id: {}\ncondition: s", i % 40),
            9 => format!(
                "s:\n  badge.tags|contains|all:\n    - t{}\n    - staff\ncondition: s",
                i % 6
            ),
            10 => format!(
                "keywords:\n  - 'x{}.exe'\n  - '\"n\":{}'\ncondition: keywords",
                i % 9,
                i % 600
            ),
            11 => format!(
                "a:\n  who|fieldref: User\nb:\n  n|lt: {}\ncondition: a and b",
                i
            ),
            12 => format!(
                "a:\n  user.name|exists: false\nb:\n  labels: l{}\ncondition: a or b",
                i % 5
            ),
            13 => format!(
                "a:\n  status: ''\nb:\n  is_mfa: true\nc:\n  user.uid: {}\ncondition: 1 of them and not all of them",
                i % 13
            ),
            14 => format!(
                "s:\n  path|windash|contains: ' -enc'\n  user.name|startswith: ''\n  src_endpoint.port|lte: {}\ncondition: s",
                20 + i % 5
            ),
            _ => format!(
                "s:\n  user.name|re|i: '{}$'\n  status: '*'\ncondition: not s",
                first(&user, 2)
            ),
        };
        // Half in the dataset's own names, where the fields are columns.
        let columns_only = !matches!(i % 16, 8..=11 | 14);
        add(if columns_only && i % 2 == 0 {
            native(&detection)
        } else {
            foreign(
                &detection
                    .replace("user.name", "User")
                    .replace("src_endpoint.ip", "SourceIp")
                    .replace("src_endpoint.port", "Port"),
            )
        });
    }
    assert_eq!(matcher.len(), 400);
    let together = matcher.matches(&events);
    let alone = matcher.matches_one_by_one(&events);
    assert_eq!(together, alone);
    // And it is not that nothing fired, or everything.
    let fired = together.iter().filter(|rows| !rows.is_empty()).count();
    let every = together.iter().filter(|rows| rows.len() == 600).count();
    assert!(
        fired > 200 && fired < 400 && every < 60,
        "{fired} fired, {every} on everything"
    );
    // A part of the batch gets the answers the whole did.
    let part = events.slice(100, 77);
    let expected: Vec<Vec<u32>> = together
        .iter()
        .map(|rows| {
            rows.iter()
                .filter(|r| (100..177).contains(*r))
                .map(|r| r - 100)
                .collect()
        })
        .collect();
    assert_eq!(matcher.matches(&part), expected);
}
