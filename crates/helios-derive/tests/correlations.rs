//! Sigma correlations, read as a derivation and a rule on what it makes.

use std::path::{Path, PathBuf};

use helios_derive::rules::Derived;
use helios_map::Pack;
use serde_json::{Value, json};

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

/// A copy of the CloudTrail pack with one more rule file, and its cases.
fn with(dir: &Path, name: &str, rule: &str, cases: Value) -> PathBuf {
    let pack = dir.join("aws-cloudtrail");
    if !pack.exists() {
        let kept = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs/aws-cloudtrail");
        copy_dir(&kept, &pack);
    }
    std::fs::write(pack.join(format!("rules/{name}.yml")), rule).unwrap();
    std::fs::write(pack.join(format!("rules/{name}.json")), cases.to_string()).unwrap();
    pack
}

/// A console sign-in with a password alone, as CloudTrail writes it.
fn sign_in(minute: u32, user: &str, address: &str) -> Value {
    json!({ "record": {
        "eventVersion": "1.09", "eventType": "AwsConsoleSignIn", "eventCategory": "Management",
        "eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin",
        "eventTime": format!("2025-12-31T03:{minute:02}:00Z"), "awsRegion": "us-east-1",
        "recipientAccountId": "111122223333", "sourceIPAddress": address,
        "additionalEventData": { "MFAUsed": "No" },
        "responseElements": { "ConsoleLogin": "Success" },
        "userIdentity": { "type": "IAMUser", "accountId": "111122223333", "userName": user,
            "arn": format!("arn:aws:iam::111122223333:user/{user}") }
    }})
}

/// The trail stopped, by the same hand.
fn trail_stopped(minute: u32, user: &str, address: &str) -> Value {
    json!({ "record": {
        "eventVersion": "1.09", "eventType": "AwsApiCall", "eventCategory": "Management",
        "eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging",
        "eventTime": format!("2025-12-31T03:{minute:02}:00Z"), "awsRegion": "us-east-1",
        "recipientAccountId": "111122223333", "sourceIPAddress": address,
        "requestParameters": { "name": "management" }, "responseElements": null,
        "userIdentity": { "type": "IAMUser", "accountId": "111122223333", "userName": user,
            "arn": format!("arn:aws:iam::111122223333:user/{user}") }
    }})
}

/// What the pack's tests say of one of its rules.
fn tried(pack: &Path, name: &str) -> helios_detect::RuleResult {
    let pack = Pack::load(pack).unwrap();
    let derived = helios_derive::pack::load(&pack).unwrap();
    let rules = helios_detect::pack::load(&pack).unwrap();
    Derived::of(&pack, &derived)
        .test(&pack, &rules)
        .into_iter()
        .find(|result| result.file == format!("{name}.yml"))
        .unwrap()
}

#[test]
fn a_count_of_what_a_rule_fires_on_is_an_event_and_a_rule_on_it() {
    let dir = tempfile::tempdir().unwrap();
    // In CloudTrail's own names, as Sigma writes them: neither field is a
    // column, and both are read from the record.
    let rule = "
title: Many sign-ins without a second factor from one address
name: many_sign_ins
correlation:
  type: event_count
  rules:
    - console_login_without_mfa
  group-by:
    - sourceIPAddress
  timespan: 10m
  condition:
    gte: 3
level: high
tags:
  - attack.t1110
";
    let three = |address: &str| -> Vec<Value> {
        ["jo", "sam", "kim"]
            .iter()
            .zip([1, 2, 3])
            .map(|(user, minute)| sign_in(minute, user, address))
            .collect()
    };
    let pack = with(
        dir.path(),
        "many_sign_ins",
        rule,
        json!([
            { "name": "three from one address", "records": three("198.51.100.77"), "fires": true },
            { "name": "two", "records": three("198.51.100.77")[..2], "fires": false },
            { "name": "three, each from its own", "fires": false, "records": [
                sign_in(1, "jo", "198.51.100.1"), sign_in(2, "sam", "198.51.100.2"),
                sign_in(3, "kim", "198.51.100.3")] },
        ]),
    );
    let result = tried(&pack, "many_sign_ins");
    assert!(result.passed(), "{:#?}", result.failures);
    assert_eq!(result.runs_on[0].0, "aws-cloudtrail.many_sign_ins");

    // What it makes is an event like any derivation's.
    let loaded = Pack::load(&pack).unwrap();
    let derived = helios_derive::pack::load(&loaded).unwrap();
    let sources = helios_derive::pack::sources(&loaded, &derived);
    let (compiled, refused) =
        helios_derive::compile(&sources, &helios_derive::pack::mapped(&loaded));
    assert!(refused.is_empty(), "{refused:#?}");
    let records: Vec<helios_derive::pack::CaseRecord> = three("198.51.100.77")
        .into_iter()
        .map(|record| serde_json::from_value(record).unwrap())
        .collect();
    let made = helios_derive::pack::run(&loaded, &compiled, &records, None).unwrap();
    let events = helios_derive::pack::closed(&made, "aws-cloudtrail.many_sign_ins").unwrap();
    assert_eq!(events.len(), 1, "{events:#?}");
    let event = &events[0];
    assert_eq!(event["class_uid"], 2004);
    assert_eq!(event["count"], 3);
    assert_eq!(event["severity_id"], 4);
    assert_eq!(
        event["finding_info"]["title"],
        "Many sign-ins without a second factor from one address"
    );
    assert_eq!(
        event["message"],
        "Many sign-ins without a second factor from one address: 3 events"
    );
    let key = helios_derive::pack::at(event, "helios.key.sourceipaddress").unwrap();
    assert_eq!(key, "198.51.100.77");

    // And the rule is the correlation's own: its title, level and tags.
    let rules = helios_detect::pack::load(&loaded).unwrap();
    let kept = rules.iter().find(|r| r.name() == "many_sign_ins").unwrap();
    assert_eq!(kept.rule.level, helios_detect::Level::High);
    assert_eq!(kept.rule.techniques(), ["T1110"]);
    assert_eq!(
        kept.rule.logsource.service.as_deref(),
        Some("aws-cloudtrail.many_sign_ins")
    );
}

#[test]
fn values_are_counted_and_rules_that_all_fired() {
    let dir = tempfile::tempdir().unwrap();
    let values = "
title: One address signed in as several users without a second factor
correlation:
  type: value_count
  rules: console_login_without_mfa
  group-by: sourceIPAddress
  timespan: 1h
  condition:
    field: userIdentity.arn
    gte: 3
";
    let address = "198.51.100.77";
    let pack = with(
        dir.path(),
        "several_users",
        values,
        json!([
            { "name": "three users", "fires": true, "records": [
                sign_in(1, "jo", address), sign_in(2, "sam", address), sign_in(3, "kim", address)] },
            { "name": "one user, three times", "fires": false, "records": [
                sign_in(1, "jo", address), sign_in(2, "jo", address), sign_in(3, "jo", address)] },
        ]),
    );
    let result = tried(&pack, "several_users");
    assert!(result.passed(), "{:#?}", result.failures);

    // Signed in with a password alone, and stopped the trail: both rules,
    // for one user, within the hour.
    let both = "
title: A user signed in without a second factor and stopped the trail
correlation:
  type: temporal
  rules:
    - console_login_without_mfa
    - trail_stopped
  group-by:
    - userIdentity.arn
  timespan: 1h
";
    let pack = with(
        dir.path(),
        "signed_in_and_stopped",
        both,
        json!([
            { "name": "both", "fires": true, "records": [
                sign_in(1, "jo", address), trail_stopped(9, "jo", address)] },
            { "name": "the sign-in alone, twice", "fires": false, "records": [
                sign_in(1, "jo", address), sign_in(9, "jo", address)] },
            { "name": "one each by two users", "fires": false, "records": [
                sign_in(1, "jo", address), trail_stopped(9, "sam", address)] },
        ]),
    );
    let result = tried(&pack, "signed_in_and_stopped");
    assert!(result.passed(), "{:#?}", result.failures);
}

#[test]
fn rules_in_order_are_a_sequence() {
    let dir = tempfile::tempdir().unwrap();
    // Signed in with a password alone, and then stopped the trail.
    let rule = "
title: A user signed in without a second factor and then stopped the trail
correlation:
  type: temporal_ordered
  rules:
    - console_login_without_mfa
    - trail_stopped
  group-by:
    - userIdentity.arn
  timespan: 1h
level: critical
";
    let address = "198.51.100.77";
    let pack = with(
        dir.path(),
        "signed_in_then_stopped",
        rule,
        json!([
            { "name": "in that order", "fires": true, "records": [
                sign_in(1, "jo", address), trail_stopped(9, "jo", address)] },
            { "name": "received in the other order", "fires": true, "records": [
                trail_stopped(9, "jo", address), sign_in(1, "jo", address)] },
            { "name": "the other way about", "fires": false, "records": [
                trail_stopped(1, "jo", address), sign_in(9, "jo", address)] },
            { "name": "one each by two users", "fires": false, "records": [
                sign_in(1, "jo", address), trail_stopped(9, "sam", address)] },
            { "name": "the sign-in twice", "fires": false, "records": [
                sign_in(1, "jo", address), sign_in(9, "jo", address)] },
        ]),
    );
    let result = tried(&pack, "signed_in_then_stopped");
    assert!(result.passed(), "{:#?}", result.failures);

    let loaded = Pack::load(&pack).unwrap();
    let derived = helios_derive::pack::load(&loaded).unwrap();
    let (compiled, refused) = helios_derive::compile(
        &helios_derive::pack::sources(&loaded, &derived),
        &helios_derive::pack::mapped(&loaded),
    );
    assert!(refused.is_empty(), "{refused:#?}");
    let records: Vec<helios_derive::pack::CaseRecord> = serde_json::from_value(json!([
        sign_in(1, "jo", address),
        trail_stopped(9, "jo", address)
    ]))
    .unwrap();
    let made = helios_derive::pack::run(&loaded, &compiled, &records, None).unwrap();
    let events =
        helios_derive::pack::closed(&made, "aws-cloudtrail.signed_in_then_stopped").unwrap();
    assert_eq!(events.len(), 1, "{events:#?}");
    let event = &events[0];
    assert_eq!(event["class_uid"], 2004);
    assert_eq!(event["severity_id"], 5);
    assert_eq!(event["count"], 2);
    assert_eq!(event["duration"], 8 * 60 * 1000);
    assert_eq!(
        event["message"],
        "A user signed in without a second factor and then stopped the trail: 2 rules fired, \
         in order"
    );
    assert_eq!(
        helios_derive::pack::at(event, "helios.kind").unwrap(),
        "sequence"
    );
}

#[test]
fn what_of_a_correlation_is_not_read_is_refused_with_the_reason() {
    let refused = |correlation: &str| -> String {
        let dir = tempfile::tempdir().unwrap();
        let rule = format!("title: Refused\ncorrelation:\n{correlation}");
        let pack = with(dir.path(), "refused", &rule, json!([]));
        let pack = Pack::load(&pack).unwrap();
        helios_derive::pack::load(&pack).unwrap_err()
    };
    let rest = "  rules: trail_stopped\n  group-by: sourceIPAddress\n  timespan: 1h\n";
    let count = "  condition:\n    gte: 2\n";

    let why = refused(
        "  type: temporal_ordered\n  rules: [trail_stopped, root_user_call]\n  \
         group-by: sourceIPAddress\n  timespan: 1h\n  condition:\n    gte: 1\n",
    );
    assert!(why.contains("all of them in order"), "{why}");
    let why = refused(&format!(
        "  type: event_count\n{rest}{count}  aliases: {{}}\n"
    ));
    assert!(why.contains("aliases"), "{why}");
    let why = refused(&format!(
        "  type: event_count\n  rules: trail_stopped\n  timespan: 1h\n{count}"
    ));
    assert!(why.contains("no group-by"), "{why}");
    let why = refused(&format!("  type: event_count\n{rest}"));
    assert!(why.contains("no condition"), "{why}");
    let why = refused(&format!("  type: value_count\n{rest}{count}"));
    assert!(why.contains("which field"), "{why}");
    let why = refused(&format!(
        "  type: event_count\n  rules: nothing_by_this_name\n  group-by: a\n  timespan: 1h\n{count}"
    ));
    assert!(why.contains("no rule of that name or id"), "{why}");
    let why = refused(&format!(
        "  type: event_count\n  rules: refused\n  group-by: a\n  timespan: 1h\n{count}"
    ));
    assert!(why.contains("itself a correlation"), "{why}");
    let why = refused(&format!(
        "  type: event_count\n  rules: trail_stopped\n  group-by: a\n  timespan: 2w\n{count}"
    ));
    assert!(
        why.contains("weeks, months and years are not read"),
        "{why}"
    );
    let why = refused(&format!(
        "  type: event_count\n  rules: trail_stopped\n  group-by: a\n  timespan: 2d\n{count}"
    ));
    assert!(why.contains("1d"), "{why}");
}

#[test]
fn a_title_is_data_to_the_program_that_writes_the_event() {
    let dir = tempfile::tempdir().unwrap();
    // What would be code, were it written into the program.
    let title = r#"Odd "title" {{ .record }} \ ' and }} more"#;
    let rule = format!(
        "title: {}\ncorrelation:\n  type: event_count\n  rules: trail_stopped\n  \
         group-by: sourceIPAddress\n  timespan: 1h\n  condition:\n    gte: 2\n",
        serde_json::to_string(title).unwrap()
    );
    let address = "198.51.100.77";
    let records = json!([
        trail_stopped(1, "jo", address),
        trail_stopped(2, "jo", address)
    ]);
    let pack = with(
        dir.path(),
        "odd",
        &rule,
        json!([
            { "name": "twice", "records": records, "fires": true },
            { "name": "once", "records": [trail_stopped(1, "jo", address)], "fires": false },
        ]),
    );
    let result = tried(&pack, "odd");
    assert!(result.passed(), "{:#?}", result.failures);
    let loaded = Pack::load(&pack).unwrap();
    let derived = helios_derive::pack::load(&loaded).unwrap();
    let (compiled, refused) = helios_derive::compile(
        &helios_derive::pack::sources(&loaded, &derived),
        &helios_derive::pack::mapped(&loaded),
    );
    assert!(refused.is_empty(), "{refused:#?}");
    let records: Vec<helios_derive::pack::CaseRecord> = serde_json::from_value(records).unwrap();
    let made = helios_derive::pack::run(&loaded, &compiled, &records, None).unwrap();
    let events = helios_derive::pack::closed(&made, "aws-cloudtrail.odd").unwrap();
    assert_eq!(events[0]["finding_info"]["title"], title);
    assert_eq!(events[0]["message"], format!("{title}: 2 events"));
}
