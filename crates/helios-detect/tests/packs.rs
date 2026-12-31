//! The rules the packs in this repository keep, run over their own cases.

use std::path::Path;

use helios_detect::{Place, pack};
use helios_map::Pack;

fn packs() -> Vec<Pack> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs");
    let mut found: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.join("pack.toml").is_file())
        .collect();
    found.sort();
    found.iter().map(|path| Pack::load(path).unwrap()).collect()
}

#[test]
fn every_rule_of_every_pack_passes_its_own_cases() {
    let mut rules = 0;
    for pack in packs() {
        let kept = pack::load(&pack).unwrap();
        for result in pack::test(&pack, &kept) {
            assert!(
                result.passed(),
                "{} {}: {:#?}",
                pack.name,
                result.file,
                result.failures
            );
            assert!(result.cases >= 2 && !result.runs_on.is_empty());
            rules += 1;
        }
    }
    assert!(rules >= 5, "{rules} rules");
}

#[test]
fn a_rule_reads_its_fields_where_its_dataset_puts_them() {
    let all = packs();
    let cloudtrail = all
        .iter()
        .find(|pack| pack.name == "aws-cloudtrail")
        .unwrap();
    let kept = pack::load(cloudtrail).unwrap();
    let results = pack::test(cloudtrail, &kept);
    let reads = |file: &str| {
        let result = results.iter().find(|r| r.file == file).unwrap();
        assert_eq!(result.runs_on.len(), 1);
        assert_eq!(result.runs_on[0].0, "aws.cloudtrail");
        result.runs_on[0].1.clone()
    };
    // A rule in CloudTrail's own terms reads the record.
    assert!(
        reads("trail_stopped.yml")
            .contains(&("eventName".to_string(), Place::Raw("eventName".to_string())))
    );
    // One in Helios's reads columns.
    assert!(reads("root_user_call.yml").contains(&(
        "actor.user.type".to_string(),
        Place::Column(vec!["actor".into(), "user".into(), "type".into()])
    )));
}

/// A copy of the sshd pack with rules of the test's own.
fn pack_with(
    rules: &[(&str, &str)],
) -> (
    tempfile::TempDir,
    Result<Vec<helios_detect::RuleResult>, String>,
) {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs/sshd");
    let dir = tempfile::tempdir().unwrap();
    for file in ["pack.toml", "sshd.vrl"] {
        std::fs::copy(from.join(file), dir.path().join(file)).unwrap();
    }
    std::fs::create_dir(dir.path().join("rules")).unwrap();
    for (name, text) in rules {
        std::fs::write(dir.path().join("rules").join(name), text).unwrap();
    }
    let pack = Pack::load(dir.path()).unwrap();
    let results = pack::load(&pack).map(|kept| pack::test(&pack, &kept));
    (dir, results)
}

const RULE: &str = "title: Root tried\nlogsource:\n  product: linux\n  service: sshd\n\
    detection:\n  keywords:\n    - 'for root from'\n  condition: keywords\n";
const FAILED: &str =
    "<38>Dec 31 03:00:02 web-1 sshd[814]: Failed password for root from 203.0.113.9 port 4242 ssh2";
const OTHER: &str =
    "<38>Dec 31 02:59:58 web-1 sshd[812]: Accepted password for jo from 10.0.0.5 port 51234 ssh2";

fn cases(all: &[(&str, bool)]) -> String {
    let all: Vec<_> = all
        .iter()
        .enumerate()
        .map(|(i, (record, fires))| {
            serde_json::json!({"name": format!("case {i}"), "record": record, "fires": fires})
        })
        .collect();
    serde_json::to_string(&all).unwrap()
}

#[test]
fn a_rule_that_does_not_do_what_its_cases_say_fails() {
    let failures = |rules: &[(&str, &str)]| {
        let (_dir, results) = pack_with(rules);
        let mut results = results.unwrap();
        assert_eq!(results.len(), 1);
        results.remove(0).failures
    };
    let good = cases(&[(FAILED, true), (OTHER, false)]);
    assert_eq!(
        failures(&[("a.yml", RULE), ("a.json", &good)]),
        [] as [&str; 0]
    );

    let wrong = cases(&[(FAILED, false), (OTHER, true)]);
    assert_eq!(
        failures(&[("a.yml", RULE), ("a.json", &wrong)]),
        [
            "\"case 0\": the rule should not fire, and does",
            "\"case 1\": the rule should fire, and does not"
        ]
    );
    // A rule is kept with a record it fires on and one it does not.
    assert_eq!(
        failures(&[("a.yml", RULE)]),
        [
            "no case is a record the rule fires on",
            "no case is a record the rule does not fire on"
        ]
    );
    let one_sided = cases(&[(FAILED, true)]);
    assert_eq!(
        failures(&[("a.yml", RULE), ("a.json", &one_sided)]),
        ["no case is a record the rule does not fire on"]
    );
    // A rule for a log this pack does not have.
    let windows = RULE.replace("product: linux\n  service: sshd", "product: windows");
    let why = failures(&[("a.yml", &windows), ("a.json", &good)]);
    assert!(
        why[0].contains("none this pack's datasets say they are"),
        "{why:?}"
    );
    // A rule that names a field syslog lines do not have.
    let field = RULE.replace(
        "keywords:\n    - 'for root from'",
        "keywords:\n    User: root",
    );
    let why = failures(&[("a.yml", &field), ("a.json", &good)]);
    assert!(why[0].contains("has nothing by the name User"), "{why:?}");
    // A case for a dataset the rule does not run on.
    let elsewhere = r#"[{"name": "x", "dataset": "door", "record": "y", "fires": true}]"#;
    let why = failures(&[("a.yml", RULE), ("a.json", elsewhere)]);
    assert!(
        why[0].contains("does not run on the dataset door"),
        "{why:?}"
    );
}

#[test]
fn a_rule_file_that_cannot_be_read_is_an_error_naming_it() {
    let error = |rules: &[(&str, &str)]| pack_with(rules).1.unwrap_err();
    let why = error(&[("a.yml", "title: [")]);
    assert!(why.contains("a.yml") && why.contains("not YAML"), "{why}");
    let two = format!("{RULE}---\n{RULE}");
    let why = error(&[("a.yml", &two)]);
    assert!(why.contains("one rule to a file"), "{why}");
    let why = error(&[("a.yml", RULE), ("a.json", "[{\"name\": 1}]")]);
    assert!(why.contains("a.json"), "{why}");
    let why = error(&[
        ("a.yml", RULE),
        (
            "a.json",
            r#"[{"name":"x","record":"y","fires":true,"fire":1}]"#,
        ),
    ]);
    assert!(why.contains("unknown field"), "{why}");
    // What is not a rule file is left alone.
    let (_dir, results) = pack_with(&[("README.md", "notes"), ("a.txt", "x")]);
    assert!(results.unwrap().is_empty());
}
