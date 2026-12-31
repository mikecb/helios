//! `helios pack test` and `helios rule check`, as a person runs them.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const HELIOS: &str = env!("CARGO_BIN_EXE_helios");

fn packs() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs")
}

fn text(output: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn pack_test_runs_a_pack_s_rules_over_their_cases() {
    let output = Command::new(HELIOS)
        .args(["pack", "test"])
        .arg(packs().join("sshd"))
        .output()
        .unwrap();
    let (out, err) = text(&output);
    assert!(output.status.success(), "{out}{err}");
    assert!(out.contains("  rules: 5\n"), "{out}");
    // One a Sigma correlation, read as a count and a rule on it.
    assert!(
        out.contains(
            "    ok  root_from_several_addresses.yml: Root logged in to one host from several \
             addresses (sshd.root_from_several_addresses, 5 cases)"
        ),
        "{out}"
    );
    assert!(out.contains("  derivations: 6\n"), "{out}");
    // One of them on what a derivation makes of several records.
    assert!(
        out.contains(
            "    ok  many_names_tried.yml: One address tried many user names over SSH \
             (sshd.names_tried, 3 cases)"
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "    ok  root_login_accepted.yml: A login as root over SSH was accepted (sshd, 6 cases)"
        ),
        "{out}"
    );
    // Its planted attacks: what its rules catch, and what no rule on one
    // event can.
    assert!(out.contains("  planted attacks: 3\n"), "{out}");
    assert!(
        out.contains(
            "    caught  root_password_guessed: Passwords were guessed for root until one was \
             right (7 records; password_guessed_then_login on 1, root_login_accepted on 1, \
             too_many_attempts on 2)"
        ),
        "{out}"
    );
    assert!(
        out.contains("    beyond  key_used_from_a_new_address:"),
        "{out}"
    );
    assert!(
        out.contains("        out of reach: The login is like"),
        "{out}"
    );
    assert!(
        out.ends_with("15 samples, 5 rules, 6 derivations and 3 planted attacks passed\n"),
        "{out}"
    );
}

#[test]
fn pack_test_fails_when_a_rule_no_longer_catches_what_it_is_to_catch() {
    let dir = tempfile::tempdir().unwrap();
    let from = packs().join("sshd");
    for file in ["pack.toml", "sshd.vrl"] {
        std::fs::copy(from.join(file), dir.path().join(file)).unwrap();
    }
    for sub in ["rules", "attacks"] {
        std::fs::create_dir(dir.path().join(sub)).unwrap();
    }
    for file in ["too_many_attempts.yml", "too_many_attempts.json"] {
        std::fs::copy(
            from.join("rules").join(file),
            dir.path().join("rules").join(file),
        )
        .unwrap();
    }
    let write = |name: &str, attack: serde_json::Value| {
        std::fs::write(
            dir.path().join("attacks").join(name),
            serde_json::to_vec_pretty(&attack).unwrap(),
        )
        .unwrap();
    };
    let login = "<38>Dec 31 03:00:11 web-1 sshd[815]: Accepted password for root from \
                 203.0.113.9 port 4250 ssh2";
    // One a rule is to catch and does not, one to be caught by a rule there
    // is not, and one that nothing catches and nothing was to: a gap, which
    // is said and is no failure.
    write(
        "a.json",
        serde_json::json!({"title": "Root got in", "caught_by": ["too_many_attempts"],
            "records": [{"record": login}]}),
    );
    write(
        "b.json",
        serde_json::json!({"title": "Root got in again", "caught_by": ["root_login"],
            "records": [{"record": login}]}),
    );
    write(
        "c.json",
        serde_json::json!({"title": "Root got in unseen", "records": [{"record": login}]}),
    );
    let run = || {
        let output = Command::new(HELIOS)
            .args(["pack", "test"])
            .arg(dir.path())
            .output()
            .unwrap();
        let (out, err) = text(&output);
        (output.status.success(), out, err)
    };
    let (ok, out, err) = run();
    assert!(!ok, "{out}{err}");
    assert!(
        out.contains("    FAILED  a: Root got in (1 records)"),
        "{out}"
    );
    assert!(
        out.contains(
            "        it is to be caught by too_many_attempts, which fires on none of its records"
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "        it is to be caught by root_login, and the pack has no rule of that name"
        ),
        "{out}"
    );
    assert!(
        out.contains("    MISSED  c: Root got in unseen (1 records)"),
        "{out}"
    );
    assert!(
        out.contains("        no rule of this pack fires on any of it"),
        "{out}"
    );
    assert!(
        err.contains(
            "0 of 0 samples, 0 of 1 rules, 0 of 0 derivations and 2 of 3 planted attacks failed"
        ),
        "{err}"
    );

    // An attack that cannot be read, or is of no dataset here, stops the
    // pack being read at all.
    for (attack, why) in [
        (
            serde_json::json!({"title": "x", "records": []}),
            "this has none",
        ),
        (
            serde_json::json!({"title": "x", "records": [{"dataset": "nginx", "record": login}]}),
            "a dataset this pack has no mapping for",
        ),
        (
            serde_json::json!({"title": "x", "found": true, "records": [{"record": login}]}),
            "unknown field",
        ),
    ] {
        write("a.json", attack);
        let (ok, out, err) = run();
        assert!(!ok, "{out}{err}");
        assert!(err.contains(why), "{err}");
    }
}

#[test]
fn pack_test_fails_when_a_rule_does_not_do_what_its_cases_say() {
    let dir = tempfile::tempdir().unwrap();
    let from = packs().join("sshd");
    for file in ["pack.toml", "sshd.vrl"] {
        std::fs::copy(from.join(file), dir.path().join(file)).unwrap();
    }
    std::fs::create_dir(dir.path().join("rules")).unwrap();
    let rule = std::fs::read_to_string(from.join("rules/too_many_attempts.yml")).unwrap();
    std::fs::write(dir.path().join("rules/attempts.yml"), rule).unwrap();
    std::fs::write(
        dir.path().join("rules/attempts.json"),
        r#"[{"name": "a login", "record": "<38>Dec 31 02:59:58 web-1 sshd[812]: Accepted password for jo from 10.0.0.5 port 51234 ssh2", "fires": true}]"#,
    )
    .unwrap();

    let output = Command::new(HELIOS)
        .args(["pack", "test"])
        .arg(dir.path())
        .output()
        .unwrap();
    let (out, err) = text(&output);
    assert!(!output.status.success(), "{out}{err}");
    assert!(out.contains("    FAILED  attempts.yml"), "{out}");
    assert!(
        out.contains("        \"a login\": the rule should fire, and does not"),
        "{out}"
    );
    assert!(
        out.contains("        no case is a record the rule does not fire on"),
        "{out}"
    );
    assert!(
        err.contains(
            "0 of 0 samples, 1 of 1 rules, 0 of 0 derivations and 0 of 0 planted attacks failed"
        ),
        "{err}"
    );
}

#[test]
fn rule_check_says_where_a_rule_would_run_and_why_one_cannot() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        path
    };
    let cloud = write(
        "cloud.yml",
        "title: A key was made\nlevel: low\ntags:\n  - attack.t1098.001\nlogsource:\n  product: aws\n  service: cloudtrail\n\
         detection:\n  selection:\n    eventName: CreateAccessKey\n  condition: selection\n",
    );
    let windows = write(
        "windows.yml",
        "title: A shell was started\nlogsource:\n  product: windows\n  category: process_creation\n\
         detection:\n  selection:\n    Image|endswith: '\\cmd.exe'\n  condition: selection\n",
    );
    let check = |rules: &[&PathBuf]| {
        Command::new(HELIOS)
            .args(["rule", "check"])
            .args(rules)
            .arg("--pack")
            .arg(packs().join("aws-cloudtrail"))
            .arg("--pack")
            .arg(packs().join("sshd"))
            .output()
            .unwrap()
    };

    let output = check(&[&cloud, &windows]);
    let (out, err) = text(&output);
    assert!(output.status.success(), "{out}{err}");
    assert!(out.contains("  A key was made (low, T1098.001)\n"), "{out}");
    assert!(
        out.contains("  runs on aws.cloudtrail\n    eventName: read from the record\n"),
        "{out}"
    );
    assert!(
        out.contains(
            "  no dataset of these packs says it is this kind of log (category: process_creation, product: windows)"
        ),
        "{out}"
    );
    assert!(
        out.ends_with("1 would run, 1 are for logs these packs do not have, 0 cannot be used\n"),
        "{out}"
    );

    // A rule that cannot be used is said to be, and the command fails.
    let fuzzy = write(
        "fuzzy.yml",
        "title: Nearly root\nlogsource:\n  product: aws\n  service: cloudtrail\n\
         detection:\n  selection:\n    userIdentity.type|fuzzy: Root\n  condition: selection\n",
    );
    let fields = write(
        "fields.yml",
        "title: Root by name\nlogsource:\n  product: linux\n  service: sshd\n\
         detection:\n  selection:\n    User: root\n  condition: selection\n",
    );
    let broken = write("broken.yml", "title: [");
    let output = check(&[&fuzzy, &fields, &broken, &cloud]);
    let (out, err) = text(&output);
    assert!(!output.status.success(), "{out}{err}");
    assert!(
        out.contains("  cannot run on aws.cloudtrail: in selection: userIdentity.type: Helios does not know the modifier `fuzzy`"),
        "{out}"
    );
    assert!(
        out.contains(
            "  cannot run on sshd: in selection: the dataset sshd has nothing by the name User"
        ),
        "{out}"
    );
    assert!(out.contains("  cannot be read: not YAML"), "{out}");
    assert!(
        out.ends_with("1 would run, 0 are for logs these packs do not have, 3 cannot be used\n"),
        "{out}"
    );
    assert!(err.contains("3 rules cannot be used"), "{err}");
}

#[test]
fn rule_measure_times_a_pack_s_rules_and_made_up_ones() {
    let output = Command::new(HELIOS)
        .args([
            "rule",
            "measure",
            "--made-up",
            "40",
            "--events",
            "20000",
            "--pack",
        ])
        .arg(packs().join("sshd"))
        .arg("--pack")
        .arg(packs().join("linux-kernel"))
        .output()
        .unwrap();
    let (out, err) = text(&output);
    assert!(output.status.success(), "{out}{err}");
    assert!(
        out.contains("sshd: 42 rules (2 real, 40 made up), "),
        "{out}"
    );
    assert!(
        out.contains("linux.kernel: 40 rules (0 real, 40 made up), "),
        "{out}"
    );
    assert_eq!(
        out.matches("events a second on one core").count(),
        2,
        "{out}"
    );
}
