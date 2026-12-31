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
    assert!(out.contains("  rules: 2\n"), "{out}");
    assert!(
        out.contains(
            "    ok  root_login_accepted.yml: A login as root over SSH was accepted (sshd, 6 cases)"
        ),
        "{out}"
    );
    assert!(out.ends_with("15 samples and 2 rules passed\n"), "{out}");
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
        err.contains("0 of 0 samples and 1 of 1 rules failed"),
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
