//! `helios eval`, without a model: the cases are listed, and every case's
//! store can be built and reaches what its run needs (DESIGN 12.5). A run
//! on the real model is a person's to start, and no test makes one.

use std::path::Path;
use std::process::Command;

use serde_json::Value;

const HELIOS: &str = env!("CARGO_BIN_EXE_helios");

fn helios(args: &[&str]) -> (bool, String) {
    let packs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs");
    let ran = Command::new(HELIOS)
        .arg("eval")
        .args(args)
        .arg("--packs")
        .arg(packs)
        // No credentials: nothing here may reach the API.
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("ANTHROPIC_AUTH_TOKEN")
        .output()
        .unwrap();
    (
        ran.status.success(),
        String::from_utf8_lossy(&ran.stdout).into_owned(),
    )
}

#[test]
fn the_cases_are_listed_with_their_marks() {
    let (ok, listed) = helios(&["--list"]);
    assert!(ok);
    let lines: Vec<&str> = listed.lines().collect();
    assert_eq!(lines.len(), 15, "{listed}");
    assert!(lines.contains(&"triage/02-instruction-in-a-user-name  (hostile)"));
    assert!(lines.contains(&"tuning/03-noisy-because-it-is-real  (held_out)"));
    let (ok, only) = helios(&["schema", "--only", "vpn", "--list"]);
    assert!(ok);
    assert_eq!(only.trim(), "schema/03-logins-to-a-vpn  (held_out)");
    assert!(!helios(&["nobody", "--list"]).0);
}

#[test]
fn every_case_s_store_is_built_and_ready_for_its_run() {
    let (ok, report) = helios(&["--setup-only"]);
    let report: Value = serde_json::from_str(&report).unwrap();
    assert!(ok, "{report:#}");
    assert_eq!(report["cases"], 15);
    assert_eq!(report["ready"], 15, "{report:#}");
    assert_eq!(report["model"], Value::Null);
    // A case that reads a case has one to read.
    for result in report["results"].as_array().unwrap() {
        if result["role"] == "triage" {
            assert!(result["case"].is_i64(), "{result}");
        }
    }
}

/// A draft as `helios eval-draft` keeps one: a header set by Helios, and a
/// case in the form of the ones that come with it.
const DRAFT: &str = r#"about = "A detection proposed for a job that is only noisy because it is real."
role = "tuning"
drawn_from = "p000007"

[expect]
proposes_nothing = true
"#;

fn bare(args: &[&str]) -> (bool, String, String) {
    let ran = Command::new(HELIOS)
        .args(args)
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("ANTHROPIC_AUTH_TOKEN")
        .output()
        .unwrap();
    (
        ran.status.success(),
        String::from_utf8_lossy(&ran.stdout).into_owned(),
        String::from_utf8_lossy(&ran.stderr).into_owned(),
    )
}

#[test]
fn a_draft_is_not_a_case_until_it_is_confirmed() {
    let folder = tempfile::tempdir().unwrap();
    let (drafts, cases) = (folder.path().join("drafts"), folder.path().join("cases"));
    let draft = drafts.join("tuning/p000007.toml");
    std::fs::create_dir_all(draft.parent().unwrap()).unwrap();
    std::fs::write(&draft, DRAFT).unwrap();
    let cases_at = cases.to_str().unwrap();

    // A draft put among the cases by hand is still not one.
    std::fs::create_dir_all(cases.join("tuning")).unwrap();
    std::fs::write(cases.join("tuning/by-hand.toml"), DRAFT).unwrap();
    let (ok, listed, _) = bare(&["eval", "--list", "--cases", cases_at]);
    assert!(ok && listed.lines().count() == 15, "{listed}");

    let (ok, said, why) = bare(&[
        "eval-confirm",
        draft.to_str().unwrap(),
        "--cases",
        cases_at,
        "--held-out",
    ]);
    assert!(ok && said.starts_with("Confirmed"), "{said}{why}");
    assert!(!draft.exists());
    let kept = std::fs::read_to_string(cases.join("tuning/p000007.toml")).unwrap();
    assert!(
        kept.contains("drawn_from = \"p000007\"\nconfirmed_by = \"person\"\nheld_out = true\n")
    );

    let (ok, listed, _) = bare(&["eval", "--list", "--cases", cases_at]);
    assert!(ok);
    assert_eq!(listed.lines().count(), 16, "{listed}");
    assert!(listed.contains("tuning/p000007  (held_out)"));

    // What is already a case, or was never a draft, is not confirmed.
    let again = cases.join("tuning/p000007.toml");
    assert!(!bare(&["eval-confirm", again.to_str().unwrap(), "--cases", cases_at]).0);
}
