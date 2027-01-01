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
