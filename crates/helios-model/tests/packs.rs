//! The models the packs in this repository keep, run over their own cases.

use std::path::Path;

use helios_map::Pack;
use helios_model::pack;

fn packs_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs")
}

fn packs() -> Vec<Pack> {
    let mut found: Vec<_> = std::fs::read_dir(packs_dir())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.join("pack.toml").is_file())
        .collect();
    found.sort();
    found.iter().map(|path| Pack::load(path).unwrap()).collect()
}

#[test]
fn every_model_of_every_pack_passes_its_own_cases() {
    let mut models = 0;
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
            assert!(result.cases >= 2 && !result.title.is_empty());
            models += 1;
        }
    }
    assert!(models >= 1, "{models} models");
}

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

/// The ai-api pack with its model's text and cases changed: what testing
/// it then says is wrong, or why it cannot be read.
fn with(
    text: impl Fn(String) -> String,
    cases: impl Fn(Vec<serde_json::Value>) -> Vec<serde_json::Value>,
) -> Result<Vec<String>, String> {
    let dir = tempfile::tempdir().unwrap();
    copy_dir(&packs_dir().join("ai-api"), dir.path());
    let model = dir.path().join("models/order_of_requests.yml");
    std::fs::write(&model, text(std::fs::read_to_string(&model).unwrap())).unwrap();
    let beside = model.with_extension("json");
    let kept: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(&beside).unwrap()).unwrap();
    std::fs::write(&beside, serde_json::to_vec(&cases(kept)).unwrap()).unwrap();
    let pack = Pack::load(dir.path()).unwrap();
    let kept = pack::load(&pack)?;
    let mut results = pack::test(&pack, &kept);
    assert_eq!(results.len(), 1);
    Ok(results.remove(0).failures)
}

fn as_it_is<T>(it: T) -> T {
    it
}

#[test]
fn a_model_that_does_not_do_what_its_cases_say_fails() {
    assert_eq!(with(as_it_is, as_it_is).unwrap(), [] as [&str; 0]);

    // A model is kept with a case where it says something of somebody and
    // one where it says nothing.
    let quiet = |cases: Vec<serde_json::Value>| {
        cases
            .into_iter()
            .filter(|case| case["says"].as_array().is_none_or(|says| says.is_empty()))
            .collect()
    };
    assert_eq!(
        with(as_it_is, quiet).unwrap(),
        ["no case has it say something of somebody"]
    );
    let loud = |cases: Vec<serde_json::Value>| {
        cases
            .into_iter()
            .filter(|case| case["says"].as_array().is_none_or(|says| !says.is_empty()))
            .collect()
    };
    assert_eq!(
        with(as_it_is, loud).unwrap(),
        ["no case has it say nothing of anybody"]
    );

    // Said of somebody it is not, and read as something it is not.
    let wrong = |mut cases: Vec<serde_json::Value>| {
        for case in &mut cases {
            if case["says"].as_array().is_some_and(|says| says.is_empty()) {
                case["says"] = serde_json::json!(["user:nobody"]);
            }
            if let Some(reads) = case["reads"].as_array_mut() {
                reads[0]["did"][0] = "something else".into();
            }
        }
        cases
    };
    let failures = with(as_it_is, wrong).unwrap();
    assert!(failures.len() >= 2, "{failures:?}");
    assert!(
        failures
            .iter()
            .any(|why| why.contains("something else") && why.contains("models.list")),
        "{failures:?}"
    );
    assert!(
        failures
            .iter()
            .any(|why| why.contains("user:nobody") && why.contains("says something of")),
        "{failures:?}"
    );

    // Too few things in a row for the run it judges: nothing is said, and
    // the case that wanted something said fails.
    let long = |text: String| text.replace("run: 5\n", "run: 50\n");
    let failures = with(long, as_it_is).unwrap();
    assert!(!failures.is_empty());
}

#[test]
fn a_model_that_cannot_be_is_refused_with_why() {
    let text = |from: &'static str, to: &'static str| {
        move |text: String| {
            assert!(text.contains(from), "{from}");
            text.replace(from, to)
        }
    };
    let refused = |from, to| {
        let failures = with(text(from, to), as_it_is).unwrap();
        assert_eq!(failures.len(), 1, "{failures:?}");
        failures[0].clone()
    };
    let why = refused("every: 1h\n", "every: 5d\n");
    assert!(why.contains("over") && why.contains("every"), "{why}");
    let why = refused("beyond: 0.999\n", "beyond: 0.2\n");
    assert!(why.contains("beyond"), "{why}");
    let why = refused("reads: ai.api\n", "reads: sshd\n");
    assert!(why.contains("sshd"), "{why}");
    let why = refused("  is: actor.user.uid\n", "  is: actor.user.nothing\n");
    assert!(why.contains("actor.user.nothing"), "{why}");
    let why = refused("kind: user\n", "kind: planet\n");
    assert!(why.contains("planet"), "{why}");
    let why = refused("order: 2\n", "order: 9\n");
    assert!(why.contains("order"), "{why}");

    // Cases that are not cases are an error naming the file.
    let dir = tempfile::tempdir().unwrap();
    copy_dir(&packs_dir().join("ai-api"), dir.path());
    std::fs::write(
        dir.path().join("models/order_of_requests.json"),
        r#"[{"name": "x", "sais": []}]"#,
    )
    .unwrap();
    let why = pack::load(&Pack::load(dir.path()).unwrap()).unwrap_err();
    assert!(
        why.contains("order_of_requests.json") && why.contains("unknown field"),
        "{why}"
    );
}
