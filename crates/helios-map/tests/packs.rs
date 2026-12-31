//! Every pack kept in this repository passes its own samples.

use std::path::PathBuf;

use helios_map::Pack;

fn packs() -> Vec<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packs");
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.join("pack.toml").exists())
        .collect();
    found.sort();
    found
}

#[test]
fn every_pack_here_passes_its_samples() {
    let packs = packs();
    assert!(!packs.is_empty());
    for dir in packs {
        let pack = Pack::load(&dir).unwrap_or_else(|e| panic!("{}: {e:#}", dir.display()));
        for dataset in &pack.datasets {
            let here = format!("{}/{}", pack.name, dataset.name);
            // A pack kept here is an example to write others by.
            assert_eq!(dataset.mapping.warnings(), &[] as &[String], "{here}");
            assert!(
                dataset.samples.len() >= 5,
                "{here} has too few samples to test it"
            );
        }
        for result in pack.test().unwrap() {
            assert!(
                result.passed(),
                "{}/{}, {:?}:\n{}",
                pack.name,
                result.dataset,
                result.name,
                result.differences.join("\n")
            );
        }
    }
}
