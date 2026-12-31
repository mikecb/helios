#![no_main]
//! Lines of Nomos's feeds, of any shape, taken into the estate: nothing
//! panics, a line is counted once, and what is kept and read back says of
//! every hardware address what was said before it was kept.

use helios_graph::estate::{Estate, FEEDS};
use helios_graph::{Entity, Kind};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut estate = Estate::default();
    let mut lines = 0u64;
    let mut macs = Vec::new();
    for line in text.lines().take(256) {
        // The first character says which feed the line is asked of.
        let Some(first) = line.chars().next() else {
            continue;
        };
        let feed = FEEDS[first as usize % FEEDS.len()];
        let Ok(line) = serde_json::from_str::<Value>(&line[first.len_utf8()..]) else {
            continue;
        };
        for end in ["subject", "object"] {
            if let Some(mac) = line["record"][end]["mac"].as_str() {
                macs.push(mac.to_string());
            }
        }
        if estate.take(feed, &line) == Ok(false) {
            lines += 1;
        }
    }
    let counts = estate.counts;
    assert_eq!(counts.taken + counts.not_understood + counts.over, lines);
    let kept = serde_json::to_string(&estate).unwrap();
    let back = serde_json::from_str::<Estate>(&kept).unwrap().restored();
    assert_eq!(
        (back.systems(), back.items(), back.relations()),
        (estate.systems(), estate.items(), estate.relations())
    );
    for mac in macs {
        if let Some(interface) = Entity::new(Kind::Interface, &mac) {
            assert_eq!(back.of(&interface), estate.of(&interface));
        }
    }
});
