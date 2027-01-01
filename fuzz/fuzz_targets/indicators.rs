//! Indicators are text someone else wrote: a feed, read a line at a time.
//! No line of one makes reading panic, and what is read is written the one
//! way it is kept: written out and read again it is itself, and it marks
//! its own value. An address marks what is in its network and a domain what
//! is under it, and nothing it is not of, as working it out by hand finds.
#![no_main]

use std::net::IpAddr;

use helios_detect::indicator::{self, Defaults, Indicators, Kind};
use helios_detect::sigma::Level;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let defaults = Defaults {
        source: "fuzz".to_string(),
        kind: None,
        level: Level::Medium,
        now: 1_767_225_600_000_000,
    };
    let Ok((read, not_read, refused)) = indicator::read(text, &defaults) else {
        assert!(text.lines().count() > indicator::MOST_LINES);
        return;
    };
    assert!(refused.len() <= not_read);
    assert!(read.len() + not_read <= text.lines().count());
    for one in &read {
        // Written the one way: the same again, and of the same kind.
        assert_eq!(
            indicator::normal(one.kind, &one.value).as_deref(),
            Ok(one.value.as_str())
        );
        assert!(one.until.is_none_or(|until| until > one.since));
        assert!(!one.source.is_empty());
    }
    let count = read.len().min(64);
    let held = Indicators::new(read[..count].to_vec());
    assert_eq!(held.len(), count);
    for (at, one) in held.all().iter().enumerate() {
        let at = at as u32;
        match one.kind {
            // A network marks its first address, and an address itself.
            Kind::Address => {
                let first = one.value.split('/').next().expect("a first part");
                assert!(held.of(Kind::Address, first).contains(&at), "{one:?}");
                let address: IpAddr = first.parse().expect("an address");
                for found in held.of(Kind::Address, first) {
                    let other = &held.all()[found as usize];
                    let within = match other.value.parse::<ipnet::IpNet>() {
                        Ok(net) => net.contains(&address),
                        Err(_) => other.value.parse::<IpAddr>() == Ok(address),
                    };
                    assert!(within, "{first} is not of {}", other.value);
                }
            }
            Kind::Domain => {
                assert!(held.of(Kind::Domain, &one.value).contains(&at), "{one:?}");
                let under = format!("www.{}", one.value);
                if under.len() <= 253 {
                    assert!(held.of(Kind::Domain, &under).contains(&at), "{one:?}");
                }
                for found in held.of(Kind::Domain, &under) {
                    let other = &held.all()[found as usize].value;
                    assert!(
                        under == *other || under.ends_with(&format!(".{other}")),
                        "{under} is not under {other}"
                    );
                }
            }
            kind => {
                assert!(held.of(kind, &one.value).contains(&at), "{one:?}");
                assert!(held.of(kind, &one.value.to_uppercase()).contains(&at));
            }
        }
    }
});
