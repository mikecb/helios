//! What names mean, against a plain list: whatever is said of a few
//! names, in whatever order of time, what a name meant at any moment is
//! what the last thing said before then that was taken says, and no name
//! ever means two things at once.
#![no_main]

use arbitrary::Arbitrary;
use helios_graph::{Bindings, Entity, Kind};
use libfuzzer_sys::fuzz_target;

const MINUTE: i64 = 60_000_000;

#[derive(Arbitrary, Debug)]
struct Step {
    name: u8,
    means: u8,
    /// How far the clock goes before it, in minutes, or back.
    forward: u8,
    back: Option<u8>,
    /// For how many minutes it is to last.
    lasting: u8,
    /// Whether it ends what the name means, and whether it says of what.
    ends: bool,
    says_of: bool,
}

#[derive(Arbitrary, Debug)]
struct Input {
    most: Option<u8>,
    steps: Vec<Step>,
}

/// A name: one of four addresses, or one of four interfaces, which may
/// themselves be bound, so that names are followed and circles made.
fn name(of: u8) -> Entity {
    match of % 8 {
        n @ 0..=3 => Entity::new(Kind::Address, &format!("10.0.0.{n}")).unwrap(),
        n => Entity::new(Kind::Interface, &format!("aa:bb:cc:00:00:0{n}")).unwrap(),
    }
}

fn meaning(of: u8) -> Entity {
    match of % 6 {
        n @ 0..=3 => name(n + 4),
        n => Entity::new(Kind::Host, &format!("host-{n}")).unwrap(),
    }
}

fuzz_target!(|input: Input| {
    let most = input.most.map_or(usize::MAX, |most| most as usize % 6 + 1);
    let mut bindings = Bindings::default();
    // For each name, what it has meant: (since, until, what), in order.
    let mut model: Vec<(Entity, Vec<(i64, i64, Entity)>)> = Vec::new();
    let mut clock = 1_000 * MINUTE;
    for step in input.steps.iter().take(200) {
        clock += step.forward as i64 * MINUTE;
        let time = clock - step.back.map_or(0, |back| back as i64 * MINUTE);
        let (from, to) = (name(step.name), meaning(step.means));
        let lasting = (step.lasting as i64 + 1) * MINUTE;
        let at = model.iter().position(|(name, _)| *name == from);
        let latest = at.and_then(|at| model[at].1.last().cloned());
        if step.ends {
            let of = step.says_of.then_some(&to);
            let changed = bindings.unbind(&from, of, time, "fuzz", "v").is_some();
            let expected = latest.as_ref().is_some_and(|(since, until, meant)| {
                time >= *since && time < *until && of.is_none_or(|of| of == meant)
            });
            assert_eq!(changed, expected, "ending {from} at {time}");
            if changed {
                model[at.unwrap()].1.last_mut().unwrap().1 = time;
            }
            continue;
        }
        let changed = bindings
            .bind(&from, &to, time, lasting, "fuzz", "v", most)
            .is_some();
        let expected = if from == to {
            false
        } else {
            match &latest {
                None => at.is_some() || model.len() < most,
                Some((since, _, _)) if time < *since => false,
                Some((_, until, meant)) => !(*meant == to && time < *until),
            }
        };
        assert_eq!(changed, expected, "binding {from} to {to} at {time}");
        if from != to
            && let Some((since, until, meant)) = &latest
            && time >= *since
            && *meant == to
            && time < *until
        {
            // Said again: it lasts for at least as long as it now says.
            let held = &mut model[at.unwrap()].1.last_mut().unwrap().1;
            *held = (*held).max(time + lasting);
        }
        if changed {
            let at = at.unwrap_or_else(|| {
                model.push((from.clone(), Vec::new()));
                model.len() - 1
            });
            if let Some(last) = model[at].1.last_mut() {
                last.1 = last.1.min(time);
            }
            model[at].1.push((time, time + lasting, to));
        }
    }

    for (name, meanings) in &model {
        // Never two things at once.
        for pair in meanings.windows(2) {
            assert!(pair[0].1 <= pair[1].0, "{name}: {pair:?}");
        }
        for (since, until, meant) in meanings {
            for at in [*since, (*since + *until) / 2, *until - 1] {
                if at < *since || at >= *until {
                    continue;
                }
                let found = bindings.meant(name, at).map(|meaning| &meaning.to);
                assert_eq!(found, Some(meant), "{name} at {at}");
                // Followed to the end, it is something, and is found.
                assert!(bindings.resolve(name, at).is_some());
            }
            if meanings
                .iter()
                .all(|(since, other, _)| !(*since <= *until && *until < *other))
            {
                assert!(bindings.meant(name, *until).is_none(), "{name} at its end");
            }
        }
    }
    assert_eq!(bindings.len(), model.len());

    // Kept and read back, it is the same.
    let kept = serde_json::to_string(&bindings).unwrap();
    let back: Bindings = serde_json::from_str(&kept).unwrap();
    assert_eq!(serde_json::to_string(&back).unwrap(), kept);
});
