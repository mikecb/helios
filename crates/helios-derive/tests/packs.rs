//! The derivations of the packs kept in this repository.

use std::path::Path;

use helios_map::Pack;

fn packs() -> Vec<Pack> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs");
    let mut packs = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.join("pack.toml").is_file() {
            packs.push(Pack::load(&path).unwrap());
        }
    }
    packs.sort_by(|a, b| a.name.cmp(&b.name));
    packs
}

#[test]
fn every_rule_kept_here_passes_its_cases_and_some_are_on_derived_events() {
    let (mut rules, mut on_derived) = (0, 0);
    for pack in packs() {
        let derived = helios_derive::pack::load(&pack).unwrap();
        let made = helios_derive::rules::Derived::of(&pack, &derived);
        let kept = helios_detect::pack::load(&pack).unwrap();
        for result in made.test(&pack, &kept) {
            assert!(
                result.passed(),
                "{}/{}: {:#?}",
                pack.name,
                result.file,
                result.failures
            );
            rules += 1;
            let mapped = |name: &String| pack.datasets.iter().any(|d| &d.name == name);
            on_derived += result.runs_on.iter().any(|(name, _)| !mapped(name)) as usize;
        }
        // What the pack says its rules catch, they catch: of the records
        // or of what the records come to.
        let planted = made.attacks(&pack).unwrap();
        for result in helios_detect::attack::test(&kept, &planted) {
            assert!(
                result.passed(),
                "{}/{}: {:#?}",
                pack.name,
                result.name,
                result.failures
            );
        }
    }
    assert!(
        rules >= 6 && on_derived >= 1,
        "{rules} rules, {on_derived} on derived events"
    );
}

#[test]
fn every_derivation_kept_here_passes_its_cases() {
    let mut derivations = 0;
    for pack in packs() {
        let kept = helios_derive::pack::load(&pack).unwrap();
        for result in helios_derive::pack::test(&pack, &kept) {
            assert!(
                result.passed(),
                "{}/{}: {:#?}",
                pack.name,
                result.file,
                result.failures
            );
            assert!(
                result.cases > 0,
                "{}/{} has no cases",
                pack.name,
                result.file
            );
            assert!(result.warnings.is_empty(), "{:#?}", result.warnings);
            derivations += 1;
        }
    }
    assert!(derivations >= 2);
}

use helios_derive::pack::{CaseRecord, as_json, at, closed, mapped, run, sources};
use helios_derive::{Engine, Source, compile};
use helios_types::TimeBounds;

fn sshd() -> Pack {
    packs().into_iter().find(|p| p.name == "sshd").unwrap()
}

fn failed(second: u32, user: &str, address: &str) -> CaseRecord {
    let line = format!(
        "<38>Dec 31 08:00:{second:02} web-1 sshd[200]: Failed password for {user} from {address} port 6000 ssh2"
    );
    serde_json::from_value(serde_json::json!({ "record": line })).unwrap()
}

/// A derivation over what `password_guessed` makes: one address at
/// several accounts.
fn accounts_guessed(wait: &str) -> Source {
    Source {
        name: "test/accounts_guessed".to_string(),
        ocsf: "1.9.0".to_string(),
        definition: None,
        text: format!(
            "title: One address guessed at several accounts\nkind: aggregate\n\
             dataset: sshd.accounts_guessed\nreads: sshd.password_guessed\n\
             key:\n  address: src_endpoint.ip\nwithin: 1h\nwait: {wait}\n\
             measures:\n  attempts:\n    sum: count\nwhen:\n  count:\n    gte: 2\n\
             emit: |\n  .class_uid = 3002\n  .activity_id = 1\n  .src_endpoint.ip = .record.key.address\n"
        ),
    }
}

#[test]
fn a_derivation_reads_what_another_makes_once_it_has_closed() {
    let pack = sshd();
    let mut all = sources(&pack, &helios_derive::pack::load(&pack).unwrap());
    // It need not wait for what it reads: that is counted when it is final.
    all.push(accounts_guessed("0s"));
    let (compiled, refused) = compile(&all, &mapped(&pack));
    assert_eq!(refused, []);
    let above = compiled.last().unwrap();
    assert_eq!(
        (above.name.as_str(), above.level),
        ("test/accounts_guessed", 2)
    );

    let mut records = Vec::new();
    for second in 0..6 {
        records.push(failed(second, "root", "203.0.113.9"));
        records.push(failed(second, "admin", "203.0.113.9"));
    }
    let made = run(&pack, &compiled, &records, None).unwrap();
    // Each account's burst was told of twice, open and closed. What reads
    // them counts each once.
    let below: Vec<_> = made
        .iter()
        .filter(|m| m.dataset == "sshd.password_guessed")
        .flat_map(|m| as_json(&m.batch).unwrap())
        .collect();
    assert_eq!(below.len(), 4);
    let events = closed(&made, "sshd.accounts_guessed").unwrap();
    assert_eq!(events.len(), 1, "{events:#?}");
    let event = &events[0];
    assert_eq!(at(event, "count"), Some(2.into()));
    assert_eq!(at(event, "helios.level"), Some(2.into()));
    assert_eq!(at(event, "helios.derived_from.datasets.0"), None);
    assert_eq!(
        at(event, "helios.derived_from.datasets"),
        Some(serde_json::json!(["sshd.password_guessed"]))
    );
    // The sum of the bursts' own counts: twelve failed logins.
    let raw = at(event, "raw_data").unwrap();
    assert_eq!(at(&raw, "measures.attempts"), Some(12.into()));
}

#[test]
fn what_cannot_run_is_refused_and_says_why() {
    let pack = sshd();
    let kept = sources(&pack, &helios_derive::pack::load(&pack).unwrap());
    let guessed = kept
        .iter()
        .find(|s| s.name == "sshd/password_guessed")
        .unwrap()
        .clone();
    let refused_for = |extra: Vec<Source>| {
        let mut all = vec![guessed.clone()];
        all.extend(extra);
        let (_, refused) = compile(&all, &mapped(&pack));
        refused
            .into_iter()
            .map(|r| format!("{}: {}", r.name, r.why))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let changed = |name: &str, old: &str, new: &str| {
        let other = guessed
            .text
            .replace("dataset: sshd.password_guessed", "dataset: sshd.other");
        assert!(other.contains(old), "{old}");
        Source {
            name: name.to_string(),
            text: other.replace(old, new),
            ocsf: guessed.ocsf.clone(),
            definition: None,
        }
    };

    // Two that make one dataset, and one that makes a dataset there is.
    let why = refused_for(vec![Source {
        name: "test/twice".into(),
        ..guessed.clone()
    }]);
    assert!(why.contains("is what sshd/password_guessed makes"), "{why}");
    let mut two = mapped(&pack);
    let mut other = two["sshd"].clone();
    other.name = "sshd.other".to_string();
    two.insert(other.name.clone(), other);
    let (_, refused) = compile(&[changed("test/over", "reads: sshd", "reads: sshd")], &two);
    assert!(
        refused[0].why.contains("a dataset with a mapping"),
        "{refused:#?}"
    );
    // What it reads is not there, or is not what it needs.
    let why = refused_for(vec![changed(
        "test/nowhere",
        "reads: sshd",
        "reads: nowhere",
    )]);
    assert!(why.contains("there is no such dataset"), "{why}");
    let why = refused_for(vec![changed(
        "test/key",
        "user: user.name",
        "user: user.nme",
    )]);
    assert!(
        why.contains("the key's user, in sshd: there is no column user.nme"),
        "{why}"
    );
    let why = refused_for(vec![changed(
        "test/sum",
        "carry:",
        "measures:\n  much:\n    sum: user.name\ncarry:",
    )]);
    assert!(why.contains("is not a number"), "{why}");
    let why = refused_for(vec![changed("test/where", "status_id: 2", "no_such: 2")]);
    assert!(why.contains("where, in sshd"), "{why}");
    let why = refused_for(vec![changed(
        "test/emit",
        ".class_uid = 3002",
        ".class_uid = no_such_function(1)",
    )]);
    assert!(why.contains("test/emit: emit:"), "{why}");

    // Two that read each other are both refused, and the rest still run.
    let circle = |name: &str, makes: &str, reads: &str| Source {
        name: name.to_string(),
        text: accounts_guessed("1d")
            .text
            .replace(
                "dataset: sshd.accounts_guessed",
                &format!("dataset: {makes}"),
            )
            .replace("reads: sshd.password_guessed", &format!("reads: {reads}")),
        ocsf: "1.9.0".to_string(),
        definition: None,
    };
    let (compiled, refused) = compile(
        &[
            guessed.clone(),
            circle("test/a", "a", "b"),
            circle("test/b", "b", "a"),
        ],
        &mapped(&pack),
    );
    assert_eq!(compiled.len(), 1);
    assert_eq!(refused.len(), 2);
    assert!(
        refused[0].why.contains("the two read each other"),
        "{refused:#?}"
    );
}

#[test]
fn what_is_kept_across_a_restart_goes_on_where_it_was() {
    let pack = sshd();
    let (compiled, _) = compile(
        &sources(&pack, &helios_derive::pack::load(&pack).unwrap()),
        &mapped(&pack),
    );
    let dataset = &pack.datasets[0];
    let events = |seconds: std::ops::Range<u32>| {
        let records: Vec<_> = seconds
            .map(|second| {
                let line = format!(
                    "<38>Dec 31 08:00:{second:02} web-1 sshd[200]: Failed password for root from 203.0.113.9 port 6000 ssh2"
                );
                let mut record = dataset
                    .record(&helios_map::Sample {
                        name: String::new(),
                        record: line.into(),
                        format: None,
                        received_at: None,
                        source: None,
                        event: serde_json::Value::Null,
                    })
                    .unwrap();
                record.received_at =
                    helios_parse::parse(record.format, &record.body, record.received_at)
                        .time
                        .unwrap();
                record
            })
            .collect();
        dataset.events(&records).unwrap()
    };
    let bounds = TimeBounds::default();
    let finished = |engine: &mut Engine| {
        let made = engine.close(i64::MAX, bounds);
        closed(&made, "sshd.password_guessed").unwrap()
    };

    let mut whole = Engine::new(compiled.clone());
    whole.take("sshd", &events(0..3), bounds);
    whole.take("sshd", &events(3..7), bounds);

    let mut first = Engine::new(compiled.clone());
    first.take("sshd", &events(0..3), bounds);
    first.through = Some(41);
    let kept = serde_json::to_string(&first.keep()).unwrap();
    let mut second = Engine::new(compiled.clone());
    second.restore(serde_json::from_str(&kept).unwrap());
    assert_eq!(second.through, Some(41));
    // The two aggregates' groups, the host's rate of failures, and the
    // three edges the interactions are counting.
    assert_eq!(second.running().iter().map(|r| r.held()).sum::<usize>(), 6);
    second.take("sshd", &events(3..7), bounds);

    let (whole, second) = (finished(&mut whole), finished(&mut second));
    assert_eq!(whole.len(), 1);
    assert_eq!(at(&whole[0], "count"), Some(7.into()));
    assert_eq!(whole, second);
}

/// Nodes that share the deciding (DESIGN 15) each see every event and
/// hold a part of the groups. Together they make what one node makes:
/// every group once, whichever of them a group falls to, and what one of
/// them makes reaches what another holds of the level above.
#[test]
fn nodes_that_share_the_groups_make_together_what_one_node_makes() {
    use helios_derive::Made;

    let pack = sshd();
    let mut all = sources(&pack, &helios_derive::pack::load(&pack).unwrap());
    all.push(accounts_guessed("0s"));
    let (compiled, refused) = compile(&all, &mapped(&pack));
    assert_eq!(refused, []);
    let dataset = &pack.datasets[0];
    let mut records = Vec::new();
    for second in 0..6 {
        for account in 0..12 {
            for address in 0..5 {
                let line = format!(
                    "<38>Dec 31 08:{account:02}:{second:02} web-{address} sshd[200]: Failed password for user{account} from 203.0.113.{address} port 6000 ssh2"
                );
                let mut record = dataset
                    .record(&helios_map::Sample {
                        name: String::new(),
                        record: line.into(),
                        format: None,
                        received_at: None,
                        source: None,
                        event: serde_json::Value::Null,
                    })
                    .unwrap();
                record.received_at =
                    helios_parse::parse(record.format, &record.body, record.received_at)
                        .time
                        .unwrap();
                records.push(record);
            }
        }
    }
    let newest = records.iter().map(|r| r.received_at).max().unwrap();
    let events = dataset.events(&records).unwrap();
    let bounds = TimeBounds::default();
    // Late enough that everything below the hour-long count is over, and
    // that is not.
    let sooner = newest + 40 * 60 * 1_000_000;

    let mut whole = Engine::new(compiled.clone());
    let mut of_whole = whole.take("sshd", &events, bounds);
    of_whole.extend(whole.close(sooner, bounds));
    of_whole.extend(whole.close(i64::MAX, bounds));

    // A batch big enough is taken by its derivations on several threads,
    // and what is made is the same, in the same order.
    let mut threaded = Engine::new(compiled.clone());
    threaded.threads_from(1);
    let mut of_threaded = threaded.take("sshd", &events, bounds);
    of_threaded.extend(threaded.close(sooner, bounds));
    of_threaded.extend(threaded.close(i64::MAX, bounds));
    // And so is what each holds, copied on several threads or on one.
    let mut again = Engine::new(compiled.clone());
    again.take("sshd", &events, bounds);
    let mut again_threaded = Engine::new(compiled.clone());
    again_threaded.threads_from(1);
    again_threaded.take("sshd", &events, bounds);
    assert!(again.running().iter().map(|r| r.held()).sum::<usize>() > 100);
    assert_eq!(
        serde_json::to_value(again.keep()).unwrap(),
        serde_json::to_value(again_threaded.keep()).unwrap()
    );
    assert_eq!(of_whole.len(), of_threaded.len());
    for (one, other) in of_whole.iter().zip(&of_threaded) {
        assert_eq!(one.dataset, other.dataset);
        assert_eq!(one.batch, other.batch, "{}", one.dataset);
    }

    // What each made goes to the others, as they would read it from its
    // table, until nothing more comes of that.
    fn pass(nodes: &mut [Engine], mut made: Vec<Vec<Made>>, all: &mut [Vec<Made>]) {
        let bounds = TimeBounds::default();
        while made.iter().any(|of| !of.is_empty()) {
            let mut next: Vec<Vec<Made>> = nodes.iter().map(|_| Vec::new()).collect();
            for (to, node) in nodes.iter_mut().enumerate() {
                for (from, of) in made.iter().enumerate() {
                    if from == to {
                        continue;
                    }
                    for one in of {
                        next[to].extend(node.take_made(&one.dataset, &one.batch, bounds));
                    }
                }
            }
            for (at, of) in made.into_iter().enumerate() {
                all[at].extend(of);
            }
            made = next;
        }
    }
    let shares: Vec<helios_types::Share> = (1..=3)
        .map(|which| format!("{which}/3").parse().unwrap())
        .collect();
    // Three nodes, each given the events `given` says it is: all of them,
    // or only those marked as wanted by its share.
    let together = |given: &dyn Fn(usize) -> arrow::array::RecordBatch| {
        let mut nodes: Vec<Engine> = shares
            .iter()
            .enumerate()
            .map(|(at, share)| {
                let mut engine = Engine::new(compiled.clone());
                engine.sharing(*share, at == 0);
                engine
            })
            .collect();
        let mut of_nodes: Vec<Vec<Made>> = nodes.iter().map(|_| Vec::new()).collect();
        let taken = nodes
            .iter_mut()
            .enumerate()
            .map(|(at, node)| node.take("sshd", &given(at), bounds))
            .collect();
        pass(&mut nodes, taken, &mut of_nodes);
        for clock in [sooner, i64::MAX] {
            let closed = nodes
                .iter_mut()
                .map(|node| node.close(clock, bounds))
                .collect();
            pass(&mut nodes, closed, &mut of_nodes);
        }
        (nodes, of_nodes)
    };
    let (nodes, of_nodes) = together(&|_| events.clone());
    // The node that took the events says which nodes want each, and a
    // node given only those it is said to want makes what it made of all.
    let marks = whole
        .router()
        .wanted_by("sshd", &events, 3, Some(shares[0]));
    assert_eq!(marks.len(), events.num_rows());
    let digest = whole.router().digest();
    let wanted = |at: usize| {
        let rows: Vec<u32> = (0..events.num_rows() as u32)
            .filter(|row| shares[at].wants(Some(marks[*row as usize]), digest))
            .collect();
        let rows = arrow::array::UInt32Array::from(rows);
        arrow::compute::take_record_batch(&events, &rows).unwrap()
    };
    let (read, of_marked) = together(&wanted);
    drop(read);
    let given: Vec<usize> = (0..3).map(|at| wanted(at).num_rows()).collect();
    // The leading node is given all of these, which a published rate
    // counts whole. The others are given fewer than all and still more
    // than a third: an event is counted under its account, under its
    // address and under both.
    assert_eq!(given[0], events.num_rows(), "{given:?}");
    for given in &given[1..] {
        assert!(*given < events.num_rows(), "{given}");
        assert!(*given > events.num_rows() / 3, "{given}");
    }
    // Said of no leader, a published rate is anybody's.
    let anybodys = whole.router().wanted_by("sshd", &events, 3, None);
    assert!(
        anybodys
            .iter()
            .all(|mark| shares[2].wants(Some(*mark), digest))
    );
    // And to a node that runs other derivations a mark says nothing.
    assert!(
        marks
            .iter()
            .all(|mark| shares[2].wants(Some(*mark), digest ^ 1))
    );

    let mut datasets: Vec<&str> = of_whole.iter().map(|m| m.dataset.as_str()).collect();
    datasets.sort();
    datasets.dedup();
    assert!(datasets.contains(&"sshd.accounts_guessed"), "{datasets:?}");
    assert!(datasets.contains(&"sshd.password_guessed"), "{datasets:?}");
    let sorted = |made: &[&Made], dataset: &str| {
        let of: Vec<Made> = made
            .iter()
            .map(|m| Made {
                dataset: m.dataset.clone(),
                batch: m.batch.clone(),
            })
            .collect();
        let mut events: Vec<String> = closed(&of, dataset)
            .unwrap()
            .iter()
            .map(|event| event.to_string())
            .collect();
        events.sort();
        events
    };
    for dataset in &datasets {
        let one = sorted(&of_whole.iter().collect::<Vec<_>>(), dataset);
        for of_nodes in [&of_nodes, &of_marked] {
            let together = sorted(&of_nodes.iter().flatten().collect::<Vec<_>>(), dataset);
            assert_eq!(one.len(), together.len(), "{dataset}");
            assert_eq!(one, together, "{dataset}");
        }
        assert!(!one.is_empty(), "{dataset}");
    }
    // And it was shared: more than one of them made the bursts, each made
    // fewer than all, and none read fewer events than there were.
    let bursts: Vec<usize> = of_nodes
        .iter()
        .map(|of| sorted(&of.iter().collect::<Vec<_>>(), "sshd.password_guessed").len())
        .collect();
    assert!(bursts.iter().filter(|n| **n > 0).count() > 1, "{bursts:?}");
    assert_eq!(bursts.iter().sum::<usize>(), 60, "{bursts:?}");
    for node in &nodes {
        let guessed = node
            .running()
            .iter()
            .find(|r| r.derivation.name == "sshd/password_guessed")
            .unwrap();
        assert_eq!(guessed.counts().read, 360);
        assert!(guessed.counts().picked < 360);
    }

    // A node that comes back with another share than it held begins its
    // groups again, and keeps what names mean.
    let kept = serde_json::to_string(&nodes[1].keep()).unwrap();
    let mut same = Engine::new(compiled.clone());
    same.sharing("2/3".parse().unwrap(), false);
    same.restore(serde_json::from_str(&kept).unwrap());
    let held = |engine: &Engine| engine.running().iter().map(|r| r.held()).sum::<usize>();
    assert_eq!(held(&same), held(&nodes[1]));
    let mut other = Engine::new(compiled.clone());
    other.sharing("1/2".parse().unwrap(), false);
    other.restore(serde_json::from_str(&kept).unwrap());
    assert_eq!(held(&other), 0);
}
