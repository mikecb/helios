//! Where something could go next (DESIGN 7.1, 7.5): from a few entities,
//! what they could get to, and how far the nearest critical system is.
//!
//! A walk ([`crate::walk`]) says what did follow. This says what could:
//! it follows what is possible, and so takes no account of the order
//! things happened in. Three things make a step possible.
//!
//! - **It has done it before.** What an entity did to another, and it
//!   worked, it can do again: the account that logs in to the database
//!   host can log in to it tomorrow.
//! - **It is left there.** An account, a key or a service that logs in to
//!   a host leaves what it is on that host, for whoever holds the host to
//!   take. From a host, the accounts that log in to it are a step away.
//! - **Nomos says so.** What rests on an item is in the hands of whoever
//!   holds the item, and what an item connects to is open to it.
//!
//! None of these says that anything will happen, or that a control would
//! not stop it. They say what the estate, as it has behaved and as Nomos
//! describes it, puts within reach.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::Serialize;

use crate::estate::Estate;
use crate::graph::{Direction, Graph, Neighbour, Window, maybe_time};
use crate::{Entity, Kind, Outcome, Predicate};

/// How many steps are taken where none are asked for, and the most.
pub const USUAL_DEPTH: usize = 3;
pub const MOST_DEPTH: usize = 6;
/// How many things are given where none are asked for, and the most.
pub const USUAL_REACHED: usize = 100;
pub const MOST_REACHED: usize = 500;
/// The most entities it begins from.
pub const MOST_BEGUN: usize = 32;
/// The most that is followed from one thing. A host ten thousand accounts
/// log in to puts ten thousand within reach, and says nothing by it.
const MOST_FROM_ONE: usize = 50;
/// The tier Nomos gives what matters most.
pub const CRITICAL: &str = "tier_1";

/// What made a step possible.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum How {
    /// Where it began.
    Began,
    /// The one before did this to it, and it worked.
    Did,
    /// It logs in to the one before, and is left there.
    LeftThere,
    /// It is the same thing, as Nomos knows it or as the logs do.
    Is,
    /// Nomos says it rests on the one before.
    RestsOn,
    /// Nomos says the one before connects to it.
    ConnectsTo,
}

/// A system an item is in, as Nomos has it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct In {
    pub system: String,
    pub name: Option<String>,
    pub criticality: Option<String>,
}

/// Something within reach.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Reached {
    /// An entity as `kind:name`, or an item of Nomos's as `item:<id>`.
    pub thing: String,
    /// How many steps from where it began. Being the same thing is none.
    pub steps: usize,
    /// The thing it was reached from, and what made that possible.
    pub from: Option<String>,
    pub how: How,
    /// What was done, or Nomos's verb.
    pub what: Option<String>,
    /// How many times it was done in the time looked at, and when last.
    pub count: Option<u64>,
    #[serde(serialize_with = "maybe_time")]
    pub last: Option<i64>,
    /// For an item of Nomos's: what it is, and the systems it is in.
    pub class: Option<String>,
    pub label: Option<String>,
    pub systems: Vec<In>,
}

/// A system within reach, at its nearest.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Near {
    pub system: String,
    pub name: Option<String>,
    pub criticality: Option<String>,
    pub steps: usize,
    /// The item of it that is nearest.
    pub through: String,
}

/// What a few entities could get to.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Reach {
    /// Where it began: the entities the graph or Nomos knows.
    pub began: Vec<String>,
    /// The ones neither knows, from which nothing is reached.
    pub not_known: Vec<String>,
    pub depth: usize,
    /// Whether Nomos was read. Where it was not, nothing here says what
    /// system anything is in, and `nearest_critical` is not known.
    pub nomos: bool,
    /// The nearest first, without where it began.
    pub reached: Vec<Reached>,
    /// The systems within reach, the most critical first and then the
    /// nearest.
    pub systems: Vec<Near>,
    /// The nearest system of the most critical tier. `None` where none is
    /// within the steps taken, which where `more` or `deeper` is true, or
    /// `nomos` false, is not there being none.
    pub nearest_critical: Option<Near>,
    /// Whether there was more within the steps than was given or followed.
    pub more: bool,
    /// Whether it stopped at the last step with further to go.
    pub deeper: bool,
}

/// What to follow.
#[derive(Debug, Clone, Copy)]
pub struct Ask {
    /// What was done since then counts as what can be done again.
    pub since: Option<i64>,
    pub depth: usize,
    pub limit: usize,
}

fn item_key(id: &str) -> String {
    format!("item:{id}")
}

/// Whether what an entity of this kind is can be taken from a host it
/// logs in to.
fn is_left(kind: Kind) -> bool {
    matches!(kind, Kind::User | Kind::Key | Kind::Service)
}

struct Found {
    reached: Vec<Reached>,
    seen: BTreeSet<String>,
    more: bool,
}

impl Found {
    /// Takes something reached, if it is new and there is room. Says
    /// whether it was taken.
    fn take(&mut self, reached: Reached, limit: usize) -> bool {
        if self.seen.contains(&reached.thing) {
            return false;
        }
        if self.reached.len() >= limit {
            self.more = true;
            return false;
        }
        self.seen.insert(reached.thing.clone());
        self.reached.push(reached);
        true
    }
}

fn of_item(estate: &Estate, id: &str, steps: usize, from: Option<String>, how: How) -> Reached {
    let item = estate.item_by(id);
    let systems = item
        .map(|item| {
            item.systems
                .iter()
                .map(|system| {
                    let known = estate.system_by(system);
                    In {
                        system: system.clone(),
                        name: known.map(|s| s.name.clone()),
                        criticality: known.and_then(|s| s.criticality.clone()),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    Reached {
        thing: item_key(id),
        steps,
        from,
        how,
        what: None,
        count: None,
        last: None,
        class: item.map(|item| item.class.clone()),
        label: item.map(|item| item.label.clone()),
        systems,
    }
}

fn of_entity(entity: &str, steps: usize, from: Option<String>, how: How) -> Reached {
    Reached {
        thing: entity.to_string(),
        steps,
        from,
        how,
        what: None,
        count: None,
        last: None,
        class: None,
        label: None,
        systems: Vec::new(),
    }
}

/// Where an entity leads in the behaviour graph: what it has done and
/// could again, and who logs in to it and is left there. With whether
/// there was more than is followed from one thing.
fn from_entity(graph: &Graph, entity: &Entity, window: Window) -> (Vec<(Neighbour, How)>, bool) {
    let did = graph.neighbours_of(
        entity,
        Direction::Out,
        window,
        &[Outcome::Succeeded],
        &[],
        MOST_FROM_ONE,
    );
    let left = graph.neighbours_of(
        entity,
        Direction::In,
        window,
        &[Outcome::Succeeded],
        &[Predicate::AuthenticatedTo],
        MOST_FROM_ONE,
    );
    let more = did.more || left.more;
    let left = left
        .neighbours
        .into_iter()
        .filter(|n| Entity::parse(&n.entity).is_ok_and(|other| is_left(other.kind)));
    let ways = did
        .neighbours
        .into_iter()
        .map(|n| (n, How::Did))
        .chain(left.map(|n| (n, How::LeftThere)))
        .collect();
    (ways, more)
}

/// What the entities could get to in so many steps.
pub fn reach(graph: &Graph, estate: Option<&Estate>, from: &[Entity], ask: Ask) -> Reach {
    let depth = ask.depth.clamp(1, MOST_DEPTH);
    let limit = ask.limit.clamp(1, MOST_REACHED);
    let window = Window {
        from: ask.since,
        to: None,
    };
    let mut found = Found {
        reached: Vec::new(),
        seen: BTreeSet::new(),
        more: false,
    };
    // What is still to be followed: an entity or an item, and how far it is.
    enum Thing {
        Entity(Entity),
        Item(String),
    }
    let mut queue: VecDeque<(Thing, usize)> = VecDeque::new();
    let (mut began, mut not_known) = (Vec::new(), Vec::new());
    if from.len() > MOST_BEGUN {
        found.more = true;
    }
    for entity in from.iter().take(MOST_BEGUN) {
        let name = entity.to_string();
        let known =
            graph.known(entity) || estate.is_some_and(|estate| estate.item_of(entity).is_some());
        if !known {
            not_known.push(name);
            continue;
        }
        if found.take(of_entity(&name, 0, None, How::Began), usize::MAX) {
            began.push(name);
            queue.push_back((Thing::Entity(entity.clone()), 0));
        }
    }
    let begun = found.reached.len();
    let limit = limit + begun;
    // What was reached at the last step, to be asked afterwards whether
    // anything lies beyond it.
    let mut edge: Vec<Thing> = Vec::new();
    while let Some((thing, steps)) = queue.pop_front() {
        match thing {
            Thing::Entity(entity) => {
                let here = entity.to_string();
                // The same thing, as Nomos knows it.
                if let Some(estate) = estate
                    && let Some((id, _)) = estate.item_of(&entity)
                    && found.take(
                        of_item(estate, id, steps, Some(here.clone()), How::Is),
                        limit,
                    )
                {
                    queue.push_back((Thing::Item(id.to_string()), steps));
                }
                if steps == depth {
                    edge.push(Thing::Entity(entity));
                    continue;
                }
                let (ways, more) = from_entity(graph, &entity, window);
                found.more |= more;
                let steps = steps + 1;
                for (n, how) in ways {
                    let Ok(other) = Entity::parse(&n.entity) else {
                        continue;
                    };
                    let reached = Reached {
                        what: Some(n.predicate.to_string()),
                        count: Some(n.count),
                        last: Some(n.last),
                        ..of_entity(&n.entity, steps, Some(here.clone()), how)
                    };
                    if found.take(reached, limit) {
                        queue.push_back((Thing::Entity(other), steps));
                    }
                }
            }
            Thing::Item(id) => {
                let Some(estate) = estate else { continue };
                let here = item_key(&id);
                // The same thing, as the logs know it.
                if let Some(entity) = estate.entity_of(&id)
                    && graph.known(&entity)
                    && found.take(
                        of_entity(&entity.to_string(), steps, Some(here.clone()), How::Is),
                        limit,
                    )
                {
                    queue.push_back((Thing::Entity(entity), steps));
                }
                if steps == depth {
                    edge.push(Thing::Item(id));
                    continue;
                }
                let (onward, more) = estate.onward(&id, MOST_FROM_ONE);
                found.more |= more;
                for (verb, other, connects) in onward {
                    let how = if connects {
                        How::ConnectsTo
                    } else {
                        How::RestsOn
                    };
                    let reached = Reached {
                        what: Some(verb),
                        ..of_item(estate, &other, steps + 1, Some(here.clone()), how)
                    };
                    if found.take(reached, limit) {
                        queue.push_back((Thing::Item(other), steps + 1));
                    }
                }
            }
        }
    }
    // Further to go: something at the last step leads to what was not
    // reached.
    let deeper = edge.iter().any(|thing| match thing {
        Thing::Entity(entity) => from_entity(graph, entity, window)
            .0
            .iter()
            .any(|(n, _)| !found.seen.contains(&n.entity)),
        Thing::Item(id) => estate.is_some_and(|estate| {
            estate
                .onward(id, MOST_FROM_ONE)
                .0
                .iter()
                .any(|(_, other, _)| !found.seen.contains(&item_key(other)))
        }),
    });
    // Each system at its nearest. Where it began counts: a case that is
    // already in a critical system is no steps from one.
    let mut nearest: BTreeMap<&str, Near> = BTreeMap::new();
    for reached in &found.reached {
        for within in &reached.systems {
            let nearer = nearest
                .get(within.system.as_str())
                .is_none_or(|near| reached.steps < near.steps);
            if nearer {
                nearest.insert(
                    &within.system,
                    Near {
                        system: within.system.clone(),
                        name: within.name.clone(),
                        criticality: within.criticality.clone(),
                        steps: reached.steps,
                        through: reached.thing.clone(),
                    },
                );
            }
        }
    }
    let mut systems: Vec<Near> = nearest.into_values().collect();
    // `tier_1` sorts before `tier_2`, and a system Nomos gives no tier
    // comes after all that have one.
    systems.sort_by(|a, b| {
        (a.criticality.is_none(), &a.criticality, a.steps, &a.system).cmp(&(
            b.criticality.is_none(),
            &b.criticality,
            b.steps,
            &b.system,
        ))
    });
    let nearest_critical = systems
        .iter()
        .find(|near| near.criticality.as_deref() == Some(CRITICAL))
        .cloned();
    let mut reached = found.reached;
    reached.drain(..begun).for_each(drop);
    Reach {
        began,
        not_known,
        depth,
        nomos: estate.is_some(),
        reached,
        systems,
        nearest_critical,
        more: found.more,
        deeper,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Row;
    use serde_json::{Value, json};

    const T: i64 = 1_800_000_000_000_000;
    const MINUTE: i64 = 60_000_000;
    const DAY: i64 = 24 * 60 * MINUTE;

    fn edge(
        graph: &mut Graph,
        subject: &str,
        predicate: Predicate,
        object: &str,
        ok: bool,
        at: i64,
    ) {
        assert!(graph.add(&Row {
            time: at,
            within: MINUTE,
            subject: Entity::parse(subject).unwrap(),
            predicate,
            object: Entity::parse(object).unwrap(),
            outcome: if ok {
                Outcome::Succeeded
            } else {
                Outcome::Failed
            },
            count: 1,
            first: at,
            last: at,
            derivation: "test/edges".to_string(),
            version: "v".to_string(),
            reads: "[]".to_string(),
            uid: format!("{subject} {object} {at} {ok}"),
            subject_was: None,
            object_was: None,
        }));
    }

    fn login(graph: &mut Graph, subject: &str, object: &str, ok: bool, at: i64) {
        edge(graph, subject, Predicate::AuthenticatedTo, object, ok, at);
    }

    fn entities(names: &[&str]) -> Vec<Entity> {
        names
            .iter()
            .map(|name| Entity::parse(name).unwrap())
            .collect()
    }

    fn ask(depth: usize) -> Ask {
        Ask {
            since: None,
            depth,
            limit: USUAL_REACHED,
        }
    }

    fn things(reach: &Reach) -> Vec<(&str, usize, &How)> {
        reach
            .reached
            .iter()
            .map(|r| (r.thing.as_str(), r.steps, &r.how))
            .collect()
    }

    #[test]
    fn what_was_done_can_be_done_again_and_who_logs_in_is_left_there() {
        let mut graph = Graph::default();
        // The address got in to web-1. deploy logs in to web-1 and to
        // db-1; db-1 connects to vault. root was refused at db-1.
        login(&mut graph, "address:203.0.113.9", "host:web-1", true, T);
        login(&mut graph, "address:203.0.113.9", "host:mail-1", false, T);
        login(&mut graph, "user:deploy", "host:web-1", true, T - DAY);
        login(&mut graph, "user:deploy", "host:db-1", true, T - 2 * DAY);
        login(&mut graph, "user:root", "host:db-1", false, T - DAY);
        edge(
            &mut graph,
            "host:db-1",
            Predicate::ConnectedTo,
            "host:vault",
            true,
            T - DAY,
        );
        // An address that logs in to web-1 is not left there.
        login(&mut graph, "address:10.0.0.5", "host:web-1", true, T - DAY);

        let from = entities(&["address:203.0.113.9", "host:nowhere"]);
        let reach = super::reach(&graph, None, &from, ask(4));
        assert_eq!(reach.began, ["address:203.0.113.9"]);
        assert_eq!(reach.not_known, ["host:nowhere"]);
        assert!(!reach.nomos);
        assert_eq!(
            things(&reach),
            [
                ("host:web-1", 1, &How::Did),
                ("user:deploy", 2, &How::LeftThere),
                ("host:db-1", 3, &How::Did),
                ("host:vault", 4, &How::Did),
            ]
        );
        assert_eq!(reach.reached[1].from.as_deref(), Some("host:web-1"));
        assert_eq!(reach.reached[1].what.as_deref(), Some("authenticated_to"));
        assert_eq!(reach.reached[2].count, Some(1));
        assert_eq!(reach.reached[2].last, Some(T - 2 * DAY));
        assert!(!reach.more);
        assert!(!reach.deeper);
        assert_eq!(reach.nearest_critical, None);

        // Fewer steps stop short, and say there is further to go.
        let reach = super::reach(&graph, None, &from, ask(2));
        assert_eq!(things(&reach).len(), 2);
        assert!(reach.deeper);
        // What was done long ago is not what can be done again.
        let recent = Ask {
            since: Some(T - DAY - MINUTE),
            ..ask(4)
        };
        let reach = super::reach(&graph, None, &from, recent);
        assert_eq!(
            things(&reach),
            [
                ("host:web-1", 1, &How::Did),
                ("user:deploy", 2, &How::LeftThere)
            ]
        );
        // And only so much is given.
        let few = Ask { limit: 1, ..ask(4) };
        let reach = super::reach(&graph, None, &from, few);
        assert_eq!(things(&reach), [("host:web-1", 1, &How::Did)]);
        assert!(reach.more);
    }

    fn catalog(system: &str, name: &str, tier: Option<&str>) -> (&'static str, Value) {
        let line = json!({"feed": "catalog", "v": 1, "cursor": "10", "op": "upsert",
            "key": {"system": system},
            "record": {"name": name, "status": "active",
                "attributes": {"criticality": {"value": tier, "basis": "asserted"}}}});
        ("catalog", line)
    }

    fn end(item: &str, mac: Option<&str>, systems: &[&str]) -> Value {
        json!({"item": item, "class": "Host", "type": "unifi_client", "label": item,
            "mac": mac, "systems": systems})
    }

    fn structure(
        subject: Value,
        verb: &str,
        object: Value,
        rests_on: Option<&str>,
    ) -> (&'static str, Value) {
        let line = json!({"feed": "structure", "v": 1, "cursor": "20", "op": "upsert",
            "key": {"subject": subject["item"], "verb": verb, "object": object["item"]},
            "record": {"subject": subject, "verb": verb, "object": object,
                "rests_on": rests_on, "ended": null}});
        ("structure", line)
    }

    #[test]
    fn what_nomos_says_rests_on_a_thing_or_is_connected_to_is_within_reach() {
        let mut estate = Estate::default();
        let laptop = || end("itm_laptop", Some("aa:bb:cc:00:11:22"), &[]);
        let nas = || end("itm_nas", Some("aa:bb:cc:00:11:33"), &["sys_files"]);
        let backup = || end("itm_backup", None, &["sys_files", "sys_ledger"]);
        let switch = || end("itm_switch", None, &[]);
        for (feed, line) in [
            catalog("sys_files", "Files", Some("tier_2")),
            catalog("sys_ledger", "Ledger", Some("tier_1")),
            structure(laptop(), "connects_to", nas(), None),
            // The backup service runs on the NAS: it rests on it.
            structure(backup(), "runs_on", nas(), Some("object")),
            // The laptop rests on the switch, and not the switch on it.
            structure(laptop(), "connects_to", switch(), Some("object")),
        ] {
            estate.take(feed, &line).unwrap();
        }
        assert_eq!((estate.systems(), estate.relations()), (2, 3));
        let mut graph = Graph::default();
        login(
            &mut graph,
            "user:ana",
            "interface:aa:bb:cc:00:11:22",
            true,
            T,
        );
        edge(
            &mut graph,
            "interface:aa:bb:cc:00:11:33",
            Predicate::ConnectedTo,
            "host:offsite",
            true,
            T,
        );
        let from = entities(&["interface:aa:bb:cc:00:11:22"]);
        let reach = super::reach(&graph, Some(&estate), &from, ask(3));
        assert!(reach.nomos);
        assert_eq!(
            things(&reach),
            [
                ("item:itm_laptop", 0, &How::Is),
                ("user:ana", 1, &How::LeftThere),
                ("item:itm_nas", 1, &How::ConnectsTo),
                ("item:itm_switch", 1, &How::ConnectsTo),
                ("interface:aa:bb:cc:00:11:33", 1, &How::Is),
                ("item:itm_backup", 2, &How::RestsOn),
                ("host:offsite", 2, &How::Did),
            ]
        );
        let backup = &reach.reached[5];
        assert_eq!(backup.what.as_deref(), Some("runs_on"));
        assert_eq!(backup.from.as_deref(), Some("item:itm_nas"));
        assert_eq!(backup.systems.len(), 2);
        // The most critical first, each at its nearest.
        let systems: Vec<(&str, usize)> = reach
            .systems
            .iter()
            .map(|near| (near.system.as_str(), near.steps))
            .collect();
        assert_eq!(systems, [("sys_ledger", 2), ("sys_files", 1)]);
        let critical = reach.nearest_critical.unwrap();
        assert_eq!(critical.name.as_deref(), Some("Ledger"));
        assert_eq!(critical.through, "item:itm_backup");
        // One step does not get there, and says there is further to go.
        let reach = super::reach(&graph, Some(&estate), &from, ask(1));
        assert_eq!(reach.nearest_critical, None);
        assert!(reach.deeper);
        // What is already in a critical system is no steps from one.
        let from = entities(&["interface:aa:bb:cc:00:11:33"]);
        let reach = super::reach(&graph, Some(&estate), &from, ask(1));
        let systems: Vec<(&str, usize)> = reach
            .systems
            .iter()
            .map(|near| (near.system.as_str(), near.steps))
            .collect();
        assert_eq!(systems, [("sys_ledger", 1), ("sys_files", 0)]);
        assert_eq!(reach.nearest_critical.unwrap().steps, 1);
    }
}
