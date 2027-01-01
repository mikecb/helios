//! What Nomos says the estate is (DESIGN 5.3, 13.1): its systems, the
//! items in them, and what rests on what, as its feeds give them.
//!
//! Helios reads three of Nomos's feeds (Nomos FEEDS 3, 6, 6b) and keeps
//! what they say as they say it. An entity of the graph that matches an
//! item by a key Nomos publishes is that item: for now the one such key
//! is a hardware address, so an `interface` is. Nothing here is Helios's
//! own conclusion, and nothing is sent back.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Entity, Kind};

/// The feeds of Nomos that are read, in the order they are.
pub const FEEDS: [&str; 3] = ["catalog", "inventory-changes", "structure"];
/// The version of each that is understood.
const VERSION: u64 = 1;
/// The most of each that are held unless a deployment says otherwise.
pub const MOST_SYSTEMS: usize = 100_000;
pub const MOST_ITEMS: usize = 1_000_000;
pub const MOST_RELATIONS: usize = 2_000_000;
/// The longest any text of Nomos's is kept at: a label, an identifier.
const LONGEST_TEXT: usize = 256;
/// The most systems one item is kept as a member of.
const MOST_MEMBERSHIPS: usize = 64;
/// The verb of Nomos's by which one item has a way to another.
const CONNECTS_TO: &str = "connects_to";
/// How many of what an item rests on are given with it.
const MOST_GIVEN: usize = 10;

/// A system, as `catalog` has it. Its owner is a person, and is not kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct System {
    pub name: String,
    pub status: String,
    /// `tier_1` is the most critical. `None` where Nomos does not know.
    pub criticality: Option<String>,
    pub customer_facing: Option<bool>,
    pub data_kinds: Vec<String>,
}

/// An item, as `structure` and `inventory-changes` describe it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Item {
    pub class: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub label: String,
    pub mac: Option<String>,
    /// The active systems it is a member of.
    pub systems: BTreeSet<String>,
    /// Nomos says nothing has reason to use it: whatever touches it is
    /// worth knowing of (DESIGN 9.2). Nomos does not publish this yet, and
    /// where a line does not say, it is not one.
    #[serde(default)]
    pub decoy: bool,
}

/// A relationship between two items that holds: its subject, its verb and
/// its object.
type Related = (String, String, String);

/// What became of the lines read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub taken: u64,
    /// Of a type of event, a version or a shape that is not understood.
    /// A feed may add what a reader does not know, and it is left.
    pub not_understood: u64,
    /// Not held, because the most of its kind are.
    pub over: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Estate {
    systems: BTreeMap<String, System>,
    items: BTreeMap<String, Item>,
    /// Each relationship that holds, with which end the other needs in
    /// order to work, as Nomos states it: `object`, `subject`, or neither.
    #[serde(with = "as_list")]
    relations: BTreeMap<Related, Option<String>>,
    /// For each feed, the cursor of the last line taken: where to ask
    /// from next.
    pub cursors: BTreeMap<String, String>,
    #[serde(default)]
    pub counts: Counts,
    /// The items with each hardware address. More than one is two records
    /// of one thing, or a copied address; the first by id is given.
    #[serde(skip)]
    by_mac: HashMap<String, BTreeSet<String>>,
    /// The relationships from the other end: object, verb, subject.
    #[serde(skip)]
    into: BTreeSet<Related>,
}

/// A map with keys that are not text, as JSON has it: a list.
mod as_list {
    use super::*;
    use serde::{Deserializer, Serializer};

    type Line = (String, String, String, Option<String>);

    pub fn serialize<S: Serializer>(
        relations: &BTreeMap<Related, Option<String>>,
        to: S,
    ) -> Result<S::Ok, S::Error> {
        to.collect_seq(
            relations
                .iter()
                .map(|((subject, verb, object), rests_on)| (subject, verb, object, rests_on)),
        )
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        from: D,
    ) -> Result<BTreeMap<Related, Option<String>>, D::Error> {
        let lines: Vec<Line> = Vec::deserialize(from)?;
        Ok(lines
            .into_iter()
            .map(|(subject, verb, object, rests_on)| ((subject, verb, object), rests_on))
            .collect())
    }
}

/// A piece of text of Nomos's, no longer than is kept.
fn text(value: &Value) -> Option<String> {
    let text = value.as_str()?.trim();
    if text.is_empty() {
        return None;
    }
    let mut end = text.len().min(LONGEST_TEXT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    Some(text[..end].to_string())
}

/// A hardware address as an interface is named by it.
fn mac(value: &Value) -> Option<String> {
    Entity::new(Kind::Interface, value.as_str()?).map(|entity| entity.name)
}

impl Estate {
    /// Reads what was kept, and finds its way about it again.
    pub fn restored(mut self) -> Estate {
        self.index();
        self
    }

    fn index(&mut self) {
        self.by_mac.clear();
        for (id, item) in &self.items {
            if let Some(mac) = &item.mac {
                self.by_mac
                    .entry(mac.clone())
                    .or_default()
                    .insert(id.clone());
            }
        }
        self.into = self
            .relations
            .keys()
            .map(|(subject, verb, object)| (object.clone(), verb.clone(), subject.clone()))
            .collect();
    }

    pub fn systems(&self) -> usize {
        self.systems.len()
    }

    pub fn items(&self) -> usize {
        self.items.len()
    }

    pub fn relations(&self) -> usize {
        self.relations.len()
    }

    /// Takes one line of a feed. `Ok(true)` for a trailer, which is not
    /// taken here: the reader keeps its cursor once the whole answer is
    /// in. `Err` is a line that is no line of that feed, which means the
    /// answer is not one to go on with.
    pub fn take(&mut self, feed: &str, line: &Value) -> Result<bool, String> {
        let Some(line) = line.as_object() else {
            return Err("a line is not a JSON object".to_string());
        };
        if line.get("feed").and_then(Value::as_str) != Some(feed) {
            return Err(format!("a line is not of the feed {feed}"));
        }
        if line.get("trailer").and_then(Value::as_bool) == Some(true) {
            return Ok(true);
        }
        if line.get("v").and_then(Value::as_u64) != Some(VERSION) {
            self.counts.not_understood += 1;
            return Ok(false);
        }
        let retired = match line.get("op").and_then(Value::as_str) {
            Some("upsert") => false,
            Some("retire") => true,
            _ => {
                self.counts.not_understood += 1;
                return Ok(false);
            }
        };
        let (Some(key), Some(record)) = (line.get("key"), line.get("record")) else {
            self.counts.not_understood += 1;
            return Ok(false);
        };
        let understood = match feed {
            "catalog" => self.system(key, record, retired),
            "inventory-changes" => self.event(record),
            "structure" => self.relation(record, retired),
            _ => return Err(format!("{feed} is not a feed that is read")),
        };
        match understood {
            Some(true) => self.counts.taken += 1,
            Some(false) => self.counts.over += 1,
            None => self.counts.not_understood += 1,
        }
        Ok(false)
    }

    /// `Some(false)` where it is understood and there is no room for it.
    fn system(&mut self, key: &Value, record: &Value, retired: bool) -> Option<bool> {
        let id = text(key.get("system")?)?;
        if !self.systems.contains_key(&id) && self.systems.len() >= MOST_SYSTEMS {
            return Some(false);
        }
        let attribute = |name: &str| record.get("attributes")?.get(name)?.get("value");
        let status = match retired {
            true => "retired".to_string(),
            false => text(record.get("status")?)?,
        };
        let system = System {
            name: text(record.get("name")?)?,
            status,
            criticality: attribute("criticality").and_then(text),
            customer_facing: attribute("customer_facing").and_then(Value::as_bool),
            data_kinds: attribute("data_kinds")
                .and_then(Value::as_array)
                .map(|kinds| kinds.iter().filter_map(text).take(16).collect())
                .unwrap_or_default(),
        };
        self.systems.insert(id, system);
        Some(true)
    }

    /// One end of a line: the item, as it is now described. Returns its
    /// id. `systems` is the whole of what it is a member of, where the
    /// line says the whole.
    fn item(&mut self, end: &Value, has_systems: bool) -> Option<Result<String, ()>> {
        let id = text(end.get("item")?)?;
        if !self.items.contains_key(&id) && self.items.len() >= MOST_ITEMS {
            return Some(Err(()));
        }
        let item = self.items.entry(id.clone()).or_default();
        if let Some(was) = item.mac.take()
            && let Some(with) = self.by_mac.get_mut(&was)
        {
            with.remove(&id);
            if with.is_empty() {
                self.by_mac.remove(&was);
            }
        }
        item.class = end.get("class").and_then(text).unwrap_or_default();
        item.kind = end.get("type").and_then(text).unwrap_or_default();
        item.label = end.get("label").and_then(text).unwrap_or_default();
        item.mac = end.get("mac").and_then(mac);
        // Said on some lines and not others: what one line says stands
        // until another says otherwise.
        if let Some(decoy) = end.get("decoy").and_then(Value::as_bool) {
            item.decoy = decoy;
        }
        if has_systems {
            item.systems = end
                .get("systems")
                .and_then(Value::as_array)
                .map(|systems| {
                    systems
                        .iter()
                        .filter_map(text)
                        .take(MOST_MEMBERSHIPS)
                        .collect()
                })
                .unwrap_or_default();
        }
        if let Some(mac) = &item.mac {
            self.by_mac
                .entry(mac.clone())
                .or_default()
                .insert(id.clone());
        }
        Some(Ok(id))
    }

    fn event(&mut self, record: &Value) -> Option<bool> {
        let added = match record.get("type")?.as_str()? {
            "asset.added" => true,
            "asset.removed" => false,
            // The set is open, and the rest is not about what an item is.
            _ => return None,
        };
        let system = text(record.get("system")?)?;
        let Ok(id) = self.item(record.get("subject")?, false)? else {
            return Some(false);
        };
        let item = self.items.get_mut(&id)?;
        match added {
            true if item.systems.len() < MOST_MEMBERSHIPS => {
                item.systems.insert(system);
            }
            true => {}
            false => {
                item.systems.remove(&system);
            }
        }
        Some(true)
    }

    fn relation(&mut self, record: &Value, retired: bool) -> Option<bool> {
        let verb = text(record.get("verb")?)?;
        let rests_on = record.get("rests_on").and_then(text);
        let ended = retired || record.get("ended").is_some_and(|ended| !ended.is_null());
        let (Ok(subject), Ok(object)) = (
            self.item(record.get("subject")?, true)?,
            self.item(record.get("object")?, true)?,
        ) else {
            return Some(false);
        };
        let key = (subject.clone(), verb.clone(), object.clone());
        if ended {
            self.relations.remove(&key);
            self.into.remove(&(object, verb, subject));
            return Some(true);
        }
        if !self.relations.contains_key(&key) && self.relations.len() >= MOST_RELATIONS {
            return Some(false);
        }
        self.relations.insert(key, rests_on);
        self.into.insert((object, verb, subject));
        Some(true)
    }

    /// The item an entity is, where Nomos publishes a key it can be
    /// matched by: an interface, by its hardware address.
    pub fn item_of(&self, entity: &Entity) -> Option<(&str, &Item)> {
        if entity.kind != Kind::Interface {
            return None;
        }
        let id = self.by_mac.get(&entity.name)?.first()?;
        Some((id.as_str(), self.items.get(id)?))
    }

    /// An item, by Nomos's id for it.
    pub fn item_by(&self, id: &str) -> Option<&Item> {
        self.items.get(id)
    }

    /// A system, by Nomos's id for it.
    pub fn system_by(&self, id: &str) -> Option<&System> {
        self.systems.get(id)
    }

    /// The entity an item is in the logs, where Nomos gives a key a log
    /// also does: the interface with its hardware address.
    pub fn entity_of(&self, id: &str) -> Option<Entity> {
        let mac = self.items.get(id)?.mac.as_deref()?;
        Entity::new(Kind::Interface, mac)
    }

    /// What holding an item puts within reach, by what Nomos says of it:
    /// what rests on it, and what it connects to. Each is the verb, the
    /// other item, and whether it is a connection from this one and not
    /// something resting on it. At most `limit`, and whether there were
    /// more.
    pub fn onward(&self, id: &str, limit: usize) -> (Vec<(String, String, bool)>, bool) {
        let from = (id.to_string(), String::new(), String::new());
        // Where it is the subject: what it connects to, and what rests on
        // it where the relationship is stated from its end.
        let as_subject = self
            .relations
            .range(from.clone()..)
            .take_while(|((subject, _, _), _)| subject == id)
            .filter_map(|((_, verb, object), rests_on)| match rests_on.as_deref() {
                Some("subject") => Some((verb.clone(), object.clone(), false)),
                _ if verb == CONNECTS_TO => Some((verb.clone(), object.clone(), true)),
                _ => None,
            });
        // Where it is the object: what rests on it.
        let as_object = self
            .into
            .range(from..)
            .take_while(|(object, _, _)| object == id)
            .filter(|(object, verb, subject)| {
                let key = (subject.clone(), verb.clone(), object.clone());
                self.relations.get(&key).and_then(|r| r.as_deref()) == Some("object")
            })
            .map(|(_, verb, subject)| (verb.clone(), subject.clone(), false));
        let mut onward: Vec<(String, String, bool)> = as_subject
            .chain(as_object)
            .filter(|(_, other, _)| other != id && self.items.contains_key(other))
            .take(limit + 1)
            .collect();
        let more = onward.len() > limit;
        onward.truncate(limit);
        (onward, more)
    }

    /// The relationships Nomos holds between two entities that are items
    /// of its own, either way round: each verb once. `None` where either
    /// is no item Nomos publishes a key for, which is not Nomos saying
    /// there is nothing between them.
    pub fn related(&self, one: &Entity, other: &Entity) -> Option<Vec<String>> {
        let (one, _) = self.item_of(one)?;
        let (other, _) = self.item_of(other)?;
        let between = |subject: &str, object: &str| {
            let from = (subject.to_string(), String::new(), String::new());
            self.relations
                .range(from..)
                .take_while(|((s, _, _), _)| s == subject)
                .filter(|((_, _, o), _)| o == object)
                .map(|((_, verb, _), _)| verb.clone())
                .collect::<Vec<_>>()
        };
        let mut verbs = between(one, other);
        verbs.extend(between(other, one));
        verbs.sort();
        verbs.dedup();
        Some(verbs)
    }

    /// What Nomos says of an entity: the item it is, the systems that is
    /// in, and what it rests on. `None` where it matches no item, which
    /// is not Nomos saying there is none.
    pub fn of(&self, entity: &Entity) -> Option<Value> {
        let (id, item) = self.item_of(entity)?;
        let systems: Vec<Value> = item
            .systems
            .iter()
            .map(|id| match self.systems.get(id) {
                Some(system) => serde_json::json!({
                    "system": id,
                    "name": system.name,
                    "status": system.status,
                    "criticality": system.criticality,
                    "customer_facing": system.customer_facing,
                    "data_kinds": system.data_kinds,
                }),
                // A member of a system whose record has not been read.
                None => serde_json::json!({"system": id}),
            })
            .collect();
        // What it needs in order to work: where it is the subject and
        // rests on the object, and where it is the object and the
        // relationship is stated from the other end.
        let from = (id.to_string(), String::new(), String::new());
        let as_subject = self
            .relations
            .range(from.clone()..)
            .take_while(|((subject, _, _), _)| subject == id)
            .filter(|(_, rests_on)| rests_on.as_deref() == Some("object"))
            .map(|((_, verb, object), _)| (verb, object));
        let as_object = self
            .into
            .range(from..)
            .take_while(|(object, _, _)| object == id)
            .filter(|(object, verb, subject)| {
                let key = (subject.clone(), verb.clone(), object.clone());
                self.relations.get(&key).and_then(|r| r.as_deref()) == Some("subject")
            })
            .map(|(_, verb, subject)| (verb, subject));
        let rests_on: Vec<Value> = as_subject
            .chain(as_object)
            .filter_map(|(verb, other)| {
                let item = self.items.get(other)?;
                Some(serde_json::json!({
                    "verb": verb,
                    "item": other,
                    "class": item.class,
                    "label": item.label,
                }))
            })
            .take(MOST_GIVEN)
            .collect();
        Some(serde_json::json!({
            "item": id,
            "class": item.class,
            "type": item.kind,
            "label": item.label,
            "decoy": item.decoy,
            "systems": systems,
            "rests_on": rests_on,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn catalog(system: &str, name: &str, tier: Option<&str>) -> Value {
        json!({"feed": "catalog", "v": 1, "cursor": "10", "op": "upsert",
            "recorded_at": "2026-12-02T09:14:07Z", "effective_at": "2026-12-02T09:14:07Z",
            "key": {"system": system},
            "record": {"name": name, "status": "active", "confirmed_at": null,
                "retired_at": null,
                "owner": {"person": "per_1", "email": "owner@example.com"},
                "attributes": {
                    "criticality": {"value": tier, "basis": "asserted"},
                    "customer_facing": {"value": true, "basis": "inferred"},
                    "data_kinds": {"value": ["personal"], "basis": "asserted"},
                    "serves": {"value": null, "basis": "absent"}},
                "composition": [], "operator_evidence": []}})
    }

    fn end(item: &str, label: &str, mac: Option<&str>, systems: &[&str]) -> Value {
        json!({"item": item, "class": "Host", "type": "unifi_client", "label": label,
            "mac": mac, "systems": systems})
    }

    fn structure(op: &str, subject: Value, object: Value) -> Value {
        json!({"feed": "structure", "v": 1, "cursor": "20", "op": op,
            "recorded_at": "2026-12-30T16:40:00Z", "effective_at": "2026-12-29T08:12:00Z",
            "key": {"subject": subject["item"], "verb": "connects_to", "object": object["item"]},
            "record": {"verb": "connects_to", "rests_on": "object",
                "subject": subject, "object": object, "sources": ["unifi"],
                "since": "2026-12-29T08:12:00Z",
                "ended": if op == "retire" { json!("2026-12-30T00:00:00Z") } else { json!(null) }}})
    }

    fn asset(kind: &str, system: &str, subject: Value) -> Value {
        json!({"feed": "inventory-changes", "v": 1, "cursor": "30", "op": "upsert",
            "recorded_at": "2026-12-02T11:30:12Z", "effective_at": "2026-12-02T11:02:00Z",
            "key": {"event": "evt_1"},
            "record": {"type": kind, "system": system, "subject": subject,
                "sources": [], "initial": false}})
    }

    fn interface(mac: &str) -> Entity {
        Entity::new(Kind::Interface, mac).unwrap()
    }

    #[test]
    fn an_interface_is_the_item_with_its_hardware_address() {
        let mut estate = Estate::default();
        estate
            .take(
                "catalog",
                &catalog("sys_07FR", "Home network", Some("tier_2")),
            )
            .unwrap();
        let hub = end(
            "itm_4KQ2",
            "Basement hub",
            Some("AA:BB:CC:00:11:22"),
            &["sys_07FR"],
        );
        let switch = end(
            "itm_09XD",
            "USW Pro Max 24",
            Some("aa:bb:cc:00:99:01"),
            &["sys_1PJ9"],
        );
        estate
            .take(
                "structure",
                &structure("upsert", hub.clone(), switch.clone()),
            )
            .unwrap();
        assert_eq!(
            (estate.systems(), estate.items(), estate.relations()),
            (1, 2, 1)
        );

        // However the log wrote the address.
        let found = estate.of(&interface("aa-bb-cc-00-11-22")).unwrap();
        assert_eq!(found["item"], "itm_4KQ2");
        assert_eq!(found["label"], "Basement hub");
        assert_eq!(found["systems"][0]["name"], "Home network");
        assert_eq!(found["systems"][0]["criticality"], "tier_2");
        assert_eq!(found["rests_on"][0]["label"], "USW Pro Max 24");
        assert_eq!(found["rests_on"][0]["verb"], "connects_to");
        // The owner is a person, and is nowhere in it.
        assert!(!serde_json::to_string(&estate).unwrap().contains("owner@"));
        // The switch rests on nothing that is said, and its system's record
        // has not been read: it is named and no more.
        let switch_found = estate.of(&interface("aa:bb:cc:00:99:01")).unwrap();
        assert_eq!(switch_found["rests_on"], json!([]));
        assert_eq!(switch_found["systems"], json!([{"system": "sys_1PJ9"}]));
        // Only an interface is matched, and only one Nomos has.
        assert_eq!(estate.of(&interface("aa:bb:cc:00:00:00")), None);
        assert_eq!(
            estate.of(&Entity::new(Kind::Host, "Basement hub").unwrap()),
            None
        );

        // Stated from the other end, it is the same thing to rest on.
        let mut contains = structure("upsert", switch.clone(), hub.clone());
        contains["record"]["verb"] = json!("contains");
        contains["record"]["rests_on"] = json!("subject");
        estate.take("structure", &contains).unwrap();
        let found = estate.of(&interface("aa:bb:cc:00:11:22")).unwrap();
        assert_eq!(found["rests_on"].as_array().unwrap().len(), 2);
        assert_eq!(found["rests_on"][1]["verb"], "contains");
        contains["op"] = json!("retire");
        estate.take("structure", &contains).unwrap();

        // It ends: the items are still what they are, and rest on nothing.
        estate
            .take("structure", &structure("retire", hub, switch))
            .unwrap();
        assert_eq!(estate.relations(), 0);
        let found = estate.of(&interface("aa:bb:cc:00:11:22")).unwrap();
        assert_eq!(found["rests_on"], json!([]));
    }

    #[test]
    fn an_item_joins_and_leaves_a_system_and_may_change_its_address() {
        let mut estate = Estate::default();
        let client = end("itm_1", "Laptop", Some("aa:bb:cc:00:11:22"), &[]);
        estate
            .take(
                "inventory-changes",
                &asset("asset.added", "sys_A", client.clone()),
            )
            .unwrap();
        let systems = |estate: &Estate, mac: &str| {
            estate
                .of(&interface(mac))
                .map(|found| found["systems"].clone())
        };
        assert_eq!(
            systems(&estate, "aa:bb:cc:00:11:22"),
            Some(json!([{"system": "sys_A"}]))
        );
        // Said again, it is the same.
        estate
            .take(
                "inventory-changes",
                &asset("asset.added", "sys_A", client.clone()),
            )
            .unwrap();
        assert_eq!(
            systems(&estate, "aa:bb:cc:00:11:22"),
            Some(json!([{"system": "sys_A"}]))
        );

        // A new card: the old address is no longer it.
        let recarded = end("itm_1", "Laptop", Some("aa:bb:cc:00:11:33"), &[]);
        estate
            .take(
                "inventory-changes",
                &asset("asset.added", "sys_B", recarded.clone()),
            )
            .unwrap();
        assert_eq!(systems(&estate, "aa:bb:cc:00:11:22"), None);
        assert_eq!(
            systems(&estate, "aa:bb:cc:00:11:33"),
            Some(json!([{"system": "sys_A"}, {"system": "sys_B"}]))
        );
        estate
            .take(
                "inventory-changes",
                &asset("asset.removed", "sys_A", recarded),
            )
            .unwrap();
        assert_eq!(
            systems(&estate, "aa:bb:cc:00:11:33"),
            Some(json!([{"system": "sys_B"}]))
        );
        assert_eq!(estate.counts.taken, 4);

        // Two items with one address: the first by id is given, whichever
        // was said last, and the other once that one has another.
        let copy = end("itm_0", "Copy", Some("aa:bb:cc:00:11:33"), &[]);
        estate
            .take("inventory-changes", &asset("asset.added", "sys_C", copy))
            .unwrap();
        let label =
            |estate: &Estate| estate.of(&interface("aa:bb:cc:00:11:33")).unwrap()["label"].clone();
        assert_eq!(label(&estate), "Copy");
        let kept = serde_json::to_string(&estate).unwrap();
        assert_eq!(
            label(&serde_json::from_str::<Estate>(&kept).unwrap().restored()),
            "Copy"
        );
        let moved = end("itm_0", "Copy", None, &[]);
        estate
            .take("inventory-changes", &asset("asset.added", "sys_C", moved))
            .unwrap();
        assert_eq!(label(&estate), "Laptop");
    }

    #[test]
    fn what_is_not_understood_is_left_and_what_is_no_line_is_refused() {
        let mut estate = Estate::default();
        // A trailer is the reader's.
        let trailer = json!({"feed": "catalog", "v": 1, "trailer": true, "cursor": "9",
            "count": 0, "more": false});
        assert_eq!(estate.take("catalog", &trailer), Ok(true));
        // A type of event this does not know, a later version, an op it
        // has not heard of, a record with no name.
        let mut other = asset("system.owner_changed", "sys_A", json!({}));
        assert_eq!(estate.take("inventory-changes", &other), Ok(false));
        other["v"] = json!(2);
        assert_eq!(estate.take("inventory-changes", &other), Ok(false));
        let mut odd = catalog("sys_A", "A", None);
        odd["op"] = json!("merge");
        assert_eq!(estate.take("catalog", &odd), Ok(false));
        let mut nameless = catalog("sys_A", "A", None);
        nameless["record"]["name"] = json!(null);
        assert_eq!(estate.take("catalog", &nameless), Ok(false));
        assert_eq!(estate.counts.not_understood, 4);
        assert_eq!(estate.systems(), 0);

        // What is no line of the feed asked for is not gone on with.
        assert!(estate.take("catalog", &json!([1])).is_err());
        assert!(
            estate
                .take("structure", &catalog("sys_A", "A", None))
                .is_err()
        );
        assert!(
            estate
                .take(
                    "findings",
                    &json!({"feed": "findings", "v": 1,
            "op": "upsert", "key": {}, "record": {}})
                )
                .is_err()
        );

        // A system that is retired is still known, as retired.
        estate
            .take("catalog", &catalog("sys_A", "A", None))
            .unwrap();
        let mut retired = catalog("sys_A", "A", None);
        retired["op"] = json!("retire");
        estate.take("catalog", &retired).unwrap();
        estate
            .take(
                "inventory-changes",
                &asset(
                    "asset.added",
                    "sys_A",
                    end("itm_1", "x", Some("aa:bb:cc:00:11:22"), &[]),
                ),
            )
            .unwrap();
        let found = estate.of(&interface("aa:bb:cc:00:11:22")).unwrap();
        assert_eq!(found["systems"][0]["status"], "retired");
        assert_eq!(found["systems"][0]["criticality"], Value::Null);
    }

    #[test]
    fn what_is_kept_is_read_back_and_found_again() {
        let mut estate = Estate::default();
        let hub = end(
            "itm_4KQ2",
            "Basement hub",
            Some("aa:bb:cc:00:11:22"),
            &["sys_07FR"],
        );
        let switch = end("itm_09XD", "Switch", None, &[]);
        estate
            .take(
                "structure",
                &structure("upsert", hub.clone(), switch.clone()),
            )
            .unwrap();
        estate
            .cursors
            .insert("structure".to_string(), "20".to_string());
        let kept = serde_json::to_string(&estate).unwrap();
        let mut back: Estate = serde_json::from_str::<Estate>(&kept).unwrap().restored();
        assert_eq!(back.cursors["structure"], "20");
        assert_eq!(
            back.of(&interface("aa:bb:cc:00:11:22")),
            estate.of(&interface("aa:bb:cc:00:11:22"))
        );
        // And what is read back can be gone on with.
        back.take("structure", &structure("retire", hub, switch))
            .unwrap();
        assert_eq!(back.relations(), 0);
    }
}
