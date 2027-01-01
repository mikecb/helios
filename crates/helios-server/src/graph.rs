//! The behaviour graph as the server holds it (DESIGN 7): the rows of the
//! table of edges in memory, to be asked about.
//!
//! The table is the record. What is here is read from it at every start,
//! and added to as rows are stored, so that a question about one entity is
//! answered without reading the table.

use std::collections::HashSet;
use std::sync::RwLock;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use anyhow::{Context, Result};
use arrow::array::RecordBatch;
use arrow::datatypes::{Fields, SchemaRef};
use futures::StreamExt;
use helios_detect::{Detection, Level, signal};
use helios_graph::baseline::{self, Found, Settings};
use helios_graph::walk::{self, Follow, Way};
use helios_graph::{Direction, Entity, Graph, Outcome, Predicate, Window};
use helios_store::Store;
use serde_json::{Value, json};

/// How many neighbours are given where a question does not say, and at
/// most.
pub const USUAL_NEIGHBOURS: usize = 100;
pub const MOST_NEIGHBOURS: usize = 1_000;

const HOUR: i64 = 3_600_000_000;
/// How far back what was done counts as what can be done again, where a
/// question about what is within reach does not say.
const REACH_BACK: i64 = 90 * 24 * HOUR;

/// How far back what was used counts as carried, where a question about
/// what is shared does not say.
pub(crate) const SHARE_BACK: i64 = 90 * 24 * HOUR;

/// A question about what an entity shares, as it was asked.
#[derive(Default)]
pub struct Sharing<'a> {
    pub entity: Option<&'a str>,
    pub from: Option<&'a str>,
    pub to: Option<&'a str>,
    pub bound: Option<usize>,
    pub limit: Option<usize>,
}

/// What an entity shares that entities rarely share, and with whom
/// (DESIGN 7.1, 7.4): from the things it used, such as the address it
/// came from, those that few others used too.
pub fn shares(edges: &Edges, asked: &Sharing<'_>, now: i64) -> Result<Value, String> {
    use helios_graph::shares::{Ask, MOST_BOUND, USUAL_BOUND, shares_of};
    let entity = Entity::parse(asked.entity.ok_or("entity: which, as user:deploy")?)?;
    let mut window = window(asked.from, asked.to)?;
    if window.from.is_none() {
        window.from = Some(window.to.unwrap_or(now) - SHARE_BACK);
    }
    let bound = match asked.bound {
        None => USUAL_BOUND,
        Some(bound) if (2..=MOST_BOUND).contains(&bound) => bound,
        Some(_) => return Err(format!("bound is from 2 to {MOST_BOUND}")),
    };
    let limit = match asked.limit {
        None => USUAL_NEIGHBOURS,
        Some(limit) if (1..=MOST_NEIGHBOURS).contains(&limit) => limit,
        Some(_) => return Err(format!("limit is from 1 to {MOST_NEIGHBOURS}")),
    };
    let found = edges.with(|graph| shares_of(graph, &entity, Ask { window, bound }, limit));
    serde_json::to_value(found).map_err(|e| e.to_string())
}

/// A question about how one entity acts, as it was asked.
#[derive(Default)]
pub struct Acting<'a> {
    pub entity: Option<&'a str>,
    pub from: Option<&'a str>,
    pub to: Option<&'a str>,
    pub limit: Option<usize>,
}

impl Acting<'_> {
    /// The entity and the time asked about: ninety days, where it does
    /// not say from when, which is as far back as the hour of a thing is
    /// kept.
    fn read(&self, now: i64) -> Result<(Entity, Window), String> {
        let entity = Entity::parse(self.entity.ok_or("entity: which, as user:deploy")?)?;
        let mut window = window(self.from, self.to)?;
        if window.from.is_none() {
            window.from = Some(window.to.unwrap_or(now) - SHARE_BACK);
        }
        Ok((entity, window))
    }
}

/// What an entity did over a time, summed up (DESIGN 7.2): how much, at
/// what hours and on which days, what kinds of thing and how it went.
pub fn profile(edges: &Edges, asked: &Acting<'_>, now: i64) -> Result<Value, String> {
    let (entity, window) = asked.read(now)?;
    let found = edges.with(|graph| helios_graph::profile::profile_of(graph, &entity, window));
    serde_json::to_value(found).map_err(|e| e.to_string())
}

/// Who an entity acts like beyond what its peers do, and who it takes
/// turns with (DESIGN 7.1, 7.4).
pub fn resembles(edges: &Edges, asked: &Acting<'_>, now: i64) -> Result<Value, String> {
    let (entity, window) = asked.read(now)?;
    let limit = match asked.limit {
        None => USUAL_NEIGHBOURS,
        Some(limit) if (1..=MOST_NEIGHBOURS).contains(&limit) => limit,
        Some(_) => return Err(format!("limit is from 1 to {MOST_NEIGHBOURS}")),
    };
    let found =
        edges.with(|graph| helios_graph::profile::resembles_of(graph, &entity, window, limit));
    serde_json::to_value(found).map_err(|e| e.to_string())
}

/// A question about what is within reach, as it was asked.
#[derive(Default)]
pub struct Reaching<'a> {
    /// What was done since then counts. Ninety days, where left out.
    pub from: Option<&'a str>,
    pub depth: Option<usize>,
    pub limit: Option<usize>,
}

/// What entities could get to next (DESIGN 7.1): by what they have done
/// before, by who is left on a host, and by what Nomos says rests on a
/// thing or is connected to it.
pub fn reach(
    edges: &Edges,
    nomos: &crate::nomos::Nomos,
    entities: &[Entity],
    asked: &Reaching<'_>,
    now: i64,
) -> Result<helios_graph::reach::Reach, String> {
    use helios_graph::reach::{Ask, MOST_DEPTH, MOST_REACHED, USUAL_DEPTH, USUAL_REACHED};
    let since = match asked.from {
        None => now - REACH_BACK,
        Some(text) => crate::feeds::parse_time(text).ok_or("from is a date or a time")?,
    };
    let within = |name: &str, given: Option<usize>, usual: usize, most: usize| match given {
        None => Ok(usual),
        Some(given) if (1..=most).contains(&given) => Ok(given),
        Some(_) => Err(format!("{name} is from 1 to {most}")),
    };
    let ask = Ask {
        since: Some(since),
        depth: within("depth", asked.depth, USUAL_DEPTH, MOST_DEPTH)?,
        limit: within("limit", asked.limit, USUAL_REACHED, MOST_REACHED)?,
    };
    Ok(nomos.with_estate(|estate| {
        edges.with(|graph| helios_graph::reach::reach(graph, estate, entities, ask))
    }))
}

/// The entities a question names, with commas between them.
pub fn entities(named: &str) -> Result<Vec<Entity>, String> {
    named
        .split(',')
        .map(|name| Entity::parse(name.trim()))
        .collect()
}

#[derive(Default)]
pub struct Edges {
    graph: RwLock<Graph>,
    /// Rows of the table that are not edges this Helios knows how to read.
    not_edges: AtomicU64,
    tidied: AtomicI64,
    /// The counting baselines, where they are on (DESIGN 9.3).
    baselines: Option<Baselines>,
}

/// The counting baselines as detections: what they judge by, what their
/// signals name them as, and how many each has made since start.
struct Baselines {
    settings: Settings,
    new_edge: Detection,
    unusual_hour: Detection,
    new_edges: AtomicU64,
    unusual_hours: AtomicU64,
}

impl Baselines {
    fn new(settings: Settings) -> Baselines {
        // A baseline's version is what it judges by: change that, and its
        // signals are another version's.
        let detection = |id: &str, title: &str, judged_by: String| Detection {
            id: id.to_string(),
            title: title.to_string(),
            version: signal::version(&format!("{id} 1 {judged_by}")),
            level: Level::Low,
            techniques: Vec::new(),
        };
        Baselines {
            settings,
            new_edge: detection(
                baseline::NEW_EDGE,
                "Something done for the first time, where few have done it or to few",
                format!("learning={} few={}", settings.learning, settings.few),
            ),
            unusual_hour: detection(
                baseline::UNUSUAL_HOUR,
                "Something done at an hour of the day it is not usually done at",
                format!("days={} of={}", settings.days, baseline::PROFILE_DAYS),
            ),
            new_edges: AtomicU64::new(0),
            unusual_hours: AtomicU64::new(0),
        }
    }
}

fn rfc3339(micros: i64) -> Option<String> {
    chrono::DateTime::from_timestamp_micros(micros)
        .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Micros, true))
}

impl Edges {
    /// A graph with nothing in it, judged by the baselines if they are on.
    pub fn new(baselines: Option<Settings>) -> Edges {
        Edges {
            baselines: baselines.map(Baselines::new),
            ..Edges::default()
        }
    }

    /// What the baselines find of rows of the table of edges, as rows of
    /// the table of signals. Asked before the rows are stored, and the
    /// answer is the same if it is asked after: a row told of twice is
    /// judged as it was. `None` where the baselines are off or find nothing.
    pub fn judge(&self, batch: &RecordBatch, schema: &SchemaRef, now: i64) -> Option<RecordBatch> {
        let baselines = self.baselines.as_ref()?;
        let (rows, _) = helios_graph::rows(batch).ok()?;
        let findings = self.graph.read().unwrap().judge(&rows, &baselines.settings);
        if findings.is_empty() {
            return None;
        }
        let made: Vec<signal::Made<'_>> = findings
            .iter()
            .map(|finding| {
                let row = &rows[finding.row];
                let detection = match finding.found {
                    Found::NewEdge { .. } => &baselines.new_edge,
                    Found::UnusualHour { .. } => &baselines.unusual_hour,
                };
                let event = json!({
                    "subject": row.subject.to_string(),
                    "predicate": row.predicate.as_str(),
                    "object": row.object.to_string(),
                    "outcome": row.outcome.as_str(),
                    "count": row.count,
                    "first": rfc3339(row.first),
                    "last": rfc3339(row.last),
                    "said_by": row.derivation,
                    "subject_was": row.subject_was.as_ref().map(Entity::to_string),
                    "object_was": row.object_was.as_ref().map(Entity::to_string),
                    "found": finding.found,
                });
                signal::Made {
                    time: row.first,
                    detection,
                    kind: signal::KIND_BASELINE,
                    dataset: helios_graph::EDGES,
                    event: event.to_string(),
                    entities: vec![row.subject.to_string(), row.object.to_string()],
                }
            })
            .collect();
        match helios_store::conform(&signal::fields(), &signal::made(&made, now), schema) {
            Ok(signals) => {
                for finding in &findings {
                    let counted = match finding.found {
                        Found::NewEdge { .. } => &baselines.new_edges,
                        Found::UnusualHour { .. } => &baselines.unusual_hours,
                    };
                    counted.fetch_add(1, Ordering::Relaxed);
                }
                Some(signals)
            }
            Err(e) => {
                tracing::error!("what the baselines found could not be made signals: {e:#}");
                None
            }
        }
    }

    /// Whether the baselines are on, what they judge by, and what they
    /// have found since start.
    pub fn baselines(&self) -> Value {
        let Some(baselines) = &self.baselines else {
            return json!({"on": false});
        };
        const DAY: i64 = 24 * HOUR;
        json!({
            "on": true,
            "learning_days": baselines.settings.learning / DAY,
            "few": baselines.settings.few,
            "days_seen": baselines.settings.days,
            "of_days": baseline::PROFILE_DAYS,
            "new_edges": baselines.new_edges.load(Ordering::Relaxed),
            "unusual_hours": baselines.unusual_hours.load(Ordering::Relaxed),
        })
    }

    /// Takes rows of the table of edges, as they are stored.
    pub fn take(&self, batch: &RecordBatch) {
        match helios_graph::rows(batch) {
            Ok((rows, not_edges)) => {
                self.not_edges.fetch_add(not_edges, Ordering::Relaxed);
                let mut graph = self.graph.write().unwrap();
                for row in &rows {
                    graph.add(row);
                }
            }
            Err(why) => tracing::error!("rows of edges could not be read into the graph: {why}"),
        }
    }

    /// The graph, to be asked something this does not ask for it.
    pub fn with<R>(&self, ask: impl FnOnce(&Graph) -> R) -> R {
        ask(&self.graph.read().unwrap())
    }

    /// Reads the table of edges, all of it. Returns the rows read.
    pub async fn load(&self, store: &Store, events: &Fields, now: i64) -> Result<u64> {
        let sql = format!("SELECT * FROM {}", helios_graph::EDGES);
        let mut stream = helios_query::query(store, events, &sql, &Default::default())
            .await
            .context("reading the table of edges")?;
        let mut read = 0;
        while let Some(batch) = stream.next().await {
            let batch = batch.context("reading the table of edges")?;
            read += batch.num_rows() as u64;
            self.take(&batch);
        }
        self.tidy(now);
        Ok(read)
    }

    /// Widens what is old enough to be, if that was last done an hour ago.
    pub fn tidy_if_due(&self, now: i64) {
        if now - self.tidied.load(Ordering::Relaxed) >= HOUR {
            self.tidy(now);
        }
    }

    fn tidy(&self, now: i64) {
        self.tidied.store(now, Ordering::Relaxed);
        self.graph.write().unwrap().tidy(now);
    }

    pub fn stats(&self) -> Value {
        let stats = self.graph.read().unwrap().stats();
        json!({
            "entities": stats.entities,
            "edges": stats.edges,
            "stretches": stats.stretches,
            "most_edges": stats.most,
            "edges_not_held": stats.not_held,
            "rows_not_edges": self.not_edges.load(Ordering::Relaxed),
            "hour_profiles": stats.profiles,
            "hour_profiles_not_held": stats.profiles_not_held,
        })
    }

    /// What an entity did and what was done to it. `Err` is what is wrong
    /// with the question.
    pub fn neighbours(&self, asked: &Neighbourhood<'_>) -> Result<Value, String> {
        let entity = Entity::parse(asked.entity.ok_or("entity: which, as host:web-1")?)?;
        let direction = match asked.direction {
            None => Direction::Both,
            Some(word) => {
                Direction::named(word).ok_or("direction is out, in or both".to_string())?
            }
        };
        let outcome = asked.outcome.map(outcome).transpose()?;
        let predicate = asked.predicate.map(predicate).transpose()?;
        let window = window(asked.from, asked.to)?;
        let limit = match asked.limit {
            None => USUAL_NEIGHBOURS,
            Some(limit) if (1..=MOST_NEIGHBOURS).contains(&limit) => limit,
            Some(_) => return Err(format!("limit is from 1 to {MOST_NEIGHBOURS}")),
        };
        let found = self
            .graph
            .read()
            .unwrap()
            .neighbours(&entity, direction, window, outcome, predicate, limit);
        serde_json::to_value(found).map_err(|e| e.to_string())
    }

    /// The entities one did something to, or had something done by, from
    /// a time on: `most` of them at most, the latest.
    pub fn linked(&self, entity: &str, since: i64, most: usize) -> HashSet<String> {
        let Ok(entity) = Entity::parse(entity) else {
            return HashSet::new();
        };
        let window = Window {
            from: Some(since),
            to: None,
        };
        self.graph
            .read()
            .unwrap()
            .neighbours(&entity, Direction::Both, window, None, None, most)
            .neighbours
            .into_iter()
            .map(|neighbour| neighbour.entity)
            .collect()
    }

    /// What followed from an entity, or how it came about (DESIGN 7.4).
    pub fn walk(&self, asked: &Walked<'_>) -> Result<Value, String> {
        let entity = Entity::parse(asked.entity.ok_or("entity: which, as host:web-1")?)?;
        let way = match asked.way {
            None => Way::Forward,
            Some(word) => Way::named(word).ok_or("way is forward or backward".to_string())?,
        };
        let (outcomes, predicates) = (outcomes(asked.outcome)?, predicates(asked.predicate)?);
        let follow = Follow {
            window: window(asked.from, asked.to)?,
            outcomes: &outcomes,
            predicates: &predicates,
            depth: depth(asked.depth)?,
        };
        let limit = match asked.limit {
            None => walk::USUAL_REACHED,
            Some(limit) if (1..=walk::MOST_REACHED).contains(&limit) => limit,
            Some(_) => return Err(format!("limit is from 1 to {}", walk::MOST_REACHED)),
        };
        let found = self
            .graph
            .read()
            .unwrap()
            .walk(&entity, way, &follow, limit);
        let mut answer = serde_json::to_value(found).map_err(|e| e.to_string())?;
        answer["depth"] = json!(follow.depth);
        Ok(answer)
    }

    /// Whether one entity could have reached another by what really
    /// happened, each step later than the last, and how.
    pub fn path(&self, asked: &Walked<'_>) -> Result<Value, String> {
        let subject = Entity::parse(asked.entity.ok_or("subject: which, as address:10.0.0.5")?)?;
        let object = Entity::parse(asked.object.ok_or("object: which, as host:web-1")?)?;
        if subject == object {
            return Err("subject and object are two entities".to_string());
        }
        let (outcomes, predicates) = (outcomes(asked.outcome)?, predicates(asked.predicate)?);
        let follow = Follow {
            window: window(asked.from, asked.to)?,
            outcomes: &outcomes,
            predicates: &predicates,
            depth: depth(asked.depth)?,
        };
        let found = self.graph.read().unwrap().path(&subject, &object, &follow);
        let mut answer = serde_json::to_value(found).map_err(|e| e.to_string())?;
        answer["depth"] = json!(follow.depth);
        Ok(answer)
    }

    /// What one entity did to another.
    pub fn between(
        &self,
        subject: Option<&str>,
        object: Option<&str>,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Value, String> {
        let subject = Entity::parse(subject.ok_or("subject: which, as address:10.0.0.5")?)?;
        let object = Entity::parse(object.ok_or("object: which, as host:web-1")?)?;
        let window = window(from, to)?;
        let between = self
            .graph
            .read()
            .unwrap()
            .between(&subject, &object, window);
        Ok(json!({
            "subject": subject.to_string(),
            "object": object.to_string(),
            "between": between,
        }))
    }
}

/// What an entity has done and had done to it since a time: what worked
/// and what did not, and when each last was. Helios's own check that a
/// request to contain it took (DESIGN 13.4): something contained stops
/// succeeding. `inbound` says whether what was done to it counts too, as
/// it does for a host held off the network and does not for an account.
pub fn since(edges: &Edges, entity: &str, at: i64, inbound: bool) -> Value {
    let Ok(entity) = Entity::parse(entity) else {
        return Value::Null;
    };
    let direction = match inbound {
        true => Direction::Both,
        false => Direction::Out,
    };
    let window = Window {
        from: Some(at),
        to: None,
    };
    let found = edges
        .with(|graph| graph.neighbours(&entity, direction, window, None, None, MOST_NEIGHBOURS));
    let (mut worked, mut refused) = (0u64, 0u64);
    let (mut last_worked, mut last_refused) = (None::<i64>, None::<i64>);
    let mut approximate = false;
    for neighbour in &found.neighbours {
        // A stretch that began before then may hold only what came before.
        if neighbour.last <= at {
            continue;
        }
        approximate |= neighbour.approximate;
        let (count, last) = match neighbour.outcome {
            "succeeded" => (&mut worked, &mut last_worked),
            "failed" | "denied" => (&mut refused, &mut last_refused),
            _ => continue,
        };
        *count += neighbour.count;
        *last = (*last).max(Some(neighbour.last));
    }
    let reading = match (worked, refused) {
        (1.., _) => "still_succeeding",
        (0, 1..) => "only_refused",
        (0, 0) => "nothing_seen",
    };
    json!({
        "known": found.known,
        "succeeded": worked,
        "last_succeeded": last_worked.and_then(rfc3339),
        "refused": refused,
        "last_refused": last_refused.and_then(rfc3339),
        // The counts may take in some of what came just before.
        "approximate": approximate,
        "more": found.more,
        "reading": reading,
    })
}

/// What a name meant at a time, or now. `Err` is what is wrong with the
/// question.
pub fn meant(
    derivations: &crate::derive::Derivations,
    name: Option<&str>,
    at: Option<&str>,
) -> Result<Value, String> {
    let name = Entity::parse(name.ok_or("name: which, as address:10.0.4.17")?)?;
    let at = match at {
        None => chrono::Utc::now().timestamp_micros(),
        Some(text) => crate::feeds::parse_time(text).ok_or("at is a date or a time")?,
    };
    Ok(derivations.meant(&name, at))
}

/// A question about one entity, as it is asked: in words, not yet read.
#[derive(Debug, Default, Clone, Copy)]
pub struct Neighbourhood<'a> {
    pub entity: Option<&'a str>,
    pub direction: Option<&'a str>,
    pub outcome: Option<&'a str>,
    pub predicate: Option<&'a str>,
    pub from: Option<&'a str>,
    pub to: Option<&'a str>,
    pub limit: Option<usize>,
}

/// A walk or a path, as it is asked for: in words, not yet read. A path
/// is from `entity` to `object`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Walked<'a> {
    pub entity: Option<&'a str>,
    pub object: Option<&'a str>,
    pub way: Option<&'a str>,
    /// One, or several with commas between.
    pub outcome: Option<&'a str>,
    pub predicate: Option<&'a str>,
    pub from: Option<&'a str>,
    pub to: Option<&'a str>,
    pub depth: Option<usize>,
    pub limit: Option<usize>,
}

fn depth(asked: Option<usize>) -> Result<usize, String> {
    match asked {
        None => Ok(walk::USUAL_DEPTH),
        Some(depth) if (1..=walk::MOST_DEPTH).contains(&depth) => Ok(depth),
        Some(_) => Err(format!("depth is from 1 to {}", walk::MOST_DEPTH)),
    }
}

fn several<T>(words: Option<&str>, one: fn(&str) -> Result<T, String>) -> Result<Vec<T>, String> {
    match words {
        None => Ok(Vec::new()),
        Some(words) => words.split(',').map(|word| one(word.trim())).collect(),
    }
}

fn outcomes(words: Option<&str>) -> Result<Vec<Outcome>, String> {
    several(words, outcome)
}

fn predicates(words: Option<&str>) -> Result<Vec<Predicate>, String> {
    several(words, predicate)
}

fn outcome(word: &str) -> Result<Outcome, String> {
    Outcome::named(word).ok_or_else(|| {
        let all: Vec<&str> = Outcome::ALL.iter().map(|o| o.as_str()).collect();
        format!("outcome is one of {}", all.join(", "))
    })
}

fn predicate(word: &str) -> Result<Predicate, String> {
    Predicate::named(word).ok_or_else(|| {
        let all: Vec<&str> = Predicate::ALL.iter().map(|p| p.as_str()).collect();
        format!("predicate is one of {}", all.join(", "))
    })
}

fn window(from: Option<&str>, to: Option<&str>) -> Result<Window, String> {
    let read = |name: &str, text: Option<&str>| match text {
        None => Ok(None),
        Some(text) => crate::feeds::parse_time(text)
            .map(Some)
            .ok_or_else(|| format!("{name} is a date or a time")),
    };
    let window = Window {
        from: read("from", from)?,
        to: read("to", to)?,
    };
    if let (Some(from), Some(to)) = (window.from, window.to)
        && from >= to
    {
        return Err("from is before to".to_string());
    }
    Ok(window)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held() -> Edges {
        let edges = Edges::default();
        let row = |subject: &str, time: i64, outcome| helios_graph::Row {
            time,
            within: 60_000_000,
            subject: Entity::parse(subject).unwrap(),
            predicate: Predicate::AuthenticatedTo,
            object: Entity::parse("host:web-1").unwrap(),
            outcome,
            count: 2,
            first: time,
            last: time + 1,
            derivation: "sshd/address_to_host".to_string(),
            version: "0".repeat(16),
            reads: "[\"sshd\"]".to_string(),
            uid: format!("{subject}{time}"),
            subject_was: None,
            object_was: None,
        };
        // 2026-12-29T00:10:00Z and a minute later.
        let at = 1_798_503_000_000_000;
        let rows = [
            row("address:10.0.0.5", at, Outcome::Succeeded),
            row("address:203.0.113.1", at + 60_000_000, Outcome::Failed),
        ];
        edges.take(&helios_graph::batch(&rows).unwrap());
        edges
    }

    #[test]
    fn the_table_s_name_is_one_the_store_keeps() {
        assert_eq!(helios_graph::EDGES, helios_store::EDGES);
        assert!(helios_store::RESERVED.contains(&helios_graph::EDGES));
    }

    #[test]
    fn a_walk_is_answered_or_said_to_be_wrong() {
        let edges = held();
        let back = edges
            .walk(&Walked {
                entity: Some("host:web-1"),
                way: Some("backward"),
                outcome: Some("succeeded, failed"),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(back["way"], "backward");
        assert_eq!(back["depth"], 4);
        assert_eq!(back["steps"].as_array().unwrap().len(), 2);
        assert_eq!(back["steps"][0]["subject"], "address:203.0.113.1");
        assert_eq!(back["steps"][0]["at"], "2026-12-29T00:11:00.000001Z");
        let worked = edges
            .walk(&Walked {
                entity: Some("host:web-1"),
                way: Some("backward"),
                outcome: Some("succeeded"),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(worked["steps"].as_array().unwrap().len(), 1);
        let path = edges
            .path(&Walked {
                entity: Some("address:10.0.0.5"),
                object: Some("host:web-1"),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(path["found"], true);
        assert_eq!(path["steps"][0]["predicate"], "authenticated_to");
        for (asked, says) in [
            (Walked::default(), "entity: which"),
            (
                Walked {
                    entity: Some("host:web-1"),
                    way: Some("sideways"),
                    ..Default::default()
                },
                "way is forward or backward",
            ),
            (
                Walked {
                    entity: Some("host:web-1"),
                    depth: Some(9),
                    ..Default::default()
                },
                "depth is from 1 to 8",
            ),
            (
                Walked {
                    entity: Some("host:web-1"),
                    limit: Some(0),
                    ..Default::default()
                },
                "limit is from 1 to 1000",
            ),
            (
                Walked {
                    entity: Some("host:web-1"),
                    outcome: Some("succeeded,won"),
                    ..Default::default()
                },
                "outcome is one of",
            ),
            (
                Walked {
                    entity: Some("host:web-1"),
                    predicate: Some("poked"),
                    ..Default::default()
                },
                "predicate is one of",
            ),
        ] {
            let why = edges.walk(&asked).unwrap_err();
            assert!(why.contains(says), "{why}");
        }
        let same = Walked {
            entity: Some("host:web-1"),
            object: Some("host:WEB-1"),
            ..Default::default()
        };
        assert!(edges.path(&same).unwrap_err().contains("two entities"));
    }

    #[test]
    fn a_question_is_answered_or_said_to_be_wrong() {
        let edges = held();
        let all = edges
            .neighbours(&Neighbourhood {
                entity: Some("host:WEB-1"),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(all["known"], true);
        assert_eq!(all["neighbours"].as_array().unwrap().len(), 2);
        assert_eq!(all["neighbours"][0]["entity"], "address:203.0.113.1");
        assert_eq!(all["neighbours"][0]["first"], "2026-12-29T00:11:00.000000Z");

        let failed = edges
            .neighbours(&Neighbourhood {
                entity: Some("host:web-1"),
                direction: Some("in"),
                outcome: Some("failed"),
                from: Some("2026-12-29"),
                to: Some("2026-12-30T00:00:00Z"),
                limit: Some(5),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(failed["neighbours"].as_array().unwrap().len(), 1);

        let wrong = |asked: Neighbourhood<'_>| edges.neighbours(&asked).unwrap_err();
        let of = Neighbourhood {
            entity: Some("host:web-1"),
            ..Default::default()
        };
        assert!(wrong(Neighbourhood::default()).contains("entity"));
        assert!(
            wrong(Neighbourhood {
                entity: Some("web-1"),
                ..of
            })
            .contains("kind:name")
        );
        assert_eq!(
            wrong(Neighbourhood {
                direction: Some("up"),
                ..of
            }),
            "direction is out, in or both"
        );
        assert!(
            wrong(Neighbourhood {
                outcome: Some("worked"),
                ..of
            })
            .contains("succeeded, failed, denied, unknown")
        );
        assert!(
            wrong(Neighbourhood {
                predicate: Some("poked"),
                ..of
            })
            .contains("authenticated_to")
        );
        assert_eq!(
            wrong(Neighbourhood {
                from: Some("yesterday"),
                ..of
            }),
            "from is a date or a time"
        );
        assert_eq!(
            wrong(Neighbourhood {
                from: Some("2026-12-30"),
                to: Some("2026-12-29"),
                ..of
            }),
            "from is before to"
        );
        assert_eq!(
            wrong(Neighbourhood {
                limit: Some(0),
                ..of
            }),
            "limit is from 1 to 1000"
        );

        let between = edges
            .between(Some("address:10.0.0.5"), Some("host:web-1"), None, None)
            .unwrap();
        assert_eq!(between["between"][0]["count_ever"], 2);
        assert_eq!(between["between"][0]["subjects_of_object"], 2);
        assert!(edges.between(None, Some("host:web-1"), None, None).is_err());
        assert_eq!(edges.stats()["edges"], 2);
    }
}
