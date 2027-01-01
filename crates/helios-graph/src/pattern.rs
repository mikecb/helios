//! Graph patterns (DESIGN 9.2): conditions on the behaviour graph, written
//! in Rego as Nomos writes its norms.
//!
//! A pattern is one file. Its `# METADATA` comment says which edges it is
//! about and the questions it needs answered, and its rule `signal` says
//! what is wrong, given the answers:
//!
//! ```text
//! # METADATA
//! # title: An address is let in after being refused at several hosts
//! # custom:
//! #   helios:
//! #     select: {predicate: authenticated_to, subject: address, outcome: succeeded}
//! #     needs:
//! #       refused: {ask: neighbours, of: subject, direction: out,
//! #                 outcome: [failed, denied], within: 1h}
//! #     severity: medium
//! package helios.patterns.sshd.let_in_after_refusals
//!
//! signal contains found if {
//!     count(input.answers.refused.neighbours) >= 3
//!     found := {"reason": "let in after being refused at three hosts or more"}
//! }
//! ```
//!
//! Rego reads a document and not a graph, and cannot recurse. So no rule
//! is given the graph: when an edge a pattern selects is told of, Helios
//! asks the questions the pattern declares, each bounded in time and in
//! size, and hands the rule the edge and the answers. The rule states the
//! expectation; the traversal is not its author's problem.
//!
//! Undefined is not unknown. The rule cannot know that an answer was cut
//! short or that Nomos has not been read; Helios does, and says so beside
//! whatever the rule found (Nomos 7.4).

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::graph::{Direction, Graph, Window};
use crate::walk::{Follow, MOST_DEPTH, Way};
use crate::{Entity, Estate, Kind, Outcome, Predicate, Row};

/// Where a pack keeps its patterns.
pub const DIR: &str = "patterns";
/// The beginning of every pattern's package.
pub const PACKAGE: &str = "helios.patterns.";
/// The rule of a pattern that says what it found.
const RULE: &str = "signal";
/// The most questions one pattern asks of each edge.
const MOST_NEEDS: usize = 8;
/// How many neighbours or steps an answer holds unless the pattern says,
/// and at most.
const USUAL_ANSWER: usize = 50;
const MOST_ANSWER: usize = 200;
const USUAL_DEPTH: usize = 3;
/// The longest a question looks back, or forward.
const SECOND: i64 = 1_000_000;
const DAY: i64 = 24 * 3600 * SECOND;
const LONGEST: i64 = 30 * DAY;
/// How far back a pattern on a schedule looks unless it says, and at
/// most; how often it is asked unless it says, and the least and most.
pub const USUAL_OVER: i64 = 90 * DAY;
pub const LONGEST_OVER: i64 = 400 * DAY;
pub const USUAL_EVERY: i64 = DAY;
pub const LEAST_EVERY: i64 = 3600 * SECOND;
/// The most things a pattern on a schedule is asked about at one time.
pub const MOST_ABOUT: usize = 20_000;
/// How long a rule may take over one edge.
const TIME_LIMIT: Duration = Duration::from_millis(100);
/// The most one edge is found to be, and the longest a reason is kept at.
const MOST_SIGNALS: usize = 8;
const LONGEST_REASON: usize = 512;
const MOST_ENTITIES: usize = 8;

/// One word, or several.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum Words {
    One(String),
    Several(Vec<String>),
}

impl Default for Words {
    fn default() -> Words {
        Words::Several(Vec::new())
    }
}

impl Words {
    fn read<T>(
        &self,
        what: &str,
        named: fn(&str) -> Option<T>,
        all: &[&str],
    ) -> Result<Vec<T>, String> {
        let words = match self {
            Words::One(word) => std::slice::from_ref(word),
            Words::Several(words) => words.as_slice(),
        };
        words
            .iter()
            .map(|word| {
                named(word)
                    .ok_or_else(|| format!("{what}: {word:?} is not one of {}", all.join(", ")))
            })
            .collect()
    }
}

fn predicates(words: &Words) -> Result<Vec<Predicate>, String> {
    let all: Vec<&str> = Predicate::ALL.iter().map(|p| p.as_str()).collect();
    words.read("predicate", Predicate::named, &all)
}

fn outcomes(words: &Words) -> Result<Vec<Outcome>, String> {
    let all: Vec<&str> = Outcome::ALL.iter().map(|o| o.as_str()).collect();
    words.read("outcome", Outcome::named, &all)
}

fn kinds(what: &str, words: &Words) -> Result<Vec<Kind>, String> {
    let all: Vec<&str> = Kind::ALL.iter().map(|k| k.as_str()).collect();
    words.read(what, Kind::named, &all)
}

#[derive(Debug, Deserialize)]
struct Metadata {
    title: String,
    #[serde(default)]
    description: String,
    custom: Custom,
}

#[derive(Debug, Deserialize)]
struct Custom {
    helios: Declared,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Declared {
    #[serde(default)]
    select: Selected,
    #[serde(default)]
    needs: BTreeMap<String, Asked>,
    about: Option<String>,
    over: Option<String>,
    every: Option<String>,
    severity: String,
    #[serde(default)]
    techniques: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selected {
    #[serde(default)]
    predicate: Words,
    #[serde(default)]
    subject: Words,
    #[serde(default)]
    object: Words,
    #[serde(default)]
    outcome: Words,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Asked {
    ask: String,
    of: Option<String>,
    direction: Option<String>,
    way: Option<String>,
    #[serde(default)]
    outcome: Words,
    #[serde(default)]
    predicate: Words,
    within: Option<String>,
    depth: Option<usize>,
    limit: Option<usize>,
}

/// Which edges a pattern is about. Any, where a list is empty.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Select {
    pub predicates: Vec<Predicate>,
    pub subjects: Vec<Kind>,
    pub objects: Vec<Kind>,
    pub outcomes: Vec<Outcome>,
}

/// An end of the edge a pattern is judging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    Subject,
    Object,
}

/// A question a pattern needs answered of each edge it selects.
#[derive(Debug, Clone, PartialEq)]
pub enum Need {
    /// What one end did, or had done to it, in the time up to the edge.
    Neighbours {
        of: End,
        direction: Direction,
        outcomes: Vec<Outcome>,
        predicates: Vec<Predicate>,
        within: i64,
        limit: usize,
    },
    /// What the subject did to the object before.
    Between,
    /// What led to one end, or followed from it, each step in order.
    Walk {
        of: End,
        way: Way,
        outcomes: Vec<Outcome>,
        predicates: Vec<Predicate>,
        within: i64,
        depth: usize,
        limit: usize,
    },
    /// What Nomos says of the two ends, and of what is between them.
    Nomos,
}

/// `90s`, `10m`, `1h`, `7d`: microseconds, thirty days at most.
fn length(text: &str) -> Result<i64, String> {
    span(text, SECOND, LONGEST, "1s to 30d")
}

/// A length of time between two others.
fn span(text: &str, least: i64, most: i64, said: &str) -> Result<i64, String> {
    let wrong = || format!("{text:?} is not a length of time, as 90s, 10m, 1h or 7d");
    let (number, unit) = text.split_at(text.len().saturating_sub(1));
    let unit = match unit {
        "s" => SECOND,
        "m" => 60 * SECOND,
        "h" => 3600 * SECOND,
        "d" => 24 * 3600 * SECOND,
        _ => return Err(wrong()),
    };
    let number: i64 = number.parse().map_err(|_| wrong())?;
    match number.checked_mul(unit) {
        Some(length) if (least..=most).contains(&length) => Ok(length),
        _ => Err(format!("{text:?} is not from {said}")),
    }
}

/// What a pattern on a schedule is asked about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum About {
    /// Each ring that stands.
    Ring,
    /// Each entity of a kind that did anything in the time looked back
    /// over.
    Kind(Kind),
}

impl About {
    pub fn as_str(&self) -> &'static str {
        match self {
            About::Ring => "ring",
            About::Kind(kind) => kind.as_str(),
        }
    }
}

/// When a pattern is asked, where that is by the clock and not of each
/// edge (DESIGN 9.7): about what, how far back, and how often.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Schedule {
    pub about: About,
    pub over: i64,
    pub every: i64,
}

/// A ring, as a pattern on a schedule is told of it.
#[derive(Debug, Clone, PartialEq)]
pub struct Ring {
    /// As `ring:7`.
    pub name: String,
    /// Each member, and when it became one, where that is known.
    pub members: Vec<(Entity, Option<i64>)>,
    /// The ties between its members, as the search found them.
    pub bonds: Value,
    pub marks: Vec<String>,
}

/// One thing a pattern on a schedule found.
#[derive(Debug, Clone, PartialEq)]
pub struct Said {
    pub reason: String,
    /// What it is about, first: a ring by its name, or an entity. Then
    /// any others the rule named.
    pub entities: Vec<String>,
    pub said: Value,
}

impl Asked {
    fn need(&self) -> Result<Need, String> {
        let unused = |names: &[(&str, bool)]| {
            names
                .iter()
                .find(|(_, given)| *given)
                .map_or(Ok(()), |(name, _)| {
                    Err(format!("{name} means nothing to ask: {}", self.ask))
                })
        };
        let of = || match self.of.as_deref() {
            Some("subject") => Ok(End::Subject),
            Some("object") => Ok(End::Object),
            _ => Err("of: subject or object".to_string()),
        };
        let within = || length(self.within.as_deref().ok_or("within: how long, as 10m")?);
        let limit = match self.limit {
            None => USUAL_ANSWER,
            Some(limit) if (1..=MOST_ANSWER).contains(&limit) => limit,
            Some(_) => return Err(format!("limit is from 1 to {MOST_ANSWER}")),
        };
        let given = |words: &Words| !matches!(words, Words::Several(none) if none.is_empty());
        match self.ask.as_str() {
            "neighbours" => {
                unused(&[("way", self.way.is_some()), ("depth", self.depth.is_some())])?;
                let direction = match self.direction.as_deref() {
                    None => Direction::Both,
                    Some(word) => Direction::named(word).ok_or("direction: out, in or both")?,
                };
                Ok(Need::Neighbours {
                    of: of()?,
                    direction,
                    outcomes: outcomes(&self.outcome)?,
                    predicates: predicates(&self.predicate)?,
                    within: within()?,
                    limit,
                })
            }
            "walk" => {
                unused(&[("direction", self.direction.is_some())])?;
                let way = match self.way.as_deref() {
                    None => Way::Backward,
                    Some(word) => Way::named(word).ok_or("way: forward or backward")?,
                };
                let depth = match self.depth {
                    None => USUAL_DEPTH,
                    Some(depth) if (1..=MOST_DEPTH).contains(&depth) => depth,
                    Some(_) => return Err(format!("depth is from 1 to {MOST_DEPTH}")),
                };
                Ok(Need::Walk {
                    of: of()?,
                    way,
                    outcomes: outcomes(&self.outcome)?,
                    predicates: predicates(&self.predicate)?,
                    within: within()?,
                    depth,
                    limit,
                })
            }
            "between" | "nomos" => {
                unused(&[
                    ("of", self.of.is_some()),
                    ("direction", self.direction.is_some()),
                    ("way", self.way.is_some()),
                    ("outcome", given(&self.outcome)),
                    ("predicate", given(&self.predicate)),
                    ("within", self.within.is_some()),
                    ("depth", self.depth.is_some()),
                    ("limit", self.limit.is_some()),
                ])?;
                Ok(match self.ask.as_str() {
                    "between" => Need::Between,
                    _ => Need::Nomos,
                })
            }
            other => Err(format!(
                "ask: {other:?} is not one of neighbours, between, walk, nomos"
            )),
        }
    }
}

/// One thing a pattern found of an edge.
#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    pub reason: String,
    /// The entities it is about: the two ends of the edge, unless the rule
    /// names others.
    pub entities: Vec<Entity>,
    /// Everything the rule said, as it said it.
    pub said: Value,
}

/// What a pattern made of an edge. Three-valued: it found something; it
/// found nothing and every answer was whole; or it found nothing and
/// `unknown` says why that is not a pass.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Verdict {
    pub found: Vec<Found>,
    pub unknown: Vec<String>,
}

/// A pattern: what it declares, and its rule ready to run.
pub struct Pattern {
    /// The pack it is in, and its file's name without the ending.
    pub pack: String,
    pub name: String,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub techniques: Vec<String>,
    pub select: Select,
    pub needs: Vec<(String, Need)>,
    /// Where it is asked by the clock, and not of each edge.
    pub schedule: Option<Schedule>,
    /// Its whole text.
    pub source: String,
    rule: String,
    engine: Mutex<regorus::Engine>,
}

impl std::fmt::Debug for Pattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Pattern({})", self.id())
    }
}

/// The comment a pattern begins with, without its `#`s: what follows the
/// line `# METADATA`, to the first line that is not a comment.
fn metadata(source: &str) -> Result<String, String> {
    let mut lines = source.lines().skip_while(|line| line.trim().is_empty());
    if lines.next().map(str::trim_end) != Some("# METADATA") {
        return Err("a pattern begins with the line `# METADATA`".to_string());
    }
    let mut yaml = String::new();
    for line in lines {
        let Some(said) = line.strip_prefix('#') else {
            break;
        };
        yaml.push_str(said.strip_prefix(' ').unwrap_or(said));
        yaml.push('\n');
    }
    Ok(yaml)
}

/// The package a pattern's text declares.
fn package(source: &str) -> Option<&str> {
    source
        .lines()
        .find_map(|line| line.trim().strip_prefix("package "))
        .map(str::trim)
}

fn seconds(micros: i64) -> i64 {
    micros.div_euclid(SECOND)
}

impl Pattern {
    /// Reads a pattern's text. `Err` says what is wrong with it.
    pub fn read(pack: &str, name: &str, source: &str) -> Result<Pattern, String> {
        let read: Metadata = serde_yaml_ng::from_str(&metadata(source)?)
            .map_err(|e| format!("its metadata: {e}"))?;
        let declared = read.custom.helios;
        if !["informational", "low", "medium", "high", "critical"]
            .contains(&declared.severity.as_str())
        {
            return Err(format!(
                "severity: {:?} is not informational, low, medium, high or critical",
                declared.severity
            ));
        }
        if read.title.trim().is_empty() {
            return Err("it has no title".to_string());
        }
        let select = Select {
            predicates: predicates(&declared.select.predicate)
                .map_err(|e| format!("select: {e}"))?,
            subjects: kinds("subject", &declared.select.subject)
                .map_err(|e| format!("select: {e}"))?,
            objects: kinds("object", &declared.select.object)
                .map_err(|e| format!("select: {e}"))?,
            outcomes: outcomes(&declared.select.outcome).map_err(|e| format!("select: {e}"))?,
        };
        if declared.needs.len() > MOST_NEEDS {
            return Err(format!("it asks more than {MOST_NEEDS} questions"));
        }
        let mut needs = Vec::new();
        for (called, asked) in &declared.needs {
            let plain = !called.is_empty()
                && called
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
            if !plain {
                return Err(format!("needs: {called:?} is not a name of a-z, 0-9 and _"));
            }
            needs.push((
                called.clone(),
                asked.need().map_err(|e| format!("needs.{called}: {e}"))?,
            ));
        }
        let schedule = match &declared.about {
            None => {
                if declared.over.is_some() || declared.every.is_some() {
                    return Err(
                        "over and every are for a pattern that says what it is `about`".to_string(),
                    );
                }
                None
            }
            Some(about) => {
                if select != Select::default() || !needs.is_empty() {
                    return Err(
                        "a pattern that is `about` something is asked by the clock, \
                                and has no `select` or `needs`: they are of an edge"
                            .to_string(),
                    );
                }
                let about = match about.as_str() {
                    "ring" => About::Ring,
                    kind => About::Kind(Kind::named(kind).ok_or_else(|| {
                        format!("about: {kind:?} is not ring, or a kind of entity")
                    })?),
                };
                let over = match &declared.over {
                    None => USUAL_OVER,
                    Some(text) => span(text, DAY, LONGEST_OVER, "1d to 400d")
                        .map_err(|e| format!("over: {e}"))?,
                };
                let every = match &declared.every {
                    None => USUAL_EVERY,
                    Some(text) => span(text, LEAST_EVERY, LONGEST, "1h to 30d")
                        .map_err(|e| format!("every: {e}"))?,
                };
                Some(Schedule { about, over, every })
            }
        };
        let package = package(source).ok_or("it declares no package")?;
        if !package.starts_with(PACKAGE) || package.len() == PACKAGE.len() {
            return Err(format!(
                "its package is {package}, and a pattern's begins {PACKAGE}"
            ));
        }
        let mut engine = regorus::Engine::new();
        engine.set_execution_timer_config(regorus::utils::limits::ExecutionTimerConfig {
            limit: TIME_LIMIT,
            check_interval: NonZeroU32::new(64).expect("not zero"),
        });
        engine
            .add_policy(format!("{pack}/{name}.rego"), source.to_string())
            .map_err(|e| format!("its Rego: {e}"))?;
        let pattern = Pattern {
            pack: pack.to_string(),
            name: name.to_string(),
            title: read.title,
            description: read.description,
            severity: declared.severity,
            techniques: declared.techniques,
            select,
            needs,
            schedule,
            source: source.to_string(),
            rule: format!("data.{package}.{RULE}"),
            engine: Mutex::new(engine),
        };
        // A rule that is not there is found out now and not at the first
        // edge.
        pattern
            .run(&json!({}))
            .map_err(|e| format!("its rule `{RULE}`: {e}"))?;
        Ok(pattern)
    }

    /// `pack/name`: what its signals name it as.
    pub fn id(&self) -> String {
        format!("{}/{}", self.pack, self.name)
    }

    /// Gives the rule what a deployment says of itself, as
    /// `data.deployment`: its decoys, its own lists.
    pub fn with_deployment(self, said: &Value) -> Result<Pattern, String> {
        self.engine
            .lock()
            .unwrap()
            .add_data(regorus::Value::from(json!({"deployment": said})))
            .map_err(|e| format!("what the deployment says: {e}"))?;
        Ok(self)
    }

    /// Whether an edge is one the pattern is about.
    pub fn selects(&self, row: &Row) -> bool {
        fn any<T: PartialEq>(of: &[T], is: &T) -> bool {
            of.is_empty() || of.contains(is)
        }
        let select = &self.select;
        self.schedule.is_none()
            && any(&select.predicates, &row.predicate)
            && any(&select.subjects, &row.subject.kind)
            && any(&select.objects, &row.object.kind)
            && any(&select.outcomes, &row.outcome)
    }

    /// What the rule is handed for an edge: the edge, its two ends, and
    /// the answer to each question the pattern declares, from the graph as
    /// it is and from what Nomos last said (`None` where Nomos is not
    /// read). With it, why finding nothing would not be a pass. Every time
    /// in it is whole seconds since 1970, to be compared and taken from
    /// one another.
    pub fn input(&self, graph: &Graph, row: &Row, estate: Option<&Estate>) -> (Value, Vec<String>) {
        let mut unknown = Vec::new();
        let stats = graph.stats();
        if stats.not_held > 0 {
            unknown.push(format!(
                "{} edges are not held in memory, and no answer takes them in",
                stats.not_held
            ));
        }
        let end = |of: End| match of {
            End::Subject => &row.subject,
            End::Object => &row.object,
        };
        let mut answers = serde_json::Map::new();
        for (called, need) in &self.needs {
            let answer = match need {
                Need::Neighbours {
                    of,
                    direction,
                    outcomes,
                    predicates,
                    within,
                    limit,
                } => {
                    let window = Window {
                        from: Some(row.first.saturating_sub(*within)),
                        to: Some(row.last.saturating_add(1)),
                    };
                    let found = graph.neighbours_of(
                        end(*of),
                        *direction,
                        window,
                        outcomes,
                        predicates,
                        *limit,
                    );
                    if found.more {
                        unknown.push(format!("{called}: there were more than {limit}"));
                    }
                    let neighbours: Vec<Value> = found
                        .neighbours
                        .iter()
                        .map(|n| {
                            json!({
                                "entity": n.entity,
                                "direction": n.direction,
                                "predicate": n.predicate,
                                "outcome": n.outcome,
                                "count": n.count,
                                "first": seconds(n.first),
                                "last": seconds(n.last),
                                "first_ever": seconds(n.first_ever),
                                "approximate": n.approximate,
                            })
                        })
                        .collect();
                    json!({"more": found.more, "neighbours": neighbours})
                }
                Need::Between => {
                    // Before this stretch of it: the edge itself is not
                    // its own history.
                    let window = Window {
                        from: None,
                        to: Some(row.first),
                    };
                    let before: Vec<Value> = graph
                        .between(&row.subject, &row.object, window)
                        .iter()
                        .filter(|b| b.count > 0)
                        .map(|b| {
                            json!({
                                "predicate": b.predicate,
                                "outcome": b.outcome,
                                "count": b.count,
                                "first": b.first.map(seconds),
                                "last": b.last.map(seconds),
                                "approximate": b.approximate,
                                "subjects_of_object": b.subjects_of_object,
                                "objects_of_subject": b.objects_of_subject,
                            })
                        })
                        .collect();
                    json!({"before": before})
                }
                Need::Walk {
                    of,
                    way,
                    outcomes,
                    predicates,
                    within,
                    depth,
                    limit,
                } => {
                    let window = match way {
                        Way::Backward => Window {
                            from: Some(row.first.saturating_sub(*within)),
                            to: Some(row.first.saturating_add(1)),
                        },
                        Way::Forward => Window {
                            from: Some(row.first),
                            to: Some(row.first.saturating_add(*within)),
                        },
                    };
                    let follow = Follow {
                        window,
                        outcomes,
                        predicates,
                        depth: *depth,
                    };
                    let found = graph.walk(end(*of), *way, &follow, *limit);
                    if found.more {
                        unknown.push(format!("{called}: the walk reached more than it gave"));
                    }
                    let steps: Vec<Value> = found
                        .steps
                        .iter()
                        .map(|step| {
                            json!({
                                "depth": step.depth,
                                "subject": step.subject,
                                "predicate": step.predicate,
                                "object": step.object,
                                "outcome": step.outcome,
                                "at": seconds(step.at),
                                "approximate": step.approximate,
                            })
                        })
                        .collect();
                    json!({"more": found.more, "deeper": found.deeper, "steps": steps})
                }
                Need::Nomos => {
                    let of = |entity: &Entity| estate.and_then(|estate| estate.of(entity));
                    let (subject, object) = (of(&row.subject), of(&row.object));
                    let related =
                        estate.and_then(|estate| estate.related(&row.subject, &row.object));
                    match (estate.is_some(), subject.is_some() && object.is_some()) {
                        (false, _) => unknown.push(format!("{called}: Nomos is not read")),
                        (true, false) => unknown.push(format!(
                            "{called}: Nomos publishes nothing that one of the two can be \
                             matched by"
                        )),
                        (true, true) => {}
                    }
                    json!({
                        "read": estate.is_some(),
                        "subject": subject,
                        "object": object,
                        "related": related,
                    })
                }
            };
            answers.insert(called.clone(), answer);
        }
        let about = |entity: &Entity| {
            let seen = graph.neighbours(entity, Direction::Both, Window::default(), None, None, 1);
            json!({
                "entity": entity.to_string(),
                "kind": entity.kind.as_str(),
                "name": entity.name,
                "first_seen": seen.first_seen.map(seconds),
            })
        };
        let input = json!({
            "edge": {
                "subject": row.subject.to_string(),
                "predicate": row.predicate.as_str(),
                "object": row.object.to_string(),
                "outcome": row.outcome.as_str(),
                "count": row.count,
                "first": seconds(row.first),
                "last": seconds(row.last),
                "said_by": row.derivation,
                "subject_was": row.subject_was.as_ref().map(Entity::to_string),
                "object_was": row.object_was.as_ref().map(Entity::to_string),
            },
            "subject": about(&row.subject),
            "object": about(&row.object),
            "answers": answers,
        });
        (input, unknown)
    }

    fn run(&self, input: &Value) -> Result<Vec<Value>, String> {
        let mut engine = self.engine.lock().unwrap();
        engine.set_input(regorus::Value::from(input.clone()));
        let said = engine
            .eval_rule(self.rule.clone())
            .map_err(|e| e.to_string())?;
        if said == regorus::Value::Undefined {
            return Ok(Vec::new());
        }
        let said: Value = said
            .to_json_str()
            .map_err(|e| e.to_string())
            .and_then(|text| serde_json::from_str(&text).map_err(|e| e.to_string()))?;
        match said {
            Value::Array(found) => Ok(found),
            _ => Err(format!(
                "`{RULE}` is not a set: write `{RULE} contains found if`"
            )),
        }
    }

    /// What a pattern on a schedule is handed of a ring: the ring, each
    /// member with what it did in the time looked back over, the ties
    /// between them and the marks. Every time is whole seconds since 1970.
    pub fn input_of_ring(&self, graph: &Graph, ring: &Ring, now: i64) -> Value {
        let over = self.schedule.map_or(USUAL_OVER, |schedule| schedule.over);
        let window = Window {
            from: Some(now - over),
            to: None,
        };
        let members: Vec<Value> = ring
            .members
            .iter()
            .map(|(entity, since)| {
                json!({
                    "entity": entity.to_string(),
                    "kind": entity.kind.as_str(),
                    "name": entity.name,
                    "since": since.map(seconds),
                    "profile": profile(graph, entity, window),
                })
            })
            .collect();
        json!({
            "about": "ring",
            "now": seconds(now),
            "over": seconds(over),
            "ring": {
                "name": ring.name,
                "members": members,
                "bonds": ring.bonds,
                "marks": ring.marks,
            },
        })
    }

    /// What a pattern on a schedule is handed of an entity: what it did
    /// in the time looked back over, what it shares that few share, and
    /// the rings it is in.
    pub fn input_of_entity(
        &self,
        graph: &Graph,
        entity: &Entity,
        rings: &[String],
        now: i64,
    ) -> Value {
        let over = self.schedule.map_or(USUAL_OVER, |schedule| schedule.over);
        let window = Window {
            from: Some(now - over),
            to: None,
        };
        let ask = crate::shares::Ask {
            window,
            bound: crate::shares::USUAL_BOUND,
        };
        let shares = crate::shares::shares_of(graph, entity, ask, USUAL_ANSWER);
        let shares: Vec<Value> = shares
            .shares
            .iter()
            .map(|shared| {
                let through: Vec<Value> = shared
                    .through
                    .iter()
                    .map(|through| {
                        json!({
                            "observable": through.observable,
                            "carriers": through.carriers,
                            "weight": through.weight,
                        })
                    })
                    .collect();
                json!({"with": shared.with, "weight": shared.weight, "through": through})
            })
            .collect();
        json!({
            "about": entity.kind.as_str(),
            "now": seconds(now),
            "over": seconds(over),
            "entity": entity.to_string(),
            "kind": entity.kind.as_str(),
            "name": entity.name,
            "profile": profile(graph, entity, window),
            "shares": shares,
            "rings": rings,
        })
    }

    /// The entities a pattern on a schedule is asked about, where it is
    /// about a kind: those of the kind that did anything in the time
    /// looked back over, in the order of their names. With whether there
    /// were more than are asked about at one time.
    pub fn about_entities(&self, graph: &Graph, now: i64) -> (Vec<Entity>, bool) {
        let Some(Schedule {
            about: About::Kind(kind),
            over,
            ..
        }) = self.schedule
        else {
            return (Vec::new(), false);
        };
        let mut all = graph.active(kind, now - over);
        all.sort();
        let more = all.len() > MOST_ABOUT;
        all.truncate(MOST_ABOUT);
        (all, more)
    }

    /// Runs the rule of a pattern on a schedule on what it was handed of
    /// one thing, which `about` names: a ring as `ring:7`, or an entity.
    pub fn judge_about(&self, about: &str, input: &Value) -> Result<Vec<Said>, String> {
        let mut found = Vec::new();
        for (reason, named, said) in self.findings(input)? {
            let mut entities = vec![about.to_string()];
            for entity in named.into_iter().flatten() {
                let entity = entity.to_string();
                if !entities.contains(&entity) {
                    entities.push(entity);
                }
            }
            found.push(Said {
                reason,
                entities,
                said,
            });
        }
        Ok(found)
    }

    /// Runs the rule on what [`Pattern::input`] made. `Err` is a rule that
    /// failed, took too long, or said something that is no finding.
    pub fn judge(&self, row: &Row, input: &Value, unknown: Vec<String>) -> Result<Verdict, String> {
        let found = self
            .findings(input)?
            .into_iter()
            .map(|(reason, named, said)| Found {
                reason,
                entities: named.unwrap_or_else(|| vec![row.subject.clone(), row.object.clone()]),
                said,
            })
            .collect();
        Ok(Verdict { found, unknown })
    }

    /// What the rule found of an input: each with its reason, the
    /// entities it names where it names any, and all it said.
    #[allow(clippy::type_complexity)]
    fn findings(&self, input: &Value) -> Result<Vec<(String, Option<Vec<Entity>>, Value)>, String> {
        let mut found = Vec::new();
        for said in self.run(input)?.into_iter().take(MOST_SIGNALS) {
            let reason = said
                .get("reason")
                .and_then(Value::as_str)
                .ok_or("a finding has no `reason` that is text")?;
            let mut reason = reason.to_string();
            if reason.len() > LONGEST_REASON {
                let mut end = LONGEST_REASON;
                while !reason.is_char_boundary(end) {
                    end -= 1;
                }
                reason.truncate(end);
            }
            let entities = match said.get("entities") {
                None => None,
                Some(Value::Array(named)) if (1..=MOST_ENTITIES).contains(&named.len()) => Some(
                    named
                        .iter()
                        .map(|entity| {
                            entity
                                .as_str()
                                .ok_or_else(|| "an entity is not text".to_string())
                                .and_then(Entity::parse)
                        })
                        .collect::<Result<_, _>>()
                        .map_err(|e| format!("a finding's `entities`: {e}"))?,
                ),
                Some(_) => {
                    return Err(format!(
                        "a finding's `entities` is a list of one to {MOST_ENTITIES}, each kind:name"
                    ));
                }
            };
            found.push((reason, entities, said));
        }
        Ok(found)
    }
}

/// What an entity did in a time, as a pattern on a schedule reads it:
/// [`crate::profile::Profile`], with every time in whole seconds.
fn profile(graph: &Graph, entity: &Entity, window: Window) -> Value {
    let found = crate::profile::profile_of(graph, entity, window);
    json!({
        "known": found.known,
        "events": found.events,
        "first": found.first.map(seconds),
        "last": found.last.map(seconds),
        "active_days": found.active_days,
        "others": found.others,
        "refused": found.refused,
        "hours": found.hours,
        "hours_of": found.hours_of,
        "weekdays": found.weekdays,
        "did": found.did,
        "days": found.days,
    })
}

/// An edge of a case: who did what to what, how it went, and how long
/// before the edge that is judged.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Told {
    pub subject: String,
    pub predicate: String,
    pub object: String,
    #[serde(default = "succeeded")]
    pub outcome: String,
    /// How long before the judged edge, as `10m`. At the same time, where
    /// it is left out.
    #[serde(default)]
    pub ago: Option<String>,
    #[serde(default = "one")]
    pub count: u64,
}

fn succeeded() -> String {
    "succeeded".to_string()
}

fn one() -> u64 {
    1
}

/// One test of a pattern: the edges there were, the edge it is asked
/// about, and what it should make of it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub name: String,
    /// What the graph held already.
    #[serde(default)]
    pub before: Vec<Told>,
    /// The edge the pattern is asked about. A pattern on a schedule has
    /// none: it is asked about the rings there are in `before`, or about
    /// each entity of its kind.
    #[serde(default)]
    pub edge: Option<Told>,
    /// Lines of Nomos's feeds, as it publishes them, where the pattern
    /// asks about Nomos: each with its `feed`. Nomos is not read, where
    /// this is left out.
    #[serde(default)]
    pub nomos: Option<Vec<Value>>,
    /// What the deployment says of itself, as the rule's
    /// `data.deployment`.
    #[serde(default)]
    pub deployment: Option<Value>,
    /// How many things the pattern should find of the edge.
    pub finds: usize,
    /// Something each reason should hold.
    #[serde(default)]
    pub says: Option<String>,
    /// Whether finding nothing would not be a pass.
    #[serde(default)]
    pub unknown: bool,
}

/// When a case's judged edge is: a time with days either side of it.
const CASE_TIME: i64 = 1_800_000_000 * SECOND;

fn row(told: &Told, at: usize) -> Result<Row, String> {
    let ago = match &told.ago {
        None => 0,
        Some(text) => {
            span(text, SECOND, LONGEST_OVER, "1s to 400d").map_err(|e| format!("ago: {e}"))?
        }
    };
    let time = CASE_TIME - ago;
    Ok(Row {
        time: time.div_euclid(60 * SECOND) * 60 * SECOND,
        within: 60 * SECOND,
        subject: Entity::parse(&told.subject)?,
        predicate: Predicate::named(&told.predicate)
            .ok_or_else(|| format!("{:?} is not a predicate", told.predicate))?,
        object: Entity::parse(&told.object)?,
        outcome: Outcome::named(&told.outcome)
            .ok_or_else(|| format!("{:?} is not an outcome", told.outcome))?,
        count: told.count.max(1),
        first: time,
        last: time,
        derivation: "case/edges".to_string(),
        version: "case".to_string(),
        reads: "[]".to_string(),
        uid: format!("case {at}"),
        subject_was: None,
        object_was: None,
    })
}

/// A pattern of a pack, with the cases beside it.
#[derive(Debug)]
pub struct Kept {
    pub pattern: Pattern,
    pub cases: Vec<Case>,
}

impl Kept {
    /// Runs the pattern over its cases. What is wrong, one line each:
    /// nothing, where it does what they say.
    pub fn test(&self) -> Vec<String> {
        let mut failures = Vec::new();
        if self.cases.is_empty() {
            return vec!["it has no cases: the file beside it, ending .json".to_string()];
        }
        let (mut finds, mut passes) = (false, false);
        for case in &self.cases {
            match self.try_case(case) {
                Err(why) => failures.push(format!("{}: {why}", case.name)),
                Ok((reasons, unknown)) => {
                    finds |= !reasons.is_empty();
                    passes |= reasons.is_empty();
                    if reasons.len() != case.finds {
                        failures.push(format!(
                            "{}: it found {} and the case says {}",
                            case.name,
                            reasons.len(),
                            case.finds
                        ));
                    }
                    if let Some(says) = &case.says
                        && let Some(other) = reasons.iter().find(|reason| !reason.contains(says))
                    {
                        failures.push(format!(
                            "{}: the reason {other:?} does not hold {says:?}",
                            case.name
                        ));
                    }
                    if unknown.is_empty() == case.unknown {
                        failures.push(match case.unknown {
                            true => format!(
                                "{}: the case says not every answer is whole, and each was",
                                case.name
                            ),
                            false => format!(
                                "{}: not every answer was whole: {}",
                                case.name,
                                unknown.join("; ")
                            ),
                        });
                    }
                }
            }
        }
        // A pattern that finds something in everything and one that finds
        // nothing in anything each pass half of its cases.
        if !finds {
            failures.push("no case is one it finds something in".to_string());
        }
        if !passes {
            failures.push("no case is one it finds nothing in".to_string());
        }
        failures
    }

    /// Tries one case: the reasons of what the pattern found, and why
    /// finding nothing would not be a pass.
    fn try_case(&self, case: &Case) -> Result<(Vec<String>, Vec<String>), String> {
        let mut graph = Graph::default();
        for (at, told) in case.before.iter().enumerate() {
            graph.add(&row(told, at).map_err(|e| format!("before: {e}"))?);
        }
        let edge = match (&case.edge, self.pattern.schedule) {
            (Some(edge), None) => edge,
            (None, Some(schedule)) => return self.try_scheduled(case, &graph, schedule),
            (None, None) => return Err("the case has no `edge` to ask about".to_string()),
            (Some(_), Some(_)) => {
                return Err("a pattern on a schedule is asked about no edge".to_string());
            }
        };
        let edge = row(edge, case.before.len()).map_err(|e| format!("edge: {e}"))?;
        if !self.pattern.selects(&edge) {
            return Err("the edge is not one the pattern selects".to_string());
        }
        graph.add(&edge);
        let estate = match &case.nomos {
            None => None,
            Some(lines) => {
                let mut estate = Estate::default();
                for line in lines {
                    let feed = line
                        .get("feed")
                        .and_then(Value::as_str)
                        .ok_or("nomos: a line names no feed")?;
                    estate.take(feed, line).map_err(|e| format!("nomos: {e}"))?;
                }
                Some(estate.restored())
            }
        };
        // The same rule, with what this case's deployment says.
        let pattern = Pattern::read(&self.pattern.pack, &self.pattern.name, &self.pattern.source)?
            .with_deployment(case.deployment.as_ref().unwrap_or(&json!({})))?;
        let (input, unknown) = pattern.input(&graph, &edge, estate.as_ref());
        let verdict = pattern.judge(&edge, &input, unknown)?;
        let reasons = verdict
            .found
            .into_iter()
            .map(|found| found.reason)
            .collect();
        Ok((reasons, verdict.unknown))
    }

    /// Tries a case of a pattern on a schedule, at the time a case is
    /// at: over the rings that are found in its edges, or over each
    /// entity of the kind.
    fn try_scheduled(
        &self,
        case: &Case,
        graph: &Graph,
        schedule: Schedule,
    ) -> Result<(Vec<String>, Vec<String>), String> {
        let pattern = Pattern::read(&self.pattern.pack, &self.pattern.name, &self.pattern.source)?
            .with_deployment(case.deployment.as_ref().unwrap_or(&json!({})))?;
        let window = Window {
            from: Some(CASE_TIME - schedule.over),
            to: None,
        };
        let rings: Vec<Ring> = crate::rings::find(graph, window, &|_, _| false)
            .rings
            .into_iter()
            .enumerate()
            .map(|(at, found)| {
                Ok(Ring {
                    name: format!("ring:{}", at + 1),
                    members: found
                        .members
                        .iter()
                        .map(|member| Entity::parse(member).map(|entity| (entity, None)))
                        .collect::<Result<_, String>>()?,
                    bonds: serde_json::to_value(&found.bonds).map_err(|e| e.to_string())?,
                    marks: found.marks,
                })
            })
            .collect::<Result<_, String>>()?;
        let mut reasons = Vec::new();
        match schedule.about {
            About::Ring => {
                for ring in &rings {
                    let input = pattern.input_of_ring(graph, ring, CASE_TIME);
                    let found = pattern.judge_about(&ring.name, &input)?;
                    reasons.extend(found.into_iter().map(|said| said.reason));
                }
            }
            About::Kind(_) => {
                for entity in pattern.about_entities(graph, CASE_TIME).0 {
                    let of: Vec<String> = rings
                        .iter()
                        .filter(|ring| ring.members.iter().any(|(member, _)| *member == entity))
                        .map(|ring| ring.name.clone())
                        .collect();
                    let input = pattern.input_of_entity(graph, &entity, &of, CASE_TIME);
                    let found = pattern.judge_about(&entity.to_string(), &input)?;
                    reasons.extend(found.into_iter().map(|said| said.reason));
                }
            }
        }
        Ok((reasons, Vec::new()))
    }
}

/// Reads the patterns of a pack: every `.rego` file of its `patterns`
/// directory, in the order of their names, each with the cases beside it
/// in a `.json` file of the same name.
pub fn load(pack: &str, pack_dir: &Path) -> Result<Vec<Kept>, String> {
    let dir = pack_dir.join(DIR);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("reading {}: {e}", dir.display())),
    };
    let mut files = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|e| format!("reading {}: {e}", dir.display()))?
            .path();
        if path.extension().and_then(|e| e.to_str()) == Some("rego") && path.is_file() {
            files.push(path);
        }
    }
    files.sort();
    let mut kept = Vec::new();
    for path in files {
        let name = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .ok_or_else(|| format!("{}: the file's name is not text", path.display()))?;
        let plain = !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if !plain {
            return Err(format!(
                "{}: a pattern's file is named in a-z, 0-9 and _",
                path.display()
            ));
        }
        let source = std::fs::read_to_string(&path)
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        let pattern =
            Pattern::read(pack, name, &source).map_err(|e| format!("{}: {e}", path.display()))?;
        let beside = path.with_extension("json");
        let cases = match std::fs::read_to_string(&beside) {
            Ok(text) => {
                serde_json::from_str(&text).map_err(|e| format!("{}: {e}", beside.display()))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(format!("reading {}: {e}", beside.display())),
        };
        kept.push(Kept { pattern, cases });
    }
    Ok(kept)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REFUSED: &str = r#"
# METADATA
# title: An address is let in after being refused at several hosts
# description: What tries many doors and then finds one open.
# custom:
#   helios:
#     select: {predicate: authenticated_to, subject: address, outcome: succeeded}
#     needs:
#       refused: {ask: neighbours, of: subject, direction: out, outcome: [failed, denied], within: 1h}
#       history: {ask: between}
#     severity: medium
#     techniques: [T1110]
package helios.patterns.test.let_in_after_refusals

hosts := {n.entity | some n in input.answers.refused.neighbours}

signal contains found if {
	count(hosts) >= 3
	count(input.answers.history.before) == 0
	found := {"reason": sprintf("let in to %v after being refused at %d hosts", [input.edge.object, count(hosts)])}
}
"#;

    fn told(subject: &str, object: &str, outcome: &str, ago: Option<&str>) -> Told {
        Told {
            subject: subject.to_string(),
            predicate: "authenticated_to".to_string(),
            object: object.to_string(),
            outcome: outcome.to_string(),
            ago: ago.map(str::to_string),
            count: 1,
        }
    }

    fn case(before: Vec<Told>, edge: Told, finds: usize) -> Case {
        Case {
            name: "a case".to_string(),
            before,
            edge: Some(edge),
            nomos: None,
            deployment: None,
            finds,
            says: None,
            unknown: false,
        }
    }

    #[test]
    fn a_pattern_says_what_it_is_about_and_finds_it() {
        let pattern = Pattern::read("test", "let_in_after_refusals", REFUSED).unwrap();
        assert_eq!(pattern.id(), "test/let_in_after_refusals");
        assert_eq!(pattern.severity, "medium");
        assert_eq!(pattern.techniques, ["T1110"]);
        assert_eq!(pattern.select.predicates, [Predicate::AuthenticatedTo]);
        assert_eq!(pattern.select.subjects, [Kind::Address]);
        assert_eq!(pattern.needs.len(), 2);
        let from = "address:203.0.113.9";
        let tried = vec![
            told(from, "host:a", "failed", Some("10m")),
            told(from, "host:b", "denied", Some("9m")),
            told(from, "host:c", "failed", Some("8m")),
            // Too long ago to count, and somebody else's.
            told(from, "host:d", "failed", Some("3h")),
            told("address:198.51.100.1", "host:e", "failed", Some("5m")),
        ];
        let kept = Kept {
            pattern,
            cases: vec![
                Case {
                    says: Some("refused at 3 hosts".to_string()),
                    ..case(tried.clone(), told(from, "host:web", "succeeded", None), 1)
                },
                // Two refusals are not three.
                case(
                    tried[..2].to_vec(),
                    told(from, "host:web", "succeeded", None),
                    0,
                ),
                // It has been let in here before.
                case(
                    [
                        tried.clone(),
                        vec![told(from, "host:web", "succeeded", Some("2d"))],
                    ]
                    .concat(),
                    told(from, "host:web", "succeeded", None),
                    0,
                ),
            ],
        };
        assert_eq!(kept.test(), Vec::<String>::new());
        // An edge it is not about is not a case of it.
        let mut wrong = kept;
        wrong.cases = vec![case(vec![], told(from, "host:web", "failed", None), 0)];
        let failures = wrong.test();
        assert!(
            failures[0].contains("not one the pattern selects"),
            "{failures:?}"
        );
        // And cases that do not say both are half a test.
        wrong.cases = vec![case(vec![], told(from, "host:web", "succeeded", None), 1)];
        let failures = wrong.test();
        assert!(
            failures
                .iter()
                .any(|f| f.contains("it found 0 and the case says 1"))
        );
        assert!(
            failures
                .iter()
                .any(|f| f.contains("no case is one it finds something in"))
        );
    }

    const TOGETHER: &str = r#"# METADATA
# title: The members of a ring did a great deal between them
# custom:
#   helios:
#     about: ring
#     over: 60d
#     every: 12h
#     severity: low
package helios.patterns.test.busy_ring

events := sum([member.profile.events | some member in input.ring.members])

signal contains found if {
	events >= 3
	found := {
		"reason": sprintf("%s did %v things", [input.ring.name, events]),
		"entities": [member.entity | some member in input.ring.members],
	}
}
"#;

    #[test]
    fn a_pattern_on_a_schedule_says_what_it_is_asked_about_and_how_often() {
        let pattern = Pattern::read("test", "busy_ring", TOGETHER).unwrap();
        assert_eq!(
            pattern.schedule,
            Some(Schedule {
                about: About::Ring,
                over: 60 * DAY,
                every: 12 * 3600 * SECOND,
            })
        );
        // It is asked of no edge.
        let edge = row(&told("user:ana", "host:a", "succeeded", None), 0).unwrap();
        assert!(!pattern.selects(&edge));

        // What it is told of a ring: each member with what it did, and
        // the ring's marks. What it finds is of the ring first, and then
        // of whoever the rule names.
        let mut graph = Graph::default();
        let used = |user: &str, ago: &str| Told {
            predicate: "used".to_string(),
            ..told(user, "address:198.51.100.23", "succeeded", Some(ago))
        };
        let edges = [
            used("user:ana", "1d"),
            used("user:ana", "2d"),
            used("user:ben", "3d"),
        ];
        for (at, edge) in edges.iter().enumerate() {
            graph.add(&row(edge, at).unwrap());
        }
        let ring = Ring {
            name: "ring:7".to_string(),
            members: vec![
                (Entity::parse("user:ana").unwrap(), Some(CASE_TIME - DAY)),
                (Entity::parse("user:ben").unwrap(), None),
            ],
            bonds: json!([]),
            marks: vec!["address:198.51.100.23".to_string()],
        };
        let input = pattern.input_of_ring(&graph, &ring, CASE_TIME);
        assert_eq!(input["about"], "ring");
        assert_eq!(input["over"], 60 * 86_400);
        assert_eq!(input["ring"]["marks"], json!(["address:198.51.100.23"]));
        let members = input["ring"]["members"].as_array().unwrap();
        assert_eq!(members[0]["entity"], "user:ana");
        assert_eq!(members[0]["since"], seconds(CASE_TIME - DAY));
        assert_eq!(members[0]["profile"]["events"], 2);
        assert_eq!(members[0]["profile"]["active_days"], 2);
        assert_eq!(members[1]["since"], Value::Null);
        assert_eq!(members[1]["profile"]["events"], 1);
        let said = pattern.judge_about("ring:7", &input).unwrap();
        assert_eq!(said.len(), 1);
        assert_eq!(said[0].reason, "ring:7 did 3 things");
        assert_eq!(said[0].entities, ["ring:7", "user:ana", "user:ben"]);

        // What happened before the time it looks back over is not told.
        let later = pattern.input_of_ring(&graph, &ring, CASE_TIME + 59 * DAY);
        assert_eq!(later["ring"]["members"][0]["profile"]["events"], 1);
        assert!(pattern.judge_about("ring:7", &later).unwrap().is_empty());

        // One about a kind of entity is asked about those that did
        // anything, and told what each shares and the rings it is in.
        let text = TOGETHER
            .replace("about: ring", "about: user")
            .replace("#     over: 60d\n#     every: 12h\n", "");
        let pattern = Pattern::read("test", "busy_ring", &text).unwrap();
        assert_eq!(
            pattern.schedule,
            Some(Schedule {
                about: About::Kind(Kind::User),
                over: USUAL_OVER,
                every: USUAL_EVERY,
            })
        );
        let (about, more) = pattern.about_entities(&graph, CASE_TIME);
        let names: Vec<String> = about.iter().map(Entity::to_string).collect();
        assert_eq!(names, ["user:ana", "user:ben"]);
        assert!(!more);
        assert!(
            pattern
                .about_entities(&graph, CASE_TIME + 200 * DAY)
                .0
                .is_empty()
        );
        let rings = ["ring:7".to_string()];
        let input = pattern.input_of_entity(&graph, &about[0], &rings, CASE_TIME);
        assert_eq!(input["about"], "user");
        assert_eq!(input["entity"], "user:ana");
        assert_eq!(input["rings"], json!(["ring:7"]));
        assert_eq!(input["profile"]["events"], 2);
        assert_eq!(input["shares"][0]["with"], "user:ben");
        assert_eq!(
            input["shares"][0]["through"][0]["observable"],
            "address:198.51.100.23"
        );
    }

    #[test]
    fn what_is_wrong_with_a_schedule_is_said() {
        let wrong = |from: &str, to: &str, says: &str| {
            assert!(TOGETHER.contains(from), "{from}");
            let why = Pattern::read("test", "busy_ring", &TOGETHER.replace(from, to)).unwrap_err();
            assert!(why.contains(says), "{why}");
        };
        wrong(
            "about: ring",
            "about: rings",
            "is not ring, or a kind of entity",
        );
        wrong("over: 60d", "over: 500d", "is not from 1d to 400d");
        wrong("over: 60d", "over: 2h", "is not from 1d to 400d");
        wrong("every: 12h", "every: 10m", "is not from 1h to 30d");
        wrong(
            "#     about: ring\n",
            "",
            "over and every are for a pattern that says what it is `about`",
        );
        wrong(
            "about: ring",
            "about: ring\n#     select: {predicate: used}",
            "has no `select` or `needs`",
        );
    }

    #[test]
    fn a_case_of_a_pattern_on_a_schedule_is_asked_about_the_rings_in_its_edges() {
        let used = |user: &str, ago: &str| Told {
            predicate: "used".to_string(),
            ..told(user, "address:198.51.100.23", "succeeded", Some(ago))
        };
        let scheduled = |name: &str, before: Vec<Told>, finds: usize| Case {
            name: name.to_string(),
            before,
            edge: None,
            nomos: None,
            deployment: None,
            finds,
            says: None,
            unknown: false,
        };
        let pattern = || Pattern::read("test", "busy_ring", TOGETHER).unwrap();
        let two = vec![
            used("user:ana", "1d"),
            used("user:ana", "2d"),
            used("user:ben", "3d"),
        ];
        let kept = Kept {
            pattern: pattern(),
            cases: vec![
                scheduled("two from one address are a ring", two.clone(), 1),
                scheduled("one alone is no ring", vec![used("user:ana", "1d")], 0),
            ],
        };
        assert_eq!(kept.test(), Vec::<String>::new());
        // A case that says an edge is not one of a pattern on a schedule,
        // and one without is not one of a pattern asked of edges.
        let kept = Kept {
            pattern: pattern(),
            cases: vec![Case {
                edge: Some(used("user:ana", "1d")),
                ..scheduled("with an edge", two, 1)
            }],
        };
        let failures = kept.test();
        assert!(
            failures[0].contains("is asked about no edge"),
            "{failures:?}"
        );
        let kept = Kept {
            pattern: Pattern::read("test", "let_in_after_refusals", REFUSED).unwrap(),
            cases: vec![scheduled("without one", Vec::new(), 0)],
        };
        let failures = kept.test();
        assert!(
            failures[0].contains("has no `edge` to ask about"),
            "{failures:?}"
        );
    }

    #[test]
    fn what_is_wrong_with_a_pattern_is_said() {
        let with = |old: &str, new: &str| {
            assert!(REFUSED.contains(old), "{old}");
            Pattern::read("test", "p", &REFUSED.replace(old, new)).unwrap_err()
        };
        for (old, new, says) in [
            ("# METADATA", "# About", "begins with the line `# METADATA`"),
            (
                "severity: medium",
                "severity: grave",
                "severity: \"grave\" is not",
            ),
            (
                "predicate: authenticated_to",
                "predicate: poked",
                "select: predicate: \"poked\"",
            ),
            (
                "subject: address",
                "subject: person",
                "select: subject: \"person\"",
            ),
            (
                "ask: between",
                "ask: oracle",
                "needs.history: ask: \"oracle\"",
            ),
            (
                "ask: between",
                "ask: between, within: 1h",
                "within means nothing to ask: between",
            ),
            ("within: 1h", "within: 1y", "is not a length of time"),
            ("within: 1h", "within: 90d", "is not from 1s to 30d"),
            ("of: subject, ", "", "needs.refused: of: subject or object"),
            (
                "direction: out",
                "direction: up",
                "direction: out, in or both",
            ),
            ("refused:", "Refused:", "is not a name of a-z"),
            (
                "severity: medium",
                "severity: medium\n#     enabled: true",
                "its metadata",
            ),
            (
                "package helios.patterns.test.let_in_after_refusals",
                "package other.place",
                "a pattern's begins helios.patterns.",
            ),
            (
                "signal contains found if {",
                "signal contains found if {{",
                "its Rego",
            ),
            ("signal contains", "alert contains", "its rule `signal`"),
        ] {
            let why = with(old, new);
            assert!(why.contains(says), "{old} -> {new}: {why}");
        }
    }

    const NOMOS: &str = r#"
# METADATA
# title: Two things Nomos knows, and nothing Nomos holds between them
# custom:
#   helios:
#     select: {predicate: connected_to}
#     needs:
#       estate: {ask: nomos}
#     severity: low
package helios.patterns.test.not_permitted

signal contains found if {
	input.answers.estate.related == []
	found := {"reason": "nothing Nomos holds is between them", "entities": [input.edge.subject]}
}

signal contains found if {
	input.answers.estate.object.decoy
	found := {"reason": "a decoy was touched"}
}

signal contains found if {
	input.edge.object in data.deployment.decoys
	found := {"reason": "a decoy of the deployment's was touched"}
}
"#;

    fn item(id: &str, mac: &str, decoy: bool) -> Value {
        json!({"item": id, "class": "Host", "type": "unifi_client", "label": id,
               "mac": mac, "systems": [], "decoy": decoy})
    }

    fn relation(subject: Value, object: Value) -> Value {
        json!({"feed": "structure", "v": 1, "cursor": "1", "op": "upsert",
            "recorded_at": "2026-12-30T00:00:00Z", "effective_at": "2026-12-30T00:00:00Z",
            "key": {"subject": subject["item"], "verb": "connects_to", "object": object["item"]},
            "record": {"verb": "connects_to", "rests_on": "object", "subject": subject,
                "object": object, "sources": ["unifi"], "since": "2026-12-30T00:00:00Z",
                "ended": null}})
    }

    #[test]
    fn what_nomos_says_is_an_answer_and_its_silence_is_not_a_pass() {
        let pattern = Pattern::read("test", "not_permitted", NOMOS).unwrap();
        let (hub, switch, lure, stray) = (
            item("itm_hub", "aa:bb:cc:00:00:01", false),
            item("itm_switch", "aa:bb:cc:00:00:02", false),
            item("itm_lure", "aa:bb:cc:00:00:03", true),
            item("itm_stray", "aa:bb:cc:00:00:04", false),
        );
        let nomos = vec![
            relation(hub.clone(), switch.clone()),
            relation(lure, switch.clone()),
            relation(stray, switch),
        ];
        let connected = |to: &str| Told {
            predicate: "connected_to".to_string(),
            ..told("interface:aa:bb:cc:00:00:01", to, "succeeded", None)
        };
        let with = |edge: Told, nomos: Option<Vec<Value>>, finds, unknown| Case {
            nomos,
            unknown,
            ..case(vec![], edge, finds)
        };
        let kept = Kept {
            pattern,
            cases: vec![
                // Nomos holds the hub as connecting through the switch.
                with(
                    connected("interface:aa:bb:cc:00:00:02"),
                    Some(nomos.clone()),
                    0,
                    false,
                ),
                // It holds nothing between the hub and the stray.
                Case {
                    says: Some("nothing Nomos holds".to_string()),
                    ..with(
                        connected("interface:aa:bb:cc:00:00:04"),
                        Some(nomos.clone()),
                        1,
                        false,
                    )
                },
                // Nothing between them, and it is a decoy: both are found.
                with(
                    connected("interface:aa:bb:cc:00:00:03"),
                    Some(nomos.clone()),
                    2,
                    false,
                ),
                // A host is nothing Nomos can be asked about yet, and
                // finding nothing there is not a pass.
                with(connected("host:web-1"), Some(nomos), 0, true),
                // Nor is it where Nomos is not read.
                with(connected("interface:aa:bb:cc:00:00:04"), None, 0, true),
                // What the deployment says for itself.
                Case {
                    deployment: Some(json!({"decoys": ["host:files-old"]})),
                    says: Some("of the deployment's".to_string()),
                    ..with(connected("host:files-old"), None, 1, true)
                },
            ],
        };
        assert_eq!(kept.test(), Vec::<String>::new());
        // The finding names the entities the rule said.
        let mut graph = Graph::default();
        let edge = row(&connected("interface:aa:bb:cc:00:00:04"), 0).unwrap();
        graph.add(&edge);
        let mut estate = Estate::default();
        for line in &kept.cases[0].nomos.clone().unwrap() {
            estate.take("structure", line).unwrap();
        }
        let estate = estate.restored();
        let (input, unknown) = kept.pattern.input(&graph, &edge, Some(&estate));
        assert_eq!(input["answers"]["estate"]["subject"]["item"], "itm_hub");
        assert_eq!(input["subject"]["kind"], "interface");
        assert_eq!(input["edge"]["first"], CASE_TIME / SECOND);
        let verdict = kept.pattern.judge(&edge, &input, unknown).unwrap();
        assert_eq!(verdict.found.len(), 1);
        assert_eq!(
            verdict.found[0].entities,
            std::slice::from_ref(&edge.subject)
        );
    }

    const LED: &str = r#"
# METADATA
# title: Something reached the vault two steps after an address came in
# custom:
#   helios:
#     select: {object: host}
#     needs:
#       led: {ask: walk, of: subject, way: backward, within: 1h, depth: 2, outcome: succeeded}
#     severity: high
package helios.patterns.test.came_in_and_reached

signal contains found if {
	input.edge.object == "host:vault"
	some step in input.answers.led.steps
	startswith(step.subject, "address:")
	found := {
		"reason": sprintf("%v came in %d seconds before", [step.subject, input.edge.first - step.at]),
		"entities": [step.subject, input.edge.object],
	}
}

signal contains found if {
	input.edge.object == "host:never"
	found := {"reason": 7}
}

signal contains found if {
	input.edge.object == "host:loop"
	some i in numbers.range(1, 4000)
	some j in numbers.range(1, 4000)
	i * j < 0
	found := {"reason": "never"}
}
"#;

    #[test]
    fn a_walk_is_an_answer_and_a_rule_that_fails_is_said_to() {
        let pattern = Pattern::read("test", "came_in_and_reached", LED).unwrap();
        let hop = |subject: &str, object: &str, ago: Option<&str>| Told {
            predicate: "connected_to".to_string(),
            ..told(subject, object, "succeeded", ago)
        };
        let before = vec![
            told("address:203.0.113.9", "host:web", "succeeded", Some("20m")),
            hop("host:web", "host:db", Some("10m")),
        ];
        let kept = Kept {
            pattern,
            cases: vec![
                Case {
                    says: Some("address:203.0.113.9 came in 1200 seconds before".to_string()),
                    ..case(before.clone(), hop("host:db", "host:vault", None), 1)
                },
                // The address came in after the web host went on.
                case(
                    vec![
                        told("address:203.0.113.9", "host:web", "succeeded", Some("5m")),
                        hop("host:web", "host:db", Some("10m")),
                    ],
                    hop("host:db", "host:vault", None),
                    0,
                ),
            ],
        };
        assert_eq!(kept.test(), Vec::<String>::new());
        let mut graph = Graph::default();
        let judged = |graph: &mut Graph, to: &str| {
            let edge = row(&hop("host:db", to, None), 9).unwrap();
            graph.add(&edge);
            let (input, unknown) = kept.pattern.input(graph, &edge, None);
            kept.pattern.judge(&edge, &input, unknown)
        };
        let why = judged(&mut graph, "host:never").unwrap_err();
        assert!(why.contains("no `reason` that is text"), "{why}");
        // A rule that would take for ever is stopped.
        let began = std::time::Instant::now();
        assert!(judged(&mut graph, "host:loop").is_err());
        assert!(
            began.elapsed() < Duration::from_secs(5),
            "{:?}",
            began.elapsed()
        );
        // And the pattern is as good as new after it.
        assert_eq!(
            judged(&mut graph, "host:other").unwrap(),
            Verdict::default()
        );
    }
}
