//! A model as a pack says it.
//!
//! ```yaml
//! title: An account's requests came in an order no account's do
//! kind: sequence
//! reads: ai.api
//! where:
//!   request:
//!     class_uid: 6003
//!   condition: request
//! entity:
//!   kind: user
//!   is: actor.user.uid
//! symbol:
//!   - api.operation
//!   - ai_model.name
//!   - column: message_context.completion_tokens
//!     under: [256, 1024, 4000]
//!   - since_last: [1s, 1m, 10m, 1h]
//! order: 2
//! run: 5
//! over: 30d
//! every: 1h
//! ```
//!
//! And one of the other kind, which weighs a text by what it is like:
//!
//! ```yaml
//! title: An account was used by a client unlike any it has used
//! kind: embedding
//! reads: ai.api
//! entity:
//!   kind: user
//!   is: actor.user.uid
//! value: http_request.user_agent
//! against: own
//! over: 30d
//! every: 1h
//! ```
//!
//! And one of the third, which reads no events: it reads the edges a
//! derivation of its pack makes, and weighs each that is new.
//!
//! ```yaml
//! title: An account logged in to a host that none like it use
//! kind: link
//! reads: sshd
//! edge: user_to_host
//! outcome: succeeded
//! over: 30d
//! every: 1h
//! ```

use helios_derive::Span;
use serde::Deserialize;

/// The severities a model may give what it finds.
pub const SEVERITIES: [&str; 5] = ["informational", "low", "medium", "high", "critical"];

/// What kind of model it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// The order an entity does things in, against the order everybody
    /// did them in. Its baseline is how rare each thing is by itself.
    Sequence,
    /// A text an entity used, by how unlike it is to every text used
    /// before, or how like it is to texts that are known. Its baseline is
    /// whether the text is the same as one of them or not.
    Embedding,
    /// An edge of the graph that is new, by whether those that are like
    /// its subject have it. Its baseline is how few have it at all.
    Link,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Sequence => "sequence",
            Kind::Embedding => "embedding",
            Kind::Link => "link",
        }
    }

    /// The settings that are this kind's and no other's.
    fn own(self) -> &'static [&'static str] {
        match self {
            Kind::Sequence => &["symbol", "order", "run"],
            Kind::Embedding => &["value", "against", "like"],
            Kind::Link => &["edge", "outcome"],
        }
    }
}

/// Whose past a text is unlike.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Against {
    /// What the entity itself used before.
    #[default]
    Own,
    /// What anybody used before.
    All,
}

impl Against {
    pub fn as_str(self) -> &'static str {
        match self {
            Against::Own => "own",
            Against::All => "all",
        }
    }
}

/// The most texts a model may be told to find likenesses of.
pub const MOST_LIKE: usize = 1_000;

/// The edges a link model reads, as the derivation that makes them says
/// they are. Not written in the model: found in its pack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfEdge {
    /// The derivation, as the rows of the table of edges name it:
    /// `sshd/user_to_host`.
    pub derivation: String,
    pub predicate: String,
    /// The kind of entity at the other end.
    pub object: String,
}

/// Whose doings a model reads, and where an event says who.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entity {
    /// The kind of entity, as the graph has them: `user`, `address`.
    pub kind: String,
    /// The column that names it.
    pub is: String,
}

/// One part of what a thing done is called.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Part {
    /// A column, as it is.
    Column(String),
    /// A column of numbers, by which of some lines it is under: with
    /// `under: [256, 1024]` a value is `<256`, `<1024` or `1024+`.
    Number { column: String, under: Vec<f64> },
    /// How long since the entity's last thing, likewise: with
    /// `since_last: [1s, 1m]` it is `<1s`, `<1m` or `1m+`, and `first`
    /// for the first thing of an entity that was read.
    SinceLast { since_last: Vec<Span> },
}

fn medium() -> String {
    "medium".to_string()
}

fn two() -> usize {
    2
}

fn five() -> usize {
    5
}

fn nearly_all() -> f64 {
    0.999
}

fn a_hundred() -> usize {
    100
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub kind: Kind,
    #[serde(default = "medium")]
    pub severity: String,
    /// The ATT&CK techniques it may find.
    #[serde(default)]
    pub techniques: Vec<String>,
    /// The dataset whose events it reads.
    pub reads: String,
    /// Which of them: a Sigma detection in the names of the columns, as a
    /// derivation's is. Without one, all of them.
    #[serde(default, rename = "where")]
    pub picks: Option<serde_yaml_ng::Value>,
    /// Whose doings they are. Of a link model it is not written: it is
    /// the subject of its edges.
    #[serde(default)]
    pub entity: Entity,
    /// What a thing done is called: its parts, which are put together with
    /// a space between. Two events with the same parts are the same thing
    /// done. Of a sequence model.
    #[serde(default)]
    pub symbol: Vec<Part>,
    /// The column whose text is weighed. Of an embedding model.
    #[serde(default)]
    pub value: Option<String>,
    /// Whose past a text is to be unlike: the entity's own, where this is
    /// left out.
    #[serde(default)]
    pub against: Against,
    /// Texts that are known, to find those like them: with these a text
    /// is weighed by how like the nearest of them it is, and nobody's past
    /// comes into it.
    #[serde(default)]
    pub like: Vec<String>,
    /// The derivation of the pack whose edges are weighed. Of a link
    /// model.
    #[serde(default)]
    pub edge: Option<String>,
    /// Which of its edges, by how what was done went: `succeeded`,
    /// `failed`, `denied` or `unknown`. Without it, all of them.
    #[serde(default)]
    pub outcome: Option<String>,
    /// What those edges are: put in when the model is read with its pack.
    #[serde(skip)]
    pub of_edge: Option<OfEdge>,
    /// How many things back the model looks to say how likely the next is.
    #[serde(default = "two")]
    pub order: usize,
    /// How many things in a row are judged together.
    #[serde(default = "five")]
    pub run: usize,
    /// How far back it reads. The first three quarters are what it is
    /// fitted on and the last is what its line is drawn through.
    pub over: Span,
    /// How often it is asked, and the period an entity is judged by.
    pub every: Span,
    /// How much of what was usual a score must be beyond: with 0.999, all
    /// but one period in a thousand.
    #[serde(default = "nearly_all")]
    pub beyond: f64,
    /// How many periods of what was usual there must be before anything is
    /// said.
    #[serde(default = "a_hundred")]
    pub least: usize,
}

impl Definition {
    /// Reads one, or says what is wrong with it.
    pub fn read(source: &str) -> Result<Definition, String> {
        let read: Definition = serde_yaml_ng::from_str(source).map_err(|e| e.to_string())?;
        if read.title.trim().is_empty() {
            return Err("it has no title".to_string());
        }
        if !SEVERITIES.contains(&read.severity.as_str()) {
            return Err(format!(
                "its severity is {:?}, and is one of {}",
                read.severity,
                SEVERITIES.join(", ")
            ));
        }
        // What was written, to tell a setting that was left out from one
        // that was given: a setting of another kind is a mistake, and is
        // not passed over.
        let written: serde_yaml_ng::Mapping =
            serde_yaml_ng::from_str(source).map_err(|e| e.to_string())?;
        if read.kind == Kind::Link {
            for (setting, why) in [
                (
                    "entity",
                    "whose doings it weighs is the subject of its edges",
                ),
                (
                    "where",
                    "it reads edges and no events: outcome says which of them",
                ),
            ] {
                if written.contains_key(setting) {
                    return Err(format!("{setting} is not of a model of kind link: {why}"));
                }
            }
        } else if !written.contains_key("entity") {
            return Err("entity does not say whose doings it reads".to_string());
        } else if helios_graph::Kind::named(&read.entity.kind).is_none() {
            let kinds: Vec<&str> = helios_graph::Kind::ALL.iter().map(|k| k.as_str()).collect();
            return Err(format!(
                "its entity is a {:?}, which is not a kind of entity: the kinds are {}",
                read.entity.kind,
                kinds.join(", ")
            ));
        }
        for other in [Kind::Sequence, Kind::Embedding, Kind::Link] {
            if other == read.kind {
                continue;
            }
            if let Some(setting) = other.own().iter().find(|s| written.contains_key(**s)) {
                return Err(format!(
                    "{setting} is of a model of kind {}, and this is of kind {}",
                    other.as_str(),
                    read.kind.as_str()
                ));
            }
        }
        match read.kind {
            Kind::Sequence => {
                if read.symbol.is_empty() {
                    return Err("symbol says nothing of what a thing done is called".to_string());
                }
            }
            Kind::Embedding => {
                if read
                    .value
                    .as_deref()
                    .is_none_or(|value| value.trim().is_empty())
                {
                    return Err("value does not say which column's text is weighed".to_string());
                }
                if read.like.len() > MOST_LIKE {
                    return Err(format!(
                        "like has {} texts, and {MOST_LIKE} is the most",
                        read.like.len()
                    ));
                }
                if read.like.iter().any(|text| text.trim().is_empty()) {
                    return Err("like has a text with nothing in it".to_string());
                }
                if !read.like.is_empty() && written.contains_key("against") {
                    return Err(
                        "against says whose past a text is to be unlike, and like says what it \
                         is to be like: it is one or the other"
                            .to_string(),
                    );
                }
            }
            Kind::Link => {
                if read
                    .edge
                    .as_deref()
                    .is_none_or(|edge| edge.trim().is_empty())
                {
                    return Err(
                        "edge does not say which derivation's edges are weighed".to_string()
                    );
                }
                if let Some(outcome) = &read.outcome
                    && !helios_graph::Outcome::ALL
                        .iter()
                        .any(|one| one.as_str() == outcome)
                {
                    let all: Vec<&str> = helios_graph::Outcome::ALL
                        .iter()
                        .map(|one| one.as_str())
                        .collect();
                    return Err(format!(
                        "its outcome is {outcome:?}, and is one of {}",
                        all.join(", ")
                    ));
                }
            }
        }
        for part in &read.symbol {
            match part {
                Part::Column(_) => {}
                Part::Number { column, under } => {
                    let rising = under.windows(2).all(|pair| pair[0] < pair[1]);
                    if under.is_empty() || !rising || under.iter().any(|line| !line.is_finite()) {
                        return Err(format!(
                            "the lines {column} is under are to be numbers, each more than the last"
                        ));
                    }
                }
                Part::SinceLast { since_last } => {
                    let rising = since_last.windows(2).all(|pair| pair[0] < pair[1]);
                    if since_last.is_empty() || !rising {
                        return Err(
                            "the lines of since_last are to be lengths of time, each longer than the last"
                                .to_string(),
                        );
                    }
                }
            }
        }
        let gaps = read
            .symbol
            .iter()
            .filter(|part| matches!(part, Part::SinceLast { .. }))
            .count();
        if gaps > 1 {
            return Err("symbol has since_last more than once".to_string());
        }
        if !(1..=4).contains(&read.order) {
            return Err(format!("order is {}, and is from 1 to 4", read.order));
        }
        if !(2..=50).contains(&read.run) {
            return Err(format!("run is {}, and is from 2 to 50", read.run));
        }
        if read.every.0 < 60_000_000 {
            return Err("every is under a minute".to_string());
        }
        if read.over.0 < 8 * read.every.0 {
            return Err(format!(
                "over is {} and every is {}: a quarter of what it reads is what its line is \
                 drawn through, so over is to be eight times every at the least",
                read.over, read.every
            ));
        }
        if !(read.beyond > 0.5 && read.beyond <= 1.0) {
            return Err(format!(
                "beyond is {}, and is more than 0.5 and no more than 1",
                read.beyond
            ));
        }
        if read.least < 10 {
            return Err(format!("least is {}, and is 10 or more", read.least));
        }
        Ok(read)
    }

    /// How an entity of its is written: `user:ana`.
    pub fn entity_named(&self, name: &str) -> String {
        format!("{}:{name}", self.entity.kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = "\
title: An account's requests came in an order no account's do
kind: sequence
reads: ai.api
entity:
  kind: user
  is: actor.user.uid
symbol:
  - api.operation
  - column: message_context.completion_tokens
    under: [256, 1024]
  - since_last: [1s, 1m]
over: 30d
every: 1h
";

    #[test]
    fn one_is_read_with_what_it_leaves_out_filled_in() {
        let read = Definition::read(ONE).unwrap();
        assert_eq!(read.kind, Kind::Sequence);
        assert_eq!((read.order, read.run, read.least), (2, 5, 100));
        assert_eq!(read.severity, "medium");
        assert_eq!(read.symbol.len(), 3);
        assert!(matches!(&read.symbol[1], Part::Number { under, .. } if under.len() == 2));
        assert!(matches!(&read.symbol[2], Part::SinceLast { since_last } if since_last.len() == 2));
        assert_eq!(read.entity_named("ana"), "user:ana");
    }

    #[test]
    fn what_is_wrong_with_one_is_said() {
        let refused = |from: &str, to: &str, why: &str| {
            assert!(ONE.contains(from), "{from}");
            let said = Definition::read(&ONE.replace(from, to)).unwrap_err();
            assert!(said.contains(why), "{said}");
        };
        refused("kind: user", "kind: person", "not a kind of entity");
        refused("kind: sequence", "kind: magic", "unknown variant");
        refused("over: 30d", "over: 2h", "eight times every");
        refused("every: 1h", "every: 10s", "under a minute");
        refused(
            "under: [256, 1024]",
            "under: [1024, 256]",
            "each more than the last",
        );
        refused(
            "since_last: [1s, 1m]",
            "since_last: [1m, 1s]",
            "each longer than the last",
        );
        refused("over: 30d", "over: 30d\norder: 9", "from 1 to 4");
        refused("over: 30d", "over: 30d\nrun: 1", "from 2 to 50");
        refused("over: 30d", "over: 30d\nbeyond: 0.2", "more than 0.5");
        refused("over: 30d", "over: 30d\nleast: 2", "10 or more");
        refused("over: 30d", "over: 30d\nseverity: dire", "is one of");
        refused("over: 30d", "over: 30d\nthreshold: 3", "unknown field");
        refused(
            "  - since_last: [1s, 1m]\n",
            "  - since_last: [1s, 1m]\n  - since_last: [1h]\n",
            "more than once",
        );
        // What is another kind's is not passed over.
        refused(
            "over: 30d",
            "over: 30d\nvalue: x",
            "of a model of kind embedding",
        );
        refused("over: 30d", "over: 30d\nlike: [x]", "of kind embedding");
    }

    const TEXT: &str = "\
title: An account was used by a client unlike any it has used
kind: embedding
reads: ai.api
entity:
  kind: user
  is: actor.user.uid
value: http_request.user_agent
over: 30d
every: 1h
";

    #[test]
    fn one_that_weighs_a_text_says_which_and_against_what() {
        let read = Definition::read(TEXT).unwrap();
        assert_eq!(read.kind, Kind::Embedding);
        assert_eq!(read.value.as_deref(), Some("http_request.user_agent"));
        assert_eq!((read.against, read.like.len()), (Against::Own, 0));
        let with = |more: &str| Definition::read(&format!("{TEXT}{more}"));
        assert_eq!(with("against: all\n").unwrap().against, Against::All);
        assert_eq!(with("like: [sqlmap, nikto]\n").unwrap().like.len(), 2);
        let refused = |more: &str, why: &str| {
            let said = with(more).unwrap_err();
            assert!(said.contains(why), "{said}");
        };
        refused("against: peers\n", "unknown variant");
        refused("like: ['  ']\n", "nothing in it");
        refused("like: [x]\nagainst: own\n", "one or the other");
        refused("order: 2\n", "of a model of kind sequence");
        refused("symbol: [x]\n", "of a model of kind sequence");
        refused("run: 5\n", "of a model of kind sequence");
        let said =
            Definition::read(&TEXT.replace("value: http_request.user_agent\n", "")).unwrap_err();
        assert!(said.contains("which column's text"), "{said}");
    }

    const EDGES: &str = "title: An account logged in to a host that none like it use\n\
                         kind: link\n\
                         reads: sshd\n\
                         edge: user_to_host\n\
                         over: 30d\n\
                         every: 1h\n";

    #[test]
    fn one_that_weighs_edges_says_whose_and_reads_no_events() {
        let read = Definition::read(EDGES).unwrap();
        assert_eq!(read.kind, Kind::Link);
        assert_eq!(read.edge.as_deref(), Some("user_to_host"));
        // What its edges are is not in its text: its pack says.
        assert_eq!((read.outcome, read.of_edge), (None, None));
        let with = |more: &str| Definition::read(&format!("{EDGES}{more}"));
        let only = with("outcome: succeeded\n").unwrap();
        assert_eq!(only.outcome.as_deref(), Some("succeeded"));
        let refused = |more: &str, why: &str| {
            let said = with(more).unwrap_err();
            assert!(said.contains(why), "{said}");
        };
        refused(
            "outcome: worked\n",
            "is one of succeeded, failed, denied, unknown",
        );
        refused(
            "entity: { kind: user, is: user.name }\n",
            "the subject of its edges",
        );
        refused("where: { a: { b: 1 }, condition: a }\n", "no events");
        refused("symbol: [x]\n", "of a model of kind sequence");
        refused("value: x\n", "of a model of kind embedding");
        let said = Definition::read(&EDGES.replace("edge: user_to_host\n", "")).unwrap_err();
        assert!(said.contains("which derivation's edges"), "{said}");
        // And the other kinds are not given what is this one's, and say
        // whose doings they read.
        let said = Definition::read(&format!("{TEXT}edge: user_to_host\n")).unwrap_err();
        assert!(said.contains("of a model of kind link"), "{said}");
        let said =
            Definition::read(&TEXT.replace("entity:\n  kind: user\n  is: actor.user.uid\n", ""));
        assert!(
            said.as_ref()
                .is_err_and(|said| said.contains("whose doings")),
            "{said:?}"
        );
    }
}
