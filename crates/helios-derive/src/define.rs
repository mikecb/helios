//! A derivation as it is written (DESIGN 6.4): YAML, one to a file.

use std::collections::BTreeMap;

use serde::Deserialize;

/// The most a derivation's text may be. One is written by someone else.
pub const MOST_BYTES: usize = 64 << 10;
/// The most parts a key may have, and the most measures and carried values.
const MOST_PARTS: usize = 8;
/// How many different values one group counts of one thing before it stops
/// and says only that there were at least so many.
pub const MOST_DISTINCT: usize = 10_000;
/// How many groups a derivation holds at once where it does not say.
pub const DEFAULT_MOST: usize = 100_000;
/// The most it may say.
pub const CEILING_MOST: usize = 1_000_000;
/// How long a window is kept open for what is late, where it does not say.
pub const DEFAULT_WAIT: Span = Span(30 * SECOND);

const SECOND: i64 = 1_000_000;
const SHORTEST_WINDOW: i64 = SECOND;
const LONGEST_WINDOW: i64 = 86_400 * SECOND;
/// The longest a span may run before it is closed as it stands.
const LONGEST_SPAN: i64 = 30 * 86_400 * SECOND;
/// The longest something may be remembered, or missed.
const LONGEST_MEMORY: i64 = 90 * 86_400 * SECOND;
/// How many events something must have sent before its silence is one,
/// where a derivation does not say.
pub const DEFAULT_AFTER: u64 = 2;
/// Horae's: four spreads from the forecast.
pub const DEFAULT_BEYOND: f64 = 4.0;
/// The shortest a rate is counted over.
const SHORTEST_RATE: i64 = 60 * SECOND;
/// The most values of a column an interaction may give a meaning as an
/// outcome.
const MOST_OUTCOME_VALUES: usize = 64;
/// How many keys a rate is kept for unless it says, and at most.
pub const DEFAULT_RATES: usize = 1_000;
pub const MOST_RATES: usize = 20_000;
const LONGEST_WAIT: i64 = 86_400 * SECOND;

/// Which operator makes the event. The set is closed (DESIGN 6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// One event from many alike.
    Aggregate,
    /// One event with a duration, from a start and an end or a run of
    /// activity.
    Span,
    /// An event the stream implies and no record states.
    StateChange,
    /// One named activity from different events in order.
    Sequence,
    /// One event from several sources' accounts of the same occurrence.
    Fusion,
    /// An edge between two entities, with how it went (DESIGN 7.1): what
    /// it makes is rows of the table of edges, and not events.
    Interaction,
    /// What a name meant, and from when (DESIGN 5.3): what it makes is
    /// rows of the table of bindings, and not events.
    Binding,
}

/// The names a binding's key has for its parts.
pub const NAME: &str = "name";
pub const MEANS: &str = "means";
pub const LASTS: &str = "lasts";
pub const ENDS: &str = "ends";
/// How long a name means what it was said to, where a binding does not
/// say, and the shortest and the longest it may.
const DEFAULT_LASTING: Span = Span(86_400 * SECOND);
const SHORTEST_LASTING: i64 = 60 * SECOND;
pub const LONGEST_LASTING: i64 = 30 * 86_400 * SECOND;
/// The most values of a column a binding may give as its ending.
const MOST_ENDING_VALUES: usize = 64;

/// What a binding says an event is: that a name means an entity.
#[derive(Debug, Clone, PartialEq)]
pub struct Binds {
    pub name: helios_graph::Kind,
    pub means: helios_graph::Kind,
    /// For how long, where the event does not say.
    pub lasts: i64,
    /// What the column of `ends` holds in an event that ends it.
    pub ends: std::collections::BTreeSet<String>,
}

/// How long a binding lasts, as it is written: a time, or the column of
/// an event that says in seconds and the time where it does not.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum LastsFile {
    For(Span),
    Of {
        seconds: String,
        #[serde(default)]
        or: Option<Span>,
    },
}

/// Which events end a binding, as it is written.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct EndsFile {
    of: String,
    is: Vec<serde_yaml_ng::Value>,
}

/// A binding as it is written.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingFile {
    title: String,
    #[serde(default)]
    description: String,
    #[allow(dead_code)]
    kind: Kind,
    reads: Reads,
    #[serde(default, rename = "where")]
    picks: Option<serde_yaml_ng::Value>,
    name: EndFile,
    means: EndFile,
    #[serde(default)]
    lasts: Option<LastsFile>,
    #[serde(default)]
    ends: Option<EndsFile>,
}

/// A value of a column as a file writes it, as the text it is compared
/// with. `None` for what is not text, a number, true or false.
fn written(value: serde_yaml_ng::Value) -> Option<String> {
    match value {
        serde_yaml_ng::Value::String(text) => Some(text),
        serde_yaml_ng::Value::Number(number) => Some(number.to_string()),
        serde_yaml_ng::Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

/// The kind of entity a file names, or why it is none.
fn kind_of(end: &str, named: &str) -> Result<helios_graph::Kind, String> {
    helios_graph::Kind::named(named).ok_or_else(|| {
        let kinds: Vec<&str> = helios_graph::Kind::ALL.iter().map(|k| k.as_str()).collect();
        format!(
            "the {end} is a {named:?}, which is not a kind of entity: the kinds are {}",
            kinds.join(", ")
        )
    })
}

/// The shortest and the longest stretch an edge is counted over.
const SHORTEST_STRETCH: i64 = SECOND;
const LONGEST_STRETCH: i64 = 3_600 * SECOND;
/// How long one is, where an interaction does not say.
const DEFAULT_STRETCH: Span = Span(60 * SECOND);

/// The names an interaction's key has for its parts.
pub const SUBJECT: &str = "subject";
pub const OBJECT: &str = "object";
pub const OUTCOME: &str = "outcome";

/// What an interaction says an event is: who did what to what.
#[derive(Debug, Clone, PartialEq)]
pub struct Edge {
    pub subject: helios_graph::Kind,
    pub predicate: helios_graph::Predicate,
    pub object: helios_graph::Kind,
    pub outcome: Outcomes,
}

/// How an interaction's events went.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcomes {
    /// All the same way.
    Always(helios_graph::Outcome),
    /// As a column says: each of its values that means something, and
    /// what it means. Any other value, and none, is unknown.
    Of(BTreeMap<String, helios_graph::Outcome>),
}

impl Edge {
    /// How an event with this in the outcome's column went.
    pub fn outcome(&self, value: Option<&str>) -> helios_graph::Outcome {
        match &self.outcome {
            Outcomes::Always(outcome) => *outcome,
            Outcomes::Of(values) => value
                .and_then(|value| values.get(value).copied())
                .unwrap_or(helios_graph::Outcome::Unknown),
        }
    }
}

/// One end of an interaction as it is written: `{kind: host, is:
/// dst_endpoint.hostname}`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct EndFile {
    kind: String,
    is: String,
}

/// An outcome as it is written: a word, or a column and what its values
/// mean.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum OutcomeFile {
    Always(String),
    Of {
        of: String,
        #[serde(default)]
        succeeded: Vec<serde_yaml_ng::Value>,
        #[serde(default)]
        failed: Vec<serde_yaml_ng::Value>,
        #[serde(default)]
        denied: Vec<serde_yaml_ng::Value>,
    },
}

/// An interaction as it is written.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct InteractionFile {
    title: String,
    #[serde(default)]
    description: String,
    #[allow(dead_code)]
    kind: Kind,
    reads: Reads,
    #[serde(default, rename = "where")]
    picks: Option<serde_yaml_ng::Value>,
    subject: EndFile,
    predicate: String,
    object: EndFile,
    #[serde(default)]
    outcome: Option<OutcomeFile>,
    #[serde(default)]
    within: Option<Span>,
    #[serde(default)]
    wait: Option<Span>,
    #[serde(default)]
    most: Option<usize>,
}

/// Which telling of a derived event a derivation that reads it takes. An
/// event may be told of twice, as it opens and as it ends, and is one
/// event: so it is taken once, at one or the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Takes {
    /// As it ends, whole. What is counted or summed over is all there.
    #[default]
    Final,
    /// As it is first told of, which for what is told of once is the same.
    /// Sooner, and of what is still open only as much as there was then.
    First,
}

/// One step of a sequence.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// What the step is called, in what `emit` is given.
    pub name: String,
    /// Which events are this step: a Sigma detection, as `where` is.
    #[serde(default, rename = "where")]
    pub picks: Option<serde_yaml_ng::Value>,
    /// The dataset its events are in, where the derivation reads several
    /// and the step is of one.
    #[serde(default, rename = "in")]
    pub dataset: Option<String>,
}

/// Which change a state change tells of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    /// The first event of a key not seen before, or not for `within`.
    Appeared,
    /// A key that has sent nothing for `within`, and its return.
    Silent,
    /// A key whose rate, in events per `within`, left what is usual for
    /// it, and its coming back.
    Departed,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Aggregate => "aggregate",
            Kind::Span => "span",
            Kind::StateChange => "state_change",
            Kind::Sequence => "sequence",
            Kind::Fusion => "fusion",
            Kind::Interaction => "interaction",
            Kind::Binding => "binding",
        }
    }

    /// Whether it takes its events in the order they happened, and so
    /// only once the records received are `wait` past them.
    pub fn in_order(self) -> bool {
        !self.is_counted() && self != Kind::Binding
    }

    /// Whether it counts events alike in windows, as an aggregate does.
    pub fn is_counted(self) -> bool {
        matches!(self, Kind::Aggregate | Kind::Interaction)
    }
}

/// In `when`, for a fusion: how many of the datasets it reads gave an
/// account.
pub const SOURCES: &str = "sources";
/// The furthest apart two accounts of one occurrence may be.
const LONGEST_FUSION: i64 = 3_600 * SECOND;

/// A length of time, written `30s`, `5m`, `1h` or `1d`. Microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
pub struct Span(pub i64);

impl TryFrom<String> for Span {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        let bad = || format!("{text:?} is not a length of time: write 30s, 5m, 1h or 1d");
        let text = text.trim();
        let (number, unit) = text.split_at(text.len().saturating_sub(1));
        let unit = match unit {
            "s" => SECOND,
            "m" => 60 * SECOND,
            "h" => 3_600 * SECOND,
            "d" => 86_400 * SECOND,
            _ => return Err(bad()),
        };
        let number: i64 = number.parse().map_err(|_| bad())?;
        if number < 0 {
            return Err(bad());
        }
        number.checked_mul(unit).map(Span).ok_or_else(bad)
    }
}

impl std::fmt::Display for Span {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let seconds = self.0 / SECOND;
        for (unit, letter) in [(86_400, 'd'), (3_600, 'h'), (60, 'm')] {
            if seconds != 0 && seconds % unit == 0 {
                return write!(f, "{}{letter}", seconds / unit);
            }
        }
        write!(f, "{seconds}s")
    }
}

/// The datasets a derivation reads: one, or several.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum Reads {
    One(String),
    Many(Vec<String>),
}

impl Reads {
    pub fn all(&self) -> Vec<&str> {
        match self {
            Reads::One(one) => vec![one.as_str()],
            Reads::Many(many) => many.iter().map(String::as_str).collect(),
        }
    }
}

/// Something counted over a group beside how many events it has.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "MeasureFile")]
pub enum Measure {
    /// How many different values of a column.
    Distinct(String),
    /// The sum of a column of numbers.
    Sum(String),
}

/// A measure as it is written: `distinct: user.name`, or `sum: bytes`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MeasureFile {
    distinct: Option<String>,
    sum: Option<String>,
}

impl TryFrom<MeasureFile> for Measure {
    type Error = String;

    fn try_from(file: MeasureFile) -> Result<Self, String> {
        match (file.distinct, file.sum) {
            (Some(column), None) => Ok(Measure::Distinct(column)),
            (None, Some(column)) => Ok(Measure::Sum(column)),
            _ => Err("a measure is one of distinct and sum, and the column it is of".to_string()),
        }
    }
}

impl Measure {
    pub fn column(&self) -> &str {
        match self {
            Measure::Distinct(column) | Measure::Sum(column) => column,
        }
    }
}

/// What a measure must come to for the group to be an event.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bound {
    pub gte: Option<f64>,
    pub gt: Option<f64>,
    pub lte: Option<f64>,
    pub lt: Option<f64>,
    pub eq: Option<f64>,
}

impl Bound {
    pub fn holds(&self, value: f64) -> bool {
        self.gte.is_none_or(|n| value >= n)
            && self.gt.is_none_or(|n| value > n)
            && self.lte.is_none_or(|n| value <= n)
            && self.lt.is_none_or(|n| value < n)
            && self.eq.is_none_or(|n| value == n)
    }

    /// Whether, of something that only grows, it stays true once it is.
    pub fn stays_true(&self) -> bool {
        self.lte.is_none() && self.lt.is_none() && self.eq.is_none()
    }

    fn says_something(&self) -> bool {
        [self.gte, self.gt, self.lte, self.lt, self.eq]
            .iter()
            .any(Option::is_some)
    }
}

/// The name every group's number of events has, in `when` and in what the
/// event is made from.
pub const COUNT: &str = "count";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub kind: Kind,
    /// The dataset its events are kept as.
    pub dataset: String,
    pub reads: Reads,
    /// Which of the events it reads it takes: a Sigma detection, in the
    /// names of the columns. Without one, all of them.
    #[serde(default, rename = "where")]
    pub picks: Option<serde_yaml_ng::Value>,
    /// What a group is a group of: a name for each part, and its column.
    pub key: BTreeMap<String, String>,
    /// For a span: which of the events it takes begins one, and which
    /// ends one. Sigma detections, as `where` is.
    #[serde(default)]
    pub starts: Option<serde_yaml_ng::Value>,
    #[serde(default)]
    pub ends: Option<serde_yaml_ng::Value>,
    /// For a span: how long with no event ends one.
    #[serde(default)]
    pub gap: Option<Span>,
    /// Which telling of the derived events it reads it takes.
    #[serde(default)]
    pub takes: Takes,
    /// Whether its events are published in the `events` feed (DESIGN
    /// 13.2), for Horae to read as things that happened; and for a rate,
    /// the rate itself in `series`.
    #[serde(default)]
    pub publish: bool,
    /// For a sequence: its steps, in the order they must happen.
    #[serde(default)]
    pub steps: Vec<Step>,
    /// For a state change: which.
    #[serde(default)]
    pub change: Option<Change>,
    /// For a rate that departed: how many times the spread from what was
    /// expected a bucket must be.
    #[serde(default)]
    pub beyond: Option<f64>,
    /// For what appears: how long after the first event read nothing is
    /// told of, everything being new to what has only begun to look.
    #[serde(default)]
    pub learn: Option<Span>,
    /// For what goes silent: how many events it must have sent first.
    #[serde(default)]
    pub after: Option<u64>,
    /// How long a window is; the longest a span may run; how long
    /// something is remembered, or how long its silence must be.
    pub within: Span,
    /// How long after a window ends an event received for it is still
    /// taken.
    #[serde(default)]
    pub wait: Option<Span>,
    #[serde(default)]
    pub measures: BTreeMap<String, Measure>,
    /// Columns whose values in the first and the last event of a group are
    /// handed to `emit`.
    #[serde(default)]
    pub carry: BTreeMap<String, String>,
    /// What the measures must come to. Without it, every group is an event.
    #[serde(default)]
    pub when: BTreeMap<String, Bound>,
    /// The most groups held at once.
    #[serde(default)]
    pub most: Option<usize>,
    /// The program that writes the event, in the language mappings are
    /// written in. `.record` is the group.
    pub emit: String,
    /// Rules in place of `where`, each by a name: the events it takes are
    /// those any of them fires on. Not written in a derivation's file: a
    /// Sigma correlation is read as a derivation that has them.
    #[serde(skip)]
    pub counted: Vec<(String, helios_detect::Rule)>,
    /// Whether the key and the measures are named as the log names its
    /// fields, to be found as a dataset says where each is, and not by
    /// column. So for what is read from Sigma.
    #[serde(skip)]
    pub in_log_names: bool,
    /// For an interaction: what it says an event is. Not written as this:
    /// an interaction's file is read by [`Definition::of_interaction`].
    #[serde(skip)]
    pub edge: Option<Edge>,
    /// For a binding: what it says an event is. Read by
    /// [`Definition::of_binding`].
    #[serde(skip)]
    pub binds: Option<Binds>,
}

/// In place of a column in a measure: the rules of `counted` an event
/// fired.
pub const RULES: &str = "@rules";

impl Definition {
    /// A Sigma correlation as a derivation: an aggregate over the events
    /// its rules fire on, for each of what it groups by, that is an event
    /// when its condition holds. `reads` is the datasets its rules are for.
    pub fn of_correlation(
        counted: &helios_detect::Counted,
        reads: &[String],
    ) -> Result<Definition, String> {
        use helios_detect::Counts;
        let of = &counted.correlation;
        let part = |field: &str| -> String {
            let mut name: String = field
                .chars()
                .map(|c| match c.to_ascii_lowercase() {
                    c if c.is_ascii_lowercase() || c.is_ascii_digit() => c,
                    _ => '_',
                })
                .collect();
            if !name.starts_with(|c: char| c.is_ascii_lowercase()) {
                name.insert_str(0, "by_");
            }
            name
        };
        let mut key = BTreeMap::new();
        for field in &of.group_by {
            if key.insert(part(field), field.clone()).is_some() {
                return Err(format!(
                    "it groups by {field} and by another field that differs from it only in \
                     its punctuation or its capitals"
                ));
            }
        }
        let (measures, counts) = match &of.counts {
            Counts::Events | Counts::InOrder => (BTreeMap::new(), COUNT),
            Counts::Values(field) => (
                BTreeMap::from([("values".to_string(), Measure::Distinct(field.clone()))]),
                "values",
            ),
            Counts::Rules => (
                BTreeMap::from([("rules".to_string(), Measure::Distinct(RULES.to_string()))]),
                "rules",
            ),
        };
        let mut bound = Bound::default();
        for (how, number) in &of.condition {
            let slot = match how.as_str() {
                "gte" => &mut bound.gte,
                "gt" => &mut bound.gt,
                "lte" => &mut bound.lte,
                "lt" => &mut bound.lt,
                _ => &mut bound.eq,
            };
            *slot = Some(*number);
        }
        let within = Span::try_from(of.timespan.clone()).map_err(|why| {
            format!("its timespan: {why}. Sigma's weeks, months and years are not read")
        })?;
        // The event a count is: a finding, which is what OCSF calls what a
        // correlation finds. What it is a count of is in `helios.key`.
        // Nothing the correlation says is written into the program: its
        // title is handed to it with the group, as data.
        let (severity, _) = helios_detect::signal::severity(of.fires.level);
        let what = match &of.counts {
            Counts::Events => "to_string!(.record.count) + \" events\"",
            Counts::Values(_) => {
                "to_string!(.record.measures.values) + \" values in \" + \
                 to_string!(.record.count) + \" events\""
            }
            Counts::Rules => {
                "to_string!(.record.measures.rules) + \" rules fired, on \" + \
                 to_string!(.record.count) + \" events\""
            }
            Counts::InOrder => "to_string!(.record.count) + \" rules fired, in order\"",
        };
        // Rules in order are a sequence, and each rule a step of it.
        let in_order = of.counts == Counts::InOrder;
        let steps: Vec<Step> = match in_order {
            true => counted
                .rules
                .iter()
                .map(|(rule, _, _)| Step {
                    name: part(rule),
                    picks: None,
                    dataset: None,
                })
                .collect(),
            false => Vec::new(),
        };
        let emit = format!(
            ".class_uid = 2004\n.activity_id = 1\n.severity_id = {severity}\n\
             .finding_info.title = .record.title\n.finding_info.uid = .record.id\n\
             .finding_info.analytic.name = .record.name\n.finding_info.analytic.type_id = 1\n\
             .message = to_string!(.record.title) + \": \" + {what}\n"
        );
        let definition = Definition {
            title: of.title.clone(),
            description: of.fires.description.clone().unwrap_or_default(),
            kind: match in_order {
                true => Kind::Sequence,
                false => Kind::Aggregate,
            },
            dataset: counted.dataset.clone(),
            reads: Reads::Many(reads.to_vec()),
            picks: None,
            key,
            starts: None,
            ends: None,
            gap: None,
            takes: Takes::Final,
            publish: false,
            steps,
            change: None,
            beyond: None,
            learn: None,
            after: None,
            within,
            wait: None,
            measures,
            carry: BTreeMap::new(),
            when: match in_order {
                true => BTreeMap::new(),
                false => BTreeMap::from([(counts.to_string(), bound)]),
            },
            most: None,
            emit,
            counted: counted
                .rules
                .iter()
                .map(|(name, _, rule)| (name.clone(), rule.clone()))
                .collect(),
            in_log_names: true,
            edge: None,
            binds: None,
        };
        definition.check()?;
        Ok(definition)
    }

    /// An interaction as a derivation: events counted by the two entities
    /// each names and by how it went, a stretch at a time, each count a
    /// row of the table of edges.
    fn of_interaction(source: &str) -> Result<Definition, String> {
        let file: InteractionFile = serde_yaml_ng::from_str(source).map_err(|e| e.to_string())?;
        let words = |all: &[&str]| all.join(", ");
        let kind = kind_of;
        let predicate = helios_graph::Predicate::named(&file.predicate).ok_or_else(|| {
            let all: Vec<&str> = helios_graph::Predicate::ALL
                .iter()
                .map(|p| p.as_str())
                .collect();
            format!(
                "{:?} is not something one entity does to another here: the predicates are {}",
                file.predicate,
                words(&all)
            )
        })?;
        let mut key = BTreeMap::from([
            (SUBJECT.to_string(), file.subject.is.clone()),
            (OBJECT.to_string(), file.object.is.clone()),
        ]);
        let outcome = match file.outcome {
            None => Outcomes::Always(helios_graph::Outcome::Unknown),
            Some(OutcomeFile::Always(word)) => {
                Outcomes::Always(helios_graph::Outcome::named(&word).ok_or_else(|| {
                    format!(
                        "outcome is {word:?}, and is succeeded, failed, denied or unknown, or a column with what its values mean"
                    )
                })?)
            }
            Some(OutcomeFile::Of {
                of,
                succeeded,
                failed,
                denied,
            }) => {
                let mut values = BTreeMap::new();
                for (outcome, values_written) in [
                    (helios_graph::Outcome::Succeeded, succeeded),
                    (helios_graph::Outcome::Failed, failed),
                    (helios_graph::Outcome::Denied, denied),
                ] {
                    for value in values_written {
                        let text = match written(value) {
                            Some(text) => text,
                            None => {
                                return Err(format!(
                                    "outcome: what {of} may hold is written as text, a number, true or false"
                                ));
                            }
                        };
                        if let Some(other) = values.insert(text.clone(), outcome)
                            && other != outcome
                        {
                            return Err(format!(
                                "outcome: {text} is said to mean both {} and {}",
                                other.as_str(),
                                outcome.as_str()
                            ));
                        }
                    }
                }
                if values.is_empty() {
                    return Err(format!(
                        "outcome: nothing {of} may hold is said to mean anything: give succeeded, failed or denied the values that mean it"
                    ));
                }
                if values.len() > MOST_OUTCOME_VALUES {
                    return Err(format!(
                        "outcome: {} values are given a meaning, and {MOST_OUTCOME_VALUES} may be",
                        values.len()
                    ));
                }
                key.insert(OUTCOME.to_string(), of);
                Outcomes::Of(values)
            }
        };
        let within = file.within.unwrap_or(DEFAULT_STRETCH);
        if !(SHORTEST_STRETCH..=LONGEST_STRETCH).contains(&within.0) {
            return Err(format!(
                "within is {within}: an edge is counted over from 1s to 1h, and a minute \
                 unless it says"
            ));
        }
        let definition = Definition {
            title: file.title,
            description: file.description,
            kind: Kind::Interaction,
            dataset: helios_graph::EDGES.to_string(),
            reads: file.reads,
            picks: file.picks,
            key,
            starts: None,
            ends: None,
            gap: None,
            takes: Takes::Final,
            publish: false,
            steps: Vec::new(),
            change: None,
            beyond: None,
            learn: None,
            after: None,
            within,
            wait: file.wait,
            measures: BTreeMap::new(),
            carry: BTreeMap::new(),
            when: BTreeMap::new(),
            most: file.most,
            emit: String::new(),
            counted: Vec::new(),
            in_log_names: false,
            edge: Some(Edge {
                subject: kind("subject", &file.subject.kind)?,
                predicate,
                object: kind("object", &file.object.kind)?,
                outcome,
            }),
            binds: None,
        };
        definition.check()?;
        Ok(definition)
    }

    /// A binding as a derivation: each event it picks says that a name
    /// means an entity from then, or that it stopped, and each change of
    /// what a name means is a row of the table of bindings.
    fn of_binding(source: &str) -> Result<Definition, String> {
        let file: BindingFile = serde_yaml_ng::from_str(source).map_err(|e| e.to_string())?;
        let mut key = BTreeMap::from([
            (NAME.to_string(), file.name.is.clone()),
            (MEANS.to_string(), file.means.is.clone()),
        ]);
        let lasts = match file.lasts {
            None => DEFAULT_LASTING,
            Some(LastsFile::For(lasts)) => lasts,
            Some(LastsFile::Of { seconds, or }) => {
                key.insert(LASTS.to_string(), seconds);
                or.unwrap_or(DEFAULT_LASTING)
            }
        };
        if !(SHORTEST_LASTING..=LONGEST_LASTING).contains(&lasts.0) {
            return Err(format!(
                "lasts is {lasts}: a name means what it was said to for from 1m to 30d, and a \
                 day unless it says"
            ));
        }
        let mut ends = std::collections::BTreeSet::new();
        if let Some(file) = file.ends {
            for value in file.is {
                let Some(text) = written(value) else {
                    return Err(format!(
                        "ends: what {} may hold is written as text, a number, true or false",
                        file.of
                    ));
                };
                ends.insert(text);
            }
            if ends.is_empty() {
                return Err(format!(
                    "ends: nothing {} may hold is said to end it: give `is` the values that do",
                    file.of
                ));
            }
            if ends.len() > MOST_ENDING_VALUES {
                return Err(format!(
                    "ends: {} values are given, and {MOST_ENDING_VALUES} may be",
                    ends.len()
                ));
            }
            key.insert(ENDS.to_string(), file.of);
        }
        let binds = Binds {
            name: kind_of("name", &file.name.kind)?,
            means: kind_of("meaning", &file.means.kind)?,
            lasts: lasts.0,
            ends,
        };
        let definition = Definition {
            title: file.title,
            description: file.description,
            kind: Kind::Binding,
            dataset: helios_graph::BINDINGS.to_string(),
            reads: file.reads,
            picks: file.picks,
            key,
            starts: None,
            ends: None,
            gap: None,
            takes: Takes::Final,
            publish: false,
            steps: Vec::new(),
            change: None,
            beyond: None,
            learn: None,
            after: None,
            within: lasts,
            wait: None,
            measures: BTreeMap::new(),
            carry: BTreeMap::new(),
            when: BTreeMap::new(),
            most: None,
            emit: String::new(),
            counted: Vec::new(),
            in_log_names: false,
            edge: None,
            binds: Some(binds),
        };
        definition.check()?;
        Ok(definition)
    }

    /// The table Helios keeps that this fills, where what it makes is
    /// rows of one and not events: edges, or bindings.
    pub fn table(&self) -> Option<&'static str> {
        match self.kind {
            Kind::Interaction => Some(helios_graph::EDGES),
            Kind::Binding => Some(helios_graph::BINDINGS),
            _ => None,
        }
    }

    /// Reads one derivation and holds it to its bounds.
    pub fn read(source: &str) -> Result<Definition, String> {
        if source.len() > MOST_BYTES {
            return Err(format!(
                "the derivation is {} bytes, and the most one may be is {MOST_BYTES}",
                source.len()
            ));
        }
        // An interaction and a binding are written in words of their
        // own, so which this is has to be known before it is read.
        #[derive(Deserialize)]
        struct Which {
            kind: Option<Kind>,
        }
        let which: Result<Which, _> = serde_yaml_ng::from_str(source);
        match which.ok().and_then(|which| which.kind) {
            Some(Kind::Interaction) => return Definition::of_interaction(source),
            Some(Kind::Binding) => return Definition::of_binding(source),
            _ => {}
        }
        let read: Definition = serde_yaml_ng::from_str(source).map_err(|e| e.to_string())?;
        read.check()?;
        Ok(read)
    }

    fn check(&self) -> Result<(), String> {
        if self.title.trim().is_empty() {
            return Err("a derivation has a title".to_string());
        }
        if !helios_types::valid_dataset(&self.dataset) {
            return Err(format!(
                "{:?} is not a name a dataset may have",
                self.dataset
            ));
        }
        if self.dataset == helios_graph::EDGES && self.kind != Kind::Interaction {
            return Err(format!(
                "{} is the table of edges, which interactions fill, and not a dataset to make",
                helios_graph::EDGES
            ));
        }
        if self.dataset == helios_graph::BINDINGS && self.kind != Kind::Binding {
            return Err(format!(
                "{} is the table of bindings, which bindings fill, and not a dataset to make",
                helios_graph::BINDINGS
            ));
        }
        let reads = self.reads.all();
        if reads.is_empty() {
            return Err("a derivation reads at least one dataset".to_string());
        }
        if reads.len() > MOST_PARTS {
            return Err(format!("a derivation reads at most {MOST_PARTS} datasets"));
        }
        for (at, read) in reads.iter().enumerate() {
            if !helios_types::valid_dataset(read) {
                return Err(format!("{read:?} is not the name of a dataset"));
            }
            if reads[..at].contains(read) {
                return Err(format!("{read} is read twice"));
            }
            if *read == self.dataset {
                return Err(format!(
                    "{read} is what the derivation makes, so not what it reads"
                ));
            }
        }
        if self.key.is_empty() {
            return Err("a derivation has a key: what each of its events is about".to_string());
        }
        for (what, names) in [
            ("key", self.key.keys().collect::<Vec<_>>()),
            ("measures", self.measures.keys().collect()),
            ("carry", self.carry.keys().collect()),
        ] {
            if names.len() > MOST_PARTS {
                return Err(format!(
                    "{what} has {} names, and may have {MOST_PARTS}",
                    names.len()
                ));
            }
            for name in names {
                let plain = !name.is_empty()
                    && name.len() <= 32
                    && name.starts_with(|c: char| c.is_ascii_lowercase())
                    && name
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
                if !plain {
                    return Err(format!(
                        "{name:?} in {what} is not a name: lower-case letters, digits and _, beginning with a letter"
                    ));
                }
            }
        }
        if self.measures.contains_key(COUNT) {
            return Err(format!(
                "{COUNT} is the number of events, and not a measure's name to take"
            ));
        }
        for (name, bound) in &self.when {
            let known = match self.kind {
                Kind::Fusion => name == SOURCES,
                _ => name == COUNT || self.measures.contains_key(name),
            };
            if !known && self.kind == Kind::Fusion {
                return Err(format!(
                    "when names {name}; of a fusion it may say how many {SOURCES} gave an account"
                ));
            }
            if !known {
                return Err(format!("when names {name}, which is not a measure"));
            }
            if !bound.says_something() {
                return Err(format!(
                    "when says nothing of {name}: one of gte, gt, lte, lt, eq"
                ));
            }
        }
        let longest = match self.kind {
            Kind::Aggregate | Kind::Interaction => LONGEST_WINDOW,
            Kind::Binding => LONGEST_LASTING,
            Kind::Span | Kind::Sequence => LONGEST_SPAN,
            Kind::StateChange => LONGEST_MEMORY,
            Kind::Fusion => LONGEST_FUSION,
        };
        if !(SHORTEST_WINDOW..=longest).contains(&self.within.0) {
            return Err(format!(
                "within is {}, and for {} is from 1s to {}",
                self.within,
                self.kind.as_str().replace('_', " "),
                Span(longest)
            ));
        }
        self.check_kind()?;
        if let Some(wait) = self.wait
            && wait.0 > LONGEST_WAIT
        {
            return Err(format!("wait is {wait}, and the longest is 1d"));
        }
        if let Some(most) = self.most
            && !(1..=CEILING_MOST).contains(&most)
        {
            return Err(format!(
                "most is {most}, and may be from 1 to {CEILING_MOST}"
            ));
        }
        let own = match self.kind {
            Kind::Interaction => Some(("an interaction", self.edge.is_some())),
            Kind::Binding => Some(("a binding", self.binds.is_some())),
            _ => None,
        };
        if let Some((what, is_read)) = own {
            return match is_read {
                true => Ok(()),
                false => Err(format!(
                    "{what} is a file of its own, and not written as this"
                )),
            };
        }
        if self.emit.trim().is_empty() {
            return Err("emit is the program that writes the event, and is empty".to_string());
        }
        Ok(())
    }

    /// What each kind has that the others have not.
    fn check_kind(&self) -> Result<(), String> {
        let kind = self.kind.as_str().replace('_', " ");
        let not_for = |what: &str, given: bool| match given {
            true => Err(format!("{what} is not for {kind}")),
            false => Ok(()),
        };
        if self.kind != Kind::Span {
            not_for("starts", self.starts.is_some())?;
            not_for("ends", self.ends.is_some())?;
            not_for("gap", self.gap.is_some())?;
        }
        if self.change != Some(Change::Departed) {
            not_for("beyond", self.beyond.is_some())?;
        }
        if self.kind != Kind::StateChange {
            not_for("change", self.change.is_some())?;
            not_for("learn", self.learn.is_some())?;
            not_for("after", self.after.is_some())?;
        }
        if !matches!(self.kind, Kind::Aggregate | Kind::Fusion) {
            // A span is told of when it opens, before anything of it can
            // be weighed.
            not_for("when", !self.when.is_empty())?;
        }
        if self.kind != Kind::Sequence {
            not_for("steps", !self.steps.is_empty())?;
        }
        match self.kind {
            Kind::Aggregate | Kind::Interaction | Kind::Binding => {}
            Kind::Fusion => {
                not_for("measures", !self.measures.is_empty())?;
                if self.reads.all().len() < 2 {
                    return Err(
                        "a fusion is of several datasets' accounts of one thing: it reads two \
                         or more"
                            .to_string(),
                    );
                }
            }
            Kind::Sequence => {
                not_for("measures", !self.measures.is_empty())?;
                if !(2..=MOST_PARTS).contains(&self.steps.len()) {
                    return Err(format!(
                        "a sequence has from 2 to {MOST_PARTS} steps, and this has {}",
                        self.steps.len()
                    ));
                }
                for (at, step) in self.steps.iter().enumerate() {
                    let plain = !step.name.is_empty()
                        && step.name.len() <= 32
                        && step.name.starts_with(|c: char| c.is_ascii_lowercase())
                        && step
                            .name
                            .chars()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
                    if !plain {
                        return Err(format!(
                            "{:?} is not a name for a step: lower-case letters, digits and _, beginning with a letter",
                            step.name
                        ));
                    }
                    if self.steps[..at].iter().any(|other| other.name == step.name) {
                        return Err(format!("two steps are called {}", step.name));
                    }
                    // Rules stand in for the steps of what was read from
                    // Sigma.
                    if step.picks.is_none() && self.counted.is_empty() {
                        return Err(format!(
                            "the step {} does not say which events it is: give it a where",
                            step.name
                        ));
                    }
                    if let Some(dataset) = &step.dataset
                        && !self.reads.all().contains(&dataset.as_str())
                    {
                        return Err(format!(
                            "the step {} is in {dataset}, which the derivation does not read",
                            step.name
                        ));
                    }
                }
            }
            Kind::Span => {
                if self.ends.is_none() && self.gap.is_none() {
                    return Err(
                        "a span ends by an event (ends) or by going quiet (gap): give one"
                            .to_string(),
                    );
                }
                if let Some(gap) = self.gap
                    && !(SHORTEST_WINDOW..=self.within.0).contains(&gap.0)
                {
                    return Err(format!(
                        "gap is {gap}, and is from 1s to within, which is {}",
                        self.within
                    ));
                }
            }
            Kind::StateChange => {
                not_for("measures", !self.measures.is_empty())?;
                match self.change {
                    None => {
                        return Err(
                            "a state change says which: change is appeared, silent or departed"
                                .to_string(),
                        );
                    }
                    Some(Change::Appeared) => {
                        if self.after.is_some() {
                            return Err("after is for what goes silent".to_string());
                        }
                        if let Some(learn) = self.learn
                            && learn.0 > LONGEST_MEMORY
                        {
                            return Err(format!(
                                "learn is {learn}, and the longest is {}",
                                Span(LONGEST_MEMORY)
                            ));
                        }
                    }
                    Some(Change::Silent) => {
                        if self.learn.is_some() {
                            return Err("learn is for what appears or departs".to_string());
                        }
                        if self.after == Some(0) {
                            return Err("after is at least 1".to_string());
                        }
                    }
                    Some(Change::Departed) => {
                        if self.after.is_some() {
                            return Err("after is for what goes silent".to_string());
                        }
                        not_for("carry", !self.carry.is_empty())?;
                        if !(SHORTEST_RATE..=LONGEST_WINDOW).contains(&self.within.0) {
                            return Err(format!(
                                "within is {}: a rate is counted over from {} to {}",
                                self.within,
                                Span(SHORTEST_RATE),
                                Span(LONGEST_WINDOW)
                            ));
                        }
                        if let Some(learn) = self.learn
                            && !(self.within.0..=LONGEST_MEMORY).contains(&learn.0)
                        {
                            return Err(format!(
                                "learn is {learn}, and is from within, which is {}, to {}",
                                self.within,
                                Span(LONGEST_MEMORY)
                            ));
                        }
                        if let Some(beyond) = self.beyond
                            && !(1.0..=100.0).contains(&beyond)
                        {
                            return Err(format!("beyond is {beyond}, and is from 1 to 100"));
                        }
                        if self.most() > MOST_RATES {
                            return Err(format!(
                                "most is {}: a rate is kept for {MOST_RATES} keys at most, each \
                                 with what is usual for every hour of its week",
                                self.most()
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub fn wait(&self) -> Span {
        self.wait.unwrap_or(DEFAULT_WAIT)
    }

    /// How long nothing that appears is told of: as long as something is
    /// remembered, unless it says.
    pub fn learn(&self) -> Span {
        match self.change {
            // Horae's: a series is judged once it has a day of history.
            Some(Change::Departed) => self.learn.unwrap_or(Span(86_400 * SECOND)),
            _ => self.learn.unwrap_or(self.within),
        }
    }

    /// How many spreads from what was expected is outside.
    pub fn beyond(&self) -> f64 {
        self.beyond.unwrap_or(DEFAULT_BEYOND)
    }

    /// Whether it is a rate, judged bucket by bucket.
    pub fn is_rate(&self) -> bool {
        self.change == Some(Change::Departed)
    }

    pub fn after(&self) -> u64 {
        self.after.unwrap_or(DEFAULT_AFTER)
    }

    pub fn most(&self) -> usize {
        match self.change {
            Some(Change::Departed) => self.most.unwrap_or(DEFAULT_RATES),
            _ => self.most.unwrap_or(DEFAULT_MOST),
        }
    }

    /// Whether a group that has met `when` goes on meeting it as events are
    /// added, so that it can be told of before its window ends. A sum can
    /// fall, so only bounds from below on what is counted.
    pub fn can_be_told_early(&self) -> bool {
        // An edge's count is told once, when its stretch is over.
        self.kind != Kind::Interaction
            && self.when.iter().all(|(name, bound)| {
                bound.stays_true()
                    && (name == COUNT
                        || matches!(self.measures.get(name), Some(Measure::Distinct(_))))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOGIN: &str = r#"
title: An address logged in to a host
kind: interaction
reads: sshd
where:
  login:
    activity_id: 1
  condition: login
subject:
  kind: address
  is: src_endpoint.ip
predicate: authenticated_to
object:
  kind: host
  is: dst_endpoint.hostname
outcome:
  of: status_id
  succeeded: [1]
  failed: [2, "Failure"]
"#;

    #[test]
    fn an_interaction_is_read_as_what_it_counts_and_what_it_says() {
        let d = Definition::read(LOGIN).unwrap();
        assert_eq!(d.kind, Kind::Interaction);
        assert_eq!(d.dataset, helios_graph::EDGES);
        assert_eq!(d.within, Span(60 * SECOND));
        assert!(!d.can_be_told_early());
        let key: Vec<(&str, &str)> = d
            .key
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            key,
            vec![
                ("object", "dst_endpoint.hostname"),
                ("outcome", "status_id"),
                ("subject", "src_endpoint.ip"),
            ]
        );
        let edge = d.edge.unwrap();
        assert_eq!(edge.subject, helios_graph::Kind::Address);
        assert_eq!(edge.predicate, helios_graph::Predicate::AuthenticatedTo);
        assert_eq!(edge.outcome(Some("1")), helios_graph::Outcome::Succeeded);
        assert_eq!(edge.outcome(Some("Failure")), helios_graph::Outcome::Failed);
        assert_eq!(edge.outcome(Some("99")), helios_graph::Outcome::Unknown);
        assert_eq!(edge.outcome(None), helios_graph::Outcome::Unknown);

        // One word for all of them, and none at all.
        let always = LOGIN.split("outcome:").next().unwrap().to_string();
        let denied = Definition::read(&format!("{always}outcome: denied\n")).unwrap();
        assert_eq!(denied.key.len(), 2);
        assert_eq!(
            denied.edge.unwrap().outcome(Some("1")),
            helios_graph::Outcome::Denied
        );
        let unsaid = Definition::read(&always).unwrap();
        assert_eq!(
            unsaid.edge.unwrap().outcome(None),
            helios_graph::Outcome::Unknown
        );
    }

    #[test]
    fn an_interaction_that_says_what_it_may_not_is_refused_for_it() {
        let refused = |from: &str, to: &str| {
            assert!(LOGIN.contains(from), "{from}");
            Definition::read(&LOGIN.replace(from, to)).unwrap_err()
        };
        assert!(refused("kind: host", "kind: box").contains("not a kind of entity"));
        assert!(
            refused("authenticated_to", "poked")
                .contains("the predicates are authenticated_to, connected_to")
        );
        assert!(
            refused("failed: [2, \"Failure\"]", "failed: [1]")
                .contains("both succeeded and failed")
        );
        assert!(
            refused("  succeeded: [1]\n  failed: [2, \"Failure\"]\n", "")
                .contains("nothing status_id may hold")
        );
        assert!(refused("reads: sshd", "reads: sshd\nwithin: 2h").contains("from 1s to 1h"));
        // It writes no event, so it has no program to write one with.
        assert!(refused("reads: sshd", "reads: sshd\nemit: .a = 1").contains("emit"));
        let word = LOGIN.split("outcome:").next().unwrap().to_string();
        assert!(
            Definition::read(&format!("{word}outcome: worked\n"))
                .unwrap_err()
                .contains("succeeded, failed, denied or unknown")
        );
    }

    const LEASE: &str = r#"
title: The address a lease gives an interface
kind: binding
reads: dhcp
where:
  lease:
    activity_id: [5, 7]
  condition: lease
name:
  kind: address
  is: src_endpoint.ip
means:
  kind: interface
  is: src_endpoint.mac
lasts:
  seconds: lease_dur
  or: 8h
ends:
  of: activity_id
  is: [7, "Release"]
"#;

    #[test]
    fn a_binding_is_read_as_what_it_says_a_name_means() {
        let d = Definition::read(LEASE).unwrap();
        assert_eq!(d.kind, Kind::Binding);
        assert_eq!(d.dataset, helios_graph::BINDINGS);
        assert_eq!(d.table(), Some(helios_graph::BINDINGS));
        let key: Vec<(&str, &str)> = d
            .key
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            key,
            vec![
                ("ends", "activity_id"),
                ("lasts", "lease_dur"),
                ("means", "src_endpoint.mac"),
                ("name", "src_endpoint.ip"),
            ]
        );
        let binds = d.binds.unwrap();
        assert_eq!(binds.name, helios_graph::Kind::Address);
        assert_eq!(binds.means, helios_graph::Kind::Interface);
        assert_eq!(binds.lasts, 8 * 3_600 * SECOND);
        assert!(binds.ends.contains("7") && binds.ends.contains("Release"));

        // The least it may say: a day, and nothing ends it but another.
        let least = LEASE.split("lasts:").next().unwrap();
        let d = Definition::read(least).unwrap();
        assert_eq!(d.key.len(), 2);
        let binds = d.binds.unwrap();
        assert_eq!(binds.lasts, 86_400 * SECOND);
        assert!(binds.ends.is_empty());
        // A time alone.
        let d = Definition::read(&format!("{least}lasts: 30m\n")).unwrap();
        assert_eq!(d.binds.unwrap().lasts, 1_800 * SECOND);
    }

    #[test]
    fn a_binding_that_says_what_it_may_not_is_refused_for_it() {
        let refused = |from: &str, to: &str| {
            assert!(LEASE.contains(from), "{from}");
            Definition::read(&LEASE.replace(from, to)).unwrap_err()
        };
        assert!(refused("kind: interface", "kind: nic").contains("not a kind of entity"));
        assert!(refused("or: 8h", "or: 10s").contains("from 1m to 30d"));
        assert!(refused("or: 8h", "or: 60d").contains("from 1m to 30d"));
        assert!(refused("is: [7, \"Release\"]", "is: []").contains("said to end it"));
        assert!(refused("is: [7, \"Release\"]", "is: [[7]]").contains("written as text"));
        // It writes no event, counts nothing, and is not an edge.
        assert!(refused("reads: dhcp", "reads: dhcp\nemit: .a = 1").contains("emit"));
        assert!(refused("reads: dhcp", "reads: dhcp\nwithin: 5m").contains("within"));
        assert!(refused("reads: dhcp", "reads: dhcp\npredicate: read").contains("predicate"));
        // And no other kind may make the table.
        let burst = BURST.replace("dataset: sshd.guessing", "dataset: bindings");
        assert!(
            Definition::read(&burst)
                .unwrap_err()
                .contains("the table of bindings")
        );
    }

    #[test]
    fn the_table_of_edges_is_not_a_dataset_to_make() {
        let burst = BURST.replace("dataset: sshd.guessing", "dataset: edges");
        assert_ne!(burst, BURST);
        assert!(
            Definition::read(&burst)
                .unwrap_err()
                .contains("the table of edges")
        );
    }

    const BURST: &str = r#"
title: Guessing burst
kind: aggregate
dataset: sshd.guessing
reads: sshd
where:
  failed:
    status_id: 2
  condition: failed
key:
  user: user.name
  address: src_endpoint.ip
within: 5m
measures:
  ports:
    distinct: src_endpoint.port
when:
  count:
    gte: 10
emit: |
  .class_uid = 3002
"#;

    #[test]
    fn a_derivation_reads() {
        let d = Definition::read(BURST).unwrap();
        assert_eq!(d.kind, Kind::Aggregate);
        assert_eq!(d.reads.all(), ["sshd"]);
        assert_eq!(d.within, Span(300_000_000));
        assert_eq!(d.wait(), DEFAULT_WAIT);
        assert_eq!(d.key["address"], "src_endpoint.ip");
        assert_eq!(
            d.measures["ports"],
            Measure::Distinct("src_endpoint.port".into())
        );
        assert!(d.when[COUNT].holds(10.0) && !d.when[COUNT].holds(9.0));
        assert!(d.can_be_told_early());
    }

    #[test]
    fn what_is_out_of_bounds_is_refused_and_says_why() {
        let with = |old: &str, new: &str| {
            assert!(BURST.contains(old), "{old}");
            Definition::read(&BURST.replace(old, new)).unwrap_err()
        };
        assert!(with("within: 5m", "within: 5 minutes").contains("not a length of time"));
        assert!(with("within: 5m", "within: 2d").contains("from 1s to 1d"));
        assert!(with("within: 5m", "within: 0s").contains("from 1s to 1d"));
        assert!(with("dataset: sshd.guessing", "dataset: sshd").contains("not what it reads"));
        assert!(with("dataset: sshd.guessing", "dataset: 'a b'").contains("not a name"));
        assert!(with("  count:\n    gte: 10", "  logins:\n    gte: 10").contains("not a measure"));
        assert!(with("    gte: 10", "    atleast: 10").contains("unknown field"));
        assert!(with("  ports:", "  count:").contains("not a measure's name"));
        assert!(with("  user: user.name", "  User: user.name").contains("is not a name"));
        assert!(with("kind: aggregate", "kind: hunch").contains("unknown variant"));
        assert!(
            with(
                "title: Guessing burst",
                "title: Guessing burst\nsurprise: 1"
            )
            .contains("unknown field")
        );
        assert!(
            Definition::read(&"x".repeat(MOST_BYTES + 1))
                .unwrap_err()
                .contains("bytes")
        );
    }

    #[test]
    fn only_what_stays_true_is_told_early() {
        let read =
            |when: &str| Definition::read(&BURST.replace("  count:\n    gte: 10", when)).unwrap();
        assert!(read("  ports:\n    gt: 3").can_be_told_early());
        assert!(!read("  count:\n    lte: 3").can_be_told_early());
        let summed = BURST
            .replace(
                "    distinct: src_endpoint.port",
                "    sum: src_endpoint.port",
            )
            .replace("  count:\n    gte: 10", "  ports:\n    gte: 10");
        assert!(!Definition::read(&summed).unwrap().can_be_told_early());
    }

    #[test]
    fn a_length_of_time_is_written_as_it_is_read() {
        for text in ["30s", "5m", "1h", "1d", "90s", "0s"] {
            assert_eq!(Span::try_from(text.to_string()).unwrap().to_string(), text);
        }
        assert!(Span::try_from("-5m".to_string()).is_err());
        assert!(Span::try_from("m".to_string()).is_err());
        assert!(Span::try_from("99999999999999999d".to_string()).is_err());
    }
}
