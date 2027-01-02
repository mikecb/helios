//! Indicators (DESIGN 9.4): things somebody says are bad, and the events
//! that name them.
//!
//! An indicator is an address, a domain, a file's hash or a certificate's
//! fingerprint, with who says it is bad, from when they held it so and
//! until when, and when Helios learned of it. Indicators are looked for in
//! every event as it arrives, in the columns OCSF says hold such a thing:
//! an address wherever an event has one, and not only where a rule thought
//! to look. An event that names one, at a time its source held it bad,
//! makes a signal that carries the event and says which indicators it
//! named and where.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use arrow::array::{
    Array, ArrayRef, Int32Array, ListArray, RecordBatch, StringArray, StringBuilder, StructArray,
    TimestampMicrosecondArray, UInt32Array,
};
use arrow::compute::{cast, take_record_batch};
use arrow::datatypes::{DataType, Fields, TimeUnit};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::sigma::Level;
use crate::signal::{self, Detection, KIND_INDICATOR};

/// The detection a signal of an indicator is said to be by.
pub const DETECTION: &str = "helios/indicator";
/// The most indicators one event is said to name.
pub const MOST_IN_AN_EVENT: usize = 8;
/// The longest a value, a source or a note may be.
pub const LONGEST_VALUE: usize = 255;
pub const LONGEST_SOURCE: usize = 64;
pub const LONGEST_NOTE: usize = 512;
/// The most lines of indicators read at once, and how many of those that
/// could not be read are named.
pub const MOST_LINES: usize = 200_000;
pub const MOST_REFUSED: usize = 20;

/// What kind of thing an indicator is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// An IP address, or a network of them written `203.0.113.0/24`.
    Address,
    /// A DNS name, and every name under it.
    Domain,
    /// The hash of a file, in hexadecimal.
    Hash,
    /// The fingerprint of a certificate, in hexadecimal.
    Certificate,
}

impl Kind {
    pub const ALL: [Kind; 4] = [Kind::Address, Kind::Domain, Kind::Hash, Kind::Certificate];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Address => "address",
            Kind::Domain => "domain",
            Kind::Hash => "hash",
            Kind::Certificate => "certificate",
        }
    }

    pub fn parse(text: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|kind| kind.as_str() == text)
    }
}

/// A level from its name.
pub fn level(text: &str) -> Option<Level> {
    [
        Level::Informational,
        Level::Low,
        Level::Medium,
        Level::High,
        Level::Critical,
    ]
    .into_iter()
    .find(|level| level.as_str() == text)
}

/// One indicator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Indicator {
    pub kind: Kind,
    /// The thing, written one way: see [`normal`].
    pub value: String,
    /// Who says it is bad.
    pub source: String,
    /// From when its source held it bad, and until when: microseconds
    /// since 1970. No end is still held.
    pub since: i64,
    pub until: Option<i64>,
    /// When Helios learned of it.
    pub learned_at: i64,
    pub level: Level,
    pub note: String,
    /// Events received after this are looked through for it as they
    /// arrive, and those received at or before it are the search
    /// backwards' to find (DESIGN 9.4): every event is one or the other,
    /// whenever it is come to. Nothing, for one learned of before there
    /// was such a search: it is looked for in everything as it arrives,
    /// and in nothing that was here before it.
    pub arrives_after: Option<i64>,
    /// What its source held before it was last made to cover more. An
    /// event received at or before `arrives_after` is judged by this as
    /// it arrives, the rest being the search's.
    pub before: Option<(i64, Option<i64>)>,
}

impl Indicator {
    /// Whether its source held it bad at a time.
    pub fn held_at(&self, time: i64) -> bool {
        self.since <= time && self.until.is_none_or(|until| time < until)
    }

    fn held_before(&self, time: i64) -> bool {
        self.before
            .is_some_and(|(since, until)| since <= time && until.is_none_or(|until| time < until))
    }

    /// Whether an event of a time, received when it was, names it as it
    /// arrives.
    pub fn names_on_arrival(&self, time: i64, received: Option<i64>) -> bool {
        match (self.arrives_after, received) {
            (Some(after), Some(received)) if received <= after => self.held_before(time),
            _ => self.held_at(time),
        }
    }

    /// Whether such an event is the search backwards' to find: one that
    /// was here, or on its way, when Helios learned of this, and that
    /// nothing said named it when it arrived.
    pub fn names_looking_back(&self, time: i64, received: Option<i64>) -> bool {
        let (Some(after), Some(received)) = (self.arrives_after, received) else {
            return false;
        };
        received <= after && self.held_at(time) && !self.held_before(time)
    }

    /// Whether it holds bad any time that `was` did not.
    pub fn covers_more_than(&self, was: &Indicator) -> bool {
        let later = match (self.until, was.until) {
            (None, Some(_)) => true,
            (Some(now), Some(was)) => now > was,
            (_, None) => false,
        };
        self.since < was.since || later
    }

    /// The same as another in everything its source says of it.
    pub fn says_what(&self, other: &Indicator) -> bool {
        (self.kind, &self.value, &self.source, self.since, self.until)
            == (
                other.kind,
                &other.value,
                &other.source,
                other.since,
                other.until,
            )
            && (self.level, &self.note) == (other.level, &other.note)
    }

    pub fn as_json(&self) -> Value {
        json!({
            "kind": self.kind.as_str(),
            "value": self.value,
            "source": self.source,
            "from": rfc3339(self.since),
            "until": self.until.map(rfc3339),
            "learned_at": rfc3339(self.learned_at),
            "level": self.level.as_str(),
            "note": self.note,
        })
    }
}

fn rfc3339(micros: i64) -> String {
    chrono::DateTime::from_timestamp_micros(micros)
        .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true))
        .unwrap_or_else(|| micros.to_string())
}

fn is_hex(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// A domain written one way: in small letters, without the dot that may
/// end it. `None` for what is not a name with at least two parts.
fn domain(text: &str) -> Option<String> {
    let text = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
    if text.is_empty() || text.len() > 253 {
        return None;
    }
    let mut labels = 0;
    for label in text.split('.') {
        let fits = !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
        if !fits {
            return None;
        }
        labels += 1;
    }
    // No domain ends in a number: what does is an address, or is not a
    // name at all.
    let ends_in_a_number = text
        .rsplit('.')
        .next()
        .is_some_and(|last| last.bytes().all(|byte| byte.is_ascii_digit()));
    (labels >= 2 && !ends_in_a_number).then_some(text)
}

/// A hash or a fingerprint written one way: hexadecimal in small letters,
/// without the colons or spaces a fingerprint is often written with.
fn hex(text: &str, may_be_spaced: bool) -> Option<String> {
    let text: String = match may_be_spaced {
        true => text.chars().filter(|c| *c != ':' && *c != ' ').collect(),
        false => text.to_string(),
    };
    let fits = is_hex(&text) && text.len().is_multiple_of(2) && (32..=128).contains(&text.len());
    fits.then(|| text.to_ascii_lowercase())
}

/// A value of a kind, written the one way it is kept and looked for by.
/// An error says why it is not a value of that kind.
pub fn normal(kind: Kind, value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("it has no value".to_string());
    }
    if value.len() > LONGEST_VALUE {
        return Err(format!(
            "its value is longer than {LONGEST_VALUE} characters"
        ));
    }
    match kind {
        Kind::Address => {
            if let Ok(address) = value.parse::<IpAddr>() {
                return Ok(address.to_canonical().to_string());
            }
            match value.parse::<IpNet>() {
                Ok(net) if net.prefix_len() == net.max_prefix_len() => Ok(net.addr().to_string()),
                // A network that is every address there is marks nothing.
                Ok(net) if net.prefix_len() < 8 => Err(format!(
                    "{value} is a network of more addresses than an indicator may be: /8 is the \
                     widest"
                )),
                Ok(net) => Ok(net.trunc().to_string()),
                Err(_) => Err(format!("{value} is not an IP address or a network of them")),
            }
        }
        Kind::Domain => {
            let name = value.strip_prefix("*.").unwrap_or(value);
            if name.parse::<IpAddr>().is_ok() {
                return Err(format!("{value} is an address, and not a domain"));
            }
            domain(name).ok_or_else(|| {
                format!(
                    "{value} is not a domain: a name of two parts or more, in letters, digits \
                     and hyphens"
                )
            })
        }
        Kind::Hash => hex(value, false)
            .ok_or_else(|| format!("{value} is not a hash: 32 to 128 hexadecimal digits")),
        Kind::Certificate => hex(value, true).ok_or_else(|| {
            format!("{value} is not a certificate's fingerprint: 32 to 128 hexadecimal digits")
        }),
    }
}

/// The kind a value written alone is taken to be: an address or a network
/// where it reads as one, a hash where it is hexadecimal of a hash's
/// length, and otherwise a domain. A fingerprint is not told from a hash,
/// and has to be said.
pub fn guess(value: &str) -> Kind {
    let value = value.trim();
    if value.parse::<IpAddr>().is_ok() || value.parse::<IpNet>().is_ok() {
        Kind::Address
    } else if hex(value, false).is_some() {
        Kind::Hash
    } else {
        Kind::Domain
    }
}

/// What is said of indicators that do not say it themselves.
#[derive(Debug, Clone)]
pub struct Defaults {
    pub source: String,
    pub kind: Option<Kind>,
    pub level: Level,
    /// When Helios is learning of them: now.
    pub now: i64,
}

/// A line that could not be read as an indicator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Refused {
    pub line: usize,
    pub why: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    #[serde(default)]
    kind: Option<String>,
    value: String,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    until: Option<String>,
    #[serde(default)]
    level: Option<String>,
    #[serde(default)]
    note: Option<String>,
}

fn time(text: &str, what: &str) -> Result<i64, String> {
    chrono::DateTime::parse_from_rfc3339(text)
        .map(|time| time.timestamp_micros())
        .map_err(|_| format!("{what} is {text:?}, which is not a time as RFC 3339"))
}

fn plain(text: &str) -> bool {
    !text.chars().any(char::is_control)
}

fn one(line: Line, defaults: &Defaults) -> Result<Indicator, String> {
    let kind = match line.kind.as_deref() {
        Some(kind) => Kind::parse(kind).ok_or_else(|| {
            format!("its kind is {kind:?}: one is address, domain, hash or certificate")
        })?,
        None => defaults.kind.unwrap_or_else(|| guess(&line.value)),
    };
    let value = normal(kind, &line.value)?;
    let source = line.source.unwrap_or_else(|| defaults.source.clone());
    let source = source.trim().to_string();
    if source.is_empty() {
        return Err("it does not say who says so".to_string());
    }
    if source.len() > LONGEST_SOURCE || !plain(&source) {
        return Err(format!(
            "its source is not a name of {LONGEST_SOURCE} characters or fewer"
        ));
    }
    let note = line.note.unwrap_or_default();
    if note.len() > LONGEST_NOTE || !plain(&note) {
        return Err(format!(
            "its note is not a line of {LONGEST_NOTE} characters or fewer"
        ));
    }
    let since = match &line.from {
        Some(from) => time(from, "from")?,
        None => defaults.now,
    };
    let until = line
        .until
        .as_deref()
        .map(|until| time(until, "until"))
        .transpose()?;
    if until.is_some_and(|until| until <= since) {
        return Err("it ends before it begins".to_string());
    }
    let level = match line.level.as_deref() {
        Some(named) => level(named).ok_or_else(|| {
            format!("its level is {named:?}: one is informational, low, medium, high or critical")
        })?,
        None => defaults.level,
    };
    Ok(Indicator {
        kind,
        value,
        source,
        since,
        until,
        learned_at: defaults.now,
        level,
        note,
        arrives_after: None,
        before: None,
    })
}

/// Reads indicators from text: a line each, which is either a JSON object
/// (`{"value": "203.0.113.9", "kind": "address", "source": "...", "from":
/// "...", "until": "...", "level": "high", "note": "..."}`, of which only
/// the value must be there) or a value alone. Empty lines and lines that
/// begin with `#` are passed over. Returns those read, how many lines
/// could not be, and the first of those with why. An error where there are
/// more lines than are read at once.
pub fn read(
    text: &str,
    defaults: &Defaults,
) -> Result<(Vec<Indicator>, usize, Vec<Refused>), String> {
    let mut read = Vec::new();
    let mut refused = Vec::new();
    let mut not_read = 0;
    for (at, line) in text.lines().enumerate() {
        if at >= MOST_LINES {
            return Err(format!("more than {MOST_LINES} lines: send them in parts"));
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parsed = if line.starts_with('{') {
            serde_json::from_str::<Line>(line).map_err(|e| format!("it is not an indicator: {e}"))
        } else {
            Ok(Line {
                kind: None,
                value: line.to_string(),
                source: None,
                from: None,
                until: None,
                level: None,
                note: None,
            })
        };
        match parsed.and_then(|line| one(line, defaults)) {
            Ok(indicator) => read.push(indicator),
            Err(why) => {
                not_read += 1;
                if refused.len() < MOST_REFUSED {
                    refused.push(Refused { line: at + 1, why });
                }
            }
        }
    }
    Ok((read, not_read, refused))
}

/// Where in an event a thing of a kind may be: a column, by its path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub path: Vec<String>,
    pub kind: Kind,
}

impl Place {
    pub fn name(&self) -> String {
        self.path.join(".")
    }
}

/// The columns of a table that hold what an indicator may be, by what OCSF
/// says each holds: an address (`ip_t`), a host's name (`hostname_t`), and
/// the value of a fingerprint (`file_hash_t`), which is a certificate's
/// where it is under one and a file's otherwise.
pub fn places(ocsf: &helios_ocsf::Schema, fields: &Fields) -> Vec<Place> {
    fn walk(
        ocsf: &helios_ocsf::Schema,
        fields: &Fields,
        path: &mut Vec<String>,
        out: &mut Vec<Place>,
    ) {
        for field in fields {
            path.push(field.name().clone());
            let mut of = field.data_type();
            if let DataType::List(element) = of {
                of = element.data_type();
            }
            match of {
                DataType::Struct(children) => walk(ocsf, children, path, out),
                DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View => {
                    let kind = ocsf.resolve(path).and_then(|attribute| {
                        match attribute.type_name.as_str() {
                            "ip_t" => Some(Kind::Address),
                            "hostname_t" => Some(Kind::Domain),
                            "file_hash_t" => Some(
                                match path.iter().any(|piece| piece.contains("certificate")) {
                                    true => Kind::Certificate,
                                    false => Kind::Hash,
                                },
                            ),
                            _ => None,
                        }
                    });
                    if let Some(kind) = kind {
                        out.push(Place {
                            path: path.clone(),
                            kind,
                        });
                    }
                }
                _ => {}
            }
            path.pop();
        }
    }
    let mut out = Vec::new();
    walk(ocsf, fields, &mut Vec::new(), &mut out);
    out
}

/// The texts a column holds, each with the row of the event it is in. A
/// list on the way is gone through, each of its values being its row's.
fn texts(events: &RecordBatch, path: &[String]) -> Option<(StringArray, Option<Vec<u32>>)> {
    let (first, rest) = path.split_first()?;
    let mut at: ArrayRef = events.column_by_name(first)?.clone();
    let mut rows: Option<Vec<u32>> = None;
    let mut rest = rest.iter();
    loop {
        if let Some(list) = at.as_any().downcast_ref::<ListArray>() {
            let mut inner = Vec::with_capacity(list.values().len());
            let offsets = list.value_offsets();
            // Values before the first offset or after the last belong to
            // no row.
            let (start, end) = (offsets[0] as usize, offsets[list.len()] as usize);
            for row in 0..list.len() {
                let count = (offsets[row + 1] - offsets[row]) as usize;
                let of = match &rows {
                    Some(rows) => rows[row],
                    None => row as u32,
                };
                inner.extend(std::iter::repeat_n(of, count));
            }
            at = list.values().slice(start, end - start);
            rows = Some(inner);
            continue;
        }
        match rest.next() {
            Some(name) => {
                let inner = at.as_any().downcast_ref::<StructArray>()?;
                at = inner.column_by_name(name)?.clone();
            }
            None => break,
        }
    }
    let at = match at.data_type() {
        DataType::Utf8 => at,
        DataType::LargeUtf8 | DataType::Utf8View => cast(&at, &DataType::Utf8).ok()?,
        _ => return None,
    };
    Some((at.as_any().downcast_ref::<StringArray>()?.clone(), rows))
}

/// One thing an event named that an indicator marks.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Named {
    indicator: u32,
    place: u32,
    /// The value as the event has it.
    seen: String,
}

/// Indicators, made ready to be looked for.
#[derive(Debug, Default)]
pub struct Indicators {
    all: Vec<Indicator>,
    addresses: HashMap<IpAddr, Vec<u32>>,
    /// Networks, by how many bits of an address name one: the address with
    /// the rest of its bits cleared, and the indicators that are of it.
    networks: Vec<(u8, HashMap<IpAddr, Vec<u32>>)>,
    /// Domains, hashes and fingerprints, each kind apart.
    by_text: [HashMap<String, Vec<u32>>; 3],
}

fn text_slot(kind: Kind) -> usize {
    match kind {
        Kind::Domain => 0,
        Kind::Hash => 1,
        // An address is not looked for by its text.
        Kind::Certificate | Kind::Address => 2,
    }
}

/// The detection every signal of an indicator is said to be by. How
/// severe one is, is its indicators' to say.
fn detection() -> Detection {
    Detection {
        id: DETECTION.to_string(),
        title: "An event names something an indicator marks".to_string(),
        version: signal::version(&format!("{DETECTION} 1")),
        level: Level::Medium,
        techniques: Vec::new(),
    }
}

impl Indicators {
    pub fn new(all: Vec<Indicator>) -> Indicators {
        let mut made = Indicators::default();
        let mut networks: HashMap<u8, HashMap<IpAddr, Vec<u32>>> = HashMap::new();
        for (at, one) in all.iter().enumerate() {
            let at = at as u32;
            match one.kind {
                Kind::Address => {
                    if let Ok(address) = one.value.parse::<IpAddr>() {
                        made.addresses.entry(address).or_default().push(at);
                    } else if let Ok(net) = one.value.parse::<IpNet>() {
                        // Version 4 and 6 are apart by the address itself.
                        networks
                            .entry(net.prefix_len())
                            .or_default()
                            .entry(net.network())
                            .or_default()
                            .push(at);
                    }
                }
                kind => made.by_text[text_slot(kind)]
                    .entry(one.value.clone())
                    .or_default()
                    .push(at),
            }
        }
        made.networks = networks.into_iter().collect();
        made.networks.sort_by_key(|(prefix, _)| *prefix);
        made.all = all;
        made
    }

    pub fn is_empty(&self) -> bool {
        self.all.is_empty()
    }

    pub fn len(&self) -> usize {
        self.all.len()
    }

    pub fn all(&self) -> &[Indicator] {
        &self.all
    }

    /// The indicators a value of a kind is marked by, whenever they were
    /// held: for an address those of it and of each network it is in, for
    /// a domain those of it and of each name it is under.
    pub fn of(&self, kind: Kind, value: &str) -> Vec<u32> {
        let value = value.trim();
        let mut found = Vec::new();
        match kind {
            Kind::Address => {
                let Ok(address) = value.parse::<IpAddr>() else {
                    return found;
                };
                let address = address.to_canonical();
                if let Some(of) = self.addresses.get(&address) {
                    found.extend(of);
                }
                for (prefix, nets) in &self.networks {
                    let Ok(net) = IpNet::new(address, *prefix) else {
                        continue;
                    };
                    if let Some(of) = nets.get(&net.network()) {
                        found.extend(of);
                    }
                }
            }
            Kind::Domain => {
                let domains = &self.by_text[text_slot(kind)];
                if domains.is_empty() {
                    return found;
                }
                let Some(name) = domain(value) else {
                    return found;
                };
                let mut rest = name.as_str();
                loop {
                    if let Some(of) = domains.get(rest) {
                        found.extend(of);
                    }
                    match rest.split_once('.') {
                        // A name of one part is no domain, and marks none.
                        Some((_, under)) if under.contains('.') => rest = under,
                        _ => break,
                    }
                }
            }
            Kind::Hash | Kind::Certificate => {
                let texts = &self.by_text[text_slot(kind)];
                if texts.is_empty() {
                    return found;
                }
                if let Some(of) =
                    hex(value, kind == Kind::Certificate).and_then(|value| texts.get(&value))
                {
                    found.extend(of);
                }
            }
        }
        found
    }

    /// The signals of one batch of events: a row for each event that names
    /// something an indicator held bad at the event's time, in the columns
    /// of [`signal::fields`]. The event is carried whole, with the
    /// indicators it named and where under `helios.indicators`. `None` if
    /// none names any.
    pub fn signals(
        &self,
        events: &RecordBatch,
        dataset: &str,
        places: &[Place],
        detected_at: i64,
    ) -> Result<Option<Vec<ArrayRef>>, String> {
        self.signals_as(events, dataset, places, detected_at, false)
    }

    /// Says when some of them take effect on what arrives: those that a
    /// time stood for until it was known.
    pub fn take_effect(&mut self, stood_for: i64, after: i64) {
        for one in &mut self.all {
            if one.arrives_after == Some(stood_for) {
                one.arrives_after = Some(after);
            }
        }
    }

    /// The same of events that were stored before these indicators were
    /// learned of: a row for each event that is the search backwards' to
    /// find ([`Indicator::names_looking_back`]). What it named says on
    /// the signal that it was found later.
    pub fn found_later(
        &self,
        events: &RecordBatch,
        dataset: &str,
        places: &[Place],
        detected_at: i64,
    ) -> Result<Option<Vec<ArrayRef>>, String> {
        self.signals_as(events, dataset, places, detected_at, true)
    }

    /// When each event of some that were stored before these indicators
    /// were learned of happened, for those that are the search
    /// backwards' to find. `events` need hold no more than their time,
    /// `metadata` and the columns of `places`.
    pub fn times_found_later(
        &self,
        events: &RecordBatch,
        places: &[Place],
    ) -> Result<Vec<i64>, String> {
        if self.is_empty() || places.is_empty() || events.num_rows() == 0 {
            return Ok(Vec::new());
        }
        let (times, named) = self.named(events, places, true)?;
        let mut rows: Vec<u32> = named.keys().copied().collect();
        rows.sort_unstable();
        Ok(rows
            .into_iter()
            .map(|row| times.value(row as usize))
            .collect())
    }

    /// What each event of a batch names, by its row, and the events'
    /// times.
    #[allow(clippy::type_complexity)]
    fn named(
        &self,
        events: &RecordBatch,
        places: &[Place],
        later: bool,
    ) -> Result<(TimestampMicrosecondArray, HashMap<u32, Vec<Named>>), String> {
        let said = |e: arrow::error::ArrowError| e.to_string();
        let received = received(events);
        let received = |row: usize| {
            received
                .as_ref()
                .filter(|times| times.is_valid(row))
                .map(|times| times.value(row))
        };
        let times = events
            .column_by_name("time")
            .ok_or("events have no time column")?;
        let times = cast(times, &DataType::Timestamp(TimeUnit::Microsecond, None)).map_err(said)?;
        let times = times
            .as_any()
            .downcast_ref::<TimestampMicrosecondArray>()
            .ok_or("the time of an event is not a time")?
            .clone();

        let mut named: HashMap<u32, Vec<Named>> = HashMap::new();
        for (place_at, place) in places.iter().enumerate() {
            let Some((values, rows)) = texts(events, &place.path) else {
                continue;
            };
            for at in 0..values.len() {
                if values.is_null(at) {
                    continue;
                }
                let row = match &rows {
                    Some(rows) => rows[at],
                    None => at as u32,
                };
                if times.is_null(row as usize) {
                    continue;
                }
                let time = times.value(row as usize);
                let value = values.value(at);
                for indicator in self.of(place.kind, value) {
                    let one = &self.all[indicator as usize];
                    let names = match later {
                        false => one.names_on_arrival(time, received(row as usize)),
                        true => one.names_looking_back(time, received(row as usize)),
                    };
                    if !names {
                        continue;
                    }
                    let of_row = named.entry(row).or_default();
                    let one = Named {
                        indicator,
                        place: place_at as u32,
                        seen: value.to_string(),
                    };
                    if of_row.len() < MOST_IN_AN_EVENT && !of_row.contains(&one) {
                        of_row.push(one);
                    }
                }
            }
        }
        Ok((times, named))
    }

    fn signals_as(
        &self,
        events: &RecordBatch,
        dataset: &str,
        places: &[Place],
        detected_at: i64,
        later: bool,
    ) -> Result<Option<Vec<ArrayRef>>, String> {
        if self.is_empty() || places.is_empty() || events.num_rows() == 0 {
            return Ok(None);
        }
        let said = |e: arrow::error::ArrowError| e.to_string();
        let (times, named) = self.named(events, places, later)?;
        if named.is_empty() {
            return Ok(None);
        }

        let mut rows: Vec<u32> = named.keys().copied().collect();
        rows.sort_unstable();
        let picked = UInt32Array::from(rows.clone());
        let found = take_record_batch(events, &picked).map_err(said)?;
        let written = signal::as_json(&found)?;
        let sources = signal::sources(&found)?;
        let count = rows.len();

        let mut time = Vec::with_capacity(count);
        let mut severity_id = Vec::with_capacity(count);
        let mut severity_name = StringBuilder::new();
        let mut techniques = signal::list();
        let mut entities = signal::list();
        let mut from = StringBuilder::new();
        let mut event = StringBuilder::new();
        for (at, row) in rows.iter().enumerate() {
            let its = &named[row];
            let level = its
                .iter()
                .map(|one| self.all[one.indicator as usize].level)
                .max()
                .unwrap_or(Level::Medium);
            let (id, name) = signal::severity(level);
            time.push(times.value(*row as usize));
            severity_id.push(id);
            severity_name.append_value(name);
            techniques.append(true);
            match &sources {
                Some(sources) if sources.is_valid(at) => from.append_value(sources.value(at)),
                _ => from.append_null(),
            }
            // The event as it is, and on it what it named.
            let mut whole: Value = serde_json::from_str(&written[at]).map_err(|e| e.to_string())?;
            let of: Vec<Value> = its
                .iter()
                .map(|one| {
                    let mut said = self.all[one.indicator as usize].as_json();
                    said["seen_in"] = Value::String(places[one.place as usize].name());
                    said["seen_as"] = Value::String(one.seen.clone());
                    if later {
                        said["found"] = Value::String("later".to_string());
                    }
                    said
                })
                .collect();
            if let Some(object) = whole.as_object_mut() {
                let helios = object
                    .entry(EXTENSION)
                    .or_insert_with(|| Value::Object(Default::default()));
                if let Some(helios) = helios.as_object_mut() {
                    helios.insert("indicators".to_string(), Value::Array(of));
                }
            }
            event.append_value(whole.to_string());
            // Which entities it concerns is what the event says, and is
            // said by whoever knows the dataset's entities.
            entities.append_null();
        }
        let detection = detection();
        let utc = |values: Vec<i64>| -> ArrayRef {
            Arc::new(TimestampMicrosecondArray::from(values).with_timezone(signal::UTC))
        };
        Ok(Some(vec![
            utc(time),
            utc(vec![detected_at; count]),
            Arc::new(StringArray::from(vec![detection.id.as_str(); count])),
            Arc::new(StringArray::from(vec![detection.title.as_str(); count])),
            Arc::new(StringArray::from(vec![detection.version.as_str(); count])),
            Arc::new(StringArray::from(vec![KIND_INDICATOR; count])),
            Arc::new(Int32Array::from(severity_id)),
            Arc::new(severity_name.finish()),
            Arc::new(techniques.finish()),
            Arc::new(StringArray::from(vec![dataset; count])),
            Arc::new(from.finish()),
            Arc::new(event.finish()),
            Arc::new(entities.finish()),
        ]))
    }
}

/// When each event was received, which Helios writes on every one.
fn received(events: &RecordBatch) -> Option<TimestampMicrosecondArray> {
    let metadata = events.column_by_name("metadata")?;
    let metadata = metadata.as_any().downcast_ref::<StructArray>()?;
    let times = metadata.column_by_name("logged_time")?;
    let times = cast(times, &DataType::Timestamp(TimeUnit::Microsecond, None)).ok()?;
    times
        .as_any()
        .downcast_ref::<TimestampMicrosecondArray>()
        .cloned()
}

/// The name of Helios's own object on an event, which is where what an
/// event named is written on the copy of it a signal carries.
const EXTENSION: &str = "helios";

#[cfg(test)]
mod tests {
    use super::*;
    use arrow::array::{ListBuilder, StructBuilder};
    use arrow::datatypes::{Field, Schema};

    const DAY: i64 = 86_400_000_000;

    fn defaults() -> Defaults {
        Defaults {
            source: "a list".to_string(),
            kind: None,
            level: Level::Medium,
            now: 10 * DAY,
        }
    }

    fn indicator(kind: Kind, value: &str) -> Indicator {
        Indicator {
            kind,
            value: normal(kind, value).unwrap(),
            source: "a list".to_string(),
            since: 0,
            until: None,
            learned_at: 0,
            level: Level::Medium,
            note: String::new(),
            arrives_after: None,
            before: None,
        }
    }

    #[test]
    fn a_value_is_written_one_way() {
        assert_eq!(
            normal(Kind::Address, " 203.0.113.9 ").unwrap(),
            "203.0.113.9"
        );
        assert_eq!(normal(Kind::Address, "2001:DB8::1").unwrap(), "2001:db8::1");
        assert_eq!(
            normal(Kind::Address, "::ffff:203.0.113.9").unwrap(),
            "203.0.113.9"
        );
        assert_eq!(
            normal(Kind::Address, "203.0.113.77/24").unwrap(),
            "203.0.113.0/24"
        );
        assert_eq!(
            normal(Kind::Address, "203.0.113.9/32").unwrap(),
            "203.0.113.9"
        );
        assert!(normal(Kind::Address, "0.0.0.0/0").is_err());
        assert!(normal(Kind::Address, "example.org").is_err());
        assert_eq!(
            normal(Kind::Domain, "*.Evil.Example.").unwrap(),
            "evil.example"
        );
        assert!(normal(Kind::Domain, "localhost").is_err());
        assert!(normal(Kind::Domain, "203.0.113.9").is_err());
        assert!(normal(Kind::Domain, "203.0.113.9.").is_err());
        assert!(normal(Kind::Domain, "host.123").is_err());
        assert!(normal(Kind::Domain, "a b.example").is_err());
        let md5 = "D41D8CD98F00B204E9800998ECF8427E";
        assert_eq!(normal(Kind::Hash, md5).unwrap(), md5.to_lowercase());
        assert!(normal(Kind::Hash, "d41d8").is_err());
        assert_eq!(
            normal(
                Kind::Certificate,
                "D4:1D:8C:D9:8F:00:B2:04:E9:80:09:98:EC:F8:42:7E"
            )
            .unwrap(),
            md5.to_lowercase()
        );
        assert!(normal(Kind::Hash, "").is_err());
    }

    #[test]
    fn lines_are_read_as_json_or_as_a_value_alone_and_what_cannot_be_is_named() {
        let text = "# a feed\n\n203.0.113.9\n198.51.100.0/24\nevil.example\n\
                    d41d8cd98f00b204e9800998ecf8427e\n\
                    {\"value\": \"bad.example\", \"source\": \"them\", \"level\": \"high\", \
                    \"from\": \"1970-01-02T00:00:00Z\", \"until\": \"1970-01-03T00:00:00Z\", \
                    \"note\": \"seen\"}\n\
                    {\"value\": \"aa:bb\", \"kind\": \"certificate\"}\n\
                    not a domain\n\
                    {\"value\": \"x.example\", \"until\": \"1970-01-01T00:00:00Z\"}\n\
                    {\"value\": \"x.example\", \"colour\": \"red\"}\n";
        let (read, not_read, refused) = read(text, &defaults()).unwrap();
        let kinds: Vec<(Kind, &str)> = read.iter().map(|i| (i.kind, i.value.as_str())).collect();
        assert_eq!(
            kinds,
            [
                (Kind::Address, "203.0.113.9"),
                (Kind::Address, "198.51.100.0/24"),
                (Kind::Domain, "evil.example"),
                (Kind::Hash, "d41d8cd98f00b204e9800998ecf8427e"),
                (Kind::Domain, "bad.example"),
            ]
        );
        assert_eq!(read[0].source, "a list");
        assert_eq!(
            (read[0].since, read[0].until, read[0].learned_at),
            (10 * DAY, None, 10 * DAY)
        );
        let them = &read[4];
        assert_eq!((them.source.as_str(), them.level), ("them", Level::High));
        assert_eq!(
            (them.since, them.until, them.learned_at),
            (DAY, Some(2 * DAY), 10 * DAY)
        );
        assert_eq!(not_read, 4);
        let lines: Vec<usize> = refused.iter().map(|refused| refused.line).collect();
        assert_eq!(lines, [8, 9, 10, 11]);
        assert!(refused[0].why.contains("fingerprint"), "{refused:?}");
        assert!(
            refused[2].why.contains("ends before it begins"),
            "{refused:?}"
        );
    }

    #[test]
    fn an_address_is_found_in_its_networks_and_a_name_under_its_domains() {
        let mut old = indicator(Kind::Address, "203.0.113.0/24");
        old.until = Some(DAY);
        let all = Indicators::new(vec![
            indicator(Kind::Address, "203.0.113.9"),
            old,
            indicator(Kind::Address, "2001:db8::/32"),
            indicator(Kind::Domain, "evil.example"),
            indicator(Kind::Hash, "d41d8cd98f00b204e9800998ecf8427e"),
        ]);
        assert_eq!(all.of(Kind::Address, "203.0.113.9"), [0, 1]);
        assert_eq!(all.of(Kind::Address, "203.0.113.10"), [1]);
        assert_eq!(all.of(Kind::Address, "203.0.114.10"), [] as [u32; 0]);
        assert_eq!(all.of(Kind::Address, "2001:db8:1::5"), [2]);
        assert_eq!(all.of(Kind::Address, "::ffff:203.0.113.9"), [0, 1]);
        assert_eq!(all.of(Kind::Address, "web-1"), [] as [u32; 0]);
        assert_eq!(all.of(Kind::Domain, "A.B.Evil.Example."), [3]);
        assert_eq!(all.of(Kind::Domain, "evil.example"), [3]);
        assert_eq!(all.of(Kind::Domain, "notevil.example"), [] as [u32; 0]);
        assert_eq!(all.of(Kind::Domain, "example"), [] as [u32; 0]);
        assert_eq!(all.of(Kind::Hash, "D41D8CD98F00B204E9800998ECF8427E"), [4]);
        assert_eq!(
            all.of(Kind::Certificate, "d41d8cd98f00b204e9800998ecf8427e"),
            [] as [u32; 0]
        );
    }

    /// Events with an address, a host's name, and a list of hashes.
    fn events() -> (RecordBatch, Vec<Place>) {
        let text = |name: &str| Field::new(name, DataType::Utf8, true);
        let endpoint = Fields::from(vec![text("ip"), text("hostname")]);
        let hash = Fields::from(vec![text("algorithm"), text("value")]);
        let hashes = Field::new(
            "hashes",
            DataType::List(Arc::new(Field::new(
                "element",
                DataType::Struct(hash.clone()),
                true,
            ))),
            true,
        );
        let file = Fields::from(vec![text("name"), hashes]);
        let schema = Arc::new(Schema::new(vec![
            Field::new(
                "time",
                DataType::Timestamp(TimeUnit::Microsecond, None),
                false,
            ),
            Field::new("src_endpoint", DataType::Struct(endpoint.clone()), true),
            Field::new("file", DataType::Struct(file.clone()), true),
        ]));
        let ips = StringArray::from(vec![Some("203.0.113.9"), Some("192.0.2.1"), None]);
        let hosts = StringArray::from(vec![None, Some("www.evil.example"), None]);
        let mut list = ListBuilder::new(StructBuilder::from_fields(hash.clone(), 0))
            .with_field(Field::new("element", DataType::Struct(hash), true));
        let mut add = |values: &[&str]| {
            for value in values {
                let one = list.values();
                one.field_builder::<StringBuilder>(0)
                    .unwrap()
                    .append_value("MD5");
                one.field_builder::<StringBuilder>(1)
                    .unwrap()
                    .append_value(value);
                one.append(true);
            }
            list.append(true);
        };
        add(&[]);
        add(&[]);
        add(&[
            "00000000000000000000000000000000",
            "D41D8CD98F00B204E9800998ECF8427E",
        ]);
        let batch = RecordBatch::try_new(
            schema.clone(),
            vec![
                Arc::new(TimestampMicrosecondArray::from(vec![
                    2 * DAY,
                    2 * DAY,
                    2 * DAY,
                ])),
                Arc::new(StructArray::new(
                    endpoint,
                    vec![Arc::new(ips), Arc::new(hosts)],
                    None,
                )),
                Arc::new(StructArray::new(
                    file,
                    vec![
                        Arc::new(StringArray::from(vec![None, None, Some("a.exe")])),
                        Arc::new(list.finish()),
                    ],
                    None,
                )),
            ],
        )
        .unwrap();
        let ocsf = helios_ocsf::schema(helios_ocsf::CURRENT).unwrap();
        let places = places(ocsf, schema.fields());
        (batch, places)
    }

    #[test]
    fn the_columns_that_hold_such_things_are_found_by_what_ocsf_says_they_hold() {
        let (_, places) = events();
        let found: Vec<(String, Kind)> = places.iter().map(|p| (p.name(), p.kind)).collect();
        assert_eq!(
            found,
            [
                ("src_endpoint.ip".to_string(), Kind::Address),
                ("src_endpoint.hostname".to_string(), Kind::Domain),
                ("file.hashes.value".to_string(), Kind::Hash),
            ]
        );
    }

    #[test]
    fn an_event_that_names_one_held_at_its_time_makes_a_signal_that_says_which() {
        let (batch, places) = events();
        let mut gone = indicator(Kind::Address, "192.0.2.1");
        gone.until = Some(DAY);
        let mut grave = indicator(Kind::Domain, "evil.example");
        grave.level = Level::Critical;
        let all = Indicators::new(vec![
            indicator(Kind::Address, "203.0.113.0/24"),
            gone,
            grave,
            indicator(Kind::Hash, "d41d8cd98f00b204e9800998ecf8427e"),
        ]);
        let made = all
            .signals(&batch, "things", &places, 5 * DAY)
            .unwrap()
            .unwrap();
        let fields = signal::fields();
        let column = |name: &str| made[fields.find(name).unwrap().0].clone();
        let text = |name: &str| -> Vec<String> {
            let column = column(name);
            let column = column.as_any().downcast_ref::<StringArray>().unwrap();
            column.iter().map(|v| v.unwrap_or("").to_string()).collect()
        };
        // Each of the three events names one: the second by its host's
        // name, its address being an indicator no longer held.
        assert_eq!(text("kind"), ["indicator"; 3]);
        assert_eq!(text("detection"), [DETECTION; 3]);
        assert_eq!(text("dataset"), ["things"; 3]);
        assert_eq!(text("severity"), ["Medium", "Critical", "Medium"]);
        let events: Vec<Value> = text("event")
            .iter()
            .map(|event| serde_json::from_str(event).unwrap())
            .collect();
        let named = |at: usize| {
            events[at]["helios"]["indicators"]
                .as_array()
                .unwrap()
                .clone()
        };
        assert_eq!(named(0).len(), 1);
        assert_eq!(named(0)[0]["value"], "203.0.113.0/24");
        assert_eq!(named(0)[0]["seen_in"], "src_endpoint.ip");
        assert_eq!(named(0)[0]["seen_as"], "203.0.113.9");
        assert_eq!(events[0]["src_endpoint"]["ip"], "203.0.113.9");
        assert_eq!(named(1).len(), 1);
        assert_eq!(named(1)[0]["value"], "evil.example");
        assert_eq!(named(1)[0]["seen_as"], "www.evil.example");
        assert_eq!(named(2)[0]["kind"], "hash");
        assert_eq!(named(2)[0]["seen_in"], "file.hashes.value");

        // None held at the events' time, and none at all: nothing.
        let mut later = indicator(Kind::Address, "203.0.113.9");
        later.since = 3 * DAY;
        let later = Indicators::new(vec![later]);
        assert!(
            later
                .signals(&batch, "things", &places, 5 * DAY)
                .unwrap()
                .is_none()
        );
        let none = Indicators::new(Vec::new());
        assert!(
            none.signals(&batch, "things", &places, 5 * DAY)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn an_event_is_named_as_it_arrives_or_by_the_search_backwards_and_never_both() {
        // Every time an event could be of and be received at, against an
        // indicator new, one made wider, and one from before any search.
        let mut new = indicator(Kind::Address, "203.0.113.9");
        new.arrives_after = Some(10);
        let mut wider = new.clone();
        wider.before = Some((4, Some(6)));
        let old = indicator(Kind::Address, "203.0.113.9");
        for one in [&new, &wider, &old] {
            for time in 0..12 {
                for received in 0..20 {
                    let arriving = one.names_on_arrival(time, Some(received));
                    let back = one.names_looking_back(time, Some(received));
                    assert!(!(arriving && back), "{time} {received}");
                    // Held at the event's time, it is named one way or
                    // the other; not held, neither.
                    match one.arrives_after {
                        Some(_) => assert_eq!(arriving || back, one.held_at(time)),
                        None => assert_eq!((arriving, back), (one.held_at(time), false)),
                    }
                }
            }
        }
        // Received before it was learned of: the search's. After: as it
        // arrives. What the wider one held before was named on arrival
        // all along, and is not found again.
        assert!(new.names_looking_back(5, Some(10)) && !new.names_on_arrival(5, Some(10)));
        assert!(new.names_on_arrival(5, Some(11)) && !new.names_looking_back(5, Some(11)));
        assert!(wider.names_on_arrival(5, Some(3)) && !wider.names_looking_back(5, Some(3)));
        assert!(wider.names_looking_back(7, Some(3)) && !wider.names_on_arrival(7, Some(3)));
        // An event that does not say when it was received is looked at as
        // it arrives, and is never the search's.
        assert!(new.names_on_arrival(5, None) && !new.names_looking_back(5, None));

        let mut ended = indicator(Kind::Address, "203.0.113.9");
        ended.until = Some(8);
        let mut sooner = ended.clone();
        sooner.since = -1;
        assert!(old.covers_more_than(&ended) && !ended.covers_more_than(&old));
        assert!(sooner.covers_more_than(&ended) && !ended.covers_more_than(&ended));
        let mut louder = old.clone();
        louder.level = Level::High;
        assert!(old.says_what(&new) && !old.says_what(&louder));

        // And in a batch: the three events were received a day, three
        // days and five days in. Two indicators were learned of on the
        // second day, and the third is from before any search.
        let (batch, places) = events();
        let mut fields: Vec<Arc<Field>> = batch.schema().fields().iter().cloned().collect();
        let logged = Fields::from(vec![Field::new(
            "logged_time",
            DataType::Timestamp(TimeUnit::Microsecond, None),
            true,
        )]);
        fields.push(Arc::new(Field::new(
            "metadata",
            DataType::Struct(logged.clone()),
            true,
        )));
        let mut columns = batch.columns().to_vec();
        columns.push(Arc::new(StructArray::new(
            logged,
            vec![Arc::new(TimestampMicrosecondArray::from(vec![
                DAY,
                3 * DAY,
                5 * DAY,
            ]))],
            None,
        )));
        let batch = RecordBatch::try_new(Arc::new(Schema::new(fields)), columns).unwrap();
        let mut network = indicator(Kind::Address, "203.0.113.0/24");
        network.arrives_after = Some(2 * DAY);
        let mut domain = indicator(Kind::Domain, "evil.example");
        domain.arrives_after = Some(2 * DAY);
        let all = Indicators::new(vec![
            network,
            domain,
            indicator(Kind::Hash, "d41d8cd98f00b204e9800998ecf8427e"),
        ]);
        let fields = signal::fields();
        let named = |made: Vec<ArrayRef>| -> Vec<Value> {
            let column = made[fields.find("event").unwrap().0].clone();
            let column = column.as_any().downcast_ref::<StringArray>().unwrap();
            column
                .iter()
                .map(|event| serde_json::from_str::<Value>(event.unwrap()).unwrap())
                .map(|event| event["helios"]["indicators"][0].clone())
                .collect()
        };
        let arriving = named(
            all.signals(&batch, "things", &places, 6 * DAY)
                .unwrap()
                .unwrap(),
        );
        assert_eq!(arriving.len(), 2);
        assert_eq!(arriving[0]["value"], "evil.example");
        assert_eq!(arriving[1]["kind"], "hash");
        assert!(arriving.iter().all(|one| one.get("found").is_none()));
        let back = named(
            all.found_later(&batch, "things", &places, 6 * DAY)
                .unwrap()
                .unwrap(),
        );
        assert_eq!(back.len(), 1);
        assert_eq!(back[0]["value"], "203.0.113.0/24");
        assert_eq!(back[0]["found"], "later");
        assert_eq!(all.times_found_later(&batch, &places).unwrap(), [2 * DAY]);
    }
}
