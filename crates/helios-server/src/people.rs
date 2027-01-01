//! People, and the cases they may not read (DESIGN 14, 12.3).
//!
//! Helios is started with one token, which is the machine's: collectors
//! send with it, agents work behind it, and whoever holds it reads
//! everything. With a file of people (`helios serve --people`), a person
//! has a token of their own, and Helios knows who asks.
//!
//! A case **about people** is one with an alert on an account or on a
//! ring. It is **restricted**: a person reads it, and decides on it, only
//! if it is assigned to them, and never if it names them. It names a
//! person when an alert of it is on one of the entities the file says
//! the person is, or on a ring one of those is in. Somebody who may
//! assign cases sees that a restricted case is there, and who has it, and
//! nothing of what it holds.
//!
//! What this does not do is keep a person from what the case was made
//! of. The signals and the events are tables anyone with a token can
//! query, until access is by dataset. Restricting a case keeps the
//! suspicion, what was made of it and what was decided to those it is
//! assigned to, and records who read it.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::rings;

/// Somebody the file of people names.
#[derive(Debug, Clone, PartialEq)]
pub struct Person {
    pub name: String,
    /// SHA-256 of their token.
    token: [u8; 32],
    /// The entities that are this person: their accounts and keys.
    pub is: BTreeSet<String>,
    /// Whether they may assign restricted cases.
    pub assigns: bool,
}

/// Who is asking.
#[derive(Debug, Clone, PartialEq)]
pub enum Who {
    /// Nothing says: Helios asks for no token.
    Anyone,
    /// Whoever holds the token Helios was started with.
    Operator,
    Person(Arc<Person>),
}

impl Who {
    /// A name for who read or decided something, where they gave none.
    pub fn name(&self) -> &str {
        match self {
            Who::Anyone => "anyone",
            Who::Operator => "operator",
            Who::Person(person) => &person.name,
        }
    }

    /// Who is to be recorded as having done something. A person is
    /// recorded under their own name, whatever name was given: who they
    /// are is their token's to say. Anyone else is recorded as they say.
    pub fn by(&self, given: &str) -> String {
        match self {
            Who::Person(person) => person.name.clone(),
            _ => given.to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    people: Vec<Named>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Named {
    name: String,
    token_sha256: String,
    #[serde(default)]
    is: Vec<String>,
    #[serde(default)]
    assigns: bool,
}

/// The people Helios knows. Nobody, where it was given no file.
#[derive(Debug, Default)]
pub struct People {
    people: Vec<Arc<Person>>,
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (at, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * at..2 * at + 2], 16).ok()?;
    }
    Some(bytes)
}

impl People {
    /// Reads the file of people: JSON, as
    /// `{"people": [{"name": "ana", "token_sha256": "…", "is": ["user:ana"], "assigns": true}]}`.
    pub fn open(path: Option<&Path>) -> Result<People> {
        let Some(path) = path else {
            return Ok(People::default());
        };
        let text = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        People::read(&text).with_context(|| format!("{} is not a file of people", path.display()))
    }

    pub fn read(text: &[u8]) -> Result<People> {
        let file: File = serde_json::from_slice(text)?;
        let mut people: Vec<Arc<Person>> = Vec::new();
        for named in file.people {
            let name = named.name.trim().to_string();
            let plain = !name.is_empty()
                && name.len() <= 64
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'));
            ensure!(
                plain,
                "{:?} is not a name of letters, digits and . _ - @",
                named.name
            );
            ensure!(
                name != "operator" && name != "anyone",
                "{name} is what Helios calls who holds its own token, or nobody"
            );
            ensure!(
                people.iter().all(|other| other.name != name),
                "{name} is there twice"
            );
            let Some(token) = unhex(&named.token_sha256) else {
                bail!(
                    "{name}: token_sha256 is the SHA-256 of their token, as 64 hex digits, \
                     and never the token"
                );
            };
            ensure!(
                people.iter().all(|other| other.token != token),
                "{name} has the token of somebody else"
            );
            let mut is = BTreeSet::new();
            for entity in &named.is {
                let entity = helios_graph::Entity::parse(entity)
                    .map_err(|why| anyhow::anyhow!("{name}: is: {why}"))?;
                is.insert(entity.to_string());
            }
            people.push(Arc::new(Person {
                name,
                token,
                is,
                assigns: named.assigns,
            }));
        }
        Ok(People { people })
    }

    pub fn is_empty(&self) -> bool {
        self.people.is_empty()
    }

    /// Whose token this is. Every person's is compared, so that how long
    /// it takes says nothing of which.
    pub fn with_token(&self, token: &str) -> Option<Arc<Person>> {
        let given: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut found = None;
        for person in &self.people {
            let mut differs = 0u8;
            for (a, b) in person.token.iter().zip(&given) {
                differs |= a ^ b;
            }
            if differs == 0 {
                found = Some(person.clone());
            }
        }
        found
    }

    pub fn named(&self, name: &str) -> Option<Arc<Person>> {
        self.people
            .iter()
            .find(|person| person.name == name)
            .cloned()
    }

    /// Who there is, without their tokens.
    pub fn list(&self) -> Vec<Value> {
        self.people
            .iter()
            .map(|person| json!({"name": person.name, "is": person.is, "assigns": person.assigns}))
            .collect()
    }
}

/// What somebody may see of a case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum May {
    /// All of it, and decide on it.
    Read,
    /// That it is there, and who has it.
    Know,
    /// Nothing: as if there were no such case.
    Nothing,
}

/// The entities a case has an alert on.
fn entities(case: &Value) -> impl Iterator<Item = &str> {
    case["entities"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

/// Whether a case is about people: it has an alert on an account, or on
/// a ring.
pub fn about_people(case: &Value) -> bool {
    case["restricted"] == true
        || entities(case)
            .any(|entity| entity.starts_with("user:") || rings::named(entity).is_some())
}

/// Whether a case names a person: an alert of it is on one of the
/// entities they are, or on a ring one of those is in. `members` says who
/// is in a ring.
pub fn names(person: &Person, case: &Value, members: &dyn Fn(i64) -> Vec<String>) -> bool {
    entities(case).any(|entity| {
        person.is.contains(entity)
            || rings::named(entity).is_some_and(|ring| {
                members(ring)
                    .iter()
                    .any(|member| person.is.contains(member))
            })
    })
}

/// Who a case is assigned to.
fn assigned(case: &Value) -> impl Iterator<Item = &str> {
    case["assigned"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|one| one["person"].as_str())
}

/// What somebody may see of a case, as [`crate::cases::Cases::one`] gives
/// it.
pub fn may(who: &Who, case: &Value, members: &dyn Fn(i64) -> Vec<String>) -> May {
    let Who::Person(person) = who else {
        return May::Read;
    };
    // Whoever a case names is told nothing of it, whatever else they
    // may do, and whatever kind of thing of theirs it is on.
    if names(person, case, members) {
        return May::Nothing;
    }
    if !about_people(case) || assigned(case).any(|name| name == person.name) {
        return May::Read;
    }
    match person.assigns {
        true => May::Know,
        false => May::Nothing,
    }
}

/// What is shown of a restricted case to somebody who may know of it and
/// not read it.
pub fn stub(case: &Value) -> Value {
    json!({
        "case": case["case"],
        "restricted": true,
        "state": case["state"],
        "opened_at": case["opened_at"],
        "updated_at": case["updated_at"],
        "assigned": case["assigned"],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(of: &str) -> String {
        Sha256::digest(of.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn people() -> People {
        let file = json!({"people": [
            {"name": "ana", "token_sha256": token("a-token"), "is": ["user:ana", "user:ana-admin"], "assigns": true},
            {"name": "ben", "token_sha256": token("b-token"), "is": ["user:ben"]},
            {"name": "cy", "token_sha256": token("c-token")},
        ]});
        People::read(file.to_string().as_bytes()).unwrap()
    }

    #[test]
    fn a_token_says_who_asks_and_the_file_never_holds_it() {
        let people = people();
        assert_eq!(people.with_token("a-token").unwrap().name, "ana");
        assert_eq!(people.with_token("b-token").unwrap().name, "ben");
        assert!(people.with_token("").is_none());
        assert!(people.with_token(&token("a-token")).is_none());
        assert_eq!(
            people.list()[1],
            json!({"name": "ben", "is": ["user:ben"], "assigns": false})
        );
        assert!(People::open(None).unwrap().is_empty());

        let wrong = |file: Value, says: &str| {
            let why = People::read(file.to_string().as_bytes()).unwrap_err();
            assert!(format!("{why:#}").contains(says), "{why:#}");
        };
        let one = |name: &str, hash: &str, is: &str| json!({"people": [{"name": name, "token_sha256": hash, "is": [is]}]});
        wrong(one("ana", "a-token", "user:ana"), "never the token");
        wrong(one("operator", &token("t"), "user:ana"), "its own token");
        wrong(one("a na", &token("t"), "user:ana"), "is not a name");
        wrong(one("ana", &token("t"), "ana"), "ana: is:");
        wrong(
            json!({"people": [
                {"name": "ana", "token_sha256": token("t")},
                {"name": "ben", "token_sha256": token("t")},
            ]}),
            "has the token of somebody else",
        );
        wrong(
            json!({"people": [{"name": "ana", "token": "t"}]}),
            "unknown field",
        );
    }

    #[test]
    fn a_case_about_people_is_read_by_those_it_is_assigned_to_and_never_by_those_it_names() {
        let people = people();
        let who = |name: &str| Who::Person(people.named(name).unwrap());
        let members = |ring: i64| match ring {
            7 => vec!["user:ben".to_string(), "user:dee".to_string()],
            _ => Vec::new(),
        };
        let case = |entities: Value, assigned: &[&str]| {
            let assigned: Vec<Value> = assigned
                .iter()
                .map(|name| json!({"person": name}))
                .collect();
            json!({"case": 3, "state": "open", "entities": entities, "assigned": assigned, "note": "secret"})
        };

        // A case on a machine is anybody's to read.
        let machine = case(json!(["address:203.0.113.9", "host:web-1"]), &[]);
        assert!(!about_people(&machine));
        for name in ["ana", "ben", "cy"] {
            assert_eq!(may(&who(name), &machine, &members), May::Read);
        }

        // One on an account is read by whom it is assigned to. Somebody
        // who assigns knows it is there; nobody else does.
        let account = case(json!(["user:dee"]), &["cy"]);
        assert!(about_people(&account));
        assert_eq!(may(&who("cy"), &account, &members), May::Read);
        assert_eq!(may(&who("ana"), &account, &members), May::Know);
        assert_eq!(may(&who("ben"), &account, &members), May::Nothing);
        // Whoever holds the machine's token reads it, as where nobody is
        // known.
        assert_eq!(may(&Who::Operator, &account, &members), May::Read);
        assert_eq!(may(&Who::Anyone, &account, &members), May::Read);

        // Assigned or not, nobody reads a case that names them: by an
        // account of theirs, or by a ring one is in.
        let theirs = case(json!(["user:ana-admin"]), &["ana", "cy"]);
        assert!(names(&people.named("ana").unwrap(), &theirs, &members));
        // She assigns cases, and is not told that this one is there.
        assert_eq!(may(&who("ana"), &theirs, &members), May::Nothing);
        assert_eq!(may(&who("cy"), &theirs, &members), May::Read);
        let ring = case(json!(["ring:7"]), &["ben", "cy"]);
        assert!(about_people(&ring));
        assert_eq!(may(&who("ben"), &ring, &members), May::Nothing);
        assert_eq!(may(&who("cy"), &ring, &members), May::Read);

        // What is known of a case that may not be read holds none of it.
        let shown = stub(&account);
        assert_eq!(shown["restricted"], true);
        assert_eq!(shown["assigned"][0]["person"], "cy");
        assert!(shown.get("entities").is_none() && shown.get("note").is_none());
    }

    #[test]
    fn a_person_is_recorded_under_their_own_name() {
        let people = people();
        let ana = Who::Person(people.named("ana").unwrap());
        assert_eq!(ana.by(""), "ana");
        assert_eq!(ana.by("ben"), "ana");
        assert_eq!(Who::Operator.by("whoever"), "whoever");
        assert_eq!(Who::Anyone.by("whoever"), "whoever");
        assert_eq!(Who::Operator.name(), "operator");
    }
}
