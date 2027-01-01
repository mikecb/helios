//! The behaviour graph (DESIGN 7): who did what to what, when, and how it
//! went.
//!
//! An **entity** is a thing an event names: an address, a host, a user. An
//! **edge** is one entity doing something to another, with how it went:
//! this address authenticated to that host, and failed. Edges are made
//! from events by a pack's interactions, counted by the minute, and kept
//! as rows of the table [`EDGES`]. [`Graph`] is those rows held in memory
//! to be walked: a projection of the table, and never the record.

pub mod baseline;
pub mod bindings;
pub mod estate;
mod graph;
pub mod pattern;
pub mod profile;
pub mod reach;
pub mod rings;
pub mod shares;
mod table;
pub mod walk;

use std::fmt;

use serde::{Deserialize, Serialize};

pub use bindings::{BINDINGS, Bindings, Change, MOST_BOUND, Meaning};
pub use estate::Estate;
pub use graph::{
    Between, Direction, Graph, MOST_EDGES, Neighbour, Neighbours, Said, Stats, Window,
};
pub use table::{EDGES, Row, batch, fields, rows};

/// What kind of thing an entity is. A closed set, so that two packs that
/// mean the same thing say the same word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// An IP address.
    Address,
    /// A machine, by its name.
    Host,
    /// An account, by the name it signs in under.
    User,
    /// A running program.
    Process,
    /// Something a provider gives an id to: a bucket, a role, a function.
    Resource,
    /// A DNS name.
    Domain,
    /// A file, by its path or its hash.
    File,
    /// A credential that is not a person's password: an access key, a token.
    Key,
    /// Something that answers requests, by its name.
    Service,
    /// A network interface, by its hardware (MAC) address: what a network
    /// knows a machine by, whatever the machine calls itself.
    Interface,
}

impl Kind {
    pub const ALL: [Kind; 10] = [
        Kind::Address,
        Kind::Host,
        Kind::User,
        Kind::Process,
        Kind::Resource,
        Kind::Domain,
        Kind::File,
        Kind::Key,
        Kind::Service,
        Kind::Interface,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Address => "address",
            Kind::Host => "host",
            Kind::User => "user",
            Kind::Process => "process",
            Kind::Resource => "resource",
            Kind::Domain => "domain",
            Kind::File => "file",
            Kind::Key => "key",
            Kind::Service => "service",
            Kind::Interface => "interface",
        }
    }

    pub fn named(name: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|kind| kind.as_str() == name)
    }
}

/// What one entity did to another. A closed set, as [`Kind`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Predicate {
    AuthenticatedTo,
    ConnectedTo,
    Spawned,
    Assumed,
    Read,
    Wrote,
    Resolved,
    /// The subject acted by means of the object: the address an account
    /// came from, the key it presented, the device it was on. What two
    /// entities both used, and few others do, they share (DESIGN 7.1).
    Used,
}

impl Predicate {
    pub const ALL: [Predicate; 8] = [
        Predicate::AuthenticatedTo,
        Predicate::ConnectedTo,
        Predicate::Spawned,
        Predicate::Assumed,
        Predicate::Read,
        Predicate::Wrote,
        Predicate::Resolved,
        Predicate::Used,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Predicate::AuthenticatedTo => "authenticated_to",
            Predicate::ConnectedTo => "connected_to",
            Predicate::Spawned => "spawned",
            Predicate::Assumed => "assumed",
            Predicate::Read => "read",
            Predicate::Wrote => "wrote",
            Predicate::Resolved => "resolved",
            Predicate::Used => "used",
        }
    }

    pub fn named(name: &str) -> Option<Predicate> {
        Predicate::ALL
            .into_iter()
            .find(|predicate| predicate.as_str() == name)
    }
}

/// How it went. An attempt that was refused is an edge: an attacker fails
/// far more often than it succeeds, and the failures are most of the trail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Succeeded,
    /// Tried, and it did not work: a wrong password, a timeout.
    Failed,
    /// Tried, and something said no: a policy, a firewall.
    Denied,
    /// The event does not say.
    Unknown,
}

impl Outcome {
    pub const ALL: [Outcome; 4] = [
        Outcome::Succeeded,
        Outcome::Failed,
        Outcome::Denied,
        Outcome::Unknown,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Succeeded => "succeeded",
            Outcome::Failed => "failed",
            Outcome::Denied => "denied",
            Outcome::Unknown => "unknown",
        }
    }

    pub fn named(name: &str) -> Option<Outcome> {
        Outcome::ALL
            .into_iter()
            .find(|outcome| outcome.as_str() == name)
    }
}

/// The longest name an entity may have. A longer one is cut: a name is
/// what a sender wrote, and a sender may write anything.
pub const LONGEST_NAME: usize = 512;

/// A thing an event names. Written `host:web-1`, and kept as that.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Entity {
    pub kind: Kind,
    pub name: String,
}

impl Entity {
    /// The entity a value names, or `None` where the value names nothing.
    ///
    /// A name is kept as it was written but for what cannot matter: the
    /// space around it; the case of a host, a domain or an address, and
    /// the dot a full domain name ends in. Two spellings a source means
    /// differently are still two entities: `WEB-1\alice` and `alice` are
    /// not known to be one account until something says so (DESIGN 5.3).
    pub fn new(kind: Kind, name: &str) -> Option<Entity> {
        let mut name = name.trim();
        if matches!(kind, Kind::Host | Kind::Domain) {
            name = name.trim_end_matches('.');
        }
        if name.is_empty() {
            return None;
        }
        let mut name = match kind {
            Kind::Host | Kind::Domain | Kind::Address => name.to_lowercase(),
            // However it is written: aa-bb-cc-00-11-22 is aa:bb:cc:00:11:22.
            Kind::Interface => name.to_lowercase().replace('-', ":"),
            _ => name.to_string(),
        };
        if name.len() > LONGEST_NAME {
            let mut end = LONGEST_NAME;
            while !name.is_char_boundary(end) {
                end -= 1;
            }
            name.truncate(end);
        }
        Some(Entity { kind, name })
    }

    /// Reads `kind:name`.
    pub fn parse(text: &str) -> Result<Entity, String> {
        let kinds = || {
            Kind::ALL
                .iter()
                .map(|kind| kind.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let Some((kind, name)) = text.split_once(':') else {
            return Err(format!(
                "an entity is written kind:name, as host:web-1, and {text:?} has no kind: \
                 the kinds are {}",
                kinds()
            ));
        };
        let Some(kind) = Kind::named(kind) else {
            return Err(format!(
                "{kind:?} is not a kind of entity: the kinds are {}",
                kinds()
            ));
        };
        Entity::new(kind, name).ok_or_else(|| format!("{text:?} names nothing"))
    }
}

impl TryFrom<String> for Entity {
    type Error = String;

    fn try_from(text: String) -> Result<Entity, String> {
        Entity::parse(&text)
    }
}

impl From<Entity> for String {
    fn from(entity: Entity) -> String {
        entity.to_string()
    }
}

impl fmt::Display for Entity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.kind.as_str(), self.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entity_is_read_as_it_is_written() {
        let host = Entity::parse("host:Web-1.Example.com.").unwrap();
        assert_eq!(host.to_string(), "host:web-1.example.com");
        // A name may have a colon in it: an IPv6 address has several.
        let address = Entity::parse("address:2001:DB8::1").unwrap();
        assert_eq!(address.name, "2001:db8::1");
        // The case of an account is the source's to mean.
        assert_eq!(Entity::parse("user:Alice").unwrap().name, "Alice");
        assert!(Entity::parse("web-1").unwrap_err().contains("kind:name"));
        assert!(
            Entity::parse("box:web-1")
                .unwrap_err()
                .contains("not a kind")
        );
        assert!(
            Entity::parse("host: ")
                .unwrap_err()
                .contains("names nothing")
        );
        assert_eq!(Entity::new(Kind::Host, " . "), None);
        assert_eq!(
            Entity::new(Kind::Interface, "AA-BB-CC-00-11-22")
                .unwrap()
                .to_string(),
            "interface:aa:bb:cc:00:11:22"
        );
        assert_eq!(
            Entity::parse("interface:AA:BB:CC:00:11:22").unwrap().name,
            "aa:bb:cc:00:11:22"
        );
    }

    #[test]
    fn a_name_longer_than_may_be_is_cut_where_a_character_ends() {
        let long = "é".repeat(LONGEST_NAME);
        let cut = Entity::new(Kind::User, &long).unwrap();
        assert_eq!(cut.name.len(), LONGEST_NAME);
        assert!(cut.name.chars().all(|c| c == 'é'));
    }

    #[test]
    fn every_word_is_read_back_as_itself() {
        for kind in Kind::ALL {
            assert_eq!(Kind::named(kind.as_str()), Some(kind));
        }
        for predicate in Predicate::ALL {
            assert_eq!(Predicate::named(predicate.as_str()), Some(predicate));
        }
        for outcome in Outcome::ALL {
            assert_eq!(Outcome::named(outcome.as_str()), Some(outcome));
        }
    }
}
