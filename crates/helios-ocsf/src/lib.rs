//! The OCSF schema, as Helios reads it (DESIGN 5.2).
//!
//! An event is in an OCSF class with typed attributes. This crate knows, for
//! each version of the schema kept here, which classes and objects there are,
//! what attributes each has, and what type each attribute is. Nothing here
//! touches a record: the mapping and the store ask it questions.
//!
//! An attribute's name fixes how it is stored. Across every class and object
//! of a version, one name is always one of string, integer, long, float,
//! boolean, timestamp, JSON or one named object, and always an array or never
//! (a test holds the schema to this). So a path can be given a column type
//! without knowing which class the event will be in.

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use serde::Deserialize;

/// The version new datasets are mapped to.
pub const CURRENT: &str = "1.9.0";

/// The one attribute Helios adds to every class of every version, and the
/// object it holds: what Helios knows of an event it derived that OCSF has
/// no attribute for (DESIGN 6.2). Everything OCSF does have a place for is
/// kept there: the event's id in `metadata.uid`, the derivation and its
/// version in `metadata.product.feature`, and `start_time`, `end_time`,
/// `duration` and `count`.
///
/// One name, so that one name is all that can ever meet a name OCSF takes
/// later. It is not a registered extension.
pub const EXTENSION: &str = "helios";

/// The attributes of [`EXTENSION`], and how each is stored.
const EXTENSION_ATTRIBUTES: [(&str, Storage); 7] = [
    // Which operator made the event: `aggregate`, `span`.
    ("kind", Storage::String),
    // How many derivations deep: 1 for what is made from events as mapped.
    ("level", Storage::Integer),
    // Which telling of the event this is. A later one with the same
    // `metadata.uid` takes the place of an earlier.
    ("revision", Storage::Integer),
    // Whether more may yet be added to it.
    ("is_open", Storage::Boolean),
    // The names and values it was made for.
    ("key", Storage::Json),
    // What is under it: where those events are, how many, and between when.
    ("derived_from", Storage::Json),
    // On an event as mapped, where nodes share the deciding: which of them
    // have something the event is counted in (`helios_types::Share::mark`).
    ("wanted_by", Storage::Long),
];

const V1_9_0: &str = include_str!("../schema/1.9.0.json");

/// The schema of one OCSF version. `None` for a version not kept here.
pub fn schema(version: &str) -> Option<&'static Schema> {
    static V190: OnceLock<Schema> = OnceLock::new();
    match version {
        "1.9.0" => {
            Some(V190.get_or_init(|| Schema::parse(V1_9_0).expect("the schema kept here reads")))
        }
        _ => None,
    }
}

/// How a value of an attribute is held.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Storage {
    String,
    /// 32 bits.
    Integer,
    /// 64 bits.
    Long,
    Float,
    Boolean,
    /// An instant. OCSF writes it as milliseconds since the Unix epoch.
    Timestamp,
    /// Any JSON value, kept as text: OCSF's `json_t`, and the objects it
    /// leaves open, of which `unmapped` is one.
    Json,
    /// A named object, with attributes of its own.
    Object(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Requirement {
    Required,
    Recommended,
    Optional,
}

#[derive(Debug, Clone)]
pub struct Attribute {
    pub storage: Storage,
    /// OCSF's own name for the type, which says more than how it is stored:
    /// `ip_t`, `username_t`, `email_t`. Empty for an object.
    pub type_name: String,
    pub is_array: bool,
    pub requirement: Requirement,
    /// For an attribute that is a number from a list: the attribute that
    /// holds its name, as `activity_name` does for `activity_id`.
    pub sibling: Option<String>,
    /// For an attribute that is a number from a list: the list.
    pub values: BTreeMap<i64, String>,
}

#[derive(Debug, Clone)]
pub struct Class {
    pub uid: i64,
    /// The schema's name for it, `authentication`.
    pub name: String,
    /// What a person calls it, `Authentication`.
    pub caption: String,
    pub category_uid: i64,
    pub category: String,
    pub attributes: BTreeMap<String, Attribute>,
}

#[derive(Debug, Clone)]
pub struct Object {
    pub name: String,
    pub caption: String,
    pub attributes: BTreeMap<String, Attribute>,
}

#[derive(Debug)]
pub struct Schema {
    pub version: String,
    classes: HashMap<i64, Class>,
    objects: HashMap<String, Object>,
    /// Every attribute a class may hold at the top of an event, by name.
    top: HashMap<String, Attribute>,
    /// Which kinds of observable each type names: an address, a user name.
    observables: HashMap<String, i64>,
}

impl Schema {
    pub fn class(&self, uid: i64) -> Option<&Class> {
        self.classes.get(&uid)
    }

    pub fn class_named(&self, name: &str) -> Option<&Class> {
        self.classes.values().find(|c| c.name == name)
    }

    pub fn classes(&self) -> impl Iterator<Item = &Class> {
        self.classes.values()
    }

    pub fn object(&self, name: &str) -> Option<&Object> {
        self.objects.get(name)
    }

    pub fn objects(&self) -> impl Iterator<Item = &Object> {
        self.objects.values()
    }

    /// An attribute at the top of an event, in whichever classes have it.
    pub fn top(&self, name: &str) -> Option<&Attribute> {
        self.top.get(name)
    }

    /// The attribute a path of names leads to from the top of an event, in
    /// any class: `["src_endpoint", "ip"]`. `None` where OCSF has no such
    /// path, or the path goes through something that is not an object.
    pub fn resolve<S: AsRef<str>>(&self, path: &[S]) -> Option<&Attribute> {
        let (first, rest) = path.split_first()?;
        let mut at = self.top(first.as_ref())?;
        for name in rest {
            let Storage::Object(object) = &at.storage else {
                return None;
            };
            at = self.object(object)?.attributes.get(name.as_ref())?;
        }
        Some(at)
    }

    /// The kind of observable an OCSF type names (`ip_t` is 2, an address),
    /// where it names one.
    pub fn observable(&self, type_name: &str) -> Option<i64> {
        self.observables.get(type_name).copied()
    }

    fn parse(text: &str) -> Result<Schema, String> {
        let file: File = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let storage = |a: &FileAttribute| -> Result<Storage, String> {
            if let Some(object) = &a.o {
                // `object` is the object with no attributes of its own.
                return Ok(if object == "object" {
                    Storage::Json
                } else {
                    Storage::Object(object.clone())
                });
            }
            let named = a.t.as_deref().ok_or("an attribute with no type")?;
            let mut base = named;
            // A type may rest on another: `port_t` on `integer_t`,
            // `timestamp_t` on `long_t`.
            for _ in 0..4 {
                match base {
                    "timestamp_t" => return Ok(Storage::Timestamp),
                    "string_t" => return Ok(Storage::String),
                    "integer_t" => return Ok(Storage::Integer),
                    "long_t" => return Ok(Storage::Long),
                    "float_t" => return Ok(Storage::Float),
                    "boolean_t" => return Ok(Storage::Boolean),
                    "json_t" => return Ok(Storage::Json),
                    other => {
                        base = file
                            .types
                            .get(other)
                            .and_then(|t| t.base.as_deref())
                            .ok_or_else(|| format!("unknown type {other}"))?;
                    }
                }
            }
            Err(format!("type {named} rests on too many others"))
        };
        let attributes = |from: &BTreeMap<String, FileAttribute>| {
            from.iter()
                .map(|(name, a)| {
                    let values =
                        a.e.iter()
                            .filter_map(|(k, v)| Some((k.parse().ok()?, v.clone())))
                            .collect();
                    Ok((
                        name.clone(),
                        Attribute {
                            storage: storage(a)?,
                            type_name: a.t.clone().unwrap_or_default(),
                            is_array: a.a,
                            requirement: match a.r.as_deref() {
                                Some("req") => Requirement::Required,
                                Some("rec") => Requirement::Recommended,
                                _ => Requirement::Optional,
                            },
                            sibling: a.s.clone(),
                            values,
                        },
                    ))
                })
                .collect::<Result<BTreeMap<_, _>, String>>()
        };

        let mut classes = HashMap::new();
        let mut top = HashMap::new();
        for (name, c) in &file.classes {
            let attributes = attributes(&c.attrs)?;
            for (name, a) in &attributes {
                top.entry(name.clone()).or_insert_with(|| a.clone());
            }
            classes.insert(
                c.uid,
                Class {
                    uid: c.uid,
                    name: name.clone(),
                    caption: c.caption.clone(),
                    category_uid: c.category_uid,
                    category: c.category.clone(),
                    attributes,
                },
            );
        }
        let mut objects = HashMap::new();
        for (name, o) in &file.objects {
            objects.insert(
                name.clone(),
                Object {
                    name: name.clone(),
                    caption: o.caption.clone(),
                    attributes: attributes(&o.attrs)?,
                },
            );
        }
        let observables = file
            .types
            .iter()
            .filter_map(|(name, t)| Some((name.clone(), t.observable?)))
            .collect();

        let plain = |storage: Storage| Attribute {
            storage,
            type_name: String::new(),
            is_array: false,
            requirement: Requirement::Optional,
            sibling: None,
            values: BTreeMap::new(),
        };
        if top.contains_key(EXTENSION) || objects.contains_key(EXTENSION) {
            return Err(format!("OCSF has taken the name {EXTENSION}"));
        }
        objects.insert(
            EXTENSION.to_string(),
            Object {
                name: EXTENSION.to_string(),
                caption: "Helios".to_string(),
                attributes: EXTENSION_ATTRIBUTES
                    .iter()
                    .map(|(name, storage)| (name.to_string(), plain(storage.clone())))
                    .collect(),
            },
        );
        top.insert(
            EXTENSION.to_string(),
            plain(Storage::Object(EXTENSION.to_string())),
        );
        Ok(Schema {
            version: file.version,
            classes,
            objects,
            top,
            observables,
        })
    }
}

#[derive(Deserialize)]
struct File {
    version: String,
    types: BTreeMap<String, FileType>,
    objects: BTreeMap<String, FileOwner>,
    classes: BTreeMap<String, FileClass>,
}

#[derive(Deserialize)]
struct FileType {
    base: Option<String>,
    observable: Option<i64>,
}

#[derive(Deserialize)]
struct FileOwner {
    caption: String,
    attrs: BTreeMap<String, FileAttribute>,
}

#[derive(Deserialize)]
struct FileClass {
    uid: i64,
    caption: String,
    category_uid: i64,
    category: String,
    attrs: BTreeMap<String, FileAttribute>,
}

#[derive(Deserialize)]
struct FileAttribute {
    t: Option<String>,
    o: Option<String>,
    #[serde(default)]
    a: bool,
    r: Option<String>,
    s: Option<String>,
    #[serde(default)]
    e: BTreeMap<String, String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_current_version_reads() {
        let s = schema(CURRENT).unwrap();
        assert_eq!(s.version, CURRENT);
        assert!(schema("0.0.1").is_none());

        let auth = s.class(3002).unwrap();
        assert_eq!(
            (auth.name.as_str(), auth.caption.as_str()),
            ("authentication", "Authentication")
        );
        assert_eq!(
            (auth.category_uid, auth.category.as_str()),
            (3, "Identity & Access Management")
        );
        assert_eq!(s.class_named("api_activity").unwrap().uid, 6003);
        assert_eq!(s.class(0).unwrap().name, "base_event");

        let activity = &auth.attributes["activity_id"];
        assert_eq!(activity.storage, Storage::Integer);
        assert_eq!(activity.requirement, Requirement::Required);
        assert_eq!(activity.sibling.as_deref(), Some("activity_name"));
        assert_eq!(activity.values[&1], "Logon");
        assert_eq!(
            auth.attributes["type_uid"].values[&300201],
            "Authentication: Logon"
        );
    }

    #[test]
    fn paths_resolve_through_objects() {
        let s = schema(CURRENT).unwrap();
        let ip = s.resolve(&["src_endpoint", "ip"]).unwrap();
        assert_eq!(
            (ip.storage.clone(), ip.type_name.as_str()),
            (Storage::String, "ip_t")
        );
        assert_eq!(s.observable("ip_t"), Some(2));
        assert_eq!(
            s.resolve(&["src_endpoint", "port"]).unwrap().storage,
            Storage::Integer
        );
        assert_eq!(s.resolve(&["time"]).unwrap().storage, Storage::Timestamp);
        assert_eq!(s.resolve(&["unmapped"]).unwrap().storage, Storage::Json);
        let observables = s.resolve(&["observables"]).unwrap();
        assert!(observables.is_array);
        assert_eq!(observables.storage, Storage::Object("observable".into()));
        // Objects nest in themselves; a path goes as deep as it is written.
        assert!(
            s.resolve(&["process", "parent_process", "parent_process", "pid"])
                .is_some()
        );

        // What Helios adds is found as anything of OCSF's is.
        assert_eq!(
            s.resolve(&[EXTENSION, "revision"]).unwrap().storage,
            Storage::Integer
        );
        assert_eq!(
            s.resolve(&[EXTENSION, "derived_from"]).unwrap().storage,
            Storage::Json
        );

        assert!(s.resolve(&["no_such_attribute"]).is_none());
        assert!(s.resolve(&["src_endpoint", "no_such"]).is_none());
        // Not through a value that is not an object.
        assert!(s.resolve(&["time", "ip"]).is_none());
        assert!(s.resolve::<&str>(&[]).is_none());
    }

    /// What the crate's first paragraph promises, and the mapping and the
    /// store rely on: a name is stored one way wherever it appears.
    #[test]
    fn a_name_is_stored_one_way_everywhere() {
        let s = schema(CURRENT).unwrap();
        let mut seen: HashMap<&str, (&Storage, bool, &str)> = HashMap::new();
        let owners = s
            .classes()
            .map(|c| (c.name.as_str(), &c.attributes))
            .chain(s.objects().map(|o| (o.name.as_str(), &o.attributes)));
        for (owner, attributes) in owners {
            for (name, a) in attributes {
                let this = (&a.storage, a.is_array, owner);
                let first = seen.entry(name).or_insert(this);
                assert_eq!(
                    (first.0, first.1),
                    (this.0, this.1),
                    "{name} differs between {} and {owner}",
                    first.2
                );
                if let Storage::Object(object) = &a.storage {
                    assert!(
                        s.object(object).is_some(),
                        "{owner}.{name} is a missing {object}"
                    );
                }
            }
        }
        assert!(seen.len() > 900);
    }
}
