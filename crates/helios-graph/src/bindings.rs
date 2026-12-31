//! What a name meant, and when (DESIGN 5.3).
//!
//! `10.0.4.17` is one laptop at nine and another at two. A binding says
//! that from one time to another a name, the address, meant an entity,
//! the laptop. Bindings are made from events by a pack's bindings (a lease
//! granted, a session opened), and an edge whose end is a name that was
//! bound when it happened is an edge of what the name meant then.

use std::collections::HashMap;

use arrow::array::{ArrayRef, RecordBatch, StringArray, TimestampMicrosecondArray};
use arrow::datatypes::{DataType, Field, Fields, Schema, TimeUnit};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::Entity;

/// The table every change of a binding is a row of. One Helios keeps.
pub const BINDINGS: &str = "bindings";

/// The most names bound at once unless a deployment says otherwise.
pub const MOST_BOUND: usize = 1_000_000;
/// How long what a name used to mean is remembered after it stopped: as
/// long as an edge may be told of after it happened, and more.
const REMEMBERED_FOR: i64 = 3 * 86_400_000_000;
/// How many meanings of one name are remembered. A name that changes
/// hands more often than this in three days has its oldest forgotten.
const MOST_MEANINGS: usize = 64;
/// How many names one after another are followed: a session that means an
/// address that means a host.
const MOST_HOPS: usize = 4;

/// What one name meant for one stretch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meaning {
    pub to: Entity,
    /// From this time, to before that.
    pub since: i64,
    pub until: i64,
    /// The binding that says so.
    pub by: String,
}

/// A binding that began, or one that was ended before its time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub time: i64,
    pub from: Entity,
    /// What it now means. `None` where it stopped meaning anything.
    pub to: Option<Entity>,
    /// When what it now means stops unless it is said again.
    pub until: Option<i64>,
    pub by: String,
    pub version: String,
}

/// What became of the events bindings read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    /// Said again while it held: the binding goes on, and nothing changed.
    pub renewed: u64,
    /// Older than what the name is already known to have meant since.
    pub late: u64,
    /// Not taken, because the most names are bound.
    pub over: u64,
    /// Endings of something other than what the name meant: an address
    /// given up by an interface that did not have it.
    #[serde(default)]
    pub not_theirs: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Bindings {
    /// For each name, what it has meant, the latest last.
    #[serde(with = "as_pairs")]
    held: HashMap<Entity, Vec<Meaning>>,
    #[serde(default)]
    pub counts: Counts,
}

/// A map with keys that are not text, as JSON has it: a list of pairs.
mod as_pairs {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        held: &HashMap<Entity, Vec<Meaning>>,
        to: S,
    ) -> Result<S::Ok, S::Error> {
        let mut pairs: Vec<(&Entity, &Vec<Meaning>)> = held.iter().collect();
        pairs.sort_by(|a, b| a.0.cmp(b.0));
        pairs.serialize(to)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        from: D,
    ) -> Result<HashMap<Entity, Vec<Meaning>>, D::Error> {
        let pairs: Vec<(Entity, Vec<Meaning>)> = Vec::deserialize(from)?;
        Ok(pairs.into_iter().collect())
    }
}

impl Bindings {
    /// How many names have meant anything lately.
    pub fn len(&self) -> usize {
        self.held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// Says that from `time`, for `lasting`, `from` means `to`. Returns
    /// what changed: nothing where it meant that already and still did.
    #[allow(clippy::too_many_arguments)]
    pub fn bind(
        &mut self,
        from: &Entity,
        to: &Entity,
        time: i64,
        lasting: i64,
        by: &str,
        version: &str,
        most: usize,
    ) -> Option<Change> {
        if from == to {
            return None;
        }
        let until = time.saturating_add(lasting.max(1));
        let known = self.held.len();
        let meanings = match self.held.get_mut(from) {
            Some(meanings) => meanings,
            None if known >= most => {
                self.counts.over += 1;
                return None;
            }
            None => self.held.entry(from.clone()).or_default(),
        };
        if let Some(latest) = meanings.last_mut() {
            if time < latest.since {
                self.counts.late += 1;
                return None;
            }
            if latest.to == *to && time < latest.until {
                latest.until = latest.until.max(until);
                self.counts.renewed += 1;
                return None;
            }
            // What it meant until now, it meant until now.
            latest.until = latest.until.min(time);
        }
        meanings.push(Meaning {
            to: to.clone(),
            since: time,
            until,
            by: by.to_string(),
        });
        if meanings.len() > MOST_MEANINGS {
            meanings.remove(0);
        }
        Some(Change {
            time,
            from: from.clone(),
            to: Some(to.clone()),
            until: Some(until),
            by: by.to_string(),
            version: version.to_string(),
        })
    }

    /// Says that at `time` `from` stopped meaning what it did. Returns the
    /// change, where it meant anything then. Where the ending says what
    /// is giving the name up (`of`), only that is ended: an address given
    /// up by an interface that does not have it is still the one's that
    /// does.
    pub fn unbind(
        &mut self,
        from: &Entity,
        of: Option<&Entity>,
        time: i64,
        by: &str,
        version: &str,
    ) -> Option<Change> {
        let latest = self.held.get_mut(from)?.last_mut()?;
        if time < latest.since {
            self.counts.late += 1;
            return None;
        }
        if time >= latest.until {
            return None;
        }
        if of.is_some_and(|of| *of != latest.to) {
            self.counts.not_theirs += 1;
            return None;
        }
        latest.until = time;
        Some(Change {
            time,
            from: from.clone(),
            to: None,
            until: None,
            by: by.to_string(),
            version: version.to_string(),
        })
    }

    /// What a name meant at a time, if anything.
    pub fn meant(&self, name: &Entity, at: i64) -> Option<&Meaning> {
        self.held
            .get(name)?
            .iter()
            .rev()
            .find(|meaning| meaning.since <= at && at < meaning.until)
    }

    /// What an entity was at a time, following what each name meant to
    /// the end. `None` where it was itself: nothing bound it then.
    pub fn resolve(&self, entity: &Entity, at: i64) -> Option<&Entity> {
        let mut found = &self.meant(entity, at)?.to;
        for _ in 1..MOST_HOPS {
            match self.meant(found, at) {
                // A circle of names is followed no further.
                Some(next) if next.to != *entity => found = &next.to,
                _ => break,
            }
        }
        Some(found)
    }

    /// Everything a name has meant that is still remembered, the latest
    /// first.
    pub fn history(&self, name: &Entity) -> Vec<&Meaning> {
        self.held
            .get(name)
            .map(|meanings| meanings.iter().rev().collect())
            .unwrap_or_default()
    }

    /// Forgets what stopped being meant long enough ago that no edge still
    /// to be told of could have happened then.
    pub fn forget(&mut self, now: i64) {
        let before = now - REMEMBERED_FOR;
        self.held.retain(|_, meanings| {
            meanings.retain(|meaning| meaning.until > before);
            !meanings.is_empty()
        });
    }
}

const UTC: &str = "+00:00";

/// The columns of the table of bindings: one row for each time a name
/// began to mean something, or stopped before its time.
pub fn fields() -> Fields {
    let text = |name: &str, nullable: bool| Field::new(name, DataType::Utf8, nullable);
    let time = |name: &str, nullable: bool| {
        Field::new(
            name,
            DataType::Timestamp(TimeUnit::Microsecond, Some(UTC.into())),
            nullable,
        )
    };
    Fields::from(vec![
        // When it changed.
        time("time", false),
        text("from_kind", false),
        text("from", false),
        // What it means from then. Null where it stopped meaning anything.
        text("to_kind", true),
        text("to", true),
        // When that stops unless it is said again.
        time("until", true),
        text("derivation", false),
        text("version", false),
    ])
}

/// Changes as a batch in the columns of [`fields`].
pub fn batch(changes: &[Change]) -> Result<RecordBatch, String> {
    let text = |of: &dyn Fn(&Change) -> Option<&str>| -> ArrayRef {
        Arc::new(changes.iter().map(of).collect::<StringArray>())
    };
    let time = |of: &dyn Fn(&Change) -> Option<i64>| -> ArrayRef {
        Arc::new(
            changes
                .iter()
                .map(of)
                .collect::<TimestampMicrosecondArray>()
                .with_timezone(UTC),
        )
    };
    let columns: Vec<ArrayRef> = vec![
        time(&|change| Some(change.time)),
        text(&|change| Some(change.from.kind.as_str())),
        text(&|change| Some(&change.from.name)),
        text(&|change| change.to.as_ref().map(|to| to.kind.as_str())),
        text(&|change| change.to.as_ref().map(|to| to.name.as_str())),
        time(&|change| change.until),
        text(&|change| Some(&change.by)),
        text(&|change| Some(&change.version)),
    ];
    RecordBatch::try_new(Arc::new(Schema::new(fields())), columns).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: i64 = 3_600_000_000;
    const BY: &str = "dhcpd/lease";

    fn entity(text: &str) -> Entity {
        Entity::parse(text).unwrap()
    }

    fn bind(bindings: &mut Bindings, from: &str, to: &str, time: i64) -> Option<Change> {
        bindings.bind(
            &entity(from),
            &entity(to),
            time,
            4 * HOUR,
            BY,
            "v",
            MOST_BOUND,
        )
    }

    #[test]
    fn a_name_means_what_it_was_last_said_to_for_as_long_as_that_lasts() {
        let mut bindings = Bindings::default();
        let address = entity("address:10.0.4.17");
        let began = bind(
            &mut bindings,
            "address:10.0.4.17",
            "host:laptop-3",
            9 * HOUR,
        )
        .unwrap();
        assert_eq!(began.to, Some(entity("host:laptop-3")));
        assert_eq!(began.until, Some(13 * HOUR));

        assert_eq!(
            bindings.resolve(&address, 9 * HOUR),
            Some(&entity("host:laptop-3"))
        );
        assert_eq!(bindings.resolve(&address, 9 * HOUR - 1), None);
        assert_eq!(bindings.resolve(&address, 13 * HOUR), None);

        // Said again while it holds: it holds for longer, and that is no change.
        assert_eq!(
            bind(
                &mut bindings,
                "address:10.0.4.17",
                "host:laptop-3",
                11 * HOUR
            ),
            None
        );
        assert_eq!(bindings.counts.renewed, 1);
        assert_eq!(
            bindings.resolve(&address, 14 * HOUR),
            Some(&entity("host:laptop-3"))
        );

        // Another machine takes the address: the first had it until then.
        let taken = bind(
            &mut bindings,
            "address:10.0.4.17",
            "host:phone-9",
            14 * HOUR,
        )
        .unwrap();
        assert_eq!(taken.to, Some(entity("host:phone-9")));
        assert_eq!(
            bindings.resolve(&address, 14 * HOUR - 1),
            Some(&entity("host:laptop-3"))
        );
        assert_eq!(
            bindings.resolve(&address, 14 * HOUR),
            Some(&entity("host:phone-9"))
        );
        let history: Vec<_> = bindings
            .history(&address)
            .iter()
            .map(|m| m.to.to_string())
            .collect();
        assert_eq!(history, vec!["host:phone-9", "host:laptop-3"]);

        // Given up before its time.
        // Not by a machine that does not have it.
        let other = entity("host:laptop-3");
        assert_eq!(
            bindings.unbind(&address, Some(&other), 15 * HOUR, BY, "v"),
            None
        );
        assert_eq!(bindings.counts.not_theirs, 1);
        let phone = entity("host:phone-9");
        let released = bindings
            .unbind(&address, Some(&phone), 15 * HOUR, BY, "v")
            .unwrap();
        assert_eq!((released.to, released.until), (None, None));
        assert_eq!(bindings.resolve(&address, 15 * HOUR), None);
        assert_eq!(
            bindings.resolve(&address, 15 * HOUR - 1),
            Some(&entity("host:phone-9"))
        );
        // Given up again, or by something never bound: nothing to say.
        assert_eq!(bindings.unbind(&address, None, 16 * HOUR, BY, "v"), None);
        assert_eq!(
            bindings.unbind(&entity("address:10.9.9.9"), None, 16 * HOUR, BY, "v"),
            None
        );
    }

    #[test]
    fn what_is_older_than_what_is_known_changes_nothing() {
        let mut bindings = Bindings::default();
        bind(
            &mut bindings,
            "address:10.0.4.17",
            "host:laptop-3",
            9 * HOUR,
        );
        assert_eq!(
            bind(&mut bindings, "address:10.0.4.17", "host:phone-9", 8 * HOUR),
            None
        );
        assert_eq!(
            bindings.unbind(&entity("address:10.0.4.17"), None, 8 * HOUR, BY, "v"),
            None
        );
        assert_eq!(bindings.counts.late, 2);
        assert_eq!(
            bindings.resolve(&entity("address:10.0.4.17"), 9 * HOUR),
            Some(&entity("host:laptop-3"))
        );
    }

    #[test]
    fn names_are_followed_to_the_end_and_a_circle_is_not_followed_round() {
        let mut bindings = Bindings::default();
        bind(&mut bindings, "key:AKIA1", "user:deploy", HOUR);
        bind(&mut bindings, "address:10.0.0.5", "key:AKIA1", HOUR);
        assert_eq!(
            bindings.resolve(&entity("address:10.0.0.5"), HOUR),
            Some(&entity("user:deploy"))
        );
        // Something that means itself is not a binding.
        assert_eq!(bind(&mut bindings, "host:a", "host:a", HOUR), None);
        bind(&mut bindings, "host:a", "host:b", HOUR);
        bind(&mut bindings, "host:b", "host:a", HOUR);
        assert_eq!(
            bindings.resolve(&entity("host:a"), HOUR),
            Some(&entity("host:b"))
        );
    }

    #[test]
    fn past_the_most_a_new_name_is_not_bound_and_old_ones_are_forgotten_in_time() {
        let mut bindings = Bindings::default();
        let few = |bindings: &mut Bindings, from: &str, time| {
            bindings.bind(&entity(from), &entity("host:x"), time, HOUR, BY, "v", 2)
        };
        assert!(few(&mut bindings, "address:10.0.0.1", 0).is_some());
        assert!(few(&mut bindings, "address:10.0.0.2", 0).is_some());
        assert!(few(&mut bindings, "address:10.0.0.3", 0).is_none());
        assert_eq!(bindings.counts.over, 1);
        assert_eq!(bindings.len(), 2);

        bindings.forget(HOUR + REMEMBERED_FOR - 1);
        assert_eq!(bindings.len(), 2);
        bindings.forget(HOUR + REMEMBERED_FOR);
        assert!(bindings.is_empty());
        assert!(few(&mut bindings, "address:10.0.0.3", 0).is_some());
    }

    #[test]
    fn what_is_kept_is_read_back_as_it_was() {
        let mut bindings = Bindings::default();
        bind(&mut bindings, "address:2001:db8::1", "host:laptop-3", HOUR);
        let kept = serde_json::to_string(&bindings).unwrap();
        let back: Bindings = serde_json::from_str(&kept).unwrap();
        assert_eq!(
            back.resolve(&entity("address:2001:db8::1"), HOUR),
            Some(&entity("host:laptop-3"))
        );
        assert_eq!(serde_json::to_string(&back).unwrap(), kept);
    }

    #[test]
    fn changes_are_rows_of_the_table() {
        let mut bindings = Bindings::default();
        let began = bind(&mut bindings, "address:10.0.4.17", "host:laptop-3", HOUR).unwrap();
        let ended = bindings
            .unbind(&entity("address:10.0.4.17"), None, 2 * HOUR, BY, "v")
            .unwrap();
        let batch = batch(&[began, ended]).unwrap();
        assert_eq!(batch.schema().fields(), &fields());
        assert_eq!(batch.num_rows(), 2);
        assert_eq!(batch.column_by_name("to").unwrap().null_count(), 1);
        assert_eq!(batch.column_by_name("until").unwrap().null_count(), 1);
    }
}
