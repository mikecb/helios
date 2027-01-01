//! What the node that leads says to the nodes that share the deciding
//! with it (DESIGN 15).
//!
//! Which detections are on, and what is held bad, are decided by people at
//! one node: the one that keeps the store. A node that decides a share of
//! what is taken has to go by the same, so the leading node writes both
//! down beside the tables whenever either changes, and the others read it
//! each time they look at the catalog. It is the whole of what is so, and
//! not a change to it: a node that reads it is as the leading node was.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use anyhow::{Context, Result};
use helios_detect::indicator::{self, Indicator, Kind};
use serde::{Deserialize, Serialize};

/// The name it is said under.
const NAME: &str = "on.json";

/// Everything a node needs of what was decided elsewhere.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct On {
    /// How many parts the deciding is shared in, as the leading node was
    /// told. A node told another number would hold groups another node
    /// holds too, or leave some to nobody.
    #[serde(default)]
    pub parts: u32,
    /// Which of those parts the leading node has, the first being 1: what
    /// is one node's whole is marked for it. Nothing, where an older
    /// Helios said this.
    #[serde(default)]
    pub leader: u32,
    /// The detections that are on, each at the version it was turned on.
    pub detections: BTreeMap<String, String>,
    /// What is held bad.
    #[serde(default)]
    pub indicators: Vec<Held>,
}

/// An indicator, as it is written down.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    pub kind: String,
    pub value: String,
    pub source: String,
    pub since: i64,
    pub until: Option<i64>,
    pub learned_at: i64,
    pub level: String,
    pub note: String,
    /// See [`Indicator::arrives_after`] and [`Indicator::before`].
    #[serde(default)]
    pub arrives_after: Option<i64>,
    #[serde(default)]
    pub before: Option<(i64, Option<i64>)>,
}

impl Held {
    pub fn of(one: &Indicator) -> Self {
        Held {
            kind: one.kind.as_str().to_string(),
            value: one.value.clone(),
            source: one.source.clone(),
            since: one.since,
            until: one.until,
            learned_at: one.learned_at,
            level: one.level.as_str().to_string(),
            note: one.note.clone(),
            arrives_after: one.arrives_after,
            before: one.before,
        }
    }

    /// The indicator it is. Nothing, for a kind or a level this Helios
    /// does not know: the node that said it is a newer one.
    pub fn indicator(&self) -> Option<Indicator> {
        Some(Indicator {
            kind: Kind::parse(&self.kind)?,
            value: self.value.clone(),
            source: self.source.clone(),
            since: self.since,
            until: self.until,
            learned_at: self.learned_at,
            level: indicator::level(&self.level)?,
            note: self.note.clone(),
            arrives_after: self.arrives_after,
            before: self.before,
        })
    }
}

/// What was last said or heard, so that nothing is written or taken up
/// that is what it was.
#[derive(Default)]
pub struct Said {
    held: Mutex<Last>,
}

#[derive(Default)]
struct Last {
    /// The leading node: how often the indicators had changed, and the
    /// detections that were on, when it last wrote.
    written: Option<(u64, BTreeMap<String, String>)>,
    /// Another node: what the storage said of the object it last read.
    read: Option<String>,
}

impl crate::process::Core {
    /// Writes down what is on, if that has changed since it was last
    /// written, where this node leads and others share the store.
    pub async fn say_what_is_on(&self) -> Result<()> {
        // Also where this node was told it has the whole of the deciding:
        // a node told otherwise then learns they were told differently.
        if !self.leads || !self.store.shared() {
            return Ok(());
        }
        let now = (self.indicators.changes(), self.detections.on());
        if self.said.held.lock().unwrap().written.as_ref() == Some(&now) {
            return Ok(());
        }
        let on = On {
            parts: self.share.of(),
            leader: self.share.which(),
            detections: now.1.clone(),
            indicators: self.indicators.all().iter().map(Held::of).collect(),
        };
        let bytes = serde_json::to_vec(&on).expect("names and numbers are JSON");
        self.store
            .say(NAME, bytes)
            .await
            .context("writing down what is on for the nodes that share the deciding")?;
        self.said.held.lock().unwrap().written = Some(now);
        Ok(())
    }

    /// Takes up what the leading node says, if it has said anything new,
    /// where this node does not lead: what is on, at a node that decides
    /// a share; and at one that only takes records, in how many parts the
    /// deciding is shared, for it to say which want each event. Returns
    /// whether anything was taken up.
    pub async fn hear_what_is_on(&self) -> Result<bool> {
        if self.leads || !self.store.shared() || !(self.decides || self.roles.ingest) {
            return Ok(false);
        }
        let known = self.said.held.lock().unwrap().read.clone();
        let Some((bytes, tag)) = self
            .store
            .said(NAME, known.as_deref())
            .await
            .context("reading what the leading node says is on")?
        else {
            return Ok(false);
        };
        let on: On = serde_json::from_slice(&bytes)
            .context("what the leading node says is on is not what this Helios reads")?;
        self.leader.store(
            match on.leader <= on.parts {
                true => on.leader,
                false => 0,
            },
            Ordering::Relaxed,
        );
        if !self.decides {
            self.parts.store(on.parts.max(1), Ordering::Relaxed);
            self.said.held.lock().unwrap().read = Some(tag);
            return Ok(true);
        }
        let unknown = on
            .indicators
            .iter()
            .filter(|one| one.indicator().is_none())
            .count();
        if unknown > 0 {
            tracing::warn!(
                unknown,
                "the leading node holds indicators of a kind or a level this Helios does not know"
            );
        }
        if on.parts != self.share.of() {
            tracing::error!(
                here = self.share.of(),
                there = on.parts,
                "this node was told the deciding is shared in another number of parts than \
                 the node that keeps the store was: between them some of what is counted is \
                 counted twice and some not at all, until every node is told the same"
            );
            self.stats.follow_failures.fetch_add(1, Ordering::Relaxed);
        }
        self.detections.decided_elsewhere(&on.detections);
        self.indicators
            .given(on.indicators.iter().filter_map(Held::indicator).collect());
        self.said.held.lock().unwrap().read = Some(tag);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_on_is_written_and_read_back_as_it_was() {
        let one = Indicator {
            kind: Kind::Address,
            value: "203.0.113.9".into(),
            source: "a feed".into(),
            since: 5,
            until: Some(9),
            learned_at: 7,
            level: indicator::level("high").unwrap(),
            note: "seen scanning".into(),
            arrives_after: Some(8),
            before: Some((6, None)),
        };
        let on = On {
            parts: 3,
            leader: 2,
            detections: BTreeMap::from([("sshd/root_login_accepted".into(), "abc".into())]),
            indicators: vec![Held::of(&one)],
        };
        let read: On = serde_json::from_slice(&serde_json::to_vec(&on).unwrap()).unwrap();
        assert_eq!(read, on);
        assert_eq!(read.indicators[0].indicator(), Some(one));
        // A kind from a newer Helios is passed over, and is not an error.
        let mut newer = read.indicators[0].clone();
        newer.kind = "something new".into();
        assert_eq!(newer.indicator(), None);
        // And what was written before there were indicators in it is read.
        let older: On = serde_json::from_str(r#"{"detections":{}}"#).unwrap();
        assert_eq!(older, On::default());
    }
}
