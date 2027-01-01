//! Threat intelligence backwards (DESIGN 9.4): when Helios learns of an
//! indicator, what it already has is searched for it.
//!
//! Every event is looked at for an indicator once: as it arrives, if it is
//! received after the indicator takes effect, and here if it was received
//! before. Which of the two is the event's own to say, by when it was
//! received, so nothing is named twice and nothing is passed over by both,
//! whenever each comes to it.
//!
//! The search is done by the node that leads, for all the indicators that
//! are waiting at once, a table at a time and in two passes. The first
//! reads only the columns that hold such things and says when the events
//! that name one happened. The second reads those events whole and makes
//! their signals, which say they were found later.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use arrow::array::RecordBatch;
use futures::StreamExt;
use helios_detect::indicator::{self, Indicator, Kind};
use helios_store::SIGNALS;
use helios_types::now_micros;
use tokio::sync::watch;

use crate::process::Core;

/// How often it is asked whether any indicator waits to be searched for.
const EVERY: Duration = Duration::from_secs(1);
/// The most events one search makes signals of. An indicator that names
/// more than this in what is stored is not news of any one of them.
pub const MOST_FOUND: usize = 100_000;
/// How many events the second pass asks for at once, by their times.
const AT_ONCE: usize = 256;

/// What one search did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Looked {
    /// How many indicators it was for.
    pub indicators: usize,
    /// How many events it read the columns of.
    pub read: u64,
    /// How many signals it made.
    pub found: u64,
    /// Whether it stopped at [`MOST_FOUND`].
    pub more: bool,
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

impl Core {
    /// Searches what is stored for the indicators that wait for it, if
    /// any has waited long enough. `None` if none has.
    pub async fn look_back(self: &Arc<Self>, memory_bytes: usize) -> Result<Option<Looked>> {
        if !self.leads {
            return Ok(None);
        }
        let now = now_micros();
        // What was received before an indicator took effect has to be
        // where a query sees it: what this node received, once it has
        // been taken; and what others did, once they have committed it.
        let taken = match self.roles.ingest {
            true => self.taken_through.load(Ordering::Relaxed),
            false => now,
        };
        let settled = self.slack();
        let due: Vec<Indicator> = self
            .indicators
            .pending()
            .into_iter()
            .filter(|one| {
                one.arrives_after
                    .is_some_and(|after| after <= taken && after + settled <= now)
            })
            .collect();
        if due.is_empty() {
            return Ok(None);
        }
        // What this node has taken and not yet written is not where a
        // query sees it.
        self.flush().await?;
        let mut looked = Looked {
            indicators: due.len(),
            ..Looked::default()
        };
        let from = due.iter().map(|one| one.since).min().unwrap_or(i64::MIN);
        let to = match due.iter().any(|one| one.until.is_none()) {
            true => None,
            false => due.iter().filter_map(|one| one.until).max(),
        };
        let through = due
            .iter()
            .filter_map(|one| one.arrives_after)
            .max()
            .unwrap_or(now);
        let kinds: BTreeSet<Kind> = due.iter().map(|one| one.kind).collect();
        let held = Arc::new(indicator::Indicators::new(due.clone()));
        let limits = helios_query::Limits {
            memory_bytes: Some(memory_bytes),
        };
        let signals_schema = self
            .store
            .schema(SIGNALS)
            .context("the table of signals is always there, and is not")?;
        let routes = self.routes.read().unwrap().clone();
        let mut made: Vec<RecordBatch> = Vec::new();
        'tables: for target in &routes.targets {
            let ocsf = target.mapping.schema();
            let places = indicator::places(ocsf, target.schema.fields());
            if !places.iter().any(|place| kinds.contains(&place.kind)) {
                continue;
            }
            // The first pass: the columns that hold such things, and no
            // more of an event than says when it happened and when it
            // was received.
            let mut columns: BTreeSet<&str> = places
                .iter()
                .filter_map(|place| place.path.first().map(String::as_str))
                .collect();
            columns.extend(["time", "metadata"]);
            let within = |sql: &mut String| {
                sql.push_str(&format!(
                    " AND metadata.logged_time <= to_timestamp_micros({through})"
                ));
                if let Some(to) = to {
                    sql.push_str(&format!(" AND time < to_timestamp_micros({to})"));
                }
            };
            let mut sql = format!(
                "SELECT {} FROM {} WHERE time >= to_timestamp_micros({from})",
                columns
                    .iter()
                    .map(|name| quoted(name))
                    .collect::<Vec<_>>()
                    .join(", "),
                quoted(&target.table),
            );
            within(&mut sql);
            let mut stream =
                helios_query::query(&self.store, &self.every_event, &sql, &limits).await?;
            let mut times: BTreeSet<i64> = BTreeSet::new();
            while let Some(events) = stream.next().await {
                let events = events?;
                looked.read += events.num_rows() as u64;
                let held = held.clone();
                let found = tokio::task::spawn_blocking(move || {
                    let places = indicator::places(ocsf, events.schema().fields());
                    held.times_found_later(&events, &places)
                })
                .await?
                .map_err(|why| anyhow!(why))
                .with_context(|| format!("looking back through {}", target.dataset))?;
                times.extend(found);
            }
            // The second: those events whole. Others of the same moment
            // come with them, and are passed over as they were before.
            let times: Vec<i64> = times.into_iter().collect();
            for some in times.chunks(AT_ONCE) {
                let (first, last) = (some[0], some[some.len() - 1]);
                let mut sql = format!(
                    "SELECT * FROM {} WHERE time >= to_timestamp_micros({first}) \
                     AND time <= to_timestamp_micros({last}) AND time IN ({})",
                    quoted(&target.table),
                    some.iter()
                        .map(|time| format!("to_timestamp_micros({time})"))
                        .collect::<Vec<_>>()
                        .join(", "),
                );
                within(&mut sql);
                let mut stream =
                    helios_query::query(&self.store, &self.every_event, &sql, &limits).await?;
                while let Some(events) = stream.next().await {
                    let events = events?;
                    let (held, places) = (held.clone(), places.clone());
                    let (dataset, schema) = (target.dataset.clone(), signals_schema.clone());
                    let signals = tokio::task::spawn_blocking(move || {
                        held.found_later(&events, &dataset, &places, now)
                            .map_err(|why| anyhow!(why))?
                            .map(|columns| {
                                helios_store::conform(
                                    &helios_detect::signal::fields(),
                                    &columns,
                                    &schema,
                                )
                            })
                            .transpose()
                    })
                    .await?
                    .with_context(|| format!("looking back through {}", target.dataset))?;
                    let Some(signals) = signals else {
                        continue;
                    };
                    let signals = self.derivations.name_entities(&target.dataset, signals);
                    let room = MOST_FOUND.saturating_sub(looked.found as usize);
                    let signals = match signals.num_rows() > room {
                        true => signals.slice(0, room),
                        false => signals,
                    };
                    looked.found += signals.num_rows() as u64;
                    made.push(signals);
                    if looked.found as usize >= MOST_FOUND {
                        looked.more = true;
                        break 'tables;
                    }
                }
            }
        }
        if !made.is_empty() {
            // As every signal is taken: one at a time.
            let _held = self.gate.lock().await;
            self.store.append(
                None,
                made.iter()
                    .map(|batch| (SIGNALS.to_string(), batch.clone()))
                    .collect(),
            )?;
            self.alert(&made).await;
            self.stats
                .signals
                .fetch_add(looked.found, Ordering::Relaxed);
            self.indicators
                .found_later
                .fetch_add(looked.found, Ordering::Relaxed);
        }
        // Written before it is said that they were searched for: stopped
        // between the two, the search is done again and says them again.
        if !made.is_empty() {
            self.flush().await?;
        }
        self.indicators.searched(&due).await?;
        tracing::info!(
            indicators = looked.indicators,
            read = looked.read,
            found = looked.found,
            more = looked.more,
            "what is stored was searched for indicators learned of since it arrived"
        );
        Ok(Some(looked))
    }

    /// Does so now and then, until told to stop.
    pub async fn look_back_periodically(
        self: Arc<Self>,
        memory_bytes: usize,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + EVERY, EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = stop.changed() => return,
            }
            if let Err(e) = self.look_back(memory_bytes).await {
                tracing::error!(
                    "what is stored could not be searched for indicators, and will be again: {e:#}"
                );
            }
        }
    }
}
