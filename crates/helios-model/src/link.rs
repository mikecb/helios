//! How surprising a new edge of the graph is (DESIGN 9.3): something a
//! subject did to an object for the first time, weighed by who else does
//! it to that object.
//!
//! What is read is the graph's own rows of one kind of edge, which say of
//! a subject and an object when the one did something to the other. From
//! them, period by period, there is a graph of who had done it to what
//! before the period. An edge of the period that is not in it is new, and
//! is given a chance:
//!
//! - **Those like the subject** are the others that did it to the same
//!   objects. Each weighs by the objects shared, and an object shared
//!   weighs less the more subjects there are that share it: two accounts
//!   that both use a host nobody else uses are more alike for it than two
//!   that both use the host everybody does.
//! - **The chance of the edge** is how much of that weight is with those
//!   who had done it to this object already. Beside them there is always
//!   one weight's worth of how common the object is among everybody, so
//!   that a subject nothing is known of is judged by that alone, and no
//!   edge is impossible.
//!
//! The surprise of an edge is the bits of its chance: next to none for a
//! host all of an account's team use, many for one that none of them do,
//! however many others use it.
//!
//! An object nobody had done it to is new to everybody. There is nobody
//! to be like or unlike in having it, so the model does not weigh it: a
//! host that was set up yesterday says nothing of the first account to
//! log in to it.
//!
//! **Its baseline** is how common the object is among everybody, and
//! nothing of who the subject is: the second half of the above by itself.
//! It is surprised by what few use, most of all by what nobody has, and
//! at ease with what many do, whoever they are.
//!
//! A subject's score for a period is the surprise of all its new edges
//! of the period together, which is their bits added up: one host that
//! none like it use may be a favour, and four in an hour are somebody
//! going from host to host. Its first period, when it has done nothing
//! yet, is not weighed.

use std::collections::BTreeMap;

use crate::calibrate::Usual;
use crate::define::Definition;
use crate::judge::{Apart, Asked, Did, Found, Judged};
use crate::read::Sequences;

/// How many of a period's new edges a finding shows.
pub const SHOWN: usize = 5;

/// How much how common an object is weighs beside those like the subject:
/// as much as one of them that shares one object nobody else does.
const PRIOR: f64 = 1.0;

/// An edge of a period that its subject had not before.
#[derive(Debug, Clone, Copy)]
struct New {
    object: u32,
    at: i64,
    bits: f64,
    alone: f64,
    /// How many of those like the subject had done it to the object, and
    /// the one of them most like the subject.
    like: u64,
    nearest: Option<u32>,
}

#[derive(Debug, Clone)]
struct Period {
    period: i64,
    score: f64,
    alone: f64,
    /// How many there are like the subject.
    of: u64,
    new: Vec<New>,
}

/// One object of one subject's in one period.
#[derive(Debug, Clone, Copy)]
struct Use {
    period: i64,
    subject: u32,
    object: u32,
    at: i64,
}

/// Who had done it to what before a period.
struct Graph {
    /// For each subject, the objects it had done it to. Every subject's,
    /// left out or not: an edge is not new to its own subject twice.
    own: Vec<Vec<u32>>,
    /// For each object, the subjects that had, but for those left out.
    users: Vec<Vec<u32>>,
    /// How many edges there are between those, and objects with any.
    edges: u64,
    objects: u64,
    /// For weighing those like a subject: nought between uses.
    weight: Vec<f64>,
}

fn insert(sorted: &mut Vec<u32>, one: u32) -> bool {
    match sorted.binary_search(&one) {
        Ok(_) => false,
        Err(at) => {
            sorted.insert(at, one);
            true
        }
    }
}

impl Graph {
    fn new(subjects: usize, objects: usize) -> Graph {
        Graph {
            own: vec![Vec::new(); subjects],
            users: vec![Vec::new(); objects],
            edges: 0,
            objects: 0,
            weight: vec![0.0; subjects],
        }
    }

    /// The chance that a thing done is done to this object, by how many
    /// do it to each: with one thing in the count for an object nobody
    /// has done it to, so that none is impossible.
    fn common(&self, object: u32) -> f64 {
        let users = self.users[object as usize].len() as f64;
        (users + 1.0) / (self.edges as f64 + self.objects as f64 + 1.0)
    }

    /// Weighs the edges of a subject that are new to it.
    fn weigh(&mut self, subject: u32, new: &mut [New]) -> u64 {
        // Those like it, each by the objects shared.
        let mut like: Vec<u32> = Vec::new();
        for object in &self.own[subject as usize] {
            let users = &self.users[*object as usize];
            let shared = 1.0 / (1.0 + users.len() as f64).log2();
            for other in users {
                if *other == subject {
                    continue;
                }
                if self.weight[*other as usize] == 0.0 {
                    like.push(*other);
                }
                self.weight[*other as usize] += shared;
            }
        }
        like.sort_unstable();
        let all: f64 = like.iter().map(|other| self.weight[*other as usize]).sum();
        for new in new.iter_mut() {
            let common = self.common(new.object);
            new.alone = (-common.log2()).max(0.0);
            // New to everybody: nothing to weigh it by.
            if self.users[new.object as usize].is_empty() {
                continue;
            }
            let mut with = 0.0;
            let mut nearest: Option<(f64, u32)> = None;
            for other in &self.users[new.object as usize] {
                let weight = self.weight[*other as usize];
                if weight == 0.0 {
                    continue;
                }
                with += weight;
                new.like += 1;
                if nearest.is_none_or(|(most, _)| weight > most) {
                    nearest = Some((weight, *other));
                }
            }
            // Sums of the same weights in another order: never over one.
            let chance = ((with + PRIOR * common) / (all + PRIOR)).min(1.0);
            new.bits = (-chance.log2()).max(0.0);
            new.nearest = nearest.map(|(_, other)| other);
        }
        for other in &like {
            self.weight[*other as usize] = 0.0;
        }
        like.len() as u64
    }
}

/// Asks a model of the graph's edges: `sequences` holds each subject's
/// rows in order, each called by its object.
pub fn judge(
    definition: &Definition,
    sequences: &Sequences,
    asked: Asked,
    apart: &Apart,
) -> Judged {
    let every = definition.every.0.max(1);
    let fitted_until = asked.fitted_until();
    let period_of = |time: i64| (time - asked.since).div_euclid(every);
    // The first period that is all after what it was fitted on.
    let first = -(asked.since - fitted_until).div_euclid(every);
    let mut judged = Judged {
        fitted_until,
        ..Judged::default()
    };

    // Subjects and objects in the order of their names, so that what is
    // added up is added in the same order however the rows were told.
    let ranks = |names: &[String]| -> Vec<u32> {
        let mut by_name: Vec<u32> = (0..names.len() as u32).collect();
        by_name.sort_unstable_by(|a, b| names[*a as usize].cmp(&names[*b as usize]));
        let mut rank = vec![0; names.len()];
        for (place, number) in by_name.iter().enumerate() {
            rank[*number as usize] = place as u32;
        }
        rank
    };
    let subject_rank = ranks(sequences.entities.all());
    let object_rank = ranks(sequences.symbols.all());
    let mut subject_named = vec![0u32; subject_rank.len()];
    for (number, rank) in subject_rank.iter().enumerate() {
        subject_named[*rank as usize] = number as u32;
    }
    let mut object_named = vec![0u32; object_rank.len()];
    for (number, rank) in object_rank.iter().enumerate() {
        object_named[*rank as usize] = number as u32;
    }
    let subject_name = |rank: u32| sequences.entities.name(subject_named[rank as usize]);
    let object_name = |rank: u32| sequences.symbols.name(object_named[rank as usize]);

    let mut uses: Vec<Use> = Vec::new();
    let mut before = vec![false; object_rank.len()];
    for sequence in &sequences.each {
        let subject = subject_rank[sequence.entity as usize];
        let mut of_period: BTreeMap<(i64, u32), Use> = BTreeMap::new();
        for (time, symbol) in sequence.times.iter().zip(&sequence.symbols) {
            let object = object_rank[*symbol as usize];
            let period = period_of(*time);
            if *time < fitted_until {
                judged.fitted_on += 1;
                before[object as usize] = true;
            }
            of_period
                .entry((period, object))
                .and_modify(|used| used.at = used.at.min(*time))
                .or_insert(Use {
                    period,
                    subject,
                    object,
                    at: *time,
                });
        }
        uses.extend(of_period.into_values());
    }
    judged.symbols = before.iter().filter(|before| **before).count();
    uses.sort_unstable_by_key(|used| (used.period, used.subject, used.object));

    let left_out: Vec<bool> = (0..subject_rank.len() as u32)
        .map(|rank| apart.model.contains(subject_name(rank)))
        .collect();
    let mut graph = Graph::new(subject_rank.len(), object_rank.len());
    let mut periods: BTreeMap<u32, Vec<Period>> = BTreeMap::new();
    let mut at = 0;
    while at < uses.len() {
        let period = uses[at].period;
        let begins = at;
        while at < uses.len() && uses[at].period == period {
            let subject = uses[at].subject;
            let from = at;
            while at < uses.len() && uses[at].period == period && uses[at].subject == subject {
                at += 1;
            }
            let own = &graph.own[subject as usize];
            // A subject that had done nothing has nothing to be unlike.
            if period < first || own.is_empty() {
                continue;
            }
            let mut new: Vec<New> = uses[from..at]
                .iter()
                .filter(|used| own.binary_search(&used.object).is_err())
                .map(|used| New {
                    object: used.object,
                    at: used.at,
                    bits: 0.0,
                    alone: 0.0,
                    like: 0,
                    nearest: None,
                })
                .collect();
            let of = match new.is_empty() {
                true => 0,
                false => graph.weigh(subject, &mut new),
            };
            periods.entry(subject).or_default().push(Period {
                period,
                score: new.iter().map(|new| new.bits).sum(),
                alone: new.iter().map(|new| new.alone).sum(),
                of,
                // What was new is kept only where it may be shown.
                new: match period >= 0 {
                    true => new,
                    false => Vec::new(),
                },
            });
        }
        // What the period added is there for the next.
        for used in &uses[begins..at] {
            if !insert(&mut graph.own[used.subject as usize], used.object) {
                continue;
            }
            if left_out[used.subject as usize] {
                continue;
            }
            let users = &mut graph.users[used.object as usize];
            if users.is_empty() {
                graph.objects += 1;
            }
            insert(users, used.subject);
            graph.edges += 1;
        }
    }

    let mut usual_model = Vec::new();
    let mut usual_baseline = Vec::new();
    for (subject, periods) in &periods {
        let entity = subject_name(*subject);
        let before = periods.iter().filter(|p| p.period < 0);
        if !apart.model.contains(entity) {
            usual_model.extend(before.clone().map(|p| p.score));
        }
        if !apart.baseline.contains(entity) {
            usual_baseline.extend(before.map(|p| p.alone));
        }
    }
    let usual_model = Usual::of(usual_model);
    let usual_baseline = Usual::of(usual_baseline);
    judged.usual = usual_model.len();
    judged.line = usual_model.line(definition.beyond, definition.least);
    judged.baseline_line = usual_baseline.line(definition.beyond, definition.least);
    for (subject, periods) in &periods {
        let since: Vec<&Period> = periods.iter().filter(|p| p.period >= 0).collect();
        if since.is_empty() {
            continue;
        }
        judged.judged += since.len() as u64;
        let beyond = |line: Option<f64>, score: f64| line.is_some_and(|line| score > line);
        let said = since
            .iter()
            .filter(|p| beyond(judged.line, p.score))
            .count() as u64;
        let baseline_said = since
            .iter()
            .filter(|p| beyond(judged.baseline_line, p.alone))
            .count() as u64;
        judged.said += said;
        judged.baseline_said += baseline_said;
        if said == 0 && baseline_said == 0 {
            continue;
        }
        // The first of the periods that scored highest, by each.
        let worst = |by: fn(&Period) -> f64| {
            since
                .iter()
                .fold(None::<&Period>, |worst, period| match worst {
                    Some(worst) if by(worst) >= by(period) => Some(worst),
                    _ => Some(period),
                })
        };
        let (Some(by_model), Some(by_baseline)) = (worst(|p| p.score), worst(|p| p.alone)) else {
            continue;
        };
        let shown = if said > 0 { by_model } else { by_baseline };
        let mut new = shown.new.clone();
        new.sort_by(|a, b| {
            b.bits
                .total_cmp(&a.bits)
                .then(b.alone.total_cmp(&a.alone))
                .then(a.at.cmp(&b.at))
                .then(a.object.cmp(&b.object))
        });
        let run = new
            .iter()
            .take(SHOWN)
            .map(|new| Did {
                at: new.at,
                did: object_name(new.object).to_string(),
                bits: new.bits,
                alone: new.alone,
                seen: new.like,
                of: shown.of,
                nearest: new.nearest.map(|other| subject_name(other).to_string()),
            })
            .collect();
        judged.found.push(Found {
            entity: subject_name(*subject).to_string(),
            model: said > 0,
            baseline: baseline_said > 0,
            score: by_model.score,
            under: usual_model.under(by_model.score),
            alone: by_baseline.alone,
            alone_under: usual_baseline.under(by_baseline.alone),
            periods: said,
            baseline_periods: baseline_said,
            run,
        });
    }
    judged.found.sort_by(|a, b| {
        b.model
            .cmp(&a.model)
            .then(b.score.total_cmp(&a.score))
            .then(a.entity.cmp(&b.entity))
    });
    judged
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read::Calls;

    const HOUR: i64 = 3_600_000_000;
    const DAY: i64 = 24 * HOUR;
    const SINCE: i64 = 1_767_225_600_000_000;
    const ASKED: Asked = Asked {
        from: SINCE - 30 * DAY,
        since: SINCE,
    };

    fn definition() -> Definition {
        let mut definition = Definition::read(
            "title: An account logged in to a host that none like it use\n\
             kind: link\n\
             reads: sshd\n\
             edge: user_to_host\n\
             over: 30d\n\
             every: 1h\n\
             beyond: 0.999\n\
             least: 100\n",
        )
        .unwrap();
        definition.entity.kind = "user".to_string();
        definition
    }

    /// Two teams of six, each with four hosts all of the team use twice
    /// a day, and a host only two of each team use.
    fn teams() -> Calls {
        let mut calls = Calls::default();
        for team in ["a", "b"] {
            for member in 0..6 {
                let who = format!("user:{team}{member}");
                let mut at = ASKED.from + (member * 7) as i64 * 60_000_000;
                while at < SINCE {
                    for host in 0..4 {
                        calls.push(&who, at + host * 1_000_000, &format!("host:{team}-{host}"));
                    }
                    if member < 2 {
                        calls.push(&who, at + 9_000_000, &format!("host:{team}-few"));
                    }
                    at += DAY / 2;
                }
            }
        }
        calls
    }

    fn asked_of(calls: Calls) -> Judged {
        judge(
            &definition(),
            &calls.sequences(None),
            ASKED,
            &Apart::default(),
        )
    }

    fn of<'a>(judged: &'a Judged, entity: &str) -> Option<&'a Found> {
        judged.found.iter().find(|found| found.entity == entity)
    }

    #[test]
    fn a_host_none_like_it_use_is_surprising_and_one_they_all_use_is_not() {
        let mut calls = teams();
        // One of a team goes to a host all of the other team use, and
        // another to the host only two of its own team use.
        calls.push("user:a5", SINCE + HOUR, "host:b-0");
        calls.push("user:a4", SINCE + HOUR, "host:a-few");
        let judged = asked_of(calls);
        assert!(judged.usual >= 100, "{judged:?}");
        assert_eq!(judged.line, Some(0.0));

        let away = of(&judged, "user:a5").expect("the one that left its team");
        let home = of(&judged, "user:a4").expect("the one that stayed");
        // Nobody like it uses that host: the chance is what is left to how
        // common a host is, one part in many.
        assert!(away.score > 6.0, "{away:?}");
        assert_eq!(away.run.len(), 1);
        assert_eq!(away.run[0].did, "host:b-0");
        assert_eq!((away.run[0].seen, away.run[0].of), (0, 5));
        assert_eq!(away.run[0].nearest, None);
        // Two of the five like it use this one.
        assert!(home.score < 2.0, "{home:?}");
        assert_eq!((home.run[0].seen, home.run[0].of), (2, 5));
        assert!(
            home.run[0]
                .nearest
                .as_deref()
                .is_some_and(|who| who == "user:a0")
        );
        // And its baseline has them the other way about: the host two use
        // is rarer than the host six do.
        assert!(home.alone > away.alone, "{home:?} {away:?}");
        assert!((away.run[0].alone - away.alone).abs() < 1e-12);
    }

    #[test]
    fn new_edges_of_a_period_add_up_and_a_host_new_to_everybody_is_not_weighed() {
        let mut calls = teams();
        calls.push("user:a5", SINCE + HOUR, "host:b-0");
        let one = of(&asked_of(calls.clone()), "user:a5").unwrap().score;
        // Three hosts of the other team in the hour, and one nobody has
        // logged in to.
        calls.push("user:a5", SINCE + HOUR + 60_000_000, "host:b-1");
        calls.push("user:a5", SINCE + HOUR + 120_000_000, "host:b-2");
        calls.push("user:a5", SINCE + HOUR + 180_000_000, "host:set-up-today");
        let judged = asked_of(calls);
        let away = of(&judged, "user:a5").unwrap();
        assert!((away.score - 3.0 * one).abs() < 1e-9, "{away:?} {one}");
        assert_eq!(away.run.len(), 4);
        let new = away.run.iter().find(|did| did.did == "host:set-up-today");
        let new = new.expect("it is shown with the others");
        assert_eq!(new.bits, 0.0);
        // Its baseline has nothing rarer.
        assert!(away.run.iter().all(|did| did.alone <= new.alone));
        assert!((away.alone - away.run.iter().map(|did| did.alone).sum::<f64>()).abs() < 1e-9);
    }

    #[test]
    fn what_was_done_before_is_not_new_and_a_first_period_is_not_weighed() {
        let mut calls = teams();
        // What it has done every day.
        calls.push("user:a0", SINCE + HOUR, "host:a-0");
        // Somebody never seen, who goes to three hosts at once.
        for host in ["host:a-0", "host:b-0", "host:c-0"] {
            calls.push("user:new", SINCE + HOUR, host);
        }
        let judged = asked_of(calls.clone());
        assert!(judged.found.is_empty(), "{:?}", judged.found);
        assert_eq!(judged.judged, 1);

        // An hour on it has done something, and another host is new to it.
        calls.push("user:new", SINCE + 2 * HOUR + 1, "host:b-1");
        let judged = asked_of(calls);
        let new = of(&judged, "user:new").expect("it is weighed from its second period");
        assert_eq!(new.run[0].did, "host:b-1");
        // The six of one team and the six of the other share a host with
        // it, and the six of the second use this one.
        assert_eq!((new.run[0].seen, new.run[0].of), (6, 12));
    }

    #[test]
    fn who_was_said_of_is_not_one_of_those_like_anybody() {
        let mut calls = teams();
        // One of team b went to a host of team a's for a week, a while
        // ago.
        for day in 10..=16 {
            calls.push("user:b5", SINCE - day * DAY, "host:a-0");
        }
        calls.push("user:a5", SINCE + HOUR, "host:b-0");
        let with = asked_of(calls.clone());
        // With it in the graph, a5 is like b5, which uses that host.
        let away = of(&with, "user:a5").unwrap();
        assert_eq!(away.run[0].seen, 1);
        assert_eq!(away.run[0].nearest.as_deref(), Some("user:b5"));

        let apart = Apart {
            model: ["user:b5".to_string()].into(),
            ..Apart::default()
        };
        let without = judge(&definition(), &calls.sequences(None), ASKED, &apart);
        let alone = of(&without, "user:a5").unwrap();
        assert_eq!(alone.run[0].seen, 0);
        assert!(alone.score > away.score, "{alone:?} {away:?}");
    }

    #[test]
    fn too_little_that_is_usual_says_nothing() {
        let mut calls = Calls::default();
        for day in 0..3 {
            calls.push("user:a", SINCE - DAY * (day + 1), "host:a");
        }
        calls.push("user:a", SINCE + HOUR, "host:b");
        let judged = asked_of(calls);
        assert_eq!(judged.line, None);
        assert!(judged.found.is_empty());
        assert_eq!(judged.judged, 1);
    }
}
