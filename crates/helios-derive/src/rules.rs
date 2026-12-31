//! Rules on derived events, tested as a pack tests anything: by records.
//!
//! A rule written for a dataset a derivation makes is asked of every
//! telling of every event of it. Its cases cannot be one record each, a
//! derived event being what several come to, so a case gives the records
//! and says whether the rule fires on anything they make. A planted attack
//! is tried the same way: its records are run through the pack's
//! derivations, and a rule on what they make has caught it.

use std::sync::Arc;

use arrow::compute::concat_batches;
use helios_detect::attack::{InDataset, Left, PackAttack};
use helios_detect::pack::{PackRule, RuleResult};
use helios_detect::{Matcher, is_for};
use helios_map::Pack;

use crate::derivation::Derivation;
use crate::engine::{Made, compile};
use crate::pack::{CaseRecord, PackDerivation, mapped, run, sources};

/// A pack's derivations, compiled to try rules and attacks against.
pub struct Derived {
    compiled: Vec<Arc<Derivation>>,
}

impl Derived {
    /// Those of a pack's derivations that compile. One that does not is
    /// for the pack's own test of its derivations to say.
    pub fn of(pack: &Pack, derivations: &[PackDerivation]) -> Derived {
        let (compiled, _) = compile(&sources(pack, derivations), &mapped(pack));
        Derived { compiled }
    }

    pub fn is_empty(&self) -> bool {
        self.compiled.is_empty()
    }

    /// The derived datasets a rule is for.
    fn made_for(&self, rule: &helios_detect::Rule) -> Vec<&Arc<Derivation>> {
        self.compiled
            .iter()
            .filter(|one| is_for(rule, &one.readable().described))
            .collect()
    }

    /// What records come to, by the pack's mappings and derivations, when
    /// everything that will close has.
    fn made(&self, pack: &Pack, records: &[Left]) -> Result<Vec<Made>, String> {
        let records: Vec<CaseRecord> = records
            .iter()
            .map(|left| CaseRecord {
                dataset: left.dataset.clone(),
                record: left.record.clone(),
                format: left.format.clone(),
                received_at: None,
            })
            .collect();
        run(pack, &self.compiled, &records, None)
    }

    /// Runs every rule of a pack over its own cases: one for a derived
    /// dataset over what its cases' records make, and any other as
    /// [`helios_detect::pack::test`] does.
    pub fn test(&self, pack: &Pack, rules: &[PackRule]) -> Vec<RuleResult> {
        rules
            .iter()
            .map(|rule| match self.made_for(&rule.rule).as_slice() {
                [] => helios_detect::pack::test_one(pack, rule),
                for_these => self.test_one(pack, rule, for_these),
            })
            .collect()
    }

    fn test_one(&self, pack: &Pack, kept: &PackRule, made_by: &[&Arc<Derivation>]) -> RuleResult {
        let mut result = RuleResult {
            file: kept.file.clone(),
            title: kept.rule.title.clone(),
            runs_on: Vec::new(),
            cases: kept.cases.len(),
            failures: Vec::new(),
        };
        let mut matchers = Vec::new();
        for derivation in made_by {
            let mut matcher = Matcher::new(derivation.readable().described);
            match matcher.add(&kept.rule) {
                Ok(at) => {
                    let dataset = derivation.definition.dataset.clone();
                    result
                        .runs_on
                        .push((dataset.clone(), matcher.reads(at).to_vec()));
                    matchers.push((dataset, matcher));
                }
                Err(why) => result.failures.push(why),
            }
        }
        if !result.failures.is_empty() {
            return result;
        }
        let (mut fired, mut quiet) = (false, false);
        for case in &kept.cases {
            let made = match self.made(pack, &case.left()) {
                Ok(made) => made,
                Err(why) => {
                    result.failures.push(format!("{:?}: {why}", case.name));
                    continue;
                }
            };
            let fires = made.iter().any(|made| {
                matchers.iter().any(|(dataset, matcher)| {
                    dataset == &made.dataset && !matcher.matches(&made.batch)[0].is_empty()
                })
            });
            if fires != case.fires {
                result.failures.push(match case.fires {
                    true => format!(
                        "{:?}: the rule should fire on something these records make, and \
                         does not",
                        case.name
                    ),
                    false => format!(
                        "{:?}: the rule should fire on nothing these records make, and does",
                        case.name
                    ),
                });
            }
            fired |= case.fires;
            quiet |= !case.fires;
        }
        if !fired {
            result
                .failures
                .push("no case is records the rule fires on".to_string());
        }
        if !quiet {
            result
                .failures
                .push("no case is records the rule does not fire on".to_string());
        }
        result
    }

    /// A pack's planted attacks, each with what its records come to by
    /// the pack's derivations as well as by its mappings.
    pub fn attacks(&self, pack: &Pack) -> Result<Vec<PackAttack>, String> {
        let mut planted = helios_detect::attack::load(pack)?;
        for attack in &mut planted {
            self.of_attack(pack, attack)
                .map_err(|why| format!("the attack {}: {why}", attack.name))?;
        }
        Ok(planted)
    }

    /// Adds to an attack the events its records come to by the pack's
    /// derivations, so that a rule on a derived dataset is tried against
    /// it as a rule on a mapped one is.
    pub fn of_attack(&self, pack: &Pack, attack: &mut PackAttack) -> Result<(), String> {
        if self.compiled.is_empty() {
            return Ok(());
        }
        let made = self.made(pack, &attack.attack.records)?;
        for derivation in &self.compiled {
            let dataset = &derivation.definition.dataset;
            let batches: Vec<_> = made
                .iter()
                .filter(|made| &made.dataset == dataset)
                .map(|made| &made.batch)
                .collect();
            if batches.is_empty() {
                continue;
            }
            let events = concat_batches(derivation.schema(), batches).map_err(|e| e.to_string())?;
            attack.events.push(InDataset {
                dataset: dataset.clone(),
                described: derivation.readable().described,
                events,
                derived: true,
            });
        }
        Ok(())
    }
}
