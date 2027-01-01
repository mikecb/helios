//! Who may read what (DESIGN 14).
//!
//! Access is by dataset. A dataset is known by its name; the tables that
//! are not a dataset's are known by their own (`signals`, `queries`), and
//! the graph's by `graph`. Whoever asks is allowed each by name, or by
//! what is said of the rest.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use datafusion::arrow::datatypes::SchemaRef;
use datafusion::catalog::{Session, TableProvider};
use datafusion::common::{DataFusionError, Result};
use datafusion::logical_expr::{Expr, TableType};
use datafusion::physical_plan::ExecutionPlan;

/// What the graph is known by: the tables of edges and of bindings, and
/// every question asked of them.
pub const GRAPH: &str = "graph";

/// What somebody may read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    /// Who, for saying who was refused.
    pub who: String,
    /// What is said of a dataset by name.
    pub named: BTreeMap<String, bool>,
    /// What is said of every other.
    pub rest: bool,
}

impl Access {
    /// Everything: what Helios itself reads by, and whoever holds its own
    /// token.
    pub fn all() -> Access {
        Access {
            who: "helios".to_string(),
            named: BTreeMap::new(),
            rest: true,
        }
    }

    pub fn may(&self, known: &str) -> bool {
        self.named.get(known).copied().unwrap_or(self.rest)
    }

    /// Whether nothing is kept from them.
    pub fn is_all(&self) -> bool {
        self.rest && self.named.values().all(|may| *may)
    }

    /// The condition, in SQL, that a row's `column` names a dataset they
    /// may read. `None` where every row's does.
    pub fn only(&self, column: &str) -> Option<String> {
        if self.is_all() {
            return None;
        }
        let names = |allowed: bool| {
            self.named
                .iter()
                .filter(|(_, may)| **may == allowed)
                .map(|(name, _)| format!("'{}'", name.replace('\'', "''")))
                .collect::<Vec<_>>()
                .join(", ")
        };
        Some(match self.rest {
            true => format!("{column} NOT IN ({})", names(false)),
            false => match names(true) {
                none if none.is_empty() => "false".to_string(),
                allowed => format!("{column} IN ({allowed})"),
            },
        })
    }
}

/// A query read something its asker may not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotAllowed {
    pub who: String,
    pub kept: Vec<String>,
}

impl std::fmt::Display for NotAllowed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} may not read {}", self.who, self.kept.join(" or "))
    }
}

impl std::error::Error for NotAllowed {}

/// What one query read, and what it was kept from.
#[derive(Debug, Default)]
pub(crate) struct Noted {
    read: Mutex<BTreeSet<String>>,
    kept: Mutex<BTreeSet<String>>,
}

impl Noted {
    pub fn read(&self, known: &str) {
        self.read.lock().unwrap().insert(known.to_string());
    }

    pub fn all_read(&self) -> Vec<String> {
        self.read.lock().unwrap().iter().cloned().collect()
    }

    pub fn all_kept(&self) -> Vec<String> {
        self.kept.lock().unwrap().iter().cloned().collect()
    }
}

/// A table its asker may not read. It has its columns, so that a query is
/// planned as it would be and fails for the reason it should, and it gives
/// no rows to anybody.
#[derive(Debug)]
pub(crate) struct Kept {
    known: String,
    schema: SchemaRef,
    noted: Arc<Noted>,
}

impl Kept {
    pub fn new(known: &str, schema: SchemaRef, noted: Arc<Noted>) -> Kept {
        Kept {
            known: known.to_string(),
            schema,
            noted,
        }
    }
}

#[async_trait]
impl TableProvider for Kept {
    fn schema(&self) -> SchemaRef {
        self.schema.clone()
    }

    fn table_type(&self) -> TableType {
        TableType::Base
    }

    async fn scan(
        &self,
        _state: &dyn Session,
        _projection: Option<&Vec<usize>>,
        _filters: &[Expr],
        _limit: Option<usize>,
    ) -> Result<Arc<dyn ExecutionPlan>> {
        self.noted.kept.lock().unwrap().insert(self.known.clone());
        Err(DataFusionError::Plan(format!(
            "{} may not be read by whoever asks",
            self.known
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn access(named: &[(&str, bool)], rest: bool) -> Access {
        Access {
            who: "ben".to_string(),
            named: named
                .iter()
                .map(|(name, may)| (name.to_string(), *may))
                .collect(),
            rest,
        }
    }

    #[test]
    fn a_dataset_is_allowed_by_name_or_by_what_is_said_of_the_rest() {
        let all = Access::all();
        assert!(all.may("sshd") && all.is_all());
        assert_eq!(all.only("dataset"), None);

        let some = access(&[("sshd", true), ("okta", false)], false);
        assert!(some.may("sshd") && !some.may("okta") && !some.may("other"));
        assert_eq!(some.only("dataset").unwrap(), "dataset IN ('sshd')");

        let most = access(&[("okta", false), ("it's", false), ("sshd", true)], true);
        assert!(most.may("other") && !most.may("okta") && !most.is_all());
        assert_eq!(
            most.only("dataset").unwrap(),
            "dataset NOT IN ('it''s', 'okta')"
        );

        assert_eq!(access(&[], false).only("d").unwrap(), "false");
        assert!(access(&[("sshd", true)], true).is_all());
        let refused = NotAllowed {
            who: "ben".to_string(),
            kept: vec!["okta".to_string(), "signals".to_string()],
        };
        assert_eq!(refused.to_string(), "ben may not read okta or signals");
    }
}
