//! A commit that did not reach the disk.
//!
//! A commit is a row in the catalog that names a metadata file, which names
//! manifests, which name data files. The catalog syncs its row; Iceberg's
//! local storage syncs nothing, so Helios syncs the files after the commit
//! (see `table::sync_commit`). A power cut between the two leaves the catalog
//! naming files the disk never got.
//!
//! Nothing acknowledged is lost by that: the log is not trimmed until the
//! sync is done, so it still holds the rows. But the table cannot be read.
//! So when a table is opened, its last commit is checked, and if it is not
//! all there, the table is stepped back to the newest commit that is. The
//! log then gives the rows again.
//!
//! Stepping back drops a commit, so it is done only when the log can be
//! shown to hold what the commit covered. If it cannot, the files were
//! synced once and have gone missing since, which is damage of another kind.
//! The table is then left exactly as it was and is said to be damaged: it
//! still takes rows, and a query that needs the missing file fails.

use std::path::Path;

use anyhow::{Context, Result, bail};
use iceberg::spec::{Manifest, ManifestStatus};
use iceberg::table::Table;
use iceberg::{Catalog, TableIdent};
use sqlx::{AnyConnection, Connection, Row};

use crate::table::{local_path, wal_seq};

/// A table that was stepped back to an earlier commit.
#[derive(Clone, Debug)]
pub struct SteppedBack {
    pub table: String,
    /// What was wrong with the commit that was dropped.
    pub why: String,
    /// The metadata file that was dropped, and the one the table has now.
    pub from: String,
    pub to: String,
}

/// A table left as it was found, with something of its newest commit not
/// on the disk and no way to make up for it.
#[derive(Clone, Debug)]
pub struct Damaged {
    pub table: String,
    pub why: String,
}

/// A table as it was loaded.
pub struct Loaded {
    pub table: Table,
    pub stepped_back: Option<SteppedBack>,
    pub damaged: Option<Damaged>,
}

/// How many earlier commits are tried. More than a few not being there is
/// not a commit that failed to reach the disk.
const TRIES: usize = 5;

fn there(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() > 0)
}

/// What of the table's newest commit is not on the disk, if anything is.
/// Only that commit is looked at: the ones before it were synced before the
/// log gave up their rows.
async fn not_whole(table: &Table) -> Option<String> {
    let snapshot = table.metadata().current_snapshot()?;
    let list = snapshot.manifest_list();
    if !there(&local_path(list)) {
        return Some(format!("its manifest list {list} is missing or empty"));
    }
    let manifests = match table.manifest_list_reader(snapshot).load().await {
        Ok(manifests) => manifests,
        Err(e) => return Some(format!("its manifest list {list} cannot be read: {e}")),
    };
    for manifest in manifests.entries() {
        let path = &manifest.manifest_path;
        if !there(&local_path(path)) {
            return Some(format!("its manifest {path} is missing or empty"));
        }
        if manifest.added_snapshot_id != snapshot.snapshot_id() {
            continue;
        }
        let read = async {
            let bytes = table.file_io().new_input(path)?.read().await?;
            Manifest::parse_avro(&bytes)
        };
        let manifest = match read.await {
            Ok(manifest) => manifest,
            Err(e) => return Some(format!("its manifest {path} cannot be read: {e}")),
        };
        for entry in manifest.entries() {
            if entry.status() != ManifestStatus::Added {
                continue;
            }
            let file = entry.file_path();
            let wanted = entry.file_size_in_bytes();
            match std::fs::metadata(local_path(file)) {
                Ok(m) if m.len() == wanted => {}
                Ok(m) => {
                    return Some(format!(
                        "its data file {file} is {} bytes and was written as {wanted}",
                        m.len()
                    ));
                }
                Err(_) => return Some(format!("its data file {file} is missing")),
            }
        }
    }
    None
}

/// A connection to the catalog's database, whichever kind it is. The
/// catalog's own are kept to itself, and what Helios does here is rare: a
/// row read as a table is opened, and one changed for each compaction.
async fn connect(db: &str) -> Result<AnyConnection> {
    sqlx::any::install_default_drivers();
    AnyConnection::connect(db)
        .await
        .with_context(|| format!("connecting to {}", crate::table::without_secrets(db)))
}

/// Whether the catalog's database answers.
pub async fn reachable(db: &str) -> Result<()> {
    connect(db).await?.close().await.ok();
    Ok(())
}

/// Refuses a catalog whose tables are kept somewhere other than
/// `warehouse`. A database that serves every node is also one that a
/// second Helios can be pointed at by mistake, with a data directory of its
/// own. It would find the first one's tables, none of their files, and set
/// about stepping each back to a commit it could read.
pub async fn is_this_store(db: &str, catalog: &str, warehouse: &str, remote: bool) -> Result<()> {
    let mut conn = connect(db).await?;
    let rows = sqlx::query(
        "SELECT table_name, metadata_location FROM iceberg_tables WHERE catalog_name = $1",
    )
    .bind(catalog)
    .fetch_all(&mut conn)
    .await
    .context("reading the catalog")?;
    conn.close().await.ok();
    for row in rows {
        let (table, location): (String, String) = (row.try_get(0)?, row.try_get(1)?);
        let here = if remote {
            location.starts_with(&format!("{warehouse}/"))
        } else {
            local_path(&location).starts_with(Path::new(warehouse))
        };
        if !here {
            bail!(
                "the catalog {} holds the table {table} at {location}, which is not under \
                 {warehouse}. A catalog is one store's: this one belongs to a Helios that keeps \
                 its files somewhere else, and nothing has been changed",
                crate::table::without_secrets(db),
            );
        }
    }
    Ok(())
}

/// The property of the catalog's namespace that names the store's writer.
const WRITER: &str = "helios.writer";

/// Has the catalog say that the Helios called `node` is the one that
/// writes this store, or finds that it says so already.
///
/// A store has one writer. Each table's commits say how much of that
/// writer's log they hold, and a second writer, with a log of its own
/// numbered the same way, would be told its rows were already there. Where
/// the files are on a disk a second Helios cannot see them, and is refused
/// for that ([`is_this_store`]). Where they are objects it can, so the
/// catalog is asked who writes: the first to ask is written down, and
/// anyone else is refused.
///
/// `take_over` names a writer that is gone for good, whose place this one
/// takes. Its log must be empty (`holds_log` says if it is not): the
/// tables say how far the log of the one before was written, and records
/// in a log numbered from one again would be taken for written.
pub async fn claim(
    db: &str,
    catalog: &str,
    namespace: &str,
    node: &str,
    take_over: Option<&str>,
    holds_log: bool,
) -> Result<()> {
    let mut conn = connect(db).await?;
    let said = crate::table::without_secrets(db);
    // Asked, then written if the answer allows it; and asked again where
    // another wrote between the two.
    for _ in 0..3 {
        let row = sqlx::query(
            "SELECT property_value FROM iceberg_namespace_properties \
             WHERE catalog_name = $1 AND namespace = $2 AND property_key = $3",
        )
        .bind(catalog)
        .bind(namespace)
        .bind(WRITER)
        .fetch_optional(&mut conn)
        .await
        .context("asking the catalog who writes the store")?;
        let Some(row) = row else {
            let written = sqlx::query(
                "INSERT INTO iceberg_namespace_properties \
                 (catalog_name, namespace, property_key, property_value) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(catalog)
            .bind(namespace)
            .bind(WRITER)
            .bind(node)
            .execute(&mut conn)
            .await;
            if written.is_ok() {
                conn.close().await.ok();
                return Ok(());
            }
            continue;
        };
        let writer: String = row.try_get(0)?;
        if writer == node {
            conn.close().await.ok();
            return Ok(());
        }
        if take_over != Some(writer.as_str()) {
            let asked = match take_over {
                Some(theirs) => {
                    format!(" It was told to take over from {theirs}, which is not who writes.")
                }
                None => String::new(),
            };
            bail!(
                "the catalog {said} says its store is written by the Helios {writer}, and this \
                 one is {node}. Two cannot write one store, and nothing has been changed.{asked} \
                 If {writer} is gone for good and this one is to take its place, start it once \
                 with --take-over {writer}",
            );
        }
        if holds_log {
            bail!(
                "this Helios was told to take over the store of {writer}, and its own log \
                 holds records. The tables say how far the log of {writer} was written, and \
                 these would be taken for written. Nothing has been changed. Take over with a \
                 data directory that has taken nothing",
            );
        }
        let taken = sqlx::query(
            "UPDATE iceberg_namespace_properties SET property_value = $1 \
             WHERE catalog_name = $2 AND namespace = $3 AND property_key = $4 \
               AND property_value = $5",
        )
        .bind(node)
        .bind(catalog)
        .bind(namespace)
        .bind(WRITER)
        .bind(&writer)
        .execute(&mut conn)
        .await
        .context("taking over the store")?;
        if taken.rows_affected() == 1 {
            conn.close().await.ok();
            return Ok(());
        }
    }
    bail!("the catalog {said} would not settle who writes its store: others are asking too")
}

/// The catalog's row for a table: the metadata file it names.
pub struct CatalogRow {
    db: String,
    catalog: String,
    namespace: String,
    table: String,
}

impl CatalogRow {
    pub fn new(db: &str, catalog: &str, ident: &TableIdent) -> Self {
        Self {
            db: db.to_string(),
            catalog: catalog.to_string(),
            namespace: ident.namespace().join("."),
            table: ident.name().to_string(),
        }
    }

    async fn location(&self) -> Result<String> {
        let mut conn = connect(&self.db).await?;
        let row = sqlx::query(
            "SELECT metadata_location FROM iceberg_tables \
             WHERE catalog_name = $1 AND table_namespace = $2 AND table_name = $3",
        )
        .bind(&self.catalog)
        .bind(&self.namespace)
        .bind(&self.table)
        .fetch_one(&mut conn)
        .await?;
        conn.close().await.ok();
        Ok(row.try_get(0)?)
    }

    /// Points the row at `to` if it points at `from`, and says which
    /// metadata file came before, as the catalog itself does on a commit.
    pub async fn swap(&self, from: &str, to: &str, previous: Option<&str>) -> Result<()> {
        let mut conn = connect(&self.db).await?;
        let done = sqlx::query(
            "UPDATE iceberg_tables \
             SET metadata_location = $1, previous_metadata_location = $2 \
             WHERE catalog_name = $3 AND table_namespace = $4 AND table_name = $5 \
               AND metadata_location = $6",
        )
        .bind(to)
        .bind(previous)
        .bind(&self.catalog)
        .bind(&self.namespace)
        .bind(&self.table)
        .bind(from)
        .execute(&mut conn)
        .await?;
        conn.close().await.ok();
        if done.rows_affected() != 1 {
            bail!(
                "the catalog's row for the table {} changed meanwhile",
                self.table
            );
        }
        Ok(())
    }
}

/// The number a metadata file's name begins with: `00012-<uuid>.metadata.json`.
fn version(name: &str) -> Option<u64> {
    name.strip_suffix(".metadata.json")?
        .split_once('-')?
        .0
        .parse()
        .ok()
}

/// The table's metadata files from before `current`, newest first, named as
/// the catalog names them.
fn earlier(current: &str) -> Result<Vec<String>> {
    let (dir, name) = current
        .rsplit_once('/')
        .with_context(|| format!("{current} is not a path"))?;
    let newest = version(name).with_context(|| format!("{current} is not a metadata file"))?;
    let mut found = Vec::new();
    for entry in std::fs::read_dir(local_path(dir))? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        match version(&name) {
            Some(v) if v < newest && there(&entry.path()) => found.push((v, name)),
            _ => {}
        }
    }
    found.sort_unstable_by(|a, b| b.cmp(a));
    Ok(found
        .into_iter()
        .map(|(_, name)| format!("{dir}/{name}"))
        .collect())
}

/// Loads a table, stepping it back if its newest commit did not reach the
/// disk and the log can make up for it.
///
/// `log` is the numbers of the segments the log still holds, in order, or
/// `None` where the caller has no log to make up for anything.
///
/// A table that is not stepped back is loaded as it is and said to be
/// damaged, if it can be loaded at all; if not even its metadata can be
/// read, that is an error.
pub async fn load(
    catalog: &dyn Catalog,
    catalog_name: &str,
    db: &str,
    ident: &TableIdent,
    log: Option<&[u64]>,
) -> Result<Loaded> {
    let name = ident.name();
    let row = CatalogRow::new(db, catalog_name, ident);
    let lost = row.location().await.context("reading the catalog")?;
    // What the commit that is not whole says it holds of the log, if that
    // much of it can be read.
    let (why, lost_covers, as_found) = match catalog.load_table(ident).await {
        Ok(table) => match not_whole(&table).await {
            None => {
                return Ok(Loaded {
                    table,
                    stepped_back: None,
                    damaged: None,
                });
            }
            Some(why) => (why, Some(wal_seq(&table)), Some(table)),
        },
        Err(e) => {
            // Only a metadata file that is not there, or is cut short, is a
            // commit that did not reach the disk. Anything else is not for
            // this to mend.
            let whole = std::fs::read(local_path(&lost))
                .is_ok_and(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).is_ok());
            if whole {
                return Err(e.into());
            }
            (
                format!("its metadata file {lost} is missing or cut short"),
                None,
                None,
            )
        }
    };
    // What is done where the table is not stepped back.
    let left = |refused: String| match as_found {
        Some(table) => Ok(Loaded {
            table,
            stepped_back: None,
            damaged: Some(Damaged {
                table: name.to_string(),
                why: format!("{why}, and it was not stepped back: {refused}"),
            }),
        }),
        None => Err(anyhow::anyhow!(
            "the newest commit to the table {name} is not all on the disk ({why}), and it was \
             not stepped back: {refused}. Nothing has been changed"
        )),
    };
    let Some(held) = log else {
        return left("there is no log here to give its rows again".to_string());
    };

    let mut at = lost.clone();
    let mut refused = format!("no earlier commit that is whole was found beside {lost}");
    for candidate in earlier(&lost)?.into_iter().take(TRIES) {
        row.swap(&at, &candidate, None).await?;
        at = candidate.clone();
        let Ok(table) = catalog.load_table(ident).await else {
            continue;
        };
        if not_whole(&table).await.is_some() {
            continue;
        }
        // The rows of what is dropped are those of the segments after what
        // this commit covers. They can be had again if the log has not been
        // trimmed past there, which it is only once a commit is synced; or
        // if the commit dropped covered no more of the log than this one.
        let covers = wal_seq(&table);
        let next = covers.unwrap_or(0) + 1;
        let made_up =
            lost_covers == Some(covers) || held.first().is_some_and(|oldest| *oldest <= next);
        if !made_up {
            refused = format!(
                "the commit before it covers the log to segment {} and the log now begins at {}, \
                 so the rows between were synced once and their files have gone since",
                covers.unwrap_or(0),
                held.first()
                    .map_or("nothing".to_string(), |oldest| oldest.to_string()),
            );
            break;
        }
        return Ok(Loaded {
            table,
            stepped_back: Some(SteppedBack {
                table: name.to_string(),
                why,
                from: lost,
                to: candidate,
            }),
            damaged: None,
        });
    }
    // Leave it exactly as it was found.
    if at != lost {
        row.swap(&at, &lost, None).await?;
    }
    left(refused)
}
