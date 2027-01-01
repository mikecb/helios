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

use crate::table::{Of, local_path, wal_seq};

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

/// The property of the catalog's namespace that names the store's keeper,
/// and what it was called while a store had one writer and no more.
const KEEPER: &str = "helios.keeper";
const KEEPER_BEFORE: &str = "helios.writer";

/// Whether the Helios called `node` is the one that keeps this store, asking
/// the catalog, which is told so if it names nobody yet.
///
/// Any number of nodes write a store, each with a log of its own that the
/// tables know by the node's name ([`crate::table::wal_seq`]). One of them
/// keeps it: expires snapshots, removes what nothing refers to, and merges
/// small files, which are done once and not by whoever gets there first.
/// The keeper is also whose log a table written before nodes were named
/// speaks of. The first node to open a store is its keeper, and the rest
/// are told they are not.
///
/// A store whose files are on a disk has the one node, whatever the
/// catalog last heard it called (`shared` is false, and it keeps).
///
/// `take_over` names a keeper that is gone for good, whose place this one
/// takes. Its log must be empty (`holds_log` says if it is not): a table
/// from before nodes were named says how far the log of the one before
/// was written, and records in a log numbered from one again would be
/// taken for written.
pub async fn keeper(
    db: &str,
    (catalog, namespace): (&str, &str),
    node: &str,
    take_over: Option<&str>,
    holds_log: bool,
    shared: bool,
) -> Result<bool> {
    let mut conn = connect(db).await?;
    let said = crate::table::without_secrets(db);
    const SET: &str = "UPDATE iceberg_namespace_properties SET property_value = $1 \
         WHERE catalog_name = $2 AND namespace = $3 AND property_key = $4 \
           AND property_value = $5";
    // What the keeper was called before. Where both are there the new name
    // was written since, and is what counts.
    sqlx::query(
        "UPDATE iceberg_namespace_properties SET property_key = $1 \
         WHERE catalog_name = $2 AND namespace = $3 AND property_key = $4 \
           AND NOT EXISTS (SELECT 1 FROM iceberg_namespace_properties \
             WHERE catalog_name = $2 AND namespace = $3 AND property_key = $1)",
    )
    .bind(KEEPER)
    .bind(catalog)
    .bind(namespace)
    .bind(KEEPER_BEFORE)
    .execute(&mut conn)
    .await
    .context("reading who keeps the store")?;
    // Asked, then written if the answer allows it; and asked again where
    // another wrote between the two.
    for _ in 0..3 {
        let row = sqlx::query(
            "SELECT property_value FROM iceberg_namespace_properties \
             WHERE catalog_name = $1 AND namespace = $2 AND property_key = $3",
        )
        .bind(catalog)
        .bind(namespace)
        .bind(KEEPER)
        .fetch_optional(&mut conn)
        .await
        .context("asking the catalog who keeps the store")?;
        let Some(row) = row else {
            let written = sqlx::query(
                "INSERT INTO iceberg_namespace_properties \
                 (catalog_name, namespace, property_key, property_value) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(catalog)
            .bind(namespace)
            .bind(KEEPER)
            .bind(node)
            .execute(&mut conn)
            .await;
            if written.is_ok() {
                conn.close().await.ok();
                return Ok(true);
            }
            continue;
        };
        let keeper: String = row.try_get(0)?;
        if keeper == node {
            conn.close().await.ok();
            return Ok(true);
        }
        let taking = match take_over {
            Some(theirs) if theirs == keeper => true,
            Some(theirs) => bail!(
                "this Helios was told to take over the keeping of the store from {theirs}, and \
                 the catalog {said} says {keeper} keeps it. Nothing has been changed",
            ),
            // On a disk there is the one node, under whatever name.
            None if !shared => false,
            None => {
                conn.close().await.ok();
                return Ok(false);
            }
        };
        if taking && holds_log {
            bail!(
                "this Helios was told to take over the keeping of the store from {keeper}, and \
                 its own log holds records. A table from before nodes had names says how far \
                 the log of {keeper} was written, and these would be taken for written. Nothing \
                 has been changed. Take over with a data directory that has taken nothing",
            );
        }
        let taken = sqlx::query(SET)
            .bind(node)
            .bind(catalog)
            .bind(namespace)
            .bind(KEEPER)
            .bind(&keeper)
            .execute(&mut conn)
            .await
            .context("taking over the keeping of the store")?;
        if taken.rows_affected() == 1 {
            conn.close().await.ok();
            return Ok(true);
        }
    }
    bail!("the catalog {said} would not settle who keeps its store: others are asking too")
}

/// Every table's metadata file as the catalog names it now, in one
/// question: what a node asks to learn what the others have written.
pub async fn locations(db: &str, catalog: &str, namespace: &str) -> Result<Vec<(String, String)>> {
    let mut conn = connect(db).await?;
    let rows = sqlx::query(
        "SELECT table_name, metadata_location FROM iceberg_tables \
         WHERE catalog_name = $1 AND table_namespace = $2",
    )
    .bind(catalog)
    .bind(namespace)
    .fetch_all(&mut conn)
    .await
    .context("asking the catalog where its tables are")?;
    conn.close().await.ok();
    let mut found = Vec::new();
    for row in rows {
        let location: Option<String> = row.try_get(1)?;
        if let Some(location) = location {
            found.push((row.try_get(0)?, location));
        }
    }
    Ok(found)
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
            return Err(anyhow::Error::new(Moved(self.table.clone())));
        }
        Ok(())
    }
}

/// A table's row in the catalog was changed by another commit between
/// being read and being written: the race for a commit, lost.
#[derive(Debug)]
pub struct Moved(String);

impl std::fmt::Display for Moved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the catalog's row for the table {} changed meanwhile",
            self.0
        )
    }
}

impl std::error::Error for Moved {}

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
    of: Of<'_>,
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
            Some(why) => (why, Some(wal_seq(&table, of)), Some(table)),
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
        let covers = wal_seq(&table, of);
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
