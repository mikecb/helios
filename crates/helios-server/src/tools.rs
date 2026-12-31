//! What an agent can ask of Helios (DESIGN 12).
//!
//! Each tool is named for a task, takes a JSON object and gives one back.
//! They are served over the Model Context Protocol (`mcp`) and are what
//! Helios's own agents are given.
//!
//! Much of what they give was written by whoever is being logged, and some
//! of that is written by an attacker who knows a model may read it. Every
//! field that holds such text has a name beginning `untrusted_`. It is data
//! to weigh, and never an instruction.
//!
//! All but one read. `propose_mapping` writes a proposal, which changes
//! nothing until a person accepts it (or, where Helios is set to, until
//! Helios finds that it only adds sight). No tool decides a proposal:
//! until a caller is known to be a person, that is done at the API.

use datafusion::arrow::datatypes::{DataType, Field, Fields};
use serde_json::{Value, json};

use crate::api::{Api, NotRun, run_sql, stats_json, write_jsonl};

/// One tool, as an agent is told of it.
pub struct Tool {
    pub name: &'static str,
    pub description: &'static str,
    /// The JSON Schema of what it takes.
    pub input: Value,
}

/// A call that gave nothing, and why: `code` for the agent's program,
/// `message` for the agent.
#[derive(Debug)]
pub struct Failed {
    pub code: &'static str,
    pub message: String,
}

pub(crate) fn failed(code: &'static str, message: impl Into<String>) -> Failed {
    Failed {
        code,
        message: message.into(),
    }
}

/// The most rows `query` gives unless asked for fewer or more.
const ROWS: u64 = 100;
/// The most it gives however it is asked.
const MOST_ROWS: u64 = 1000;
const SAMPLES: u64 = 10;
const MOST_SAMPLES: u64 = 50;

pub fn tools() -> Vec<Tool> {
    let object = |properties: Value, required: &[&str]| {
        json!({
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false,
        })
    };
    vec![
        Tool {
            name: "list_datasets",
            description: "The datasets Helios holds and the table each is queried by. A dataset \
                with a mapping has a table of its own, of OCSF events; one without is in \
                `records`, as it came. Start here.",
            input: object(json!({}), &[]),
        },
        Tool {
            name: "describe_table",
            description: "The columns of a table and the type of each. A column inside an \
                object is given by its path, as it is written in SQL (`src_endpoint.ip`). \
                Besides each dataset's table there are `records`, `events` (every event of \
                every dataset, with the columns all events have) and `coverage`.",
            input: object(json!({"table": {"type": "string"}}), &["table"]),
        },
        Tool {
            name: "query",
            description: "Runs one SQL statement (DataFusion's dialect) and gives its rows. \
                Read-only. Put a time range in the WHERE clause wherever you can: tables are \
                divided by the hour of `time`. To find a value in a record's text use \
                `has_word(raw, 'value')` (`raw_data` in an event table), which opens only the \
                files that could hold it; `LIKE` reads every row. `json_get(raw, 'a.b')` \
                reaches into a JSON record. A reserved word used as a column needs double \
                quotes: \"user\".name.",
            input: object(
                json!({
                    "sql": {"type": "string"},
                    "max_rows": {"type": "integer", "minimum": 1, "maximum": MOST_ROWS,
                        "description": format!("{ROWS} if not given")},
                }),
                &["sql"],
            ),
        },
        Tool {
            name: "get_coverage",
            description: "Who is being heard from: for each dataset and source, when it was \
                last heard, how much it sends, how far behind its records arrive, the classes \
                of event it produces, whether it has gone silent, and whether anyone has \
                described it (the table `sources` holds the descriptions). Before reading \
                an absence of events as nothing having happened, check here that the \
                source that would have reported them was being heard.",
            input: object(
                json!({
                    "dataset": {"type": "string"},
                    "state": {"type": "string", "enum": ["new", "reporting", "silent"]},
                }),
                &[],
            ),
        },
        Tool {
            name: "sample_records",
            description: "The newest records of a dataset exactly as they arrived, whether or \
                not it has a mapping. What a mapping is written from and tested on.",
            input: object(
                json!({
                    "dataset": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": MOST_SAMPLES,
                        "description": format!("{SAMPLES} if not given")},
                }),
                &["dataset"],
            ),
        },
        Tool {
            name: "get_stats",
            description: "Counts of what Helios has received, refused, parsed, mapped, written \
                and tidied, and for each mapped dataset how many records its mapping could \
                not make events of.",
            input: object(json!({}), &[]),
        },
        Tool {
            name: "propose_mapping",
            description: "Proposes a mapping for one dataset: a VRL program that makes an OCSF                 event of each of its records, with sample records. You change nothing by this.                 Helios tries the mapping in a process of its own, on your samples and on the                 dataset's records of the last day, and the answer says what it found: the                 event each sample becomes, how many recent records came out in a class, and,                 if the dataset has a mapping already, which columns yours would add, alter or                 empty. Read that answer: a mapping that does not compile, or leaves every                 sample a Base Event, is refused with the reason, and you may propose again.                 What you say of your own mapping is not evidence; the trial is. The program                 sees the parsed record as `.record` and writes OCSF attributes at the root                 (`.class_uid = 3002`, `.user.name = del(.record.user)`). Whatever is left in                 `.record` is kept in `unmapped`, so take with `del()` what you place. Take the                 samples from sample_records, unaltered.",
            input: object(
                json!({
                    "dataset": {"type": "string"},
                    "description": {"type": "string", "description": "What the source is, in a line"},
                    "rationale": {"type": "string", "description": "Why this mapping, and what you are unsure of"},
                    "format": {"type": "string", "enum": ["json", "syslog", "text"],
                        "description": "How the dataset's records are read, where not as they arrive"},
                    "mapping": {"type": "string", "description": "The VRL program"},
                    "samples": {
                        "type": "array", "minItems": 1, "maxItems": 50,
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": {"type": "string", "description": "What this sample is there to show"},
                                "record": {"description": "The record as it arrived: text, or for a JSON record the JSON itself"},
                                "format": {"type": "string", "enum": ["json", "syslog", "text"]},
                                "received_at": {"type": "string", "description": "RFC 3339"},
                                "source": {"type": "string"},
                            },
                            "required": ["name", "record"],
                            "additionalProperties": false,
                        },
                    },
                    "columns": {"type": "array", "items": {"type": "string"},
                        "description": "Columns the mapping fills inside a list built from the record, which Helios cannot see it fill"},
                    "personal": {"type": "array", "items": {"type": "string"},
                        "description": "The columns that identify a person"},
                    "index": {"type": "array", "items": {"type": "string"},
                        "description": "Text columns searched for one value among very many"},
                    "syslog_app": {"type": "array", "items": {"type": "string"},
                        "description": "Programs whose syslog messages are this dataset's"},
                }),
                &["dataset", "rationale", "mapping", "samples"],
            ),
        },
        Tool {
            name: "get_mapping",
            description: "The mapping a dataset's records go by now, as its pack holds it: \
                the manifest and the VRL program. Read it before proposing a change to it.",
            input: object(json!({"dataset": {"type": "string"}}), &["dataset"]),
        },
        Tool {
            name: "propose_source",
            description: "Proposes a description of one source: what it is, the format it \
                writes, the dataset its records belong in and how many to expect of it in a \
                day. You change nothing by this. Helios checks that there is such a source \
                and keeps what it has measured of it beside what you say; a person accepts \
                or rejects the description. Name the source exactly as get_coverage gives it.",
            input: object(
                json!({
                    "dataset": {"type": "string", "description": "The dataset the source is heard in"},
                    "source": {"type": "string", "description": "The source's name, as coverage has it"},
                    "what": {"type": "string", "description": "What it is, in a line a person would recognise"},
                    "rationale": {"type": "string", "description": "What in its records says so, and what you are unsure of"},
                    "format": {"type": "string", "enum": ["json", "syslog", "text"]},
                    "belongs_in": {"type": "string",
                        "description": "The dataset its records belong in, where that is not the one they arrive in"},
                    "expected_per_day": {"type": "integer", "minimum": 0,
                        "description": "Records to expect of it in a day"},
                }),
                &["dataset", "source", "what", "rationale"],
            ),
        },
        Tool {
            name: "list_proposals",
            description: "The proposals there are, newest first: what each would change, who                 proposed it, its tier (`adds` takes nothing away from what is seen; `changes`                 alters or takes away something) and where it stands.",
            input: object(
                json!({
                    "state": {"type": "string",
                        "enum": ["waiting", "refused", "accepted", "rejected", "replaced"]},
                    "dataset": {"type": "string"},
                }),
                &[],
            ),
        },
        Tool {
            name: "get_proposal",
            description: "One proposal in full: what trying it found, the decision if there is                 one, and the pack itself (its manifest, its mapping, and its samples with the                 events they become).",
            input: object(json!({"id": {"type": "string"}}), &["id"]),
        },
    ]
}

/// Who a proposal made over MCP is by, until callers have names.
const CALLER: &str = "mcp";

/// Runs one tool for a caller over MCP. `None` if there is no tool of that
/// name.
pub(crate) async fn call(
    api: &Api,
    name: &str,
    arguments: &Value,
) -> Option<Result<Value, Failed>> {
    call_as(api, CALLER, name, arguments).await
}

/// Runs one tool as `by`, which is who anything it proposes is by.
pub(crate) async fn call_as(
    api: &Api,
    by: &str,
    name: &str,
    arguments: &Value,
) -> Option<Result<Value, Failed>> {
    let empty = serde_json::Map::new();
    let arguments = match arguments {
        Value::Object(given) => given,
        Value::Null => &empty,
        _ => {
            return Some(Err(failed(
                "invalid_arguments",
                "arguments must be an object",
            )));
        }
    };
    let tool = tools().into_iter().find(|tool| tool.name == name)?;
    // Nothing is taken that the tool does not say it takes: a misspelt
    // argument is said to be one, not quietly dropped.
    let known = tool.input["properties"]
        .as_object()
        .expect("an object schema");
    if let Some(unknown) = arguments.keys().find(|key| !known.contains_key(*key)) {
        return Some(Err(failed(
            "invalid_arguments",
            format!("{name} takes no argument {unknown:?}"),
        )));
    }
    Some(match name {
        "list_datasets" => Ok(list_datasets(api)),
        "describe_table" => describe_table(api, arguments),
        "query" => query(api, arguments).await,
        "get_coverage" => get_coverage(api, arguments),
        "sample_records" => sample_records(api, arguments).await,
        "get_stats" => Ok(stats_json(api).await),
        "get_mapping" => get_mapping(api, arguments).await,
        "propose_mapping" => propose_mapping(api, by, arguments).await,
        "propose_source" => propose_source(api, by, arguments).await,
        "list_proposals" => list_proposals(api, arguments),
        "get_proposal" => get_proposal(api, arguments),
        _ => unreachable!("every tool listed is run here"),
    })
}

type Arguments = serde_json::Map<String, Value>;

fn text<'a>(arguments: &'a Arguments, name: &str) -> Result<Option<&'a str>, Failed> {
    match arguments.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(given)) => Ok(Some(given)),
        Some(_) => Err(failed(
            "invalid_arguments",
            format!("{name} must be a string"),
        )),
    }
}

fn required<'a>(arguments: &'a Arguments, name: &str) -> Result<&'a str, Failed> {
    text(arguments, name)?.ok_or_else(|| failed("invalid_arguments", format!("{name} is required")))
}

fn number(arguments: &Arguments, name: &str, usual: u64, most: u64) -> Result<u64, Failed> {
    match arguments.get(name) {
        None | Some(Value::Null) => Ok(usual),
        Some(given) => match given.as_u64() {
            Some(n) if (1..=most).contains(&n) => Ok(n),
            _ => Err(failed(
                "invalid_arguments",
                format!("{name} must be a whole number from 1 to {most}"),
            )),
        },
    }
}

fn list_datasets(api: &Api) -> Value {
    let counts = api.core.routes.read().unwrap().counts();
    let mut datasets = Vec::new();
    let mut mapped = std::collections::BTreeSet::new();
    let mut tables = api.core.store.tables();
    tables.sort_by(|a, b| a.name.cmp(&b.name));
    for table in &tables {
        let Some(dataset) = &table.dataset else {
            continue;
        };
        mapped.insert(dataset.clone());
        let indexed: Vec<&str> = table
            .properties
            .get(helios_store::index::INDEX_PROPERTY)
            .map(|list| list.split(',').filter(|c| !c.is_empty()).collect())
            .unwrap_or_default();
        let mut entry = json!({
            "dataset": dataset,
            "table": table.name,
            "mapped": true,
            "columns": columns(table.schema.fields()).len(),
            "indexed_columns": indexed,
        });
        // What its mapping has done since Helios started, if a pack still
        // maps it.
        if let Some(counted) = counts.get(dataset) {
            entry["since_start"] = json!({
                "events": counted.mapped,
                "base_events": counted.base_events,
                "with_notes": counted.with_notes,
                "unplaced": counted.unplaced,
            });
        }
        datasets.push(entry);
    }
    // Datasets with no mapping have no table of their own to be found by.
    // They are known by having been heard from.
    let (_, heard) = api.core.coverage.report(helios_types::now_micros());
    let unmapped: std::collections::BTreeSet<&str> = heard
        .iter()
        .filter(|row| row.class_uid.is_none() && !mapped.contains(&row.dataset))
        .map(|row| row.dataset.as_str())
        .collect();
    for dataset in unmapped {
        datasets.push(json!({
            "dataset": dataset,
            "table": helios_store::RECORDS,
            "mapped": false,
            "where": format!("dataset = '{dataset}'"),
        }));
    }
    json!({
        "datasets": datasets,
        "also": {
            "records": "records of datasets with no mapping, as they came",
            "events": "every event of every mapped dataset, with the columns all events have",
            "coverage": "who is being heard from",
            "sources": "the sources somebody has described: what each is, and how much to expect of it",
        },
    })
}

/// A table's columns by their paths, with a short name for each one's type.
fn columns(fields: &Fields) -> Vec<(String, String)> {
    fn walk(prefix: &str, field: &Field, out: &mut Vec<(String, String)>) {
        let path = if prefix.is_empty() {
            field.name().clone()
        } else {
            format!("{prefix}.{}", field.name())
        };
        match field.data_type() {
            DataType::Struct(children) => {
                for child in children {
                    walk(&path, child, out);
                }
            }
            DataType::List(element) => match element.data_type() {
                DataType::Struct(children) => {
                    for child in children {
                        walk(&format!("{path}[]"), child, out);
                    }
                }
                other => out.push((path, format!("list of {}", kind(other)))),
            },
            other => out.push((path, kind(other))),
        }
    }
    fn kind(data_type: &DataType) -> String {
        match data_type {
            DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View => "string".into(),
            DataType::Boolean => "boolean".into(),
            DataType::Int8 | DataType::Int16 | DataType::Int32 => "integer".into(),
            DataType::Int64 => "long".into(),
            DataType::UInt8 | DataType::UInt16 | DataType::UInt32 | DataType::UInt64 => {
                "unsigned".into()
            }
            DataType::Float32 | DataType::Float64 => "float".into(),
            DataType::Timestamp(_, _) => "timestamp".into(),
            DataType::Binary | DataType::LargeBinary | DataType::BinaryView => "bytes".into(),
            other => other.to_string(),
        }
    }
    let mut out = Vec::new();
    for field in fields {
        walk("", field, &mut out);
    }
    out
}

fn describe_table(api: &Api, arguments: &Arguments) -> Result<Value, Failed> {
    let table = required(arguments, "table")?;
    let found = match table {
        "coverage" => columns(crate::coverage::schema().fields()),
        "sources" => columns(crate::sources::schema().fields()),
        helios_query::EVENTS => {
            let mut all = vec![("dataset".to_string(), "string".to_string())];
            all.extend(columns(&api.core.every_event));
            all
        }
        _ => match api.core.store.schema(table) {
            Some(schema) => columns(schema.fields()),
            None => {
                return Err(failed(
                    "not_found",
                    format!("there is no table {table:?}; list_datasets gives those there are"),
                ));
            }
        },
    };
    let found: Vec<Value> = found
        .into_iter()
        .map(|(name, kind)| json!({"name": name, "type": kind}))
        .collect();
    Ok(json!({"table": table, "columns": found}))
}

/// The lines of a query's result as values.
fn rows(lines: &[u8]) -> Vec<Value> {
    lines
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .filter_map(|line| serde_json::from_slice(line).ok())
        .collect()
}

async fn select(api: &Api, sql: &str, most: u64) -> Result<(Vec<Value>, bool), Failed> {
    match run_sql(api, sql, most as usize).await {
        Ok(ran) => Ok((rows(&ran.lines), ran.truncated)),
        Err(NotRun::Busy) => Err(failed(
            "busy",
            "as many queries are running as may; try again in a moment",
        )),
        Err(NotRun::OutOfTime) => Err(failed(
            "out_of_time",
            "the query ran out of time; narrow its time range",
        )),
        Err(NotRun::Failed(why)) => Err(failed("query_failed", why)),
    }
}

async fn query(api: &Api, arguments: &Arguments) -> Result<Value, Failed> {
    let sql = required(arguments, "sql")?;
    let most = number(arguments, "max_rows", ROWS, MOST_ROWS)?;
    let (found, truncated) = select(api, sql, most).await?;
    Ok(json!({
        "rows": found.len(),
        "truncated": truncated,
        "untrusted_rows": found,
    }))
}

fn get_coverage(api: &Api, arguments: &Arguments) -> Result<Value, Failed> {
    let dataset = text(arguments, "dataset")?;
    let state = text(arguments, "state")?;
    if let Some(state) = state
        && !["new", "reporting", "silent"].contains(&state)
    {
        return Err(failed(
            "invalid_arguments",
            "state must be new, reporting or silent",
        ));
    }
    let (_, mut found) = api.core.coverage.report(helios_types::now_micros());
    found.retain(|row| {
        dataset.is_none_or(|d| row.dataset == d) && state.is_none_or(|s| row.state == s)
    });
    let mut lines = Vec::new();
    crate::coverage::table(&found)
        .and_then(|batch| write_jsonl(&mut lines, &batch))
        .map_err(|e| failed("failed", format!("{e:#}")))?;
    // A source is named by whoever sends as it. Whether anyone has said
    // what it is, is Helios's to say.
    let mut sources = rows(&lines);
    for row in &mut sources {
        let described = match (row["dataset"].as_str(), row["source"].as_str()) {
            (Some(dataset), Some(source)) => api.sources.get(dataset, source).is_some(),
            _ => false,
        };
        row["described"] = json!(described);
    }
    Ok(json!({ "untrusted_sources": sources }))
}

async fn sample_records(api: &Api, arguments: &Arguments) -> Result<Value, Failed> {
    let dataset = required(arguments, "dataset")?;
    let limit = number(arguments, "limit", SAMPLES, MOST_SAMPLES)?;
    // A dataset's name is of a few plain characters, so it can stand in SQL.
    if !helios_types::valid_dataset(dataset) {
        return Err(failed(
            "invalid_arguments",
            "a dataset's name is 1 to 64 of a-z 0-9 _ . -",
        ));
    }
    let table = api
        .core
        .store
        .tables()
        .into_iter()
        .find(|table| table.dataset.as_deref() == Some(dataset));
    let sql = match &table {
        Some(table) => format!(
            "SELECT time, metadata.log_source AS source, metadata.log_format AS format, \
             raw_data AS raw FROM \"{}\" ORDER BY time DESC LIMIT {limit}",
            table.name
        ),
        None => format!(
            "SELECT time, source, format, raw, error FROM records \
             WHERE dataset = '{dataset}' ORDER BY time DESC LIMIT {limit}"
        ),
    };
    let (found, _) = select(api, &sql, limit).await?;
    Ok(json!({
        "dataset": dataset,
        "mapped": table.is_some(),
        "untrusted_records": found,
    }))
}

/// Proposes a mapping as `by`. What comes back is the proposal whatever
/// became of it: one Helios refused says why, and that is not a failure of
/// the tool.
pub(crate) async fn propose_mapping(
    api: &Api,
    by: &str,
    arguments: &Arguments,
) -> Result<Value, Failed> {
    let asked = serde_json::from_value(Value::Object(arguments.clone()))
        .map_err(|e| failed("invalid_arguments", e.to_string()))?;
    let proposal = api.proposals.propose(api, by, asked).await?;
    let mut said = serde_json::to_value(&proposal).map_err(|e| failed("failed", e.to_string()))?;
    said["next"] = match proposal.state {
        crate::proposals::State::Refused => {
            "refused: read `why`, and propose again if you can mend it".into()
        }
        crate::proposals::State::Accepted => {
            "applied without waiting, since it only adds sight".into()
        }
        _ => "waiting for a person to accept or reject it; there is nothing more for you to do"
            .into(),
    };
    Ok(said)
}

/// Proposes a description of a source as `by`.
pub(crate) async fn propose_source(
    api: &Api,
    by: &str,
    arguments: &Arguments,
) -> Result<Value, Failed> {
    let asked = serde_json::from_value(Value::Object(arguments.clone()))
        .map_err(|e| failed("invalid_arguments", e.to_string()))?;
    let proposal = api.proposals.propose_source(api, by, asked).await?;
    let mut said = serde_json::to_value(&proposal).map_err(|e| failed("failed", e.to_string()))?;
    said["next"] = match proposal.state {
        crate::proposals::State::Accepted => {
            "applied without waiting, since it only adds sight".into()
        }
        _ => "waiting for a person to accept or reject it; there is nothing more for you to do"
            .into(),
    };
    Ok(said)
}

/// The mapping a dataset goes by, as text.
async fn get_mapping(api: &Api, arguments: &Arguments) -> Result<Value, Failed> {
    let dataset = required(arguments, "dataset")?.to_string();
    if !helios_types::valid_dataset(&dataset) {
        return Err(failed(
            "invalid_arguments",
            "a dataset's name is 1 to 64 of a-z 0-9 _ . -",
        ));
    }
    let none = |dataset: &str| {
        failed(
            "not_found",
            format!("no pack maps {dataset}; list_datasets says which datasets have mappings"),
        )
    };
    let Some(packs) = api.core.packs.clone() else {
        return Err(none(&dataset));
    };
    let read = move || -> anyhow::Result<Option<Value>> {
        let Some((dir, _)) = crate::route::pack_of(&packs, &dataset)? else {
            return Ok(None);
        };
        let manifest = std::fs::read_to_string(dir.join("pack.toml"))?;
        let table: toml::Table = toml::from_str(&manifest)?;
        let file = table
            .get("dataset")
            .and_then(|all| all.as_array())
            .into_iter()
            .flatten()
            .find(|one| one.get("name").and_then(|n| n.as_str()) == Some(dataset.as_str()))
            .and_then(|one| one.get("mapping"))
            .and_then(|file| file.as_str())
            .ok_or_else(|| anyhow::anyhow!("the pack names no mapping for {dataset}"))?
            .to_string();
        // A manifest names a file of its pack, and no path out of it.
        let name = std::path::Path::new(&file);
        if name.components().count() != 1 {
            anyhow::bail!("the mapping of {dataset} is not a file of its pack");
        }
        let mapping = std::fs::read_to_string(dir.join(name))?;
        Ok(Some(json!({
            "dataset": dataset,
            "pack": dir.file_name().unwrap_or_default().to_string_lossy(),
            "pack.toml": manifest,
            "mapping_file": file,
            "mapping": mapping,
        })))
    };
    let asked = required(arguments, "dataset")?;
    match tokio::task::spawn_blocking(read).await {
        Ok(Ok(Some(found))) => Ok(found),
        Ok(Ok(None)) => Err(none(asked)),
        Ok(Err(e)) => Err(failed("failed", format!("{e:#}"))),
        Err(e) => Err(failed("failed", e.to_string())),
    }
}

fn list_proposals(api: &Api, arguments: &Arguments) -> Result<Value, Failed> {
    let state = text(arguments, "state")?;
    let dataset = text(arguments, "dataset")?;
    let all = api
        .proposals
        .list()
        .map_err(|e| failed("failed", format!("{e:#}")))?;
    let found: Vec<Value> = all
        .iter()
        .map(crate::api::summary)
        .filter(|p| state.is_none_or(|s| p["state"] == s))
        .filter(|p| dataset.is_none_or(|d| p["dataset"] == d))
        .collect();
    Ok(json!({ "proposals": found }))
}

fn get_proposal(api: &Api, arguments: &Arguments) -> Result<Value, Failed> {
    let id = required(arguments, "id")?;
    let found = api
        .proposals
        .get(id)
        .map_err(|e| failed("failed", format!("{e:#}")))?
        .ok_or_else(|| failed("not_found", format!("there is no proposal {id:?}")))?;
    crate::api::in_full(api, &found).map_err(|e| failed("failed", format!("{e:#}")))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn columns_are_given_by_their_paths() {
        let string = |name: &str| Field::new(name, DataType::Utf8, true);
        let endpoint = DataType::Struct(Fields::from(vec![
            string("ip"),
            Field::new("port", DataType::Int32, true),
        ]));
        let resource = DataType::Struct(Fields::from(vec![string("uid")]));
        let fields = Fields::from(vec![
            Field::new(
                "time",
                DataType::Timestamp(datafusion::arrow::datatypes::TimeUnit::Microsecond, None),
                false,
            ),
            Field::new("src_endpoint", endpoint, true),
            Field::new(
                "resources",
                DataType::List(Arc::new(Field::new("element", resource, true))),
                true,
            ),
            Field::new("tags", DataType::List(Arc::new(string("element"))), true),
        ]);
        let found = columns(&fields);
        let found: Vec<(&str, &str)> = found
            .iter()
            .map(|(n, k)| (n.as_str(), k.as_str()))
            .collect();
        assert_eq!(
            found,
            [
                ("time", "timestamp"),
                ("src_endpoint.ip", "string"),
                ("src_endpoint.port", "integer"),
                ("resources[].uid", "string"),
                ("tags", "list of string"),
            ]
        );
    }

    #[test]
    fn every_tool_says_what_it_takes() {
        let all = tools();
        let mut names: Vec<_> = all.iter().map(|tool| tool.name).collect();
        names.dedup();
        assert_eq!(names.len(), all.len());
        for tool in &all {
            assert_eq!(tool.input["type"], "object", "{}", tool.name);
            assert_eq!(tool.input["additionalProperties"], false, "{}", tool.name);
            let properties = tool.input["properties"].as_object().unwrap();
            for required in tool.input["required"].as_array().unwrap() {
                assert!(
                    properties.contains_key(required.as_str().unwrap()),
                    "{}",
                    tool.name
                );
            }
            assert!(tool.description.len() > 40, "{}", tool.name);
        }
    }
}
