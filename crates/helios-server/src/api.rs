//! The HTTP surface: ingest, query, flush, stats.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::body::{Body, Bytes};
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use datafusion::arrow::array::RecordBatch;
use datafusion::arrow::datatypes::{DataType, Field, Schema};
use datafusion::arrow::json::LineDelimitedWriter;
use futures::StreamExt;
use helios_ingest::Ingest;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::Semaphore;

use crate::people::{May, People, Who};
use crate::process::Core;
use crate::proposals::{Proposal, Proposals};
use crate::tools::Failed;
use crate::{Config, QueryLimits};

#[derive(Clone)]
pub(crate) struct Api {
    pub(crate) core: Arc<Core>,
    pub(crate) ingest: Ingest,
    pub(crate) limits: QueryLimits,
    pub(crate) running: Arc<Semaphore>,
    pub(crate) proposals: Arc<Proposals>,
    pub(crate) sources: Arc<crate::sources::Sources>,
    /// Helios's own agents, where it has been given a model to run them on.
    pub(crate) agents: Option<Arc<crate::agents::Agents>>,
}

/// What the HTTP surface is made of, for whoever starts the rest.
pub(crate) fn api(
    core: Arc<Core>,
    ingest: Ingest,
    proposals: Arc<Proposals>,
    sources: Arc<crate::sources::Sources>,
    agents: Option<Arc<crate::agents::Agents>>,
    config: &Config,
) -> Api {
    Api {
        proposals,
        sources,
        agents,
        core,
        ingest,
        limits: config.query.clone(),
        running: Arc::new(Semaphore::new(config.query.concurrent.max(1))),
    }
}

pub(crate) fn router(api: Api, config: &Config) -> Router {
    let ingest = api.ingest.clone();
    let known = api.core.people.clone();
    let guarded = api.clone();
    let mut app = Router::new()
        .route("/v1/query", post(query))
        .route("/v1/flush", post(flush))
        .route("/v1/stats", get(stats))
        .route("/v1/coverage", get(coverage))
        .route("/mcp", post(crate::mcp::post).get(crate::mcp::get))
        .route("/v1/proposals", get(list_proposals))
        .route("/v1/proposals/{id}", get(one_proposal))
        .route("/v1/proposals/{id}/accept", post(accept))
        .route("/v1/proposals/{id}/reject", post(reject))
        .route("/v1/sources", get(sources))
        .route("/v1/detections", get(detections))
        .route("/v1/attacks", get(attacks))
        .route("/v1/derivations", get(derivations))
        .route("/v1/derivations/{pack}/{name}/replay", post(rederive))
        .route("/v1/derivations/{pack}/{name}/backfill", post(backfill))
        .route("/v1/backfills", get(backfills))
        .route("/v1/graph/neighbours", get(graph_neighbours))
        .route("/v1/graph/between", get(graph_between))
        .route("/v1/graph/walk", get(graph_walk))
        .route("/v1/graph/path", get(graph_path))
        .route("/v1/graph/reach", get(graph_reach))
        .route("/v1/graph/shares", get(graph_shares))
        .route("/v1/graph/profile", get(graph_profile))
        .route("/v1/graph/resembles", get(graph_resembles))
        .route("/v1/graph/meant", get(graph_meant))
        .route("/v1/alerts", get(alerts))
        .route("/v1/cases", get(cases))
        .route("/v1/cases/{id}", get(one_case))
        .route("/v1/cases/{id}/next", get(case_next))
        .route("/v1/cases/{id}/dispose", post(dispose))
        .route("/v1/cases/{id}/refer", post(refer))
        .route("/v1/cases/{id}/contain", post(contain))
        .route("/v1/cases/{id}/assign", post(assign))
        .route("/v1/cases/{id}/unassign", post(unassign))
        .route("/v1/people", get(people))
        .route("/v1/whoami", get(whoami))
        .route("/v1/indicators", get(indicators).post(learn_indicators))
        .route("/v1/indicators/withdraw", post(withdraw_indicator))
        .route("/v1/rings", get(rings))
        .route("/v1/rings/find", post(find_rings))
        .route("/v1/rings/{id}", get(one_ring))
        .route("/v1/requests", get(requests))
        .route("/v1/requests/{id}/withdraw", post(withdraw))
        .route("/feeds/v1/{feed}/snapshot", get(feed_snapshot))
        .route("/feeds/v1/{feed}/changes", get(feed_changes))
        .route("/v1/detections/{pack}/{rule}/enable", post(enable))
        .route("/v1/detections/{pack}/{rule}/disable", post(disable))
        .route("/v1/detections/{pack}/{rule}/replay", post(replay_one))
        .route("/v1/patterns", get(patterns))
        .route("/v1/patterns/{pack}/{pattern}/try", post(try_pattern))
        .route("/v1/patterns/{pack}/{pattern}/enable", post(enable_pattern))
        .route("/v1/patterns/{pack}/{pattern}/run", post(run_pattern))
        .route(
            "/v1/patterns/{pack}/{pattern}/disable",
            post(disable_pattern),
        )
        .route("/v1/models", get(models))
        .route("/v1/models/{pack}/{model}/try", post(try_model))
        .route("/v1/models/{pack}/{model}/enable", post(enable_model))
        .route("/v1/models/{pack}/{model}/disable", post(disable_model))
        .route("/v1/models/{pack}/{model}/run", post(run_model))
        .route("/v1/replay", post(replay_rule))
        .route("/v1/agents", get(agents))
        .route("/v1/agents/runs", get(list_runs).post(start_run))
        .route("/v1/agents/runs/{id}", get(one_run))
        .with_state(api)
        .merge(helios_ingest::http::router(
            ingest.clone(),
            config.max_body_bytes,
        ))
        .merge(helios_ingest::otlp::router(ingest, config.max_body_bytes));
    // What is asked of the graph is for whoever may read the graph, and
    // is kept as having been asked.
    app = app.layer(middleware::from_fn_with_state(guarded.clone(), guard));
    // And only what this node does is asked of it.
    app = app.layer(middleware::from_fn_with_state(guarded, of_this_node));
    // Every request is somebody's: whoever holds Helios's own token, a
    // person with one of their own, or anyone at all where it asks for
    // none. What comes after reads who from the request.
    let token: Option<Arc<str>> = config.token.clone().map(Into::into);
    app = app.layer(middleware::from_fn(
        move |mut request: Request, next: Next| {
            let (token, known) = (token.clone(), known.clone());
            async move {
                match who_asks(request.headers(), token.as_deref(), &known) {
                    Some(who) => {
                        request.extensions_mut().insert(who);
                        next.run(request).await
                    }
                    None if helios_ingest::otlp::is_grpc(request.headers()) => {
                        helios_ingest::otlp::grpc_unauthenticated("missing or wrong token")
                    }
                    None => error(StatusCode::UNAUTHORIZED, "missing or wrong token"),
                }
            }
        },
    ));
    // Liveness says nothing about the data, so it needs no token.
    app.route("/healthz", get(|| async { "ok\n" }))
}

/// Stands before the questions that are not SQL and read what a
/// dataset's rule may keep from somebody (DESIGN 14): the graph, the
/// rings found in it and the patterns tried on it, which are the graph's;
/// and the feeds, which hold every dataset's events and are for the
/// systems beside Helios. A question of the graph is kept as asked.
/// Stands before everything: a node answers for the roles it has, and
/// only the node that decides is asked about what is decided (DESIGN 15).
/// One that does not has no detections of its own to turn on and no cases,
/// and saying so is better than answering from what it happens to hold.
async fn of_this_node(State(api): State<Api>, request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let core = &api.core;
    let taking = path.starts_with("/v1/ingest/")
        || path.starts_with("/services/collector")
        || path == "/v1/logs"
        || helios_ingest::otlp::is_grpc(request.headers());
    let refused = if taking {
        (!core.roles.ingest)
            .then_some("this node does not take records: send them to one that does")
    } else if path == "/v1/query" {
        (!core.roles.query).then_some("this node does not answer queries: ask one that does")
    } else if matches!(
        path,
        "/v1/stats" | "/v1/flush" | "/v1/whoami" | "/v1/coverage" | "/healthz"
    ) {
        None
    } else {
        (!core.leads).then_some(
            "this node does not decide: detections, cases, the graph and the rest are \
             at the node that keeps the store (keeps_the_store in its /v1/stats)",
        )
    };
    match refused {
        Some(why) => error(StatusCode::CONFLICT, why),
        None => next.run(request).await,
    }
}

async fn guard(State(api): State<Api>, request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let of_graph = path.starts_with("/v1/graph/")
        || path.starts_with("/v1/rings")
        || (path.starts_with("/v1/patterns/")
            && (path.ends_with("/try") || path.ends_with("/run")));
    let of_feeds = path.starts_with("/feeds/");
    let Some(who) = request.extensions().get::<Who>().cloned() else {
        return next.run(request).await;
    };
    if !of_graph && !of_feeds {
        return next.run(request).await;
    }
    let started = std::time::Instant::now();
    let asked = path
        .trim_start_matches("/v1/")
        .trim_start_matches('/')
        .to_string();
    let text = request.uri().query().unwrap_or_default().to_string();
    let given = axum::extract::Query::<Vec<(String, String)>>::try_from_uri(request.uri())
        .map(|given| given.0)
        .unwrap_or_default();
    let about = crate::queries::about(&api.core.people, given.iter().map(|(_, v)| v.as_str()));
    let asker = Asker::by(&who, crate::queries::HTTP);
    if of_feeds {
        // The systems beside Helios ask these over and over, with its own
        // token: that is not kept. A person kept from them is.
        if matches!(who, Who::Person(_)) && api.core.people.has_rules() {
            let ended = (crate::queries::REFUSED, None);
            asker.note(&api, &asked, &text, (Vec::new(), about), ended, started);
            return error(
                StatusCode::FORBIDDEN,
                "where datasets have rules the feeds are read with Helios's own token: \
                 they hold what every dataset's events came to",
            );
        }
        return next.run(request).await;
    }
    let read = vec![helios_query::GRAPH.to_string()];
    if !who.may_read(helios_query::GRAPH) {
        let ended = (crate::queries::REFUSED, None);
        asker.note(&api, &asked, &text, (read, about), ended, started);
        return error(StatusCode::FORBIDDEN, &kept_from(&who, helios_query::GRAPH));
    }
    let response = next.run(request).await;
    let ended = match response.status().is_success() {
        true => (crate::queries::ANSWERED, None),
        false => (crate::queries::FAILED, None),
    };
    asker.note(&api, &asked, &text, (read, about), ended, started);
    response
}

/// Who a request is from, by its `Authorization: Bearer <token>`, or
/// `Splunk <token>` as collector clients send. `None` where a token is
/// asked for and the one given is nobody's.
fn who_asks(headers: &HeaderMap, token: Option<&str>, people: &People) -> Option<Who> {
    if token.is_none() && people.is_empty() {
        return Some(Who::Anyone);
    }
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())?;
    let given = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("Splunk "))
        .unwrap_or("");
    // Both are looked at whichever it is.
    let own = token.is_some_and(|token| constant_time_eq(given.as_bytes(), token.as_bytes()));
    let person = people.with_token(given);
    match (own, person) {
        (true, _) => Some(Who::Operator),
        (false, Some(person)) => Some(Who::Person(person)),
        (false, None) => None,
    }
}

/// Everybody a ring has or had in it.
async fn ring_members(api: &Api, ring: i64) -> Vec<String> {
    let found = api.core.rings.one(ring).await.ok().flatten();
    found
        .iter()
        .flat_map(|ring| ring["members"].as_array().into_iter().flatten())
        .filter_map(|member| member["entity"].as_str().map(str::to_string))
        .collect()
}

/// What somebody may see of a case (DESIGN 14). A case that became part
/// of another is seen as that one is.
pub(crate) async fn may_see(api: &Api, who: &Who, case: &serde_json::Value) -> May {
    if !matches!(who, Who::Person(_)) {
        return May::Read;
    }
    let mut case = std::borrow::Cow::Borrowed(case);
    for _ in 0..8 {
        let Some(into) = case["merged_into"].as_i64() else {
            break;
        };
        match api.core.cases.one(into).await {
            Ok(Some(found)) => case = std::borrow::Cow::Owned(found),
            _ => return May::Nothing,
        }
    }
    let mut members = std::collections::BTreeMap::new();
    for entity in case["entities"].as_array().into_iter().flatten() {
        if let Some(ring) = entity.as_str().and_then(crate::rings::named) {
            members.insert(ring, ring_members(api, ring).await);
        }
    }
    let members = |ring: i64| members.get(&ring).cloned().unwrap_or_default();
    crate::people::may(who, &case, &members)
}

/// Of alerts or requests, those whose case who asks may read.
async fn of_their_cases(
    api: &Api,
    who: &Who,
    all: Vec<serde_json::Value>,
) -> Vec<serde_json::Value> {
    if !matches!(who, Who::Person(_)) {
        return all;
    }
    let mut theirs = std::collections::BTreeMap::new();
    let mut kept = Vec::new();
    for one in all {
        let Some(case) = one["case"].as_i64() else {
            continue;
        };
        let read = match theirs.get(&case) {
            Some(read) => *read,
            None => {
                let read = readable(api, who, case).await.is_ok();
                theirs.insert(case, read);
                read
            }
        };
        if read {
            kept.push(one);
        }
    }
    kept
}

fn no_case(id: i64) -> Response {
    error(StatusCode::NOT_FOUND, &format!("there is no case {id}"))
}

/// A case, for somebody who may read it. Otherwise what to answer them:
/// that it is not theirs to read, where they may know it is there, and
/// that there is none, where they may not.
async fn readable(api: &Api, who: &Who, id: i64) -> Result<serde_json::Value, Response> {
    let case = match api.core.cases.one(id).await {
        Ok(Some(case)) => case,
        Ok(None) => return Err(no_case(id)),
        Err(e) => return Err(error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}"))),
    };
    match may_see(api, who, &case).await {
        May::Read => Ok(case),
        May::Know => Err(not_theirs(id, &case)),
        May::Nothing => Err(no_case(id)),
    }
}

fn not_theirs(id: i64, case: &serde_json::Value) -> Response {
    let said = json!({
        "error": format!(
            "case {id} is about people, and is read by those it is assigned to"
        ),
        "case": crate::people::stub(case),
    });
    (StatusCode::FORBIDDEN, Json(said)).into_response()
}

/// Lets a decision on a case go on, where who asks is nobody Helios
/// knows by name or may read the case.
async fn may_decide(api: &Api, who: &Who, id: i64) -> Result<(), Response> {
    match who {
        Who::Person(_) => readable(api, who, id).await.map(|_| ()),
        _ => Ok(()),
    }
}

/// Who a decision is recorded as by: a person under their own name,
/// and anyone else as they say. Nobody is recorded under the name of a
/// person Helios knows but that person, by their own token.
fn said_by(api: &Api, who: &Who, given: &str, missing: &str) -> Result<String, Response> {
    let by = who.by(given);
    if by.trim().is_empty() {
        return Err(error(StatusCode::BAD_REQUEST, missing));
    }
    if !matches!(who, Who::Person(_)) && api.core.people.named(&by).is_some() {
        return Err(error(
            StatusCode::FORBIDDEN,
            &format!("{by} is somebody Helios knows, and is recorded only by their own token"),
        ));
    }
    Ok(by)
}

/// Keeps that a case about people was read, and by whom.
pub(crate) async fn was_read(api: &Api, case: &serde_json::Value, who: &str) {
    if case["restricted"] != true {
        return;
    }
    let Some(id) = case["case"].as_i64() else {
        return;
    };
    let now = helios_types::now_micros();
    if let Err(e) = api.core.cases.read_by(id, who, now).await {
        tracing::error!(case = id, "that it was read could not be kept: {e:#}");
    }
}

/// `GET /v1/whoami`: who Helios takes the asker to be.
async fn whoami(State(api): State<Api>, Extension(who): Extension<Who>) -> Response {
    let person = match &who {
        Who::Person(person) => json!({
            "name": person.name,
            "is": person.is,
            "assigns": person.assigns,
            "reads": {"datasets": person.reads.named, "every_other": person.reads.rest},
        }),
        _ => serde_json::Value::Null,
    };
    Json(json!({
        "who": who.name(),
        "person": person,
        "people_known": !api.core.people.is_empty(),
    }))
    .into_response()
}

/// `GET /v1/people`: the people Helios knows, without their tokens.
async fn people(State(api): State<Api>) -> Response {
    Json(json!({
        "people": api.core.people.list(),
        "datasets": api.core.people.rules(),
    }))
    .into_response()
}

/// Whom to assign a case to, or take it from.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Assigned {
    to: String,
    #[serde(default)]
    by: String,
}

/// `POST /v1/cases/{id}/assign`: gives a case to somebody to read and
/// decide on. Not to somebody it names.
async fn assign(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    Path(id): Path<i64>,
    body: Bytes,
) -> Response {
    assigning(&api, &who, id, &body, true).await
}

/// `POST /v1/cases/{id}/unassign`: takes a case from somebody.
async fn unassign(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    Path(id): Path<i64>,
    body: Bytes,
) -> Response {
    assigning(&api, &who, id, &body, false).await
}

async fn assigning(api: &Api, who: &Who, id: i64, body: &Bytes, assign: bool) -> Response {
    let Ok(said) = serde_json::from_slice::<Assigned>(body) else {
        return error(
            StatusCode::BAD_REQUEST,
            r#"expected {"to": "whom", "by": "who says so"}"#,
        );
    };
    if api.core.people.is_empty() {
        return error(
            StatusCode::CONFLICT,
            "Helios knows no people to assign a case to: it is told of them with --people",
        );
    }
    let case = match api.core.cases.one(id).await {
        Ok(Some(case)) => case,
        Ok(None) => return no_case(id),
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    // Somebody who may not know of the case is told there is none,
    // before anything else is said of it.
    if may_see(api, who, &case).await == May::Nothing {
        return no_case(id);
    }
    if let Who::Person(person) = who
        && !person.assigns
    {
        return error(
            StatusCode::FORBIDDEN,
            &format!("{} may not assign cases", person.name),
        );
    }
    let by = match said_by(api, who, &said.by, "who says so must be said") {
        Ok(by) => by,
        Err(answer) => return answer,
    };
    let Some(to) = api.core.people.named(&said.to) else {
        return error(
            StatusCode::BAD_REQUEST,
            &format!("Helios knows nobody called {:?}", said.to),
        );
    };
    if assign {
        // As the person they would read it as.
        let mut theirs = case.clone();
        theirs["assigned"] = json!([{"person": to.name}]);
        let them = Who::Person(to.clone());
        if may_see(api, &them, &theirs).await != May::Read {
            return error(
                StatusCode::CONFLICT,
                &format!(
                    "{} cannot be given case {id}: it names them, or a ring they are in",
                    to.name
                ),
            );
        }
    }
    let now = helios_types::now_micros();
    match api.core.cases.assign(id, &to.name, assign, &by, now).await {
        Ok(case) => match may_see(api, who, &case).await {
            May::Read => Json(case).into_response(),
            _ => Json(crate::people::stub(&case)).into_response(),
        },
        Err(why) => refused("case", id, why),
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Deserialize)]
struct QueryRequest {
    sql: String,
}

/// What a feed's endpoints are asked with: nothing but these.
type Asked = axum::extract::Query<Vec<(String, String)>>;

/// The one value of the one parameter a request may have, or why not.
fn asked<'a>(given: &'a [(String, String)], may: &[&str]) -> Result<Vec<Option<&'a str>>, String> {
    if let Some((name, _)) = given.iter().find(|(name, _)| !may.contains(&name.as_str())) {
        return Err(format!("{name} is not a parameter of this"));
    }
    may.iter()
        .map(|name| {
            let mut values = given.iter().filter(|(given, _)| given == name);
            let first = values.next().map(|(_, value)| value.as_str());
            match values.next() {
                Some(_) => Err(format!("{name} is given twice")),
                None => Ok(first),
            }
        })
        .collect()
}

/// `GET /v1/graph/neighbours?entity=host:web-1`: what an entity did and
/// what was done to it (DESIGN 7.4).
async fn graph_neighbours(State(api): State<Api>, axum::extract::Query(given): Asked) -> Response {
    let may = [
        "entity",
        "direction",
        "outcome",
        "predicate",
        "from",
        "to",
        "limit",
    ];
    let answered = asked(&given, &may).and_then(|values| {
        let limit = match values[6].map(|limit| limit.parse::<usize>()) {
            None => None,
            Some(Ok(limit)) => Some(limit),
            Some(Err(_)) => return Err("limit is a number".to_string()),
        };
        api.core.graph.neighbours(&crate::graph::Neighbourhood {
            entity: values[0],
            direction: values[1],
            outcome: values[2],
            predicate: values[3],
            from: values[4],
            to: values[5],
            limit,
        })
    });
    match answered {
        Ok(found) => Json(api.core.nomos.annotated(found)).into_response(),
        Err(why) => error(StatusCode::BAD_REQUEST, &why),
    }
}

/// `GET /v1/graph/between?subject=address:10.0.0.5&object=host:web-1`:
/// what one entity did to another.
async fn graph_between(State(api): State<Api>, axum::extract::Query(given): Asked) -> Response {
    let answered = asked(&given, &["subject", "object", "from", "to"]).and_then(|values| {
        api.core
            .graph
            .between(values[0], values[1], values[2], values[3])
    });
    match answered {
        Ok(found) => Json(api.core.nomos.annotated(found)).into_response(),
        Err(why) => error(StatusCode::BAD_REQUEST, &why),
    }
}

fn a_number(name: &str, given: Option<&str>) -> Result<Option<usize>, String> {
    match given.map(str::parse::<usize>) {
        None => Ok(None),
        Some(Ok(number)) => Ok(Some(number)),
        Some(Err(_)) => Err(format!("{name} is a number")),
    }
}

/// `GET /v1/graph/walk?entity=address:10.0.0.5&way=forward`: what
/// followed from an entity, or with `way=backward` how it came about,
/// each step after the one before (DESIGN 7.4).
async fn graph_walk(State(api): State<Api>, axum::extract::Query(given): Asked) -> Response {
    let may = [
        "entity",
        "way",
        "outcome",
        "predicate",
        "from",
        "to",
        "depth",
        "limit",
    ];
    let answered = asked(&given, &may).and_then(|values| {
        api.core.graph.walk(&crate::graph::Walked {
            entity: values[0],
            object: None,
            way: values[1],
            outcome: values[2],
            predicate: values[3],
            from: values[4],
            to: values[5],
            depth: a_number("depth", values[6])?,
            limit: a_number("limit", values[7])?,
        })
    });
    match answered {
        Ok(found) => Json(api.core.nomos.annotated(found)).into_response(),
        Err(why) => error(StatusCode::BAD_REQUEST, &why),
    }
}

/// `GET /v1/graph/reach?entity=host:web-1,user:deploy`: what the entities
/// could get to next, and how far the nearest critical system is
/// (DESIGN 7.1). What is possible, and not what happened: `walk` is that.
async fn graph_reach(State(api): State<Api>, axum::extract::Query(given): Asked) -> Response {
    let answered = asked(&given, &["entity", "from", "depth", "limit"]).and_then(|values| {
        let entities = crate::graph::entities(values[0].ok_or("entity: which, as host:web-1")?)?;
        let asked = crate::graph::Reaching {
            from: values[1],
            depth: a_number("depth", values[2])?,
            limit: a_number("limit", values[3])?,
        };
        let now = helios_types::now_micros();
        crate::graph::reach(&api.core.graph, &api.core.nomos, &entities, &asked, now)
    });
    match answered {
        Ok(found) => Json(found).into_response(),
        Err(why) => error(StatusCode::BAD_REQUEST, &why),
    }
}

/// `GET /v1/graph/shares?entity=user:deploy`: what an entity shares that
/// entities rarely share, and with whom (DESIGN 7.1): of the things it
/// used, those few others used too. A share accuses nobody.
async fn graph_shares(State(api): State<Api>, axum::extract::Query(given): Asked) -> Response {
    let may = ["entity", "from", "to", "bound", "limit"];
    let answered = asked(&given, &may).and_then(|values| {
        let asked = crate::graph::Sharing {
            entity: values[0],
            from: values[1],
            to: values[2],
            bound: a_number("bound", values[3])?,
            limit: a_number("limit", values[4])?,
        };
        crate::graph::shares(&api.core.graph, &asked, helios_types::now_micros())
    });
    match answered {
        Ok(found) => Json(found).into_response(),
        Err(why) => error(StatusCode::BAD_REQUEST, &why),
    }
}

/// `GET /v1/graph/profile?entity=user:deploy`: what an entity did over a
/// time, summed up (DESIGN 7.2).
async fn graph_profile(State(api): State<Api>, axum::extract::Query(given): Asked) -> Response {
    let answered = asked(&given, &["entity", "from", "to"]).and_then(|values| {
        let asked = crate::graph::Acting {
            entity: values[0],
            from: values[1],
            to: values[2],
            limit: None,
        };
        crate::graph::profile(&api.core.graph, &asked, helios_types::now_micros())
    });
    match answered {
        Ok(found) => Json(found).into_response(),
        Err(why) => error(StatusCode::BAD_REQUEST, &why),
    }
}

/// `GET /v1/graph/resembles?entity=user:deploy`: who an entity acts like
/// beyond what its peers do, and who it takes turns with (DESIGN 7.1). A
/// resemblance accuses nobody.
async fn graph_resembles(State(api): State<Api>, axum::extract::Query(given): Asked) -> Response {
    let answered = asked(&given, &["entity", "from", "to", "limit"]).and_then(|values| {
        let asked = crate::graph::Acting {
            entity: values[0],
            from: values[1],
            to: values[2],
            limit: a_number("limit", values[3])?,
        };
        crate::graph::resembles(&api.core.graph, &asked, helios_types::now_micros())
    });
    match answered {
        Ok(found) => Json(found).into_response(),
        Err(why) => error(StatusCode::BAD_REQUEST, &why),
    }
}

/// `GET /v1/graph/path?subject=address:10.0.0.5&object=host:db-1`:
/// whether one entity could have reached another by what really
/// happened, and how.
async fn graph_path(State(api): State<Api>, axum::extract::Query(given): Asked) -> Response {
    let may = [
        "subject",
        "object",
        "outcome",
        "predicate",
        "from",
        "to",
        "depth",
    ];
    let answered = asked(&given, &may).and_then(|values| {
        api.core.graph.path(&crate::graph::Walked {
            entity: values[0],
            object: values[1],
            way: None,
            outcome: values[2],
            predicate: values[3],
            from: values[4],
            to: values[5],
            depth: a_number("depth", values[6])?,
            limit: None,
        })
    });
    match answered {
        Ok(found) => Json(api.core.nomos.annotated(found)).into_response(),
        Err(why) => error(StatusCode::BAD_REQUEST, &why),
    }
}

/// `GET /v1/graph/meant?name=address:10.0.4.17&at=2026-12-29T09:30:00Z`:
/// what a name meant at a time (DESIGN 5.3). Now, where no time is given.
async fn graph_meant(State(api): State<Api>, axum::extract::Query(given): Asked) -> Response {
    let answered = asked(&given, &["name", "at"])
        .and_then(|values| crate::graph::meant(&api.core.derivations, values[0], values[1]));
    match answered {
        Ok(found) => Json(api.core.nomos.annotated(found)).into_response(),
        Err(why) => error(StatusCode::BAD_REQUEST, &why),
    }
}

fn feed_named(feed: &str) -> Result<&'static str, Response> {
    crate::feeds::FEEDS
        .into_iter()
        .find(|known| *known == feed)
        .ok_or_else(|| {
            error(
                StatusCode::NOT_FOUND,
                &format!(
                    "there is no feed {feed:?}: the feeds are {}",
                    crate::feeds::FEEDS.join(", ")
                ),
            )
        })
}

fn page(page: anyhow::Result<crate::feeds::Page>) -> Response {
    match page {
        Ok(page) => (
            [(header::CONTENT_TYPE, "application/x-ndjson")],
            page.body(),
        )
            .into_response(),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

/// `GET /feeds/v1/{feed}/snapshot[?as_of=TIME]`: the newest line of every
/// record, then a trailer naming the cursor to follow changes from.
async fn feed_snapshot(
    State(api): State<Api>,
    Path(feed): Path<String>,
    axum::extract::Query(given): Asked,
) -> Response {
    let feed = match feed_named(&feed) {
        Ok(feed) => feed,
        Err(refused) => return refused,
    };
    let as_of = match asked(&given, &["as_of"]) {
        Ok(values) => values[0],
        Err(why) => return error(StatusCode::BAD_REQUEST, &why),
    };
    let as_of = match as_of.map(crate::feeds::parse_time) {
        Some(None) => return error(StatusCode::BAD_REQUEST, "as_of is a date or a time"),
        Some(Some(time)) => Some(time),
        None => None,
    };
    let now = helios_types::now_micros();
    page(api.core.feeds.snapshot(feed, as_of, now).await)
}

/// `GET /feeds/v1/{feed}/changes?after=CURSOR[&limit=N]`: the lines after
/// a cursor, in order, then a trailer saying whether there are more.
async fn feed_changes(
    State(api): State<Api>,
    Path(feed): Path<String>,
    axum::extract::Query(given): Asked,
) -> Response {
    let feed = match feed_named(&feed) {
        Ok(feed) => feed,
        Err(refused) => return refused,
    };
    let (after, limit) = match asked(&given, &["after", "limit"]) {
        Ok(values) => (values[0], values[1]),
        Err(why) => return error(StatusCode::BAD_REQUEST, &why),
    };
    let most = crate::feeds::MOST_LINES;
    let Some(after) = after else {
        return error(
            StatusCode::BAD_REQUEST,
            "after: a cursor, or 0 for everything",
        );
    };
    let Some(after) = after.parse::<i64>().ok().filter(|after| *after >= 0) else {
        return error(
            StatusCode::BAD_REQUEST,
            "after is a cursor a trailer gave, or 0",
        );
    };
    let limit = match limit.map(|limit| limit.parse::<usize>()) {
        None => most,
        Some(Ok(limit)) if (1..=most).contains(&limit) => limit,
        Some(_) => {
            return error(
                StatusCode::BAD_REQUEST,
                &format!("limit is from 1 to {most}"),
            );
        }
    };
    page(api.core.feeds.changes(feed, after, limit).await)
}

/// `POST /v1/query`: one SQL statement, as `{"sql": "..."}` or as the body
/// itself. Rows come back as JSON Lines. The headers say whether the result
/// was cut short by a limit.
async fn query(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    let sql = if is_json {
        match serde_json::from_slice::<QueryRequest>(&body) {
            Ok(request) => request.sql,
            Err(_) => return error(StatusCode::BAD_REQUEST, r#"expected {"sql": "..."}"#),
        }
    } else {
        match String::from_utf8(body.to_vec()) {
            Ok(sql) => sql,
            Err(_) => return error(StatusCode::BAD_REQUEST, "the query is not UTF-8"),
        }
    };
    let asker = Asker::by(&who, crate::queries::HTTP);
    match run_sql(&api, &asker, &sql, api.limits.max_rows).await {
        Err(NotRun::Busy) => {
            let mut response = error(StatusCode::TOO_MANY_REQUESTS, "too many queries running");
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, "1".parse().unwrap());
            response
        }
        Err(NotRun::OutOfTime) => error(StatusCode::GATEWAY_TIMEOUT, "the query ran out of time"),
        Err(NotRun::Refused(why)) => error(StatusCode::FORBIDDEN, &why),
        // What went wrong is nearly always the query, and the message says how.
        Err(NotRun::Failed(why)) => error(StatusCode::BAD_REQUEST, &why),
        Ok(ran) => Response::builder()
            .header(header::CONTENT_TYPE, "application/x-ndjson")
            .header("x-helios-rows", ran.rows)
            .header(
                "x-helios-truncated",
                if ran.truncated { "true" } else { "false" },
            )
            .body(Body::from(ran.lines))
            .unwrap(),
    }
}

/// What a query gave: its rows as JSON Lines, how many, and whether a limit
/// cut them short.
pub(crate) struct Ran {
    pub lines: Vec<u8>,
    pub rows: usize,
    pub truncated: bool,
}

/// Why a query gave nothing.
pub(crate) enum NotRun {
    /// As many queries are running as may.
    Busy,
    OutOfTime,
    /// It reads something its asker may not, and which.
    Refused(String),
    Failed(String),
}

/// Who asks something, and by what way in.
pub(crate) struct Asker<'a> {
    pub who: &'a Who,
    /// The way in, for the record of what was asked. `None` for what
    /// Helios asks of itself, which is not recorded.
    pub via: Option<&'a str>,
}

impl<'a> Asker<'a> {
    pub fn by(who: &'a Who, via: &'a str) -> Asker<'a> {
        Asker {
            who,
            via: Some(via),
        }
    }

    /// Helios itself, working out something it was asked for another way.
    pub fn helios() -> Asker<'static> {
        Asker {
            who: &Who::Operator,
            via: None,
        }
    }

    /// Keeps that this was asked, where it is somebody's asking.
    pub fn note(
        &self,
        api: &Api,
        asked: &str,
        text: &str,
        (read, about): (Vec<String>, Vec<String>),
        (outcome, rows): (&str, Option<usize>),
        started: std::time::Instant,
    ) {
        let Some(via) = self.via else {
            return;
        };
        crate::queries::note(
            &api.core,
            crate::queries::Asked {
                who: self.who,
                via,
                asked,
                text,
                read,
                about,
                outcome,
                rows,
                took_ms: started.elapsed().as_millis(),
            },
        );
    }
}

/// `403`, where somebody asks for what a dataset's rule keeps from them.
pub(crate) fn kept_from(who: &Who, known: &str) -> String {
    format!("{} may not read {known}", who.name())
}

/// Runs one SQL statement within the limits, giving at most `max_rows`,
/// as its asker may read (DESIGN 14), and keeps that it was asked.
pub(crate) async fn run_sql(
    api: &Api,
    asker: &Asker<'_>,
    sql: &str,
    max_rows: usize,
) -> Result<Ran, NotRun> {
    let started = std::time::Instant::now();
    let mut read = Vec::new();
    let ran = run_sql_as(api, asker.who, sql, max_rows, &mut read).await;
    if asker.via.is_some() {
        let ended = match &ran {
            Ok(ran) => (crate::queries::ANSWERED, Some(ran.rows)),
            Err(NotRun::Refused(_)) => (crate::queries::REFUSED, None),
            Err(_) => (crate::queries::FAILED, None),
        };
        let about = crate::queries::about_sql(&api.core.people, sql);
        asker.note(api, "query", sql, (read, about), ended, started);
    }
    ran
}

async fn run_sql_as(
    api: &Api,
    who: &Who,
    sql: &str,
    max_rows: usize,
    read: &mut Vec<String>,
) -> Result<Ran, NotRun> {
    let Ok(_permit) = api.running.clone().try_acquire_owned() else {
        return Err(NotRun::Busy);
    };
    let access = who.reads();
    let limits = &api.limits;
    let max_rows = max_rows.min(limits.max_rows);
    let run = async {
        let memory = helios_query::Limits {
            memory_bytes: Some(limits.memory_bytes),
        };
        let all = &api.core.every_event;
        let beside = [
            coverage_table(&api.core),
            sources_table(&api.sources),
            detections_table(&api.core),
            attacks_table(&api.core),
            indicators_table(&api.core),
        ];
        let asked =
            helios_query::query_as(&api.core.store, all, &beside, sql, &memory, &access).await?;
        *read = asked.read;
        let mut stream = asked.rows;
        let mut lines = Vec::new();
        let (mut rows, mut truncated) = (0usize, false);
        while let Some(batch) = stream.next().await {
            let mut batch = batch?;
            if rows + batch.num_rows() > max_rows {
                batch = batch.slice(0, max_rows - rows);
                truncated = true;
            }
            rows += batch.num_rows();
            write_jsonl(&mut lines, &batch)?;
            if lines.len() > limits.max_bytes {
                truncated = true;
            }
            if truncated {
                break;
            }
        }
        anyhow::Ok(Ran {
            lines,
            rows,
            truncated,
        })
    };
    match tokio::time::timeout(limits.timeout, run).await {
        Err(_) => Err(NotRun::OutOfTime),
        Ok(Err(e)) => Err(match e.downcast_ref::<helios_query::NotAllowed>() {
            Some(kept) => {
                *read = kept.kept.clone();
                NotRun::Refused(kept.to_string())
            }
            None => NotRun::Failed(format!("{e:#}")),
        }),
        Ok(Ok(ran)) => Ok(ran),
    }
}

/// Writes a batch as JSON Lines. Columns JSON has no form for (binary) are
/// written as hexadecimal text; a null stays null.
pub(crate) fn write_jsonl(out: &mut Vec<u8>, batch: &RecordBatch) -> anyhow::Result<()> {
    let mut fields = Vec::new();
    let mut columns = Vec::new();
    for (field, column) in batch.schema().fields().iter().zip(batch.columns()) {
        let column = match column.data_type() {
            DataType::Binary
            | DataType::LargeBinary
            | DataType::BinaryView
            | DataType::FixedSizeBinary(_) => {
                let binary = datafusion::arrow::compute::cast(column, &DataType::Binary)?;
                Arc::new(datafusion::arrow::array::StringArray::from_iter(
                    datafusion::arrow::array::AsArray::as_binary::<i32>(&binary)
                        .iter()
                        .map(|v| v.map(hex)),
                )) as _
            }
            _ => column.clone(),
        };
        fields.push(Field::new(field.name(), column.data_type().clone(), true));
        columns.push(column);
    }
    let batch = RecordBatch::try_new(Arc::new(Schema::new(fields)), columns)?;
    let mut writer = LineDelimitedWriter::new(out);
    writer.write(&batch)?;
    writer.finish()?;
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// `POST /v1/flush`: commit the buffer now. For tests and before a planned stop.
async fn flush(State(api): State<Api>) -> Response {
    match api.core.flush().await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

/// A proposal as it is listed: what it is and where it stands, without
/// what the trial found.
pub(crate) fn summary(proposal: &Proposal) -> serde_json::Value {
    json!({
        "id": proposal.id,
        "kind": proposal.kind,
        "dataset": proposal.dataset,
        "pack": proposal.pack,
        "version": proposal.version,
        "untrusted_source": proposal.source.as_ref().map(|s| s.untrusted_source.as_str()),
        "detection": proposal.detection.as_ref().map(|d| d.id.as_str()),
        "by": proposal.by,
        "state": proposal.state,
        "tier": proposal.tier,
        "why": proposal.why,
        "proposed_at": proposal.proposed_at,
        "decided_at": proposal.decided_at,
        "decided_by": proposal.decided_by,
        "applied": proposal.applied,
    })
}

/// The dataset that keeps a proposal from somebody, if one does. In full
/// a proposal holds records of the dataset it is for, and what a replay
/// found in each dataset its rule ran over.
pub(crate) fn proposal_kept_from(who: &Who, proposal: &Proposal) -> Option<String> {
    let replayed = proposal
        .detection
        .iter()
        .flat_map(|detection| {
            detection.replay["datasets"]
                .as_array()
                .into_iter()
                .flatten()
        })
        .filter_map(|one| one["dataset"].as_str());
    let own = Some(proposal.dataset.as_str()).filter(|dataset| !dataset.is_empty());
    who.kept_from(own.into_iter().chain(replayed))
        .map(str::to_string)
}

/// A proposal in full: with the trial, and the pack as text.
pub(crate) fn in_full(api: &Api, proposal: &Proposal) -> anyhow::Result<serde_json::Value> {
    let mut all = serde_json::to_value(proposal)?;
    all["pack_files"] = api.proposals.pack_text(proposal)?;
    Ok(all)
}

fn refusal(failed: Failed) -> Response {
    let status = match failed.code {
        "not_found" => StatusCode::NOT_FOUND,
        "invalid_arguments" => StatusCode::BAD_REQUEST,
        "not_waiting" | "stale" => StatusCode::CONFLICT,
        "unavailable" => StatusCode::SERVICE_UNAVAILABLE,
        "too_many_waiting" => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (
        status,
        Json(json!({ "error": failed.message, "code": failed.code })),
    )
        .into_response()
}

/// `GET /v1/proposals`: every proposal, the newest first.
async fn list_proposals(State(api): State<Api>) -> Response {
    match api.proposals.list() {
        Ok(all) => Json(all.iter().map(summary).collect::<Vec<_>>()).into_response(),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

/// `GET /v1/proposals/{id}`: one, with its trial and its pack.
async fn one_proposal(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    Path(id): Path<String>,
) -> Response {
    match api.proposals.get(&id) {
        Ok(Some(found)) if proposal_kept_from(&who, &found).is_some() => {
            let known = proposal_kept_from(&who, &found).unwrap_or_default();
            error(StatusCode::FORBIDDEN, &kept_from(&who, &known))
        }
        Ok(Some(found)) => match in_full(&api, &found) {
            Ok(all) => Json(all).into_response(),
            Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
        },
        Ok(None) => error(StatusCode::NOT_FOUND, "there is no such proposal"),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    /// Who decides, as they name themselves.
    by: String,
    #[serde(default)]
    note: String,
}

async fn decide(api: Api, id: String, body: Bytes, accept: bool) -> Response {
    let Ok(decision) = serde_json::from_slice::<Decision>(&body) else {
        return error(
            StatusCode::BAD_REQUEST,
            r#"expected {"by": "who decides", "note": "why"}"#,
        );
    };
    match api
        .proposals
        .decide(&api, &id, accept, &decision.by, &decision.note)
        .await
    {
        Ok(decided) => {
            crate::agentwork::publish(&api).await;
            Json(summary(&decided)).into_response()
        }
        Err(failed) => refusal(failed),
    }
}

/// `POST /v1/proposals/{id}/accept`: a person's yes. The pack is put among
/// the packs, and records go by it from then on.
async fn accept(State(api): State<Api>, Path(id): Path<String>, body: Bytes) -> Response {
    decide(api, id, body, true).await
}

/// `POST /v1/proposals/{id}/reject`: a person's no.
async fn reject(State(api): State<Api>, Path(id): Path<String>, body: Bytes) -> Response {
    decide(api, id, body, false).await
}

/// `GET /v1/detections`: every rule the packs hold, and whether it runs.
async fn detections(State(api): State<Api>) -> Response {
    // What became of the cases each had a part in: the main measure of
    // whether a detection earns its place (DESIGN 9.5).
    let disposed = match api.core.cases.disposed().await {
        Ok(disposed) => disposed,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    Json(json!({ "detections": api.core.detections.list(), "disposed": disposed })).into_response()
}

/// `GET /v1/attacks`: every planted attack the packs hold, and the
/// detections that see it.
async fn attacks(State(api): State<Api>) -> Response {
    Json(json!({ "attacks": api.core.detections.attacks() })).into_response()
}

/// `POST /v1/derivations/{pack}/{name}/replay`: the derivation run over
/// what is stored, and what it makes set beside what its table holds
/// (DESIGN 6.3). Nothing is written.
async fn rederive(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    Path((pack, name)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let (asked, from, to) = match ReplayAsked::read(&body) {
        Ok(read) => read,
        Err(response) => return response,
    };
    let id = format!("{pack}/{name}");
    let Some(kept) = api.core.derivations.kept(&id) else {
        return error(
            StatusCode::NOT_FOUND,
            &format!("no pack has a derivation {id}"),
        );
    };
    let derivation = asked.derivation.as_deref();
    let happened = asked.as_it_happened;
    match crate::rederive::rederive(&api, &who, &kept, derivation, happened, from, to).await {
        Ok(report) => Json(report).into_response(),
        Err(why) => not_replayed(why),
    }
}

/// What taking history in is asked with.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackfillAsked {
    /// The event times to cover, as RFC 3339: from this, to before that.
    from: String,
    to: String,
    /// Who asks. Whoever writes must say.
    #[serde(default)]
    by: String,
    #[serde(default)]
    note: String,
    /// Whether to write what is made. Where not, it is only said.
    #[serde(default = "yes")]
    write: bool,
}

fn yes() -> bool {
    true
}

/// `POST /v1/derivations/{pack}/{name}/backfill`: the derivation run over
/// what is stored as it happened, and what it makes that its table does
/// not hold written there (DESIGN 6.7).
async fn backfill(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    Path((pack, name)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let expected = || {
        error(
            StatusCode::BAD_REQUEST,
            r#"expected {"from": "2026-12-01T00:00:00Z", "to": "2026-12-02T00:00:00Z", "by": "who asks", "note": "why", "write": true}"#,
        )
    };
    let Ok(asked) = serde_json::from_slice::<BackfillAsked>(&body) else {
        return expected();
    };
    let micros = |text: &str| {
        chrono::DateTime::parse_from_rfc3339(text)
            .ok()
            .map(|time| time.timestamp_micros())
    };
    let (Some(from), Some(to)) = (micros(&asked.from), micros(&asked.to)) else {
        return expected();
    };
    if asked.write && asked.by.trim().is_empty() {
        return error(
            StatusCode::BAD_REQUEST,
            "who takes history in must be said: it is written, and kept that it was",
        );
    }
    let id = format!("{pack}/{name}");
    let Some(kept) = api.core.derivations.kept(&id) else {
        return error(
            StatusCode::NOT_FOUND,
            &format!("no pack has a derivation {id}"),
        );
    };
    let by = who.by(asked.by.trim());
    let asked = crate::history::Asked {
        by: &by,
        note: asked.note.trim(),
        write: asked.write,
        from,
        to,
    };
    match crate::history::backfill(&api, &who, &kept, &asked).await {
        Ok(loaded) => Json(loaded).into_response(),
        Err(why) => not_replayed(why),
    }
}

/// `GET /v1/backfills`: what history has been taken in: which derivation
/// over what time, who asked, and what was written.
async fn backfills(State(api): State<Api>, Extension(who): Extension<Who>) -> Response {
    Json(json!({ "backfills": crate::history::listed(&api, &who) })).into_response()
}

/// `GET /v1/derivations`: every derivation the packs have, whether it is
/// running, and what has become of the events it read.
async fn derivations(State(api): State<Api>) -> Response {
    Json(json!({ "derivations": api.core.derivations.list() })).into_response()
}

/// `POST /v1/detections/{pack}/{rule}/enable`: a person turns a detection
/// on, as the text it now is. It makes signals and tells nobody.
async fn enable(
    State(api): State<Api>,
    Path((pack, rule)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    switch(api, format!("{pack}/{rule}"), body, true).await
}

/// `POST /v1/detections/{pack}/{rule}/disable`: a person turns one off.
async fn disable(
    State(api): State<Api>,
    Path((pack, rule)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    switch(api, format!("{pack}/{rule}"), body, false).await
}

async fn switch(api: Api, id: String, body: Bytes, on: bool) -> Response {
    let Ok(decision) = serde_json::from_slice::<Decision>(&body) else {
        return error(
            StatusCode::BAD_REQUEST,
            r#"expected {"by": "who decides", "note": "why"}"#,
        );
    };
    if decision.by.trim().is_empty() {
        return error(StatusCode::BAD_REQUEST, "who decides must be said");
    }
    // Between two segments, and not while the packs are being read again:
    // what runs is compiled for the tables there are.
    let _held = api.core.gate.lock().await;
    let now = helios_types::now_micros();
    let decided = api
        .core
        .detections
        .decide(&id, on, &decision.by, &decision.note, now);
    match decided {
        Ok(listed) => Json(listed).into_response(),
        Err(crate::detect::Refused::Unknown) => error(
            StatusCode::NOT_FOUND,
            &format!("no pack has a detection {id}"),
        ),
        Err(crate::detect::Refused::Cannot(why)) => error(StatusCode::CONFLICT, &why),
        Err(crate::detect::Refused::Failed(e)) => {
            error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}"))
        }
    }
}

/// What a replay is asked for.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayAsked {
    /// The event times to cover, as RFC 3339: from this, to before that.
    from: String,
    to: String,
    /// Who asks, for a detection of a pack, where the replay is kept.
    #[serde(default)]
    by: String,
    /// The rule, where it is not one of a pack's.
    #[serde(default)]
    rule: Option<String>,
    /// For a derivation: the text to run in place of the pack's.
    #[serde(default)]
    derivation: Option<String>,
    /// For a derivation: whether its events are taken as they happened,
    /// as history is taken in, and not as they were received.
    #[serde(default)]
    as_it_happened: bool,
}

impl ReplayAsked {
    fn read(body: &Bytes) -> Result<(Self, i64, i64), Response> {
        let expected = || {
            error(
                StatusCode::BAD_REQUEST,
                r#"expected {"from": "2026-12-30T00:00:00Z", "to": "2026-12-31T00:00:00Z", "by": "who asks"}"#,
            )
        };
        let asked: ReplayAsked = serde_json::from_slice(body).map_err(|_| expected())?;
        let micros = |text: &str| {
            chrono::DateTime::parse_from_rfc3339(text)
                .map(|time| time.timestamp_micros())
                .map_err(|_| expected())
        };
        let (from, to) = (micros(&asked.from)?, micros(&asked.to)?);
        Ok((asked, from, to))
    }
}

fn not_replayed(why: crate::replay::NotReplayed) -> Response {
    use crate::replay::NotReplayed;
    match why {
        NotReplayed::Cannot(why) => error(StatusCode::CONFLICT, &why),
        NotReplayed::Refused(why) => error(StatusCode::FORBIDDEN, &why),
        NotReplayed::Busy => {
            let mut response = error(
                StatusCode::TOO_MANY_REQUESTS,
                "as many queries are running as may",
            );
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, "1".parse().unwrap());
            response
        }
        NotReplayed::OutOfTime(why) => error(StatusCode::GATEWAY_TIMEOUT, &why),
        NotReplayed::Failed(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

/// `POST /v1/detections/{pack}/{rule}/replay`: what a detection would have
/// found in what is stored. The fact of it is kept: a detection is turned
/// on only once it has been replayed as it now is.
async fn replay_one(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    Path((pack, rule)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let (asked, from, to) = match ReplayAsked::read(&body) {
        Ok(read) => read,
        Err(response) => return response,
    };
    if asked.rule.is_some() {
        return error(
            StatusCode::BAD_REQUEST,
            "a detection of a pack is replayed as the pack has it; a rule of your own goes to /v1/replay",
        );
    }
    if asked.by.trim().is_empty() {
        return error(StatusCode::BAD_REQUEST, "who asks must be said");
    }
    let id = format!("{pack}/{rule}");
    let Some((detection, rule)) = api.core.detections.rule(&id) else {
        return error(
            StatusCode::NOT_FOUND,
            &format!("no pack has a detection {id}"),
        );
    };
    let report =
        match crate::replay::replay(&api, &who, detection.clone(), true, &rule, None, (from, to))
            .await
        {
            Ok(report) => report,
            Err(why) => return not_replayed(why),
        };
    let kept = api.core.detections.replayed(
        &id,
        crate::detect::Replayed {
            version: detection.version.clone(),
            from,
            to,
            events: report.events,
            signals: report.signals,
            by: asked.by,
            at: helios_types::now_micros(),
        },
    );
    match kept {
        Ok(()) => Json(report).into_response(),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

/// `GET /v1/patterns`: every graph pattern the packs hold, whether it
/// runs, and what it has made of the edges since start (DESIGN 9.2).
async fn patterns(State(api): State<Api>) -> Response {
    Json(json!({ "patterns": api.core.patterns.list() })).into_response()
}

/// `POST /v1/patterns/{pack}/{pattern}/enable`: a person turns a pattern
/// on, as the text it now is.
async fn enable_pattern(
    State(api): State<Api>,
    Path((pack, pattern)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    switch_pattern(api, format!("{pack}/{pattern}"), body, true).await
}

/// `POST /v1/patterns/{pack}/{pattern}/disable`: a person turns one off.
async fn disable_pattern(
    State(api): State<Api>,
    Path((pack, pattern)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    switch_pattern(api, format!("{pack}/{pattern}"), body, false).await
}

async fn switch_pattern(api: Api, id: String, body: Bytes, on: bool) -> Response {
    let Ok(decision) = serde_json::from_slice::<Decision>(&body) else {
        return error(
            StatusCode::BAD_REQUEST,
            r#"expected {"by": "who decides", "note": "why"}"#,
        );
    };
    if decision.by.trim().is_empty() {
        return error(StatusCode::BAD_REQUEST, "who decides must be said");
    }
    // Between two segments: a segment is judged by the patterns that were
    // on when it began, all of it.
    let _held = api.core.gate.lock().await;
    let now = helios_types::now_micros();
    let decided = api
        .core
        .patterns
        .decide(&id, on, &decision.by, &decision.note, now);
    match decided {
        Ok(listed) => Json(listed).into_response(),
        Err(crate::patterns::Refused::Unknown) => error(
            StatusCode::NOT_FOUND,
            &format!("no pack has a pattern {id}"),
        ),
        Err(crate::patterns::Refused::Cannot(why)) => error(StatusCode::CONFLICT, &why),
        Err(crate::patterns::Refused::Failed(e)) => {
            error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}"))
        }
    }
}

/// `GET /v1/models`: every model the packs hold, whether it runs, and
/// what it and its baseline came to when it was last tried and asked.
async fn models(State(api): State<Api>) -> Response {
    Json(json!({ "models": api.core.models.list() })).into_response()
}

/// The model a path names, if whoever asks may read what it reads: a
/// model's findings are of its dataset's events, and say who did what.
/// That they were kept from it is kept, as a query's refusal is.
fn model_for(
    api: &Api,
    who: &Who,
    (pack, model, asked): (&str, &str, &str),
) -> std::result::Result<Arc<crate::models::One>, Response> {
    let id = format!("{pack}/{model}");
    let Some(one) = api.core.models.one(&id) else {
        return Err(error(
            StatusCode::NOT_FOUND,
            &format!("no pack has a model {id}"),
        ));
    };
    // A model of the graph's edges reads the graph too.
    let mut reads = vec![one.definition.reads.clone()];
    if one.definition.kind == helios_model::Kind::Link {
        reads.push(helios_query::GRAPH.to_string());
    }
    if let Some(kept) = reads.iter().find(|read| !who.may_read(read)) {
        let kept = kept.clone();
        let read = reads;
        Asker::by(who, crate::queries::HTTP).note(
            api,
            &format!("models/{id}/{asked}"),
            "",
            (read, Vec::new()),
            (crate::queries::REFUSED, None),
            std::time::Instant::now(),
        );
        return Err(error(StatusCode::FORBIDDEN, &kept_from(who, &kept)));
    }
    Ok(one)
}

/// Keeps that a model was asked of a dataset's events, and how it went.
fn note_model(
    api: &Api,
    who: &Who,
    one: &crate::models::One,
    asked: &str,
    went: bool,
    started: std::time::Instant,
) {
    let outcome = match went {
        true => crate::queries::ANSWERED,
        false => crate::queries::FAILED,
    };
    Asker::by(who, crate::queries::HTTP).note(
        api,
        &format!("models/{}/{asked}", one.detection.id),
        "",
        (vec![one.definition.reads.clone()], Vec::new()),
        (outcome, None),
        started,
    );
}

/// `POST /v1/models/{pack}/{model}/try`: what a model and its baseline
/// would each have said of what was done over the last while, by what is
/// stored. No signal is made. The fact of it is kept: a model can be
/// turned on only once it has been tried as it now is.
async fn try_model(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    Path((pack, model)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    #[derive(Deserialize)]
    struct Asked {
        #[serde(default)]
        by: String,
        /// How far back is judged, in seconds. A week, if not given.
        #[serde(default)]
        back_seconds: Option<i64>,
    }
    let asked = match serde_json::from_slice::<Asked>(&body) {
        Ok(asked) if !asked.by.trim().is_empty() => asked,
        _ => {
            return error(
                StatusCode::BAD_REQUEST,
                r#"expected {"by": "who asks", "back_seconds": 604800}"#,
            );
        }
    };
    let one = match model_for(&api, &who, (&pack, &model, "try")) {
        Ok(one) => one,
        Err(refused) => return refused,
    };
    let back = match asked.back_seconds {
        None => crate::models::TRIED_BACK,
        Some(seconds) if (60..=366 * 86_400).contains(&seconds) => seconds * 1_000_000,
        Some(_) => {
            return error(
                StatusCode::BAD_REQUEST,
                "back_seconds is from a minute to a year",
            );
        }
    };
    let started = std::time::Instant::now();
    let tried = api.core.try_model(&one, back, &asked.by).await;
    note_model(&api, &who, &one, "try", tried.is_ok(), started);
    match tried {
        Ok(tried) => Json(tried).into_response(),
        Err(e) => error(StatusCode::CONFLICT, &format!("{e:#}")),
    }
}

/// `POST /v1/models/{pack}/{model}/enable`: a person turns a model on.
async fn enable_model(
    State(api): State<Api>,
    Path((pack, model)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    switch_model(api, format!("{pack}/{model}"), body, true).await
}

/// `POST /v1/models/{pack}/{model}/disable`: a person turns one off.
async fn disable_model(
    State(api): State<Api>,
    Path((pack, model)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    switch_model(api, format!("{pack}/{model}"), body, false).await
}

async fn switch_model(api: Api, id: String, body: Bytes, on: bool) -> Response {
    let Ok(decision) = serde_json::from_slice::<Decision>(&body) else {
        return error(
            StatusCode::BAD_REQUEST,
            r#"expected {"by": "who decides", "note": "why"}"#,
        );
    };
    if decision.by.trim().is_empty() {
        return error(StatusCode::BAD_REQUEST, "who decides must be said");
    }
    let now = helios_types::now_micros();
    let decided = api
        .core
        .models
        .decide(&id, on, &decision.by, &decision.note, now);
    match decided {
        Ok(listed) => Json(listed).into_response(),
        Err(crate::models::Refused::Unknown) => {
            error(StatusCode::NOT_FOUND, &format!("no pack has a model {id}"))
        }
        Err(crate::models::Refused::Cannot(why)) => error(StatusCode::CONFLICT, &why),
        Err(crate::models::Refused::Failed(e)) => {
            error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}"))
        }
    }
}

/// `POST /v1/models/{pack}/{model}/run`: asks a model now, whenever it
/// was last asked, as the clock would: what it says of somebody it has
/// found nothing of for a day is a signal. It must be on.
async fn run_model(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    Path((pack, model)): Path<(String, String)>,
) -> Response {
    let one = match model_for(&api, &who, (&pack, &model, "run")) {
        Ok(one) => one,
        Err(refused) => return refused,
    };
    let id = &one.detection.id;
    if !api.core.models.is_on(&one) {
        return error(
            StatusCode::CONFLICT,
            &format!("{id} is not on. `helios model try {id}` shows what it would say"),
        );
    }
    let started = std::time::Instant::now();
    let ran = api
        .core
        .run_model(one.clone(), helios_types::now_micros())
        .await;
    note_model(&api, &who, &one, "run", ran.is_ok(), started);
    match ran {
        Ok(ran) => Json(ran).into_response(),
        Err(e) => error(StatusCode::CONFLICT, &format!("{e:#}")),
    }
}

/// `POST /v1/patterns/{pack}/{pattern}/try`: what a pattern would have
/// found in the edges that are stored. The fact of it is kept: a pattern
/// is turned on only once it has been tried as it now is.
///
/// Each edge told of in the time asked about is judged against the graph
/// as it is now. A pattern's questions look back from the edge, so what it
/// is answered is what it would have been answered then, but for two
/// things: edges old enough to be kept by the hour or the day answer
/// approximately, and what came later counts toward how many others an
/// entity has had to do with.
async fn try_pattern(
    State(api): State<Api>,
    Path((pack, pattern)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let id = format!("{pack}/{pattern}");
    let Some(one) = api.core.patterns.one(&id) else {
        return error(
            StatusCode::NOT_FOUND,
            &format!("no pack has a pattern {id}"),
        );
    };
    if one.pattern.schedule.is_some() {
        return try_scheduled(&api, &id, one, &body).await;
    }
    let (asked, from, to) = match ReplayAsked::read(&body) {
        Ok(read) => read,
        Err(response) => return response,
    };
    if asked.rule.is_some() {
        return error(
            StatusCode::BAD_REQUEST,
            "a pattern is tried as its pack has it",
        );
    }
    if asked.by.trim().is_empty() {
        return error(StatusCode::BAD_REQUEST, "who asks must be said");
    }
    if from >= to {
        return error(StatusCode::BAD_REQUEST, "from is before to");
    }
    let trial = match tried(&api, one.clone(), from, to).await {
        Ok(trial) => trial,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    let kept = api.core.patterns.tried(
        &id,
        crate::patterns::Tried {
            version: one.detection.version.clone(),
            from,
            to,
            edges: trial.edges,
            found: trial.found,
            unknown: trial.unknown,
            failed: trial.failed,
            by: asked.by,
            at: helios_types::now_micros(),
        },
    );
    if let Err(e) = kept {
        return error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}"));
    }
    Json(json!({
        "pattern": id,
        "version": one.detection.version,
        "edges": trial.edges,
        "found": trial.found,
        "unknown": trial.unknown,
        "why_unknown": trial.why_unknown,
        "failed": trial.failed,
        "failure": trial.failure,
        "stopped_at": trial.stopped.then_some(crate::patterns::MOST_TRIED),
        "examples": trial.examples,
    }))
    .into_response()
}

/// Tries a pattern on a schedule: asks it now about every ring or entity
/// it is about, and shows what it finds. No signal is made. The times a
/// trial of edges is given are not read: it looks back as far as it says.
async fn try_scheduled(
    api: &Api,
    id: &str,
    one: Arc<crate::patterns::One>,
    body: &Bytes,
) -> Response {
    #[derive(Deserialize)]
    struct Asked {
        #[serde(default)]
        by: String,
    }
    let by = match serde_json::from_slice::<Asked>(body) {
        Ok(asked) if !asked.by.trim().is_empty() => asked.by,
        _ => return error(StatusCode::BAD_REQUEST, r#"expected {"by": "who asks"}"#),
    };
    let Some(schedule) = one.pattern.schedule else {
        return error(StatusCode::CONFLICT, "the pattern is on no schedule");
    };
    let now = helios_types::now_micros();
    let asking = match api.core.ask_about_all(one.clone(), now, false).await {
        Ok(asking) => asking,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    let kept = api.core.patterns.tried(
        id,
        crate::patterns::Tried {
            version: one.detection.version.clone(),
            from: now - schedule.over,
            to: now,
            edges: asking.asked,
            found: asking.said.len() as u64,
            unknown: 0,
            failed: asking.failed,
            by,
            at: now,
        },
    );
    if let Err(e) = kept {
        return error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}"));
    }
    let examples: Vec<serde_json::Value> = asking
        .said
        .iter()
        .take(20)
        .map(|said| json!({"about": said.entities.first(), "entities": said.entities, "found": said.said}))
        .collect();
    Json(json!({
        "pattern": id,
        "version": one.detection.version,
        "about": schedule.about.as_str(),
        "asked": asking.asked,
        "found": asking.said.len(),
        "failed": asking.failed,
        "failure": asking.failure,
        "more_than": asking.more.then_some(helios_graph::pattern::MOST_ABOUT),
        "examples": examples,
    }))
    .into_response()
}

/// `POST /v1/patterns/{pack}/{pattern}/run`: asks a pattern on a schedule
/// now, whenever it was last asked, as its schedule would: what it finds
/// that it did not find the last time is signals. It must be on.
async fn run_pattern(
    State(api): State<Api>,
    Path((pack, pattern)): Path<(String, String)>,
) -> Response {
    let id = format!("{pack}/{pattern}");
    let Some(one) = api.core.patterns.one(&id) else {
        return error(
            StatusCode::NOT_FOUND,
            &format!("no pack has a pattern {id}"),
        );
    };
    if one.pattern.schedule.is_none() {
        return error(
            StatusCode::CONFLICT,
            &format!("{id} is asked of each edge as it is told of, and on no schedule"),
        );
    }
    if !api.core.patterns.is_on(&one) {
        return error(
            StatusCode::CONFLICT,
            &format!("{id} is not on. `helios pattern try {id}` shows what it would find"),
        );
    }
    match api
        .core
        .run_scheduled(one, helios_types::now_micros())
        .await
    {
        Ok(ran) => Json(ran).into_response(),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

/// Reads the edges told of in a time and tries a pattern on each, a few
/// hundred at a time so that the graph is never held for long.
async fn tried(
    api: &Api,
    one: Arc<crate::patterns::One>,
    from: i64,
    to: i64,
) -> anyhow::Result<crate::patterns::Trial> {
    use futures::StreamExt;
    let sql = format!(
        "SELECT * FROM {} WHERE time >= to_timestamp_micros({from}) \
         AND time < to_timestamp_micros({to}) ORDER BY time",
        helios_graph::EDGES
    );
    let mut stream = helios_query::query(
        &api.core.store,
        &api.core.every_event,
        &sql,
        &Default::default(),
    )
    .await?;
    let mut trial = crate::patterns::Trial::default();
    while let Some(batch) = stream.next().await {
        let (rows, _) = helios_graph::rows(&batch?).map_err(|why| anyhow::anyhow!(why))?;
        let (core, one) = (api.core.clone(), one.clone());
        trial = tokio::task::spawn_blocking(move || {
            for rows in rows.chunks(256) {
                core.nomos.with_estate(|estate| {
                    core.graph
                        .with(|graph| one.try_on(rows, graph, estate, &mut trial))
                });
            }
            trial
        })
        .await?;
        if trial.stopped {
            break;
        }
    }
    Ok(trial)
}

/// `POST /v1/replay`: the same for a rule given as text, which is in no
/// pack. Nothing of it is kept.
async fn replay_rule(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    body: Bytes,
) -> Response {
    let (asked, from, to) = match ReplayAsked::read(&body) {
        Ok(read) => read,
        Err(response) => return response,
    };
    let Some(text) = asked.rule else {
        return error(StatusCode::BAD_REQUEST, "the rule to replay must be given");
    };
    let rule = match helios_detect::parse(&text) {
        Ok(mut rules) if rules.len() == 1 => rules.remove(0),
        Ok(rules) => {
            return error(
                StatusCode::BAD_REQUEST,
                &format!(
                    "one rule is replayed at a time, and this is {}",
                    rules.len()
                ),
            );
        }
        Err(why) => return error(StatusCode::BAD_REQUEST, &why),
    };
    let detection = Arc::new(helios_detect::Detection::of(
        "a rule in no pack".to_string(),
        &text,
        &rule,
    ));
    match crate::replay::replay(&api, &who, detection, false, &rule, None, (from, to)).await {
        Ok(report) => Json(report).into_response(),
        Err(why) => not_replayed(why),
    }
}

/// The table `detections`: the rules the packs hold, and whether each runs.
pub(crate) fn detections_table(core: &Arc<Core>) -> helios_query::Reckoned {
    let core = core.clone();
    helios_query::Reckoned {
        name: "detections".to_string(),
        schema: crate::detect::schema(),
        rows: Arc::new(move || crate::detect::table(&core.detections.list())),
    }
}

/// The table `attacks`: the planted attacks the packs hold, and which
/// detections see each.
pub(crate) fn attacks_table(core: &Arc<Core>) -> helios_query::Reckoned {
    let core = core.clone();
    helios_query::Reckoned {
        name: "attacks".to_string(),
        schema: crate::detect::attacks_schema(),
        rows: Arc::new(move || crate::detect::attacks_table(&core.detections.attacks())),
    }
}

/// The table `indicators`: what somebody says is bad, to be joined to
/// events by a query (DESIGN 9.4).
pub(crate) fn indicators_table(core: &Arc<Core>) -> helios_query::Reckoned {
    let core = core.clone();
    helios_query::Reckoned {
        name: crate::indicators::TABLE.to_string(),
        schema: crate::indicators::schema(),
        rows: Arc::new(move || core.indicators.table()),
    }
}

/// An indicator as the API gives it, with whether it is held bad now.
fn indicator_json(one: &helios_detect::indicator::Indicator, now: i64) -> serde_json::Value {
    let mut said = one.as_json();
    said["held_now"] = one.held_at(now).into();
    said
}

/// `POST /v1/indicators?source=...`: indicators to look for from now, a
/// line each, as JSON or a value alone. `source`, `kind` and `level` say
/// what a line does not. What is known already is said as it now is.
/// What is stored is then searched for those that are new or cover more
/// than they did (`lookback`): `to_search_for` says how many.
async fn learn_indicators(State(api): State<Api>, asked: Asked, body: Bytes) -> Response {
    use helios_detect::indicator;
    let Ok(text) = String::from_utf8(body.to_vec()) else {
        return error(StatusCode::BAD_REQUEST, "the indicators are not UTF-8");
    };
    let given = |name: &str| {
        asked
            .0
            .iter()
            .find(|(asked, _)| asked == name)
            .map(|(_, value)| value.as_str())
    };
    let kind = match given("kind").map(|kind| (kind, indicator::Kind::parse(kind))) {
        None => None,
        Some((_, Some(kind))) => Some(kind),
        Some((kind, None)) => {
            return error(
                StatusCode::BAD_REQUEST,
                &format!("{kind} is not a kind: one is address, domain, hash or certificate"),
            );
        }
    };
    let level = match given("level").map(|level| (level, indicator::level(level))) {
        None => helios_detect::sigma::Level::Medium,
        Some((_, Some(level))) => level,
        Some((level, None)) => {
            return error(
                StatusCode::BAD_REQUEST,
                &format!(
                    "{level} is not a level: one is informational, low, medium, high or critical"
                ),
            );
        }
    };
    let defaults = indicator::Defaults {
        source: given("source").unwrap_or("").to_string(),
        kind,
        level,
        now: helios_types::now_micros(),
    };
    let (read, not_read, refused) = match indicator::read(&text, &defaults) {
        Ok(read) => read,
        Err(why) => return error(StatusCode::BAD_REQUEST, &why),
    };
    let count = read.len();
    match api.core.indicators.learn(read).await {
        Ok(learned) => Json(json!({
            "read": count,
            "new": learned.new,
            "changed": learned.changed,
            "same": learned.same,
            "to_search_for": learned.to_search_for,
            "not_read": not_read,
            "refused": refused,
            "held": api.core.indicators.len(),
        }))
        .into_response(),
        Err(e) => error(StatusCode::CONFLICT, &format!("{e:#}")),
    }
}

/// `GET /v1/indicators`: the indicators held, the most lately learned of
/// first; of a `kind` or from a `source`; or, with `value`, those that
/// mark it, which for an address are also those of each network it is in.
async fn indicators(State(api): State<Api>, asked: Asked) -> Response {
    use helios_detect::indicator;
    let given = |name: &str| {
        asked
            .0
            .iter()
            .find(|(asked, _)| asked == name)
            .map(|(_, value)| value.as_str())
    };
    let kind = match given("kind").map(|kind| (kind, indicator::Kind::parse(kind))) {
        None => None,
        Some((_, Some(kind))) => Some(kind),
        Some((kind, None)) => {
            return error(
                StatusCode::BAD_REQUEST,
                &format!("{kind} is not a kind: one is address, domain, hash or certificate"),
            );
        }
    };
    let now = helios_types::now_micros();
    let held = &api.core.indicators;
    if let Some(value) = given("value") {
        let kind = kind.unwrap_or_else(|| indicator::guess(value));
        let found: Vec<serde_json::Value> = held
            .of(kind, value)
            .iter()
            .map(|one| indicator_json(one, now))
            .collect();
        return Json(json!({ "value": value, "kind": kind.as_str(), "indicators": found }))
            .into_response();
    }
    let most = given("most")
        .and_then(|most| most.parse().ok())
        .unwrap_or(100);
    let (listed, more) = held.list(kind, given("source"), most);
    let listed: Vec<serde_json::Value> =
        listed.iter().map(|one| indicator_json(one, now)).collect();
    Json(json!({ "indicators": listed, "more": more, "held": held.stats(now) })).into_response()
}

#[derive(Deserialize)]
struct NoLongerHeld {
    value: String,
    #[serde(default)]
    kind: Option<String>,
    /// Who no longer holds it bad. Everyone who did, where not given.
    #[serde(default)]
    source: Option<String>,
    /// From when, as RFC 3339. Now, where not given.
    #[serde(default)]
    at: Option<String>,
}

/// `POST /v1/indicators/withdraw`: a value is no longer held bad. It is
/// given an end and not deleted: an event from before still names it.
async fn withdraw_indicator(State(api): State<Api>, body: Bytes) -> Response {
    use helios_detect::indicator;
    let Ok(asked) = serde_json::from_slice::<NoLongerHeld>(&body) else {
        return error(
            StatusCode::BAD_REQUEST,
            r#"expected {"value": "203.0.113.9", "kind": "address", "source": "who held it bad", "at": "2026-12-31T00:00:00Z"}, of which only the value must be there"#,
        );
    };
    let kind = match asked.kind.as_deref() {
        None => indicator::guess(&asked.value),
        Some(kind) => match indicator::Kind::parse(kind) {
            Some(kind) => kind,
            None => {
                return error(
                    StatusCode::BAD_REQUEST,
                    &format!("{kind} is not a kind: one is address, domain, hash or certificate"),
                );
            }
        },
    };
    let value = match indicator::normal(kind, &asked.value) {
        Ok(value) => value,
        Err(why) => return error(StatusCode::BAD_REQUEST, &why),
    };
    let at = match asked.at.as_deref() {
        None => helios_types::now_micros(),
        Some(at) => match chrono::DateTime::parse_from_rfc3339(at) {
            Ok(at) => at.timestamp_micros(),
            Err(_) => {
                return error(
                    StatusCode::BAD_REQUEST,
                    &format!("at is {at:?}, which is not a time as RFC 3339"),
                );
            }
        },
    };
    match api
        .core
        .indicators
        .withdraw(kind, &value, asked.source.as_deref(), at)
        .await
    {
        Ok(0) => error(
            StatusCode::NOT_FOUND,
            &format!(
                "no indicator that is still held is the {} {value}",
                kind.as_str()
            ),
        ),
        Ok(ended) => {
            Json(json!({ "kind": kind.as_str(), "value": value, "ended": ended })).into_response()
        }
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

/// The table `coverage`: who is being heard from, as of the moment it is
/// read (DESIGN 9.6).
pub(crate) fn coverage_table(core: &Arc<Core>) -> helios_query::Reckoned {
    let core = core.clone();
    helios_query::Reckoned {
        name: "coverage".to_string(),
        schema: crate::coverage::schema(),
        rows: Arc::new(move || {
            let (_, rows) = core.coverage.report(helios_types::now_micros());
            crate::coverage::table(&rows)
        }),
    }
}

/// The table `sources`: the sources somebody has described.
pub(crate) fn sources_table(sources: &Arc<crate::sources::Sources>) -> helios_query::Reckoned {
    let sources = sources.clone();
    helios_query::Reckoned {
        name: "sources".to_string(),
        schema: crate::sources::schema(),
        rows: Arc::new(move || crate::sources::table(&sources.all())),
    }
}

/// `GET /v1/sources`: the sources somebody has described.
async fn sources(State(api): State<Api>) -> Response {
    Json(api.sources.all()).into_response()
}

/// `GET /v1/agents`: the roles, what each is told and may call, and how
/// they are run here.
async fn agents(State(api): State<Api>) -> Response {
    Json(crate::agents::described(api.agents.as_deref())).into_response()
}

fn no_agents() -> Response {
    refusal(crate::tools::failed(
        "unavailable",
        "this Helios was started without agents: see `helios serve --agents`",
    ))
}

/// The most runs listed at once.
const MOST_RUNS_LISTED: usize = 200;

/// `GET /v1/agents/runs`: the newest runs, the newest first.
async fn list_runs(State(api): State<Api>, Extension(who): Extension<Who>) -> Response {
    let Some(agents) = &api.agents else {
        return Json(json!([])).into_response();
    };
    match agents.newest(MOST_RUNS_LISTED) {
        Ok(all) => {
            // A run that read a case is read by whoever may read the case.
            let mut shown = Vec::new();
            for kept in &all {
                let theirs = match kept.case {
                    Some(case) => may_decide(&api, &who, case).await.is_ok(),
                    None => true,
                };
                if theirs && run_is_theirs(&api, &who, kept) {
                    shown.push(crate::agents::summary(kept));
                }
            }
            Json(shown).into_response()
        }
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

/// Whether a run is one somebody may read, by what it may have read
/// (DESIGN 14). A run holds everything it was told. Where datasets have
/// rules, a person reads the runs they asked for, which read as they do;
/// a run anybody else asked for, or Helios started, read what they might
/// not.
fn run_is_theirs(api: &Api, who: &Who, kept: &crate::agents::Kept) -> bool {
    match who {
        Who::Person(person) if api.core.people.has_rules() => {
            kept.asked_by.as_deref() == Some(person.name.as_str())
        }
        _ => true,
    }
}

/// `GET /v1/agents/runs/{id}`: one run, with everything it asked and was
/// told.
async fn one_run(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    Path(id): Path<String>,
) -> Response {
    let Some(agents) = &api.agents else {
        return error(StatusCode::NOT_FOUND, "there is no such run");
    };
    match agents.get(&id) {
        Ok(Some(kept)) => {
            if let Some(case) = kept.case
                && may_decide(&api, &who, case).await.is_err()
            {
                return error(StatusCode::NOT_FOUND, "there is no such run");
            }
            if !run_is_theirs(&api, &who, &kept) {
                return error(StatusCode::NOT_FOUND, "there is no such run");
            }
            Json(kept).into_response()
        }
        Ok(None) => error(StatusCode::NOT_FOUND, "there is no such run"),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunAsked {
    role: String,
    /// For every role but triage. The tuning role may leave it out.
    dataset: Option<String>,
    source: Option<String>,
    /// For the detection role: what to go by.
    brief: Option<String>,
    /// For the triage role: the case to read.
    case: Option<i64>,
    /// For the tuning role: the detection whose cases to read.
    detection: Option<String>,
}

/// `POST /v1/agents/runs`: a person asks for a run. It is started and goes
/// on behind; the answer is what to ask after it by.
async fn start_run(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    body: Bytes,
) -> Response {
    let Ok(asked) = serde_json::from_slice::<RunAsked>(&body) else {
        return error(
            StatusCode::BAD_REQUEST,
            r#"expected {"role": "schema", "dataset": "..."}, {"role": "onboarding", "dataset": "...", "source": "..."}, {"role": "detection", "dataset": "...", "brief": "..."}, {"role": "triage", "case": 1} or {"role": "tuning", "detection": "pack/rule"}"#,
        );
    };
    let Some(agents) = &api.agents else {
        return no_agents();
    };
    let Some(role) = helios_agents::role(&asked.role) else {
        return error(
            StatusCode::BAD_REQUEST,
            "the roles are onboarding, schema, detection, triage and tuning",
        );
    };
    // A dataset is worked on for somebody who may read it themselves.
    if let Some(dataset) = asked.dataset.as_deref()
        && !who.may_read(dataset)
    {
        return error(StatusCode::FORBIDDEN, &kept_from(&who, dataset));
    }
    // A case is read for somebody who may read it themselves.
    if let Some(case) = asked.case
        && let Err(answer) = may_decide(&api, &who, case).await
    {
        return answer;
    }
    // Only an open case is read: a closed one has been answered.
    if let (crate::agents::TRIAGE, Some(case)) = (role.name, asked.case) {
        match api.core.cases.one(case).await {
            Ok(Some(found)) if found["state"] == "open" => {}
            Ok(Some(_)) => {
                return error(
                    StatusCode::CONFLICT,
                    &format!("case {case} is not open, and only an open case is assessed"),
                );
            }
            Ok(None) => return error(StatusCode::NOT_FOUND, &format!("there is no case {case}")),
            Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
        }
    }
    let task = crate::agents::Task {
        role: role.name,
        dataset: asked.dataset.unwrap_or_default(),
        source: asked.source,
        reason: "a person asked for this run".to_string(),
        brief: asked.brief,
        case: asked.case,
        detection: asked.detection,
    };
    match agents.start_for(&api, task, crate::agents::ASKED, who) {
        Ok(kept) => (StatusCode::ACCEPTED, Json(crate::agents::summary(&kept))).into_response(),
        Err(failed) => refusal(failed),
    }
}

/// `SELECT * FROM coverage`, for whoever would rather not write SQL.
async fn coverage(State(api): State<Api>) -> Response {
    let (_, rows) = api.core.coverage.report(helios_types::now_micros());
    let mut out = Vec::new();
    let written = crate::coverage::table(&rows).and_then(|batch| write_jsonl(&mut out, &batch));
    match written {
        Ok(()) => ([(header::CONTENT_TYPE, "application/x-ndjson")], out).into_response(),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

async fn stats(State(api): State<Api>) -> Response {
    Json(stats_json(&api).await).into_response()
}

/// What `/v1/stats` says.
pub(crate) async fn stats_json(api: &Api) -> serde_json::Value {
    let s = &api.core.stats;
    let load = |v: &std::sync::atomic::AtomicU64| v.load(Ordering::Relaxed);
    let buffered = api.core.store.buffered();
    let searched = api.core.store.skipped();
    let wal_segments = {
        let wal = api.core.wal.clone();
        tokio::task::spawn_blocking(move || wal.segments().map(|s| s.len()))
            .await
            .ok()
            .and_then(Result::ok)
    };
    let mut stats = json!({
        "ingest": api.ingest.stats().snapshot(),
        "processed_records": load(&s.processed_records),
        "parse_errors": load(&s.parse_errors),
        "buffered_rows": buffered.rows,
        "buffered_bytes": buffered.bytes,
        "wal_segments": wal_segments,
        "committed_wal_seq": api.core.store.tables().iter().filter_map(|t| t.wal_seq).max(),
        "datasets": api.core.routes.read().unwrap().counts(),
        "replayed_segments": load(&s.replayed_segments),
        "damaged_segments": load(&s.damaged_segments),
        "stepped_back": load(&s.stepped_back),
        "damaged_tables": load(&s.damaged_tables),
        "flushes": load(&s.flushes),
        "flush_failures": load(&s.flush_failures),
        "flushed_rows": load(&s.flushed_rows),
        "flushed_files": load(&s.flushed_files),
        "flushed_bytes": load(&s.flushed_bytes),
        "last_flush_millis": load(&s.last_flush_millis),
        "expired_snapshots": load(&s.expired_snapshots),
        "removed_files": load(&s.removed_files),
        "removed_bytes": load(&s.removed_bytes),
        "tidy_failures": load(&s.tidy_failures),
        "compacted_hours": load(&s.compacted_hours),
        "compacted_files_in": load(&s.compacted_files_in),
        "compacted_files_out": load(&s.compacted_files_out),
        "compacted_bytes_in": load(&s.compacted_bytes_in),
        "compacted_bytes_out": load(&s.compacted_bytes_out),
        "compaction_failures": load(&s.compaction_failures),
        "index_files_asked": load(&searched.asked),
        "index_files_skipped": load(&searched.skipped),
        "word_files_asked": load(&searched.words_asked),
        "word_files_skipped": load(&searched.words_skipped),
        "coverage_sources": load(&s.coverage_sources),
        "silent_sources": load(&s.silent_sources),
        "signals": load(&s.signals),
        "signal_failures": load(&s.signal_failures),
        "receipt_to_queryable_micros": load(&s.receipt_to_queryable_micros),
        "max_receipt_to_queryable_micros": load(&s.max_receipt_to_queryable_micros),
        "sum_receipt_to_queryable_micros": load(&s.sum_receipt_to_queryable_micros),
        "processed_segments": load(&s.processed_segments),
        "process_cpu_seconds": process_cpu_seconds(),
    });
    // This node among those that write the store, and what it has learned
    // of the others' writing.
    stats["node"] = api.core.store.node().into();
    stats["keeps_the_store"] = api.core.store.keeps().into();
    stats["refreshed_tables"] = load(&s.refreshed_tables).into();
    stats["refresh_failures"] = load(&s.refresh_failures).into();
    stats["decides"] = api.core.decides.into();
    stats["leads"] = api.core.leads.into();
    stats["detections_on"] = api.core.detections.on().len().into();
    stats["share"] = api.core.share.to_string().into();
    stats["followed_commits"] = load(&s.followed_commits).into();
    stats["followed_rows"] = load(&s.followed_rows).into();
    stats["followed_rows_read"] = load(&s.followed_rows_read).into();
    stats["parts"] = api.core.parts.load(Ordering::Relaxed).into();
    stats["follow_failures"] = load(&s.follow_failures).into();
    // More than the macro will take in one object.
    stats["derived_events"] = load(&s.derived_events).into();
    stats["feed_lines"] = load(&s.feed_lines).into();
    stats["feed_failures"] = load(&s.feed_failures).into();
    stats["graph"] = api.core.graph.stats();
    stats["baselines"] = api.core.graph.baselines();
    stats["patterns"] = api.core.patterns.stats();
    stats["models"] = api.core.models.stats();
    stats["bindings"] = api.core.derivations.bound();
    stats["nomos"] = api.core.nomos.status();
    stats["cases"] = api.core.cases.stats().await;
    stats["nudges"] = api.core.nudges.stats();
    stats["rings"] = api.core.rings.stats();
    stats["indicators"] = api.core.indicators.stats(helios_types::now_micros());
    stats
}

/// What a list is asked for: the state, the most of them, and what else
/// narrows it, in the order it was named.
type Listed<'a> = (Option<&'a str>, usize, Vec<Option<&'a str>>);

/// The state and the most of them that a list of alerts or cases is asked
/// for, with what else may narrow it, or why not.
fn listed<'a>(
    given: &'a [(String, String)],
    states: &[&str],
    more: &[&str],
) -> Result<Listed<'a>, String> {
    let may: Vec<&str> = ["state", "limit"]
        .into_iter()
        .chain(more.iter().copied())
        .collect();
    let values = asked(given, &may)?;
    if let Some(state) = values[0]
        && !states.contains(&state)
    {
        return Err(format!("state is one of {}", states.join(", ")));
    }
    let limit = match values[1] {
        None => 100,
        Some(text) => text
            .parse::<usize>()
            .ok()
            .filter(|limit| (1..=crate::cases::MOST_LISTED).contains(limit))
            .ok_or(format!(
                "limit is a number from 1 to {}",
                crate::cases::MOST_LISTED
            ))?,
    };
    Ok((values[0], limit, values[2..].to_vec()))
}

/// `GET /v1/alerts?state=open`: the alerts, the newest first (DESIGN 9.5).
async fn alerts(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    axum::extract::Query(given): Asked,
) -> Response {
    let (state, limit, _) = match listed(&given, &["open", "closed"], &[]) {
        Ok(asked) => asked,
        Err(why) => return error(StatusCode::BAD_REQUEST, &why),
    };
    match api.core.cases.alerts(state, limit).await {
        Ok(found) => {
            // An alert is read by whoever may read its case.
            let found = of_their_cases(&api, &who, found).await;
            Json(json!({ "alerts": found })).into_response()
        }
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

/// `GET /v1/cases?state=open`: the cases, the newest first, each with its
/// alerts. `detection=` gives those a detection had a part in, and
/// `entity=` those with an alert on an entity.
async fn cases(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    axum::extract::Query(given): Asked,
) -> Response {
    let (state, limit, more) = match listed(
        &given,
        &["open", "closed", "merged"],
        &["detection", "entity"],
    ) {
        Ok(asked) => asked,
        Err(why) => return error(StatusCode::BAD_REQUEST, &why),
    };
    let which = crate::cases::Which {
        state,
        detection: more[0],
        entity: more[1],
    };
    // That a case is there says what it is about, where the cases asked
    // for are those about something.
    let about = which.detection.is_some() || which.entity.is_some();
    match api.core.cases.list(&which, limit).await {
        Ok(found) => {
            let mut shown = Vec::new();
            for mut case in found {
                match may_see(&api, &who, &case).await {
                    May::Read => {
                        could_reach(&api, &mut case);
                        shown.push(case);
                    }
                    May::Know if !about => shown.push(crate::people::stub(&case)),
                    May::Know | May::Nothing => {}
                }
            }
            Json(json!({ "cases": shown })).into_response()
        }
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

/// The entities of a case, as the graph names them.
pub(crate) fn case_entities(case: &serde_json::Value) -> Vec<helios_graph::Entity> {
    case["entities"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .filter_map(|entity| helios_graph::Entity::parse(entity).ok())
        .collect()
}

/// Says of an open case how near it is to what matters most: how many
/// steps from its entities the nearest system of Nomos's most critical
/// tier is, by what is usual to follow (DESIGN 7.1, 9.5). `critical_in`
/// is `null` where none is that near, which is not known to be so where
/// Nomos is not read or there was more than was followed.
pub(crate) fn could_reach(api: &Api, case: &mut serde_json::Value) {
    if case["state"] != "open" {
        return;
    }
    let entities = case_entities(case);
    let asked = crate::graph::Reaching::default();
    let now = helios_types::now_micros();
    let Ok(reach) = crate::graph::reach(&api.core.graph, &api.core.nomos, &entities, &asked, now)
    else {
        return;
    };
    let critical = reach.nearest_critical.as_ref();
    case["could_reach"] = json!({
        "nomos": reach.nomos,
        "things": reach.reached.len(),
        "systems": reach.systems.len(),
        "critical_in": critical.map(|near| near.steps),
        "critical": critical.map(|near| json!({
            "system": near.system,
            "name": near.name,
            "through": near.through,
        })),
        "depth": reach.depth,
        "more": reach.more || reach.deeper,
    });
}

/// `GET /v1/cases/{id}/next`: where a case could go next. From its
/// entities, what they could get to and how, and the systems that puts
/// within reach, the most critical first (DESIGN 7.1, 7.5).
async fn case_next(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    Path(id): Path<i64>,
    axum::extract::Query(given): Asked,
) -> Response {
    let case = match readable(&api, &who, id).await {
        Ok(case) => case,
        Err(answer) => return answer,
    };
    let answered = asked(&given, &["from", "depth", "limit"]).and_then(|values| {
        let asked = crate::graph::Reaching {
            from: values[0],
            depth: a_number("depth", values[1])?,
            limit: a_number("limit", values[2])?,
        };
        let now = helios_types::now_micros();
        let entities = case_entities(&case);
        crate::graph::reach(&api.core.graph, &api.core.nomos, &entities, &asked, now)
    });
    match answered {
        Ok(found) => {
            let mut found = serde_json::to_value(found).unwrap_or_default();
            found["case"] = id.into();
            found["state"] = case["state"].clone();
            Json(found).into_response()
        }
        Err(why) => error(StatusCode::BAD_REQUEST, &why),
    }
}

/// The most signals a case is shown with.
pub(crate) const CASE_SIGNALS: usize = 200;

/// The signals on a case's entities between the first and the last its
/// alerts are of, in order: `CASE_SIGNALS` at most, and whether there were
/// more. `Err` where they could not be read, which the case is shown
/// without them for.
pub(crate) async fn case_signals(
    api: &Api,
    case: &serde_json::Value,
    most: usize,
) -> Result<(Vec<serde_json::Value>, bool), String> {
    let when = |name: &str| case[name].as_str().and_then(crate::feeds::parse_time);
    let (Some(from), Some(to)) = (when("first_signal"), when("last_signal")) else {
        return Ok((Vec::new(), false));
    };
    // The signals on a ring are those on its members, who the signals
    // name.
    let mut named: Vec<&str> = case["entities"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .collect();
    let members = case["rings"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|ring| ring["entities"].as_array().into_iter().flatten())
        .filter_map(serde_json::Value::as_str);
    for member in members {
        if !named.contains(&member) {
            named.push(member);
        }
    }
    let entities: Vec<String> = named
        .into_iter()
        .take(50)
        .map(|entity| format!("array_has(entities, '{}')", entity.replace('\'', "''")))
        .collect();
    if entities.is_empty() {
        return Ok((Vec::new(), false));
    }
    let sql = format!(
        "SELECT time, detected_at, detection, title, kind, severity, techniques, dataset, \
         source, entities, event FROM signals \
         WHERE time >= to_timestamp_micros({from}) AND time <= to_timestamp_micros({to}) \
         AND ({}) ORDER BY time, detection",
        entities.join(" OR ")
    );
    // A case shows what it was made of to whoever may read the case.
    let ran = match run_sql(api, &Asker::helios(), &sql, most.min(CASE_SIGNALS)).await {
        Ok(ran) => ran,
        Err(NotRun::Busy) => return Err("as many queries are running as may".to_string()),
        Err(NotRun::OutOfTime) => return Err("reading them ran out of time".to_string()),
        Err(NotRun::Failed(why) | NotRun::Refused(why)) => return Err(why),
    };
    let signals = ran
        .lines
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .filter_map(|line| serde_json::from_slice::<serde_json::Value>(line).ok())
        .map(|mut signal| {
            // The event is kept as text: shown as what it is.
            if let Some(event) = signal["event"]
                .as_str()
                .and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())
            {
                signal["event"] = event;
            }
            signal
        })
        .collect();
    Ok((signals, ran.truncated))
}

/// Says of a case that has an alert on a ring what the ring is: who is in
/// it and what ties them, under `rings`.
pub(crate) async fn case_rings(api: &Api, case: &mut serde_json::Value) {
    let rings: Vec<i64> = case["entities"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .filter_map(crate::rings::named)
        .collect();
    if rings.is_empty() {
        return;
    }
    let mut shown = Vec::new();
    for ring in rings {
        if let Ok(Some(ring)) = api.core.rings.one(ring).await {
            shown.push(ring);
        }
    }
    case["rings"] = shown.into();
}

/// A case with the signals it is made of, `most` of them at most.
pub(crate) async fn case_shown(
    api: &Api,
    mut case: serde_json::Value,
    most: usize,
) -> serde_json::Value {
    case_rings(api, &mut case).await;
    match case_signals(api, &case, most).await {
        Ok((signals, more)) => {
            case["signals"] = signals.into();
            case["more_signals"] = more.into();
        }
        Err(why) => case["signals_not_read"] = why.into(),
    }
    could_reach(api, &mut case);
    watched(api, &mut case["requests"]);
    case
}

/// Says of each request that stands what the thing has done since it was
/// asked (DESIGN 13.4), under `since`.
pub(crate) fn watched(api: &Api, requests: &mut serde_json::Value) {
    for request in requests.as_array_mut().into_iter().flatten() {
        if request["state"] != "open" {
            continue;
        }
        let Some(at) = request["at"].as_str().and_then(crate::feeds::parse_time) else {
            continue;
        };
        // What the name meant when it was asked is what acts.
        let entity = request["meant"]
            .as_str()
            .or(request["target"].as_str())
            .unwrap_or_default();
        // An account is contained when it can do nothing; a machine or an
        // address, when nothing can be done to it either.
        let inbound = matches!(request["action"].as_str(), Some("isolate") | Some("block"));
        request["since"] = crate::graph::since(&api.core.graph, entity, at, inbound);
    }
}

/// `GET /v1/cases/{id}`: one case, its alerts, and the signals on its
/// entities.
async fn one_case(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    Path(id): Path<i64>,
) -> Response {
    match readable(&api, &who, id).await {
        Ok(case) => {
            was_read(&api, &case, who.name()).await;
            Json(case_shown(&api, case, CASE_SIGNALS).await).into_response()
        }
        Err(answer) => answer,
    }
}

/// What a case is said to have been.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Disposed {
    /// `true`, `benign` or `expected`.
    disposition: String,
    /// Who says so, as they name themselves. A person Helios knows is
    /// recorded under their own name, and may leave it out.
    #[serde(default)]
    by: String,
    #[serde(default)]
    note: String,
}

/// `POST /v1/cases/{id}/dispose`: a person says what a case was, which
/// closes it and is recorded against the detections that had a part.
async fn dispose(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    Path(id): Path<i64>,
    body: Bytes,
) -> Response {
    let Ok(said) = serde_json::from_slice::<Disposed>(&body) else {
        return error(
            StatusCode::BAD_REQUEST,
            r#"expected {"disposition": "true, benign or expected", "by": "who says", "note": "why"}"#,
        );
    };
    // Nobody decides on a case they may not read: one that names them
    // least of all (DESIGN 12.3).
    if let Err(answer) = may_decide(&api, &who, id).await {
        return answer;
    }
    let by = match said_by(&api, &who, &said.by, "who says so must be said") {
        Ok(by) => by,
        Err(answer) => return answer,
    };
    let now = helios_types::now_micros();
    let disposed = api
        .core
        .cases
        .dispose(id, &said.disposition, &by, &said.note, now)
        .await;
    match disposed {
        Ok((case, lines)) => {
            match api.core.feeds.publish(&lines, now).await {
                // What was asked for because of it may be asked no longer.
                Ok(_) => api.core.nudges.of(&lines),
                Err(e) => {
                    tracing::error!(case = id, "its closing could not be published: {e:#}")
                }
            }
            Json(case).into_response()
        }
        Err(crate::cases::Refused::Unknown) => {
            error(StatusCode::NOT_FOUND, &format!("there is no case {id}"))
        }
        Err(crate::cases::Refused::Cannot(why)) => error(StatusCode::CONFLICT, &why),
        Err(crate::cases::Refused::Failed(e)) => {
            error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}"))
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Referred {
    /// Who asks, as they name themselves.
    #[serde(default)]
    by: String,
    /// What they want to know.
    #[serde(default)]
    question: String,
}

/// `POST /v1/cases/{id}/refer`: somebody asks that Horae be asked about
/// a case. It is published in the `referrals` feed, and changes nothing
/// else about the case.
async fn refer(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    Path(id): Path<i64>,
    body: Bytes,
) -> Response {
    let Ok(said) = serde_json::from_slice::<Referred>(&body) else {
        return error(
            StatusCode::BAD_REQUEST,
            r#"expected {"by": "who asks", "question": "what they want to know"}"#,
        );
    };
    if let Err(answer) = may_decide(&api, &who, id).await {
        return answer;
    }
    let by = match said_by(&api, &who, &said.by, "who asks must be said") {
        Ok(by) => by,
        Err(answer) => return answer,
    };
    let now = helios_types::now_micros();
    match api.core.cases.refer(id, &by, &said.question, now).await {
        Ok((case, lines)) => {
            if let Err(e) = api.core.feeds.publish(&lines, now).await {
                tracing::error!(case = id, "its referral could not be published: {e:#}");
                return error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "the referral was kept and could not be published; Helios's log says why",
                );
            }
            Json(case).into_response()
        }
        Err(crate::cases::Refused::Unknown) => {
            error(StatusCode::NOT_FOUND, &format!("there is no case {id}"))
        }
        Err(crate::cases::Refused::Cannot(why)) => error(StatusCode::CONFLICT, &why),
        Err(crate::cases::Refused::Failed(e)) => {
            error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}"))
        }
    }
}

/// A request to have something contained.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Contained {
    #[serde(default)]
    by: String,
    /// `end_sessions`, `suspend`, `isolate` or `block`.
    action: String,
    /// What, as `user:deploy`.
    target: String,
    #[serde(default)]
    note: String,
}

/// What can be asked for, and of what.
fn actions() -> serde_json::Value {
    crate::cases::ACTIONS
        .iter()
        .map(|(action, of, does)| json!({ "action": action, "of": of, "does": does }))
        .collect()
}

/// Publishes what came of a request, and says that there is something to
/// read now. `Err` is what to answer.
async fn told(api: &Api, lines: &[crate::feeds::Line], now: i64) -> Result<(), Response> {
    if let Err(e) = api.core.feeds.publish(lines, now).await {
        tracing::error!("a request could not be published: {e:#}");
        return Err(error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the request was kept and could not be published; Helios's log says why",
        ));
    }
    api.core.nudges.of(lines);
    Ok(())
}

fn refused(what: &str, id: i64, why: crate::cases::Refused) -> Response {
    match why {
        crate::cases::Refused::Unknown => {
            error(StatusCode::NOT_FOUND, &format!("there is no {what} {id}"))
        }
        crate::cases::Refused::Cannot(why) => error(StatusCode::CONFLICT, &why),
        crate::cases::Refused::Failed(e) => {
            error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}"))
        }
    }
}

/// `POST /v1/cases/{id}/contain`: a person asks, with a case as the
/// reason, that something be contained (DESIGN 13.4). Helios does not do
/// it. The request is kept with the case and published in the `requests`
/// feed for whoever owns the thing, with a nudge to read it now.
async fn contain(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    Path(id): Path<i64>,
    body: Bytes,
) -> Response {
    let Ok(said) = serde_json::from_slice::<Contained>(&body) else {
        return error(
            StatusCode::BAD_REQUEST,
            r#"expected {"by": "who asks", "action": "suspend", "target": "user:deploy", "note": "why"}"#,
        );
    };
    if let Err(answer) = may_decide(&api, &who, id).await {
        return answer;
    }
    let by = match said_by(&api, &who, &said.by, "who asks must be said") {
        Ok(by) => by,
        Err(answer) => return answer,
    };
    let now = helios_types::now_micros();
    // What the name means now is what Nomos can know it by.
    let meant = helios_graph::Entity::parse(&said.target)
        .ok()
        .and_then(|named| {
            api.core.derivations.meant(&named, now)["resolves_to"]
                .as_str()
                .map(str::to_string)
        });
    let nomos = [meant.as_deref(), Some(said.target.as_str())]
        .into_iter()
        .flatten()
        .find_map(|entity| api.core.nomos.of(entity).filter(|found| !found.is_null()));
    let asked = crate::cases::Contain {
        action: &said.action,
        target: &said.target,
        by: &by,
        note: &said.note,
        nomos,
        meant,
    };
    match api.core.cases.contain(id, asked, now).await {
        Ok((case, lines)) => match told(&api, &lines, now).await {
            Ok(()) => Json(case_shown(&api, case, CASE_SIGNALS).await).into_response(),
            Err(answer) => answer,
        },
        Err(why) => refused("case", id, why),
    }
}

/// Why a request is taken back.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Withdrawn {
    #[serde(default)]
    by: String,
    #[serde(default)]
    note: String,
}

/// `POST /v1/requests/{id}/withdraw`: a person takes a request back.
/// Whoever did what it asked is told that it is asked no longer.
async fn withdraw(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    Path(id): Path<i64>,
    body: Bytes,
) -> Response {
    let Ok(said) = serde_json::from_slice::<Withdrawn>(&body) else {
        return error(
            StatusCode::BAD_REQUEST,
            r#"expected {"by": "who says so", "note": "why"}"#,
        );
    };
    // A request is its case's: taken back by whoever may decide on that.
    if matches!(who, Who::Person(_)) {
        let all = api.core.cases.requests(false, crate::cases::MOST_LISTED);
        let case = match all.await {
            Ok(all) => all
                .iter()
                .find(|request| request["request"] == id)
                .and_then(|request| request["case"].as_i64()),
            Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
        };
        let Some(case) = case else {
            return error(StatusCode::NOT_FOUND, &format!("there is no request {id}"));
        };
        if readable(&api, &who, case).await.is_err() {
            return error(StatusCode::NOT_FOUND, &format!("there is no request {id}"));
        }
    }
    let by = match said_by(&api, &who, &said.by, "who says so must be said") {
        Ok(by) => by,
        Err(answer) => return answer,
    };
    let now = helios_types::now_micros();
    match api.core.cases.withdraw(id, &by, &said.note, now).await {
        Ok((case, lines)) => match told(&api, &lines, now).await {
            Ok(()) => Json(case_shown(&api, case, CASE_SIGNALS).await).into_response(),
            Err(answer) => answer,
        },
        Err(why) => refused("request", id, why),
    }
}

/// `GET /v1/requests?state=open`: what has been asked for, the newest
/// first, each that stands with what the thing has done since; and what
/// can be asked for. `state=all` gives those withdrawn too.
async fn requests(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    axum::extract::Query(given): Asked,
) -> Response {
    let standing = match asked(&given, &["state"]) {
        Ok(values) => match values[0] {
            None | Some("open") => true,
            Some("all") => false,
            Some(_) => return error(StatusCode::BAD_REQUEST, "state is open or all"),
        },
        Err(why) => return error(StatusCode::BAD_REQUEST, &why),
    };
    match api
        .core
        .cases
        .requests(standing, crate::cases::MOST_LISTED)
        .await
    {
        Ok(found) => {
            // A request is read by whoever may read its case.
            let found = of_their_cases(&api, &who, found).await;
            let mut found = serde_json::Value::from(found);
            watched(&api, &mut found);
            Json(json!({ "requests": found, "actions": actions() })).into_response()
        }
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

/// `GET /v1/rings`: the rings that stand, the latest changed first
/// (DESIGN 7.3). `state=all` gives those that are gone too, and
/// `entity=user:ann` those an entity is or was in.
async fn rings(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    axum::extract::Query(given): Asked,
) -> Response {
    let values = match asked(&given, &["state", "entity"]) {
        Ok(values) => values,
        Err(why) => return error(StatusCode::BAD_REQUEST, &why),
    };
    let found = match (values[0], values[1]) {
        (None, Some(entity)) => api.core.rings.with(entity).await,
        (Some(_), Some(_)) => {
            return error(StatusCode::BAD_REQUEST, "state or entity, and not both");
        }
        (None | Some("standing"), None) => {
            api.core.rings.list(true, crate::rings::MOST_LISTED).await
        }
        (Some("all"), None) => api.core.rings.list(false, crate::rings::MOST_LISTED).await,
        (Some(_), None) => return error(StatusCode::BAD_REQUEST, "state is standing or all"),
    };
    match found {
        Ok(mut found) => {
            found.retain(|ring| !in_ring(&who, ring));
            Json(json!({ "rings": found, "search": api.core.rings.stats() })).into_response()
        }
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

/// `GET /v1/rings/{id}`: one ring, standing or gone: who is and was in it
/// and when, what ties its members, and its marks.
async fn one_ring(
    State(api): State<Api>,
    Extension(who): Extension<Who>,
    Path(id): Path<i64>,
) -> Response {
    match api.core.rings.one(id).await {
        Ok(Some(ring)) if !in_ring(&who, &ring) => {
            let mut ring = ring;
            ring["edges"] = ring_edges(&api, &ring).into();
            Json(ring).into_response()
        }
        Ok(_) => error(StatusCode::NOT_FOUND, &format!("there is no ring {id}")),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

/// Whether who asks is or was in a ring: nobody reads a ring they are
/// in (DESIGN 14).
pub(crate) fn in_ring(who: &Who, ring: &serde_json::Value) -> bool {
    let Who::Person(person) = who else {
        return false;
    };
    ring["members"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|member| member["entity"].as_str())
        .any(|entity| person.is.contains(entity))
}

/// The edges a ring's ties rest on, so that "these share a device" can
/// be checked before anybody is asked about it (DESIGN 14): what each of
/// two members did to the thing they share, and what each did to the
/// other, as the graph holds it now.
pub(crate) fn ring_edges(api: &Api, ring: &serde_json::Value) -> Vec<serde_json::Value> {
    let mut pairs = std::collections::BTreeSet::new();
    for bond in ring["bonds"].as_array().into_iter().flatten().take(100) {
        let (Some(a), Some(b)) = (bond["a"].as_str(), bond["b"].as_str()) else {
            continue;
        };
        for why in bond["why"].as_array().into_iter().flatten() {
            match why["because"].as_str() {
                Some("shares") => {
                    if let Some(shared) = why["observable"].as_str() {
                        pairs.insert((a.to_string(), shared.to_string()));
                        pairs.insert((b.to_string(), shared.to_string()));
                    }
                }
                Some("each_did") => {
                    pairs.insert((a.to_string(), b.to_string()));
                    pairs.insert((b.to_string(), a.to_string()));
                }
                // Taking turns and acting alike rest on no edge between
                // the two: their profiles show those.
                _ => {}
            }
        }
    }
    let window = helios_graph::Window {
        from: None,
        to: None,
    };
    let mut edges = Vec::new();
    for (subject, object) in pairs {
        let (Ok(from), Ok(to)) = (
            helios_graph::Entity::parse(&subject),
            helios_graph::Entity::parse(&object),
        ) else {
            continue;
        };
        let done = api
            .core
            .graph
            .with(|graph| graph.between(&from, &to, window));
        if !done.is_empty() {
            edges.push(json!({"subject": subject, "object": object, "did": done}));
        }
    }
    edges
}

/// `POST /v1/rings/find`: looks for rings now, and not at the next time
/// they would be. Says what changed.
async fn find_rings(State(api): State<Api>) -> Response {
    match api.core.find_rings(helios_types::now_micros()).await {
        Ok(found) => Json(found).into_response(),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

/// CPU time this process has used, user and system together.
#[cfg(unix)]
fn process_cpu_seconds() -> Option<f64> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: getrusage fills the struct it is given and returns 0 when it has.
    let usage = unsafe {
        if libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) != 0 {
            return None;
        }
        usage.assume_init()
    };
    let seconds = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    Some(seconds(usage.ru_utime) + seconds(usage.ru_stime))
}

#[cfg(not(unix))]
fn process_cpu_seconds() -> Option<f64> {
    None
}
