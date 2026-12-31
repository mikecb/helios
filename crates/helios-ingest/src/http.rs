//! Records over HTTP: JSON Lines, and the Splunk HTTP Event Collector shape,
//! which most shippers can already send.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use bytes::Bytes;
use helios_types::{Format, Record, now_micros, valid_dataset};
use serde::Deserialize;
use serde_json::json;
use serde_json::value::RawValue;

use crate::pipeline::{Ingest, SubmitError};

/// The ingest routes. `max_body_bytes` bounds one request.
pub fn router(ingest: Ingest, max_body_bytes: usize) -> Router {
    Router::new()
        .route("/v1/ingest/{dataset}", post(lines))
        .route("/services/collector", post(hec))
        .route("/services/collector/event", post(hec))
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .with_state(ingest)
}

#[derive(Deserialize)]
struct LinesQuery {
    /// A name for the sender. The peer's address where none is given.
    source: Option<String>,
    /// `json` (the default): each line is a JSON object. `text`: each line is
    /// free text.
    format: Option<String>,
}

/// `POST /v1/ingest/{dataset}`: one record per line. Blank lines are skipped.
/// A line that is not valid JSON is still accepted and stored with the reason,
/// so that one bad line does not cost the sender its batch.
async fn lines(
    State(ingest): State<Ingest>,
    Path(dataset): Path<String>,
    Query(query): Query<LinesQuery>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    if !valid_dataset(&dataset) {
        return error(
            StatusCode::BAD_REQUEST,
            "dataset must be 1 to 64 of a-z 0-9 _ . -",
        );
    }
    let format = match query.format.as_deref() {
        None | Some("json") => Format::Json,
        Some("text") => Format::Text,
        Some(_) => return error(StatusCode::BAD_REQUEST, "format must be json or text"),
    };
    let source = source_name(query.source, peer);
    let received_at = now_micros();

    let records: Vec<Record> = split_lines(&body)
        .into_iter()
        .map(|line| Record {
            dataset: dataset.clone(),
            source: source.clone(),
            received_at,
            format,
            body: line,
        })
        .collect();
    let accepted = records.len();
    match ingest.submit(records).await {
        Ok(()) => Json(json!({ "accepted": accepted })).into_response(),
        Err(e) => refuse(&ingest, &source, accepted, e),
    }
}

/// `POST /services/collector[/event]`: JSON objects one after another, with or
/// without newlines between. The dataset is the event's `index`, else its
/// `sourcetype`, else `hec`.
async fn hec(
    State(ingest): State<Ingest>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    let received_at = now_micros();
    let peer_name = peer.ip().to_string();
    let events = match collector_events(&body) {
        Ok(events) if events.is_empty() => {
            return hec_reply(StatusCode::BAD_REQUEST, "No data", 5);
        }
        Ok(events) => events,
        Err(NotCollectorEvents) => {
            return hec_reply(StatusCode::BAD_REQUEST, "Invalid data format", 6);
        }
    };
    let records: Vec<Record> = events
        .into_iter()
        .map(|event| Record {
            dataset: event.dataset,
            source: event.host.unwrap_or_else(|| peer_name.clone()),
            received_at,
            format: Format::Json,
            body: event.body,
        })
        .collect();
    let count = records.len();
    match ingest.submit(records).await {
        Ok(()) => hec_reply(StatusCode::OK, "Success", 0),
        Err(SubmitError::Busy) => {
            ingest.stats().refused(&peer_name, count as u64);
            hec_reply(StatusCode::SERVICE_UNAVAILABLE, "Server is busy", 9)
        }
        Err(_) => hec_reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal server error",
            8,
        ),
    }
}

/// Splits a request body into its lines, each a slice of the body and not a
/// copy. A line ends at a newline, with any carriage return before it dropped.
/// Lines that are empty or only whitespace are left out.
pub fn split_lines(body: &Bytes) -> Vec<Bytes> {
    let mut lines = Vec::new();
    let mut start = 0;
    while start < body.len() {
        let end = body[start..]
            .iter()
            .position(|b| *b == b'\n')
            .map_or(body.len(), |i| start + i);
        let mut line = body.slice(start..end);
        if line.last() == Some(&b'\r') {
            line.truncate(line.len() - 1);
        }
        if !line.iter().all(u8::is_ascii_whitespace) {
            lines.push(line);
        }
        start = end + 1;
    }
    lines
}

/// One event from a collector request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorEvent {
    /// Where it goes: its `index`, else its `sourcetype`, else `hec`, taking
    /// the first that is a valid dataset name.
    pub dataset: String,
    /// Its `host`, if it names one.
    pub host: Option<String>,
    /// The whole event exactly as sent, a slice of the request body.
    pub body: Bytes,
}

/// The request body was not a run of JSON objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotCollectorEvents;

/// The parts of a collector event Helios reads. The whole event is kept as the
/// record; these only say where it goes.
#[derive(Deserialize)]
struct HecEnvelope<'a> {
    #[serde(borrow)]
    index: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow)]
    sourcetype: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow)]
    host: Option<std::borrow::Cow<'a, str>>,
}

/// Reads a collector request: JSON objects one after another, with or without
/// whitespace between. All of it must parse, or none of it is taken.
pub fn collector_events(body: &Bytes) -> Result<Vec<CollectorEvent>, NotCollectorEvents> {
    let mut events = Vec::new();
    let mut stream = serde_json::Deserializer::from_slice(body).into_iter::<&RawValue>();
    loop {
        let before = stream.byte_offset();
        let raw = match stream.next() {
            None => break,
            Some(Ok(raw)) => raw,
            Some(Err(_)) => return Err(NotCollectorEvents),
        };
        let text = raw.get();
        // An event is an object. Without this an array would be read as one,
        // its elements taken in order for the envelope's fields.
        if !text.starts_with('{') {
            return Err(NotCollectorEvents);
        }
        let envelope: HecEnvelope = serde_json::from_str(text).map_err(|_| NotCollectorEvents)?;
        let dataset = [&envelope.index, &envelope.sourcetype]
            .into_iter()
            .flatten()
            .find(|name| valid_dataset(name))
            .map_or_else(|| "hec".to_string(), |name| name.to_string());
        // The record is the bytes as sent, so slice them out of the body. The
        // event ends where the parser now stands and is as long as its text.
        let end = stream.byte_offset();
        let start = end
            .checked_sub(text.len())
            .filter(|s| *s >= before)
            .ok_or(NotCollectorEvents)?;
        if &body[start..end] != text.as_bytes() {
            return Err(NotCollectorEvents);
        }
        events.push(CollectorEvent {
            dataset,
            host: envelope.host.map(|h| h.into_owned()),
            body: body.slice(start..end),
        });
    }
    Ok(events)
}

fn source_name(given: Option<String>, peer: SocketAddr) -> String {
    match given {
        Some(s) if !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control) => s,
        _ => peer.ip().to_string(),
    }
}

fn refuse(ingest: &Ingest, source: &str, records: usize, why: SubmitError) -> Response {
    match why {
        SubmitError::Busy => {
            ingest.stats().refused(source, records as u64);
            let mut response = error(StatusCode::TOO_MANY_REQUESTS, "busy; send again shortly");
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, "1".parse().unwrap());
            response
        }
        SubmitError::Closed => error(StatusCode::SERVICE_UNAVAILABLE, "shutting down"),
        SubmitError::Failed(_) => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not store the records; none were kept",
        ),
    }
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn hec_reply(status: StatusCode, text: &str, code: u32) -> Response {
    (status, Json(json!({ "text": text, "code": code }))).into_response()
}
