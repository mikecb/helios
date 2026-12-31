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

    let mut records = Vec::new();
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
            records.push(Record {
                dataset: dataset.clone(),
                source: source.clone(),
                received_at,
                format,
                body: line,
            });
        }
        start = end + 1;
    }
    let accepted = records.len();
    match ingest.submit(records).await {
        Ok(()) => Json(json!({ "accepted": accepted })).into_response(),
        Err(e) => refuse(&ingest, &source, accepted, e),
    }
}

/// The parts of a collector event Helios reads. The whole event is kept as the
/// record; these only say where it goes.
#[derive(Deserialize)]
struct HecEnvelope<'a> {
    #[serde(borrow)]
    index: Option<&'a str>,
    #[serde(borrow)]
    sourcetype: Option<&'a str>,
    #[serde(borrow)]
    host: Option<std::borrow::Cow<'a, str>>,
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
    let mut records = Vec::new();
    let mut stream = serde_json::Deserializer::from_slice(&body).into_iter::<&RawValue>();
    loop {
        let start = stream.byte_offset();
        let raw = match stream.next() {
            None => break,
            Some(Ok(raw)) => raw,
            Some(Err(_)) => return hec_reply(StatusCode::BAD_REQUEST, "Invalid data format", 6),
        };
        let Ok(envelope) = serde_json::from_str::<HecEnvelope>(raw.get()) else {
            return hec_reply(StatusCode::BAD_REQUEST, "Invalid data format", 6);
        };
        let dataset = [envelope.index, envelope.sourcetype]
            .into_iter()
            .flatten()
            .find(|name| valid_dataset(name))
            .unwrap_or("hec");
        // Slice the request body, so the record is the bytes as sent.
        let text = raw.get();
        let offset = start
            + body[start..]
                .iter()
                .position(|b| !b.is_ascii_whitespace())
                .unwrap_or(0);
        debug_assert_eq!(&body[offset..offset + text.len()], text.as_bytes());
        records.push(Record {
            dataset: dataset.to_string(),
            source: envelope
                .host
                .map_or_else(|| peer_name.clone(), |h| h.into_owned()),
            received_at,
            format: Format::Json,
            body: body.slice(offset..offset + text.len()),
        });
    }
    if records.is_empty() {
        return hec_reply(StatusCode::BAD_REQUEST, "No data", 5);
    }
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
