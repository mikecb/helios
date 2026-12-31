//! OTLP logs: OpenTelemetry's protocol, over gRPC and over HTTP as protobuf or
//! JSON, on the same port as everything else.
//!
//! Each log record becomes one record of Helios's, as JSON, with the resource
//! and scope it arrived under written into it: a record stands alone from
//! then on. Nothing of the request is left out, and nothing is read to decide
//! anything but where the record is filed.
//!
//! Metrics and traces are not taken: Helios is not an observability stack
//! (DESIGN 2).

use std::io::Read;
use std::net::SocketAddr;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine;
use helios_types::{Format, Record, now_micros, valid_dataset};
pub use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceResponse;
use opentelemetry_proto::tonic::collector::logs::v1::logs_service_server::{
    LogsService, LogsServiceServer,
};
use opentelemetry_proto::tonic::common::v1::any_value::Value as Any;
use opentelemetry_proto::tonic::common::v1::{AnyValue, InstrumentationScope, KeyValue};
use opentelemetry_proto::tonic::logs::v1::LogRecord;
use opentelemetry_proto::tonic::resource::v1::Resource;
use prost::Message;
use serde_json::{Map, Value, json};
use tonic::codec::CompressionEncoding;

use crate::pipeline::{Ingest, SubmitError};

/// The dataset a log record is filed in unless its resource says otherwise.
pub const DATASET: &str = "otlp";

/// The resource attribute by which a sender names the dataset its records
/// belong in.
pub const DATASET_ATTRIBUTE: &str = "helios.dataset";

/// The most one request's records may come to, written out. A resource is
/// sent once and written into every record under it, so a request with a
/// large resource and many small records grows by the product of the two;
/// this is the bound on that. An OpenTelemetry Collector sends at most 8,192
/// records to a request unless told otherwise, and a resource of two
/// kilobytes under each is 16 MiB.
pub const MAX_EXPANDED_BYTES: usize = 64 << 20;

/// A request whose records, written out, would pass [`MAX_EXPANDED_BYTES`].
#[derive(Debug, PartialEq, Eq)]
pub struct TooLarge;

const TOO_LARGE: &str = "the records of this request, each written out with its resource, come to more than Helios takes at once; send fewer to a request";

/// The records of one export request. `peer` names the sender where a
/// record's resource does not.
pub fn records(
    request: ExportLogsServiceRequest,
    received_at: i64,
    peer: &str,
) -> Result<Vec<Record>, TooLarge> {
    let mut out = Vec::new();
    let mut total = 0usize;
    for resource_logs in request.resource_logs {
        let (dataset, source) = filing(resource_logs.resource.as_ref(), peer);
        let resource = resource_json(resource_logs.resource, resource_logs.schema_url);
        for scope_logs in resource_logs.scope_logs {
            let scope = scope_json(scope_logs.scope, scope_logs.schema_url);
            // What every record under this scope ends with.
            let mut shared = String::new();
            for (name, value) in [("resource", &resource), ("scope", &scope)] {
                if let Some(value) = value {
                    shared.push_str(&format!(",\"{name}\":{value}"));
                }
            }
            for log in scope_logs.log_records {
                let own = Value::Object(log_json(log)).to_string();
                // `own` is an object: put what is shared inside its brace.
                let mut body = String::with_capacity(own.len() + shared.len());
                body.push_str(&own[..own.len() - 1]);
                match (own.len() > 2, shared.is_empty()) {
                    (_, true) => {}
                    (true, false) => body.push_str(&shared),
                    (false, false) => body.push_str(&shared[1..]),
                }
                body.push('}');
                total += body.len();
                if total > MAX_EXPANDED_BYTES {
                    return Err(TooLarge);
                }
                out.push(Record {
                    dataset: dataset.clone(),
                    source: source.clone(),
                    received_at,
                    format: Format::Json,
                    body: body.into(),
                });
            }
        }
    }
    Ok(out)
}

/// Where a resource's records are filed, and who they are from: the dataset
/// its `helios.dataset` names, if that is a dataset's name, and its
/// `host.name`, if that is fit to be one.
fn filing(resource: Option<&Resource>, peer: &str) -> (String, String) {
    let attribute = |key: &str| {
        resource?
            .attributes
            .iter()
            .find(|kv| kv.key == key)
            .and_then(|kv| match kv.value.as_ref()?.value.as_ref()? {
                Any::StringValue(s) => Some(s.as_str()),
                _ => None,
            })
    };
    let dataset = attribute(DATASET_ATTRIBUTE)
        .filter(|name| valid_dataset(name))
        .unwrap_or(DATASET);
    let source = attribute("host.name")
        .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
        .unwrap_or(peer);
    (dataset.to_string(), source.to_string())
}

fn resource_json(resource: Option<Resource>, schema_url: String) -> Option<String> {
    let mut map = Map::new();
    if let Some(resource) = resource {
        put_attributes(
            &mut map,
            resource.attributes,
            resource.dropped_attributes_count,
        );
        if !resource.entity_refs.is_empty() {
            let refs = resource
                .entity_refs
                .into_iter()
                .map(|r| {
                    json!({
                        "type": r.r#type,
                        "schema_url": r.schema_url,
                        "id_keys": r.id_keys,
                        "description_keys": r.description_keys,
                    })
                })
                .collect();
            map.insert("entity_refs".into(), Value::Array(refs));
        }
    }
    put_text(&mut map, "schema_url", schema_url);
    (!map.is_empty()).then(|| Value::Object(map).to_string())
}

fn scope_json(scope: Option<InstrumentationScope>, schema_url: String) -> Option<String> {
    let mut map = Map::new();
    if let Some(scope) = scope {
        put_text(&mut map, "name", scope.name);
        put_text(&mut map, "version", scope.version);
        put_attributes(&mut map, scope.attributes, scope.dropped_attributes_count);
    }
    put_text(&mut map, "schema_url", schema_url);
    (!map.is_empty()).then(|| Value::Object(map).to_string())
}

/// One log record, by the names its fields have in the protocol. What is
/// empty or zero there means "not said", and is left out.
fn log_json(log: LogRecord) -> Map<String, Value> {
    let mut map = Map::new();
    // When it happened, by the sender's account; when the sender saw it, if
    // that is all there is. The parser reads `time`.
    match (log.time_unix_nano, log.observed_time_unix_nano) {
        (0, 0) => {}
        (0, observed) => put_time(&mut map, "time", observed),
        (time, observed) => {
            put_time(&mut map, "time", time);
            if observed != 0 && observed != time {
                put_time(&mut map, "observed_time", observed);
            }
        }
    }
    if log.severity_number != 0 {
        map.insert("severity_number".into(), log.severity_number.into());
    }
    put_text(&mut map, "severity_text", log.severity_text);
    put_text(&mut map, "event_name", log.event_name);
    if let Some(body) = log.body {
        map.insert("body".into(), any_json(body));
    }
    put_attributes(&mut map, log.attributes, log.dropped_attributes_count);
    if log.flags != 0 {
        map.insert("flags".into(), log.flags.into());
    }
    put_text(&mut map, "trace_id", hex(&log.trace_id));
    put_text(&mut map, "span_id", hex(&log.span_id));
    map
}

fn put_text(map: &mut Map<String, Value>, name: &str, text: String) {
    if !text.is_empty() {
        map.insert(name.into(), Value::String(text));
    }
}

/// Nanoseconds since 1970 as an RFC 3339 time, which loses none of them.
fn put_time(map: &mut Map<String, Value>, name: &str, nanos: u64) {
    let seconds = (nanos / 1_000_000_000) as i64;
    let text = match chrono::DateTime::from_timestamp(seconds, (nanos % 1_000_000_000) as u32) {
        Some(time) => time.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
        None => nanos.to_string(),
    };
    map.insert(name.into(), Value::String(text));
}

fn put_attributes(map: &mut Map<String, Value>, attributes: Vec<KeyValue>, dropped: u32) {
    if !attributes.is_empty() {
        map.insert("attributes".into(), key_values(attributes));
    }
    if dropped != 0 {
        map.insert("dropped_attributes_count".into(), dropped.into());
    }
}

/// Attributes as an object. The protocol asks for each key once; where a
/// sender repeats one, the last is kept.
fn key_values(list: Vec<KeyValue>) -> Value {
    let mut map = Map::new();
    for kv in list {
        let value = kv.value.map_or(Value::Null, any_json);
        map.insert(kv.key, value);
    }
    Value::Object(map)
}

/// A value of the protocol's as JSON. Bytes are base64, as the protocol's own
/// JSON has them. A number JSON cannot write (not a number, or infinite) is
/// written as its name.
fn any_json(value: AnyValue) -> Value {
    match value.value {
        None => Value::Null,
        Some(Any::StringValue(s)) => Value::String(s),
        Some(Any::BoolValue(b)) => Value::Bool(b),
        Some(Any::IntValue(i)) => i.into(),
        Some(Any::DoubleValue(d)) => serde_json::Number::from_f64(d)
            .map_or_else(|| Value::String(d.to_string()), Value::Number),
        Some(Any::ArrayValue(array)) => {
            Value::Array(array.values.into_iter().map(any_json).collect())
        }
        Some(Any::KvlistValue(list)) => key_values(list.values),
        Some(Any::BytesValue(bytes)) => {
            Value::String(base64::engine::general_purpose::STANDARD.encode(bytes))
        }
        // An index into a table of strings that logs do not carry.
        Some(Any::StringValueStrindex(index)) => json!({ "string_index": index }),
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// `POST /v1/logs` and the gRPC service `LogsService/Export`.
pub fn router(ingest: Ingest, max_body_bytes: usize) -> Router {
    let grpc = LogsServiceServer::new(Grpc {
        ingest: ingest.clone(),
    })
    // The limit is on a message as decoded: one that arrives compressed is
    // stopped when it has grown this large, not after.
    .max_decoding_message_size(max_body_bytes)
    .accept_compressed(CompressionEncoding::Gzip);
    Router::new()
        .route("/v1/logs", post(http))
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .with_state((ingest, max_body_bytes))
        // The service answers for every method under its name, and says
        // "unimplemented" for all but Export.
        .route_service(&format!("/{GRPC_SERVICE}/{{*method}}"), grpc)
}

const GRPC_SERVICE: &str = <LogsServiceServer<Grpc> as tonic::server::NamedService>::NAME;

/// Whether a request is gRPC, which has its own way of being refused.
pub fn is_grpc(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/grpc"))
}

/// "Unauthenticated", as gRPC says it: a client shown an HTTP 401 reports
/// only that something went wrong.
pub fn grpc_unauthenticated(message: &str) -> Response {
    tonic::Status::unauthenticated(message)
        .into_http::<axum::body::Body>()
        .into_response()
}

/// The two ways the protocol writes a request over HTTP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Protobuf,
    /// Protobuf's JSON, with the protocol's own changes to it: trace and
    /// span ids in hex.
    Json,
}

/// A request body, read. Why not, where it is not one.
pub fn decode(encoding: Encoding, body: &[u8]) -> Result<ExportLogsServiceRequest, String> {
    match encoding {
        Encoding::Protobuf => ExportLogsServiceRequest::decode(body).map_err(|e| e.to_string()),
        Encoding::Json => serde_json::from_slice(body).map_err(|e| e.to_string()),
    }
}

async fn http(
    State((ingest, max_body_bytes)): State<(Ingest, usize)>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let received_at = now_micros();
    let peer = peer.ip().to_string();
    let text = |name| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    };
    let encoding = match text(header::CONTENT_TYPE)
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
    {
        "application/x-protobuf" => Encoding::Protobuf,
        "application/json" => Encoding::Json,
        _ => {
            return reply(
                Encoding::Json,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "OTLP is application/x-protobuf or application/json",
            );
        }
    };
    let body = match text(header::CONTENT_ENCODING) {
        "" | "identity" => body,
        "gzip" => match gunzip(&body, max_body_bytes) {
            Ok(body) => body,
            Err(why) => return reply(encoding, StatusCode::BAD_REQUEST, why),
        },
        _ => {
            return reply(
                encoding,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "the body may be gzip or not compressed",
            );
        }
    };
    let request = match decode(encoding, &body) {
        Ok(request) => request,
        Err(why) => {
            return reply(
                encoding,
                StatusCode::BAD_REQUEST,
                &format!("not an OTLP logs request: {why}"),
            );
        }
    };
    let Ok(records) = records(request, received_at, &peer) else {
        return reply(encoding, StatusCode::PAYLOAD_TOO_LARGE, TOO_LARGE);
    };
    let count = records.len();
    match ingest.submit(records).await {
        Ok(()) => {
            // Everything was taken, which is what an empty response says.
            let done = ExportLogsServiceResponse::default();
            match encoding {
                Encoding::Protobuf => (
                    [(header::CONTENT_TYPE, "application/x-protobuf")],
                    done.encode_to_vec(),
                )
                    .into_response(),
                Encoding::Json => axum::Json(json!({})).into_response(),
            }
        }
        Err(SubmitError::Busy) => {
            ingest.stats().refused(&peer, count as u64);
            let mut response = reply(
                encoding,
                StatusCode::TOO_MANY_REQUESTS,
                "busy; send again shortly",
            );
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, "1".parse().unwrap());
            response
        }
        Err(SubmitError::Closed) => {
            reply(encoding, StatusCode::SERVICE_UNAVAILABLE, "shutting down")
        }
        Err(SubmitError::Failed(_)) => reply(
            encoding,
            StatusCode::INTERNAL_SERVER_ERROR,
            "the records could not be written",
        ),
    }
}

/// Decompresses a body, stopping once it has grown past `limit`.
fn gunzip(body: &[u8], limit: usize) -> Result<Bytes, &'static str> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(body)
        .take(limit as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| "the body is not gzip")?;
    if out.len() > limit {
        return Err("the body is larger, decompressed, than Helios takes");
    }
    Ok(out.into())
}

/// A failure, as the protocol has one over HTTP: a `Status` with a message,
/// in the encoding the request came in.
fn reply(encoding: Encoding, status: StatusCode, message: &str) -> Response {
    match encoding {
        Encoding::Json => (status, axum::Json(json!({ "message": message }))).into_response(),
        Encoding::Protobuf => {
            // google.rpc.Status: the message is field 2, a string.
            let mut body = Vec::new();
            prost::encoding::string::encode(2, &message.to_string(), &mut body);
            (
                status,
                [(header::CONTENT_TYPE, "application/x-protobuf")],
                body,
            )
                .into_response()
        }
    }
}

struct Grpc {
    ingest: Ingest,
}

#[tonic::async_trait]
impl LogsService for Grpc {
    async fn export(
        &self,
        request: tonic::Request<ExportLogsServiceRequest>,
    ) -> Result<tonic::Response<ExportLogsServiceResponse>, tonic::Status> {
        let received_at = now_micros();
        let peer = request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map_or_else(|| "grpc".to_string(), |peer| peer.0.ip().to_string());
        let records = records(request.into_inner(), received_at, &peer)
            .map_err(|TooLarge| tonic::Status::resource_exhausted(TOO_LARGE))?;
        let count = records.len();
        match self.ingest.submit(records).await {
            Ok(()) => Ok(tonic::Response::new(ExportLogsServiceResponse::default())),
            // "Unavailable" is what the protocol has a sender try again on.
            Err(SubmitError::Busy) => {
                self.ingest.stats().refused(&peer, count as u64);
                Err(tonic::Status::unavailable("busy; send again shortly"))
            }
            Err(SubmitError::Closed) => Err(tonic::Status::unavailable("shutting down")),
            Err(SubmitError::Failed(_)) => {
                Err(tonic::Status::internal("the records could not be written"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use opentelemetry_proto::tonic::common::v1::{ArrayValue, KeyValueList};
    use opentelemetry_proto::tonic::logs::v1::{ResourceLogs, ScopeLogs};

    use super::*;

    fn text(s: &str) -> AnyValue {
        AnyValue {
            value: Some(Any::StringValue(s.into())),
        }
    }

    fn kv(key: &str, value: AnyValue) -> KeyValue {
        KeyValue {
            key: key.into(),
            value: Some(value),
            ..Default::default()
        }
    }

    fn request(resource: Vec<KeyValue>, logs: Vec<LogRecord>) -> ExportLogsServiceRequest {
        ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(Resource {
                    attributes: resource,
                    ..Default::default()
                }),
                scope_logs: vec![ScopeLogs {
                    scope: Some(InstrumentationScope {
                        name: "auth".into(),
                        version: "1.2".into(),
                        ..Default::default()
                    }),
                    log_records: logs,
                    ..Default::default()
                }],
                ..Default::default()
            }],
        }
    }

    fn json_of(record: &Record) -> Value {
        serde_json::from_slice(&record.body).unwrap()
    }

    #[test]
    fn a_log_record_is_one_record_with_its_resource_and_scope() {
        let log = LogRecord {
            time_unix_nano: 1_798_632_000_123_456_789,
            observed_time_unix_nano: 1_798_632_001_000_000_000,
            severity_number: 9,
            severity_text: "INFO".into(),
            body: Some(text("login ok")),
            attributes: vec![
                kv("user", text("jo")),
                kv(
                    "attempt",
                    AnyValue {
                        value: Some(Any::IntValue(2)),
                    },
                ),
                kv(
                    "ratio",
                    AnyValue {
                        value: Some(Any::DoubleValue(f64::NAN)),
                    },
                ),
                kv(
                    "key",
                    AnyValue {
                        value: Some(Any::BytesValue(vec![0, 255])),
                    },
                ),
                kv(
                    "groups",
                    AnyValue {
                        value: Some(Any::ArrayValue(ArrayValue {
                            values: vec![text("a"), AnyValue { value: None }],
                        })),
                    },
                ),
                kv(
                    "peer",
                    AnyValue {
                        value: Some(Any::KvlistValue(KeyValueList {
                            values: vec![kv("ip", text("10.0.0.5"))],
                        })),
                    },
                ),
            ],
            trace_id: vec![0xab; 16],
            span_id: vec![0x01; 8],
            ..Default::default()
        };
        let resource = vec![
            kv("service.name", text("gate")),
            kv("host.name", text("web-1")),
        ];
        let records = records(request(resource, vec![log]), 7, "192.0.2.1").unwrap();
        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(
            (record.dataset.as_str(), record.source.as_str()),
            ("otlp", "web-1")
        );
        assert_eq!((record.received_at, record.format), (7, Format::Json));
        assert_eq!(
            json_of(record),
            json!({
                "time": "2026-12-30T12:00:00.123456789Z",
                "observed_time": "2026-12-30T12:00:01.000000000Z",
                "severity_number": 9,
                "severity_text": "INFO",
                "body": "login ok",
                "attributes": {
                    "user": "jo", "attempt": 2, "ratio": "NaN", "key": "AP8=",
                    "groups": ["a", null], "peer": {"ip": "10.0.0.5"}
                },
                "trace_id": "abababababababababababababababab",
                "span_id": "0101010101010101",
                "resource": {"attributes": {"service.name": "gate", "host.name": "web-1"}},
                "scope": {"name": "auth", "version": "1.2"}
            })
        );
        // The parser finds the time, to the microsecond.
        let parsed = helios_parse::parse(Format::Json, &record.body, 7);
        assert_eq!(parsed.time, Some(1_798_632_000_123_456));
    }

    #[test]
    fn a_resource_names_its_dataset_and_only_a_name_that_is_one() {
        let log = || LogRecord::default();
        let named = vec![kv(DATASET_ATTRIBUTE, text("gate.audit"))];
        let out = records(request(named, vec![log(), log()]), 0, "192.0.2.1").unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(
            (out[0].dataset.as_str(), out[0].source.as_str()),
            ("gate.audit", "192.0.2.1")
        );
        // An empty log record is still a record, and still valid JSON.
        assert_eq!(
            json_of(&out[1]),
            json!({
                "resource": {"attributes": {"helios.dataset": "gate.audit"}},
                "scope": {"name": "auth", "version": "1.2"}
            })
        );

        for bad in ["../etc", "", "UPPER", &"x".repeat(200)] {
            let named = vec![
                kv(DATASET_ATTRIBUTE, text(bad)),
                kv("host.name", text("a\nb")),
            ];
            let out = records(request(named, vec![log()]), 0, "192.0.2.1").unwrap();
            assert_eq!(
                (out[0].dataset.as_str(), out[0].source.as_str()),
                ("otlp", "192.0.2.1")
            );
        }

        // Nothing at all around it.
        let bare = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                scope_logs: vec![ScopeLogs {
                    log_records: vec![log()],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        assert_eq!(json_of(&records(bare, 0, "p").unwrap()[0]), json!({}));
    }

    #[test]
    fn a_request_that_would_grow_without_bound_is_refused() {
        // A megabyte of resource over many empty records.
        let big = vec![kv("padding", text(&"x".repeat(1 << 20)))];
        let few = records(request(big.clone(), vec![LogRecord::default(); 50]), 0, "p");
        assert_eq!(few.unwrap().len(), 50);
        let many = records(request(big, vec![LogRecord::default(); 100]), 0, "p");
        assert_eq!(many.unwrap_err(), TooLarge);
    }

    /// The requests the fuzzer starts from are requests: a seed that no
    /// longer decodes teaches it nothing, and says nothing when it stops.
    #[test]
    fn the_fuzzers_seeds_are_requests() {
        let seeds = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fuzz/seeds/otlp_logs");
        let mut seen = 0;
        for seed in std::fs::read_dir(seeds).unwrap() {
            let path = seed.unwrap().path();
            let data = std::fs::read(&path).unwrap();
            let encoding = if data[0] % 2 == 0 {
                Encoding::Protobuf
            } else {
                Encoding::Json
            };
            let request = decode(encoding, &data[1..]).unwrap_or_else(|e| panic!("{path:?}: {e}"));
            let out = records(request, 0, "p").unwrap();
            assert!(!out.is_empty(), "{path:?}");
            if out.len() == 2 {
                // The full ones name their dataset and their host.
                assert_eq!(out[0].dataset, "gate.audit", "{path:?}");
                assert_eq!(out[0].source, "web-1", "{path:?}");
                assert!(json_of(&out[0])["trace_id"].is_string(), "{path:?}");
            }
            seen += 1;
        }
        assert!(seen >= 3);
    }

    #[test]
    fn a_compressed_body_is_stopped_at_the_limit() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(&vec![0u8; 10 << 20]).unwrap();
        let bomb = gz.finish().unwrap();
        assert!(bomb.len() < 64 << 10);
        assert!(gunzip(&bomb, 1 << 20).is_err());
        assert_eq!(gunzip(&bomb, 10 << 20).unwrap().len(), 10 << 20);
        assert!(gunzip(b"not gzip", 1 << 20).is_err());
    }
}
