//! Helios end to end: records in over HTTP and syslog, SQL out, across
//! flushes, restarts and crashes.

use std::path::Path;
use std::time::Duration;

use helios_server::{Config, Running, start};
use serde_json::Value;
use tokio::io::AsyncWriteExt;

fn config(dir: &Path) -> Config {
    let mut config = Config::new(dir);
    config.http = "127.0.0.1:0".parse().unwrap();
    config.ingest.linger = Duration::from_millis(5);
    // Flushes happen only when a test asks for one.
    config.flush_interval = Duration::from_secs(3600);
    config
}

struct Client {
    base: String,
    http: reqwest::Client,
    token: Option<String>,
}

impl Client {
    fn new(server: &Running) -> Self {
        Self {
            base: format!("http://{}", server.http),
            http: reqwest::Client::new(),
            token: None,
        }
    }

    fn post(&self, path: &str, body: impl Into<reqwest::Body>) -> reqwest::RequestBuilder {
        let request = self.http.post(format!("{}{path}", self.base)).body(body);
        match &self.token {
            Some(token) => request.bearer_auth(token),
            None => request,
        }
    }

    async fn ingest(&self, dataset: &str, body: &str) -> reqwest::Response {
        self.post(&format!("/v1/ingest/{dataset}"), body.to_string())
            .send()
            .await
            .unwrap()
    }

    async fn query(&self, sql: &str) -> Vec<Value> {
        let response = self
            .post("/v1/query", sql.to_string())
            .send()
            .await
            .unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        assert!(status.is_success(), "{sql}: {status} {text}");
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    async fn count(&self, filter: &str) -> i64 {
        self.query(&format!("SELECT count(*) AS n FROM events {filter}"))
            .await[0]["n"]
            .as_i64()
            .unwrap()
    }

    /// Waits for records that were acknowledged to become visible. Bounded:
    /// they are parsed in the background, a moment after the acknowledgement.
    async fn wait_for(&self, filter: &str, n: i64) {
        for _ in 0..200 {
            if self.count(filter).await == n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "expected {n} events {filter}, found {}",
            self.count(filter).await
        );
    }

    async fn stats(&self) -> Value {
        let mut request = self.http.get(format!("{}/v1/stats", self.base));
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        request.send().await.unwrap().json().await.unwrap()
    }
}

#[tokio::test]
async fn ingest_query_flush_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(config(dir.path())).await.unwrap();
    let client = Client::new(&server);

    let response = client
        .ingest(
            "okta",
            "{\"ts\":\"2026-12-30T12:00:00Z\",\"user\":\"jo\",\"outcome\":\"FAILURE\"}\n\
             \r\n\
             {\"ts\":\"2026-12-30T12:00:05Z\",\"user\":\"jo\",\"outcome\":\"SUCCESS\"}\r\n\
             this line is not json\n",
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.json::<Value>().await.unwrap()["accepted"], 3);
    client.wait_for("", 3).await;

    // Visible before any flush, with the bad line kept and explained.
    let rows = client
        .query("SELECT raw, error, time FROM events ORDER BY received_at, raw")
        .await;
    assert_eq!(rows.len(), 3);
    let bad: Vec<_> = rows.iter().filter(|r| !r["error"].is_null()).collect();
    assert_eq!(bad.len(), 1);
    assert_eq!(bad[0]["raw"], "this line is not json");
    assert_eq!(
        client
            .count("WHERE json_get(raw, 'outcome') = 'FAILURE'")
            .await,
        1
    );
    assert_eq!(client.count("WHERE time = '2026-12-30T12:00:05Z'").await, 1);
    let stats = client.stats().await;
    assert_eq!(stats["buffered_rows"], 3);
    assert_eq!(stats["parse_errors"], 1);
    assert_eq!(stats["flushes"], 0);
    assert_eq!(stats["wal_segments"], 1);

    // Flushed: same answers, now from the table, and the log is released.
    assert_eq!(
        client.post("/v1/flush", "").send().await.unwrap().status(),
        200
    );
    let stats = client.stats().await;
    assert_eq!(stats["buffered_rows"], 0);
    assert_eq!(stats["flushed_rows"], 3);
    assert_eq!(stats["wal_segments"], 0);
    assert_eq!(client.count("").await, 3);

    // More arrives; a query sees both sides at once.
    client.ingest("vpn", "{\"user\":\"sam\"}\n").await;
    client.wait_for("", 4).await;
    assert_eq!(client.count("WHERE dataset = 'vpn'").await, 1);

    // A clean stop flushes, so nothing is left to replay.
    server.shutdown().await.unwrap();
    let server = start(config(dir.path())).await.unwrap();
    let client = Client::new(&server);
    assert_eq!(client.count("").await, 4);
    let stats = client.stats().await;
    assert_eq!(stats["replayed_segments"], 0);
    assert_eq!(stats["buffered_rows"], 0);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_crash_loses_nothing_acknowledged_and_duplicates_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(config(dir.path())).await.unwrap();
    let client = Client::new(&server);

    client.ingest("a", "{\"n\":1}\n{\"n\":2}\n").await;
    client.wait_for("", 2).await;
    client.post("/v1/flush", "").send().await.unwrap();
    // Acknowledged, in the log, never flushed.
    assert_eq!(client.ingest("a", "{\"n\":3}\n").await.status(), 200);
    assert_eq!(
        client.ingest("a", "{\"n\":4}\n{\"n\":5}\n").await.status(),
        200
    );
    server.abort();

    let server = start(config(dir.path())).await.unwrap();
    let client = Client::new(&server);
    assert_eq!(client.count("").await, 5);
    assert_eq!(client.stats().await["replayed_segments"], 2);
    let ns: Vec<String> = client
        .query("SELECT json_get(raw, 'n') AS n FROM events ORDER BY 1")
        .await
        .iter()
        .map(|r| r["n"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ns, ["1", "2", "3", "4", "5"]);

    // A crash after the commit but before the log is trimmed: the segments
    // are still on disk and already in the table. They must not be replayed.
    client.post("/v1/flush", "").send().await.unwrap();
    let wal = dir.path().join("wal");
    let saved = dir.path().join("saved-segment");
    client.ingest("a", "{\"n\":6}\n").await;
    client.wait_for("", 6).await;
    let segment = std::fs::read_dir(&wal)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::copy(&segment, &saved).unwrap();
    client.post("/v1/flush", "").send().await.unwrap();
    assert!(!segment.exists());
    server.abort();
    std::fs::copy(&saved, &segment).unwrap();

    let server = start(config(dir.path())).await.unwrap();
    let client = Client::new(&server);
    assert_eq!(client.count("").await, 6);
    assert_eq!(client.stats().await["replayed_segments"], 0);
    assert!(!segment.exists(), "the covered segment is removed at start");

    // New segments are numbered after everything already used.
    client.ingest("a", "{\"n\":7}\n").await;
    client.wait_for("", 7).await;
    server.abort();
    let server = start(config(dir.path())).await.unwrap();
    assert_eq!(Client::new(&server).count("").await, 7);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_long_log_is_flushed_as_it_is_replayed() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(config(dir.path())).await.unwrap();
    let client = Client::new(&server);
    for n in 0..5 {
        client.ingest("a", &format!("{{\"n\":{n}}}\n")).await;
        client.wait_for("", n + 1).await;
    }
    assert_eq!(client.stats().await["wal_segments"], 5);
    server.abort();

    let mut small = config(dir.path());
    small.flush_bytes = 1;
    let server = start(small).await.unwrap();
    let client = Client::new(&server);
    let stats = client.stats().await;
    assert_eq!(stats["replayed_segments"], 5);
    assert_eq!(stats["flushes"], 5);
    assert_eq!(stats["buffered_rows"], 0);
    assert_eq!(stats["wal_segments"], 0);
    assert_eq!(client.count("").await, 5);
    server.abort();

    let server = start(config(dir.path())).await.unwrap();
    let client = Client::new(&server);
    assert_eq!(client.count("").await, 5);
    assert_eq!(client.stats().await["replayed_segments"], 0);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_damaged_segment_is_set_aside_and_the_rest_replayed() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(config(dir.path())).await.unwrap();
    let client = Client::new(&server);
    client.ingest("a", "{\"n\":1}\n").await;
    client.wait_for("", 1).await;
    client.ingest("a", "{\"n\":2}\n").await;
    client.wait_for("", 2).await;
    server.abort();

    let wal = dir.path().join("wal");
    let mut segments: Vec<_> = std::fs::read_dir(&wal)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    segments.sort();
    assert_eq!(segments.len(), 2);
    let mut bytes = std::fs::read(&segments[0]).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0xff;
    std::fs::write(&segments[0], bytes).unwrap();

    let server = start(config(dir.path())).await.unwrap();
    let client = Client::new(&server);
    assert_eq!(client.count("").await, 1);
    assert_eq!(client.count("WHERE json_get(raw, 'n') = '2'").await, 1);
    let stats = client.stats().await;
    assert_eq!(stats["damaged_segments"], 1);
    assert_eq!(stats["replayed_segments"], 1);
    let kept = std::fs::read_dir(&wal)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .path()
                .to_string_lossy()
                .ends_with(".damaged")
        })
        .count();
    assert_eq!(kept, 1);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn syslog_over_udp_and_tcp() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config(dir.path());
    config.syslog_udp = Some("127.0.0.1:0".parse().unwrap());
    config.syslog_tcp = Some("127.0.0.1:0".parse().unwrap());
    let server = start(config).await.unwrap();
    let client = Client::new(&server);

    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.send_to(
        b"<34>1 2026-12-30T12:00:00Z gate sshd 77 ID47 - Failed password for root",
        server.syslog_udp.unwrap(),
    )
    .await
    .unwrap();

    let mut tcp = tokio::net::TcpStream::connect(server.syslog_tcp.unwrap())
        .await
        .unwrap();
    tcp.write_all(b"<13>Dec 30 12:00:01 web nginx[9]: GET /\n")
        .await
        .unwrap();
    // Octet counting on the same connection, with a newline inside the message.
    tcp.write_all(b"38 <13>Dec 30 12:00:02 web app: two\nlines")
        .await
        .unwrap();
    tcp.write_all(b"<13>Dec 30 12:00:03 web app: last, with no newline")
        .await
        .unwrap();
    tcp.shutdown().await.unwrap();

    client.wait_for("WHERE dataset = 'syslog'", 4).await;
    let rows = client
        .query(
            "SELECT json_get(fields, 'host') AS host, json_get(fields, 'app') AS app, \
             json_get(fields, 'message') AS message, json_get(fields, 'severity') AS severity, \
             source, format, error FROM events ORDER BY time",
        )
        .await;
    let hosts: Vec<_> = rows.iter().map(|r| r["host"].as_str().unwrap()).collect();
    assert_eq!(hosts, ["gate", "web", "web", "web"]);
    assert_eq!(rows[0]["app"], "sshd");
    assert_eq!(rows[0]["severity"], "2");
    assert_eq!(rows[0]["message"], "Failed password for root");
    assert_eq!(rows[1]["app"], "nginx");
    assert_eq!(rows[2]["message"], "two\nlines");
    assert_eq!(rows[3]["message"], "last, with no newline");
    for row in &rows {
        assert_eq!(row["source"], "127.0.0.1");
        assert_eq!(row["format"], "syslog");
        assert!(row["error"].is_null(), "{row}");
    }
    assert_eq!(client.count("WHERE time = '2026-12-30T12:00:02Z'").await, 1);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn splunk_collector_events() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(config(dir.path())).await.unwrap();
    let client = Client::new(&server);

    let body = "{\"time\":1798632000.5,\"host\":\"web-1\",\"sourcetype\":\"nginx\",\"event\":{\"status\":500}}\
                {\"time\":1798632001,\"index\":\"main\",\"event\":\"plain text event\"}\n\
                {\"event\":{\"k\":\"v\"},\"sourcetype\":\"Not A Dataset\"}";
    let response = client
        .post("/services/collector/event", body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.json::<Value>().await.unwrap(),
        serde_json::json!({"text": "Success", "code": 0})
    );
    client.wait_for("", 3).await;

    let rows = client
        .query("SELECT dataset, source, json_get(raw, 'event.status') AS status, time FROM events ORDER BY dataset")
        .await;
    assert_eq!(rows[0]["dataset"], "hec");
    assert_eq!(rows[1]["dataset"], "main");
    assert_eq!(rows[2]["dataset"], "nginx");
    assert_eq!(rows[2]["source"], "web-1");
    assert_eq!(rows[2]["status"], "500");
    assert_eq!(
        client.count("WHERE time = '2026-12-30T12:00:00.5Z'").await,
        1
    );

    // Not events: nothing, half an object, and arrays, one of them shaped to
    // pass for an envelope's three fields (found by fuzzing).
    for bad in [
        "",
        "{\"event\":",
        "[1,2]",
        "[\"main\",\"nginx\",\"web-1\"]",
        "{\"event\":1} 7",
    ] {
        let response = client
            .post("/services/collector", bad)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 400, "{bad:?}");
    }
    assert_eq!(client.count("").await, 3);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn requests_that_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config(dir.path());
    config.max_body_bytes = 1024;
    config.query.max_rows = 2;
    let server = start(config).await.unwrap();
    let client = Client::new(&server);

    assert_eq!(client.ingest("Bad Name", "{}\n").await.status(), 400);
    assert_eq!(
        client
            .post("/v1/ingest/a?format=xml", "{}\n")
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(client.ingest("a", &"x".repeat(2000)).await.status(), 413);
    assert_eq!(
        client
            .ingest("a", "\n\n")
            .await
            .json::<Value>()
            .await
            .unwrap()["accepted"],
        0
    );

    for sql in [
        "DROP VIEW events",
        "CREATE TABLE t AS SELECT 1",
        "SELECT nope FROM events",
        "COPY events TO '/tmp/x.csv'",
    ] {
        let response = client.post("/v1/query", sql).send().await.unwrap();
        assert_eq!(response.status(), 400, "{sql}");
        assert!(response.json::<Value>().await.unwrap()["error"].is_string());
    }

    // A result over the limit is cut, and says so.
    client
        .post("/v1/ingest/a?format=text&source=unit", "one\ntwo\nthree\n")
        .send()
        .await
        .unwrap();
    client.wait_for("", 3).await;
    let response = client
        .post("/v1/query", "SELECT raw FROM events")
        .send()
        .await
        .unwrap();
    assert_eq!(response.headers()["x-helios-truncated"], "true");
    assert_eq!(response.headers()["x-helios-rows"], "2");
    assert_eq!(response.text().await.unwrap().lines().count(), 2);
    let json = client
        .post(
            "/v1/query",
            r#"{"sql":"SELECT source, format FROM events LIMIT 1"}"#,
        )
        .header("content-type", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(json.headers()["x-helios-truncated"], "false");
    assert_eq!(
        json.text().await.unwrap().trim(),
        r#"{"source":"unit","format":"text"}"#
    );
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_token_guards_everything_but_health() {
    let dir = tempfile::tempdir().unwrap();
    let mut with_token = config(dir.path());
    with_token.token = Some("s3cret".to_string());
    let server = start(with_token).await.unwrap();
    let mut client = Client::new(&server);

    let health = client
        .http
        .get(format!("{}/healthz", client.base))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), 200);
    for path in [
        "/v1/ingest/a",
        "/v1/query",
        "/v1/flush",
        "/services/collector/event",
    ] {
        assert_eq!(
            client.post(path, "{}").send().await.unwrap().status(),
            401,
            "{path}"
        );
        let wrong = client
            .post(path, "{}")
            .bearer_auth("s3cres")
            .send()
            .await
            .unwrap();
        assert_eq!(wrong.status(), 401, "{path}");
    }
    assert_eq!(
        client
            .http
            .get(format!("{}/v1/stats", client.base))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    client.token = Some("s3cret".to_string());
    assert_eq!(client.ingest("a", "{\"n\":1}\n").await.status(), 200);
    let hec = client
        .http
        .post(format!("{}/services/collector/event", client.base))
        .header("authorization", "Splunk s3cret")
        .body("{\"event\":1}")
        .send()
        .await
        .unwrap();
    assert_eq!(hec.status(), 200);
    client.wait_for("", 2).await;
    server.shutdown().await.unwrap();

    // With no token Helios will not listen beyond the machine unless told to.
    let mut open = config(dir.path());
    open.http = "0.0.0.0:0".parse().unwrap();
    let refused = start(open.clone()).await.err().expect("should refuse");
    assert!(refused.to_string().contains("HELIOS_TOKEN"), "{refused}");
    open.allow_unauthenticated = true;
    start(open).await.unwrap().shutdown().await.unwrap();
}

#[tokio::test]
async fn the_buffer_flushes_itself_when_it_fills_or_time_passes() {
    let dir = tempfile::tempdir().unwrap();
    let mut by_time = config(dir.path());
    by_time.flush_interval = Duration::from_millis(100);
    let server = start(by_time).await.unwrap();
    let client = Client::new(&server);
    client.ingest("a", "{\"n\":1}\n").await;
    for _ in 0..200 {
        if client.stats().await["flushed_rows"] == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(client.stats().await["flushed_rows"], 1);
    assert_eq!(client.count("").await, 1);
    server.shutdown().await.unwrap();

    let dir = tempfile::tempdir().unwrap();
    let mut by_size = config(dir.path());
    by_size.flush_bytes = 1;
    let server = start(by_size).await.unwrap();
    let client = Client::new(&server);
    client.ingest("a", "{\"n\":1}\n").await;
    for _ in 0..200 {
        if client.stats().await["flushed_rows"] == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(client.stats().await["flushed_rows"], 1);
    server.shutdown().await.unwrap();
}
