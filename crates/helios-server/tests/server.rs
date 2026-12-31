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
        self.query(&format!("SELECT count(*) AS n FROM records {filter}"))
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
        .query("SELECT raw, error, time FROM records ORDER BY received_at, raw")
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
        .query("SELECT json_get(raw, 'n') AS n FROM records ORDER BY 1")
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
             source, format, error FROM records ORDER BY time",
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
        .query("SELECT dataset, source, json_get(raw, 'event.status') AS status, time FROM records ORDER BY dataset")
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
        "SELECT nope FROM records",
        "COPY records TO '/tmp/x.csv'",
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
        .post("/v1/query", "SELECT raw FROM records")
        .send()
        .await
        .unwrap();
    assert_eq!(response.headers()["x-helios-truncated"], "true");
    assert_eq!(response.headers()["x-helios-rows"], "2");
    assert_eq!(response.text().await.unwrap().lines().count(), 2);
    let json = client
        .post(
            "/v1/query",
            r#"{"sql":"SELECT source, format FROM records LIMIT 1"}"#,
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

// What follows is about events: datasets with a mapping, each in its table.

/// The packs Helios ships with.
fn packs() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs")
}

fn with_packs(dir: &Path) -> Config {
    let mut config = config(dir);
    config.packs = Some(packs());
    config.syslog_tcp = Some("127.0.0.1:0".parse().unwrap());
    config
}

const ACCEPTED: &str =
    "<38>Dec 31 02:59:58 web-1 sshd[812]: Accepted password for jo from 10.0.0.5 port 51234 ssh2";
const FAILED: &str =
    "<38>Dec 31 03:00:02 web-1 sshd[814]: Failed password for root from 203.0.113.9 port 4242 ssh2";
const CRON: &str = "<78>Dec 31 03:00:04 web-1 CRON[900]: (root) CMD (run-parts /etc/cron.hourly)";

impl Client {
    async fn count_in(&self, table: &str) -> i64 {
        self.query(&format!("SELECT count(*) AS n FROM {table}"))
            .await[0]["n"]
            .as_i64()
            .unwrap()
    }

    /// Waits for what was acknowledged to be in the tables it belongs to.
    async fn wait_for_counts(&self, events: i64, records: i64) {
        for _ in 0..200 {
            if (self.count_in("events").await, self.count("").await) == (events, records) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "expected {events} events and {records} records, found {} and {}",
            self.count_in("events").await,
            self.count("").await
        );
    }

    /// Sends syslog messages to the listener, on one connection.
    async fn syslog(&self, server: &Running, lines: &[&str]) {
        let mut tcp = tokio::net::TcpStream::connect(server.syslog_tcp.unwrap())
            .await
            .unwrap();
        tcp.write_all(format!("{}\n", lines.join("\n")).as_bytes())
            .await
            .unwrap();
        tcp.shutdown().await.unwrap();
    }

    /// Sends lines to a dataset as text, which is how a file of them arrives.
    async fn lines(&self, dataset: &str, lines: &[&str]) {
        let body = format!("{}\n", lines.join("\n"));
        let path = format!("/v1/ingest/{dataset}?format=text");
        let response = self.post(&path, body).send().await.unwrap();
        assert_eq!(response.status(), 200);
    }
}

#[tokio::test]
async fn records_of_a_dataset_with_a_mapping_become_events_in_its_table() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(with_packs(dir.path())).await.unwrap();
    let client = Client::new(&server);

    // A syslog listener hears every program on one port. What sshd wrote
    // finds sshd's mapping; what cron wrote has none.
    client.syslog(&server, &[ACCEPTED, CRON]).await;
    // Sent to the dataset by name, a line is read as the pack says the
    // dataset's records are, whatever it arrived as.
    client.lines("sshd", &[FAILED]).await;
    client.ingest("a", "{\"n\":1}\n").await;
    client.wait_for_counts(2, 2).await;

    let check = |client: Client| async move {
        let rows = client
            .query(
                "SELECT class_name, activity_name, status_id, \"user\".name AS who, \
                 src_endpoint.ip AS ip, metadata.log_format AS format, \
                 metadata.product.name AS product, raw_data \
                 FROM sshd ORDER BY \"user\".name",
            )
            .await;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["class_name"], "Authentication");
        assert_eq!(rows[0]["activity_name"], "Logon");
        assert_eq!(rows[0]["status_id"], 1);
        assert_eq!(rows[0]["who"], "jo");
        assert_eq!(rows[0]["ip"], "10.0.0.5");
        assert_eq!(rows[0]["format"], "syslog");
        assert_eq!(rows[0]["product"], "OpenSSH");
        assert_eq!(rows[0]["raw_data"], ACCEPTED);
        assert_eq!(rows[1]["status_id"], 2);
        assert_eq!(rows[1]["who"], "root");
        assert_eq!(rows[1]["format"], "syslog");
        // Every event, whatever its dataset, with what every event has.
        let rows = client
            .query("SELECT dataset, type_name, metadata.log_source IS NOT NULL AS sent FROM events")
            .await;
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert_eq!(row["dataset"], "sshd");
            assert_eq!(row["type_name"], "Authentication: Logon");
            assert_eq!(row["sent"], true);
        }
        // What has no mapping is kept as it came.
        let rows = client
            .query("SELECT dataset, json_get(fields, 'app') AS app FROM records ORDER BY dataset")
            .await;
        assert_eq!(rows[0]["dataset"], "a");
        assert_eq!(rows[1]["dataset"], "syslog");
        assert_eq!(rows[1]["app"], "CRON");
    };
    check(Client::new(&server)).await;
    let stats = client.stats().await;
    assert_eq!(stats["datasets"]["sshd"]["table"], "sshd");
    assert_eq!(stats["datasets"]["sshd"]["mapped"], 2);
    assert_eq!(stats["datasets"]["sshd"]["base_events"], 0);
    assert_eq!(stats["datasets"]["sshd"]["with_notes"], 0);

    // The same once committed, and after a restart.
    client.post("/v1/flush", "").send().await.unwrap();
    check(Client::new(&server)).await;
    assert_eq!(client.stats().await["wal_segments"], 0);
    server.shutdown().await.unwrap();
    let server = start(with_packs(dir.path())).await.unwrap();
    check(Client::new(&server)).await;
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_crash_with_rows_for_two_tables_loses_nothing_and_duplicates_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(with_packs(dir.path())).await.unwrap();
    let client = Client::new(&server);
    client.syslog(&server, &[ACCEPTED, CRON]).await;
    client.wait_for_counts(1, 1).await;
    client.post("/v1/flush", "").send().await.unwrap();
    // Acknowledged, in the log, never flushed: rows for both tables.
    client.syslog(&server, &[FAILED, CRON]).await;
    client.wait_for_counts(2, 2).await;
    server.abort();

    let server = start(with_packs(dir.path())).await.unwrap();
    let client = Client::new(&server);
    assert_eq!(
        (client.count_in("sshd").await, client.count("").await),
        (2, 2)
    );
    assert!(client.stats().await["replayed_segments"].as_u64().unwrap() >= 1);

    // A crash after the commits and before the log is trimmed: the segments
    // are on disk and each table already has its rows of them.
    client.post("/v1/flush", "").send().await.unwrap();
    client.syslog(&server, &[ACCEPTED, CRON, FAILED]).await;
    client.wait_for_counts(4, 3).await;
    let wal = dir.path().join("wal");
    let saved: Vec<(std::path::PathBuf, Vec<u8>)> = std::fs::read_dir(&wal)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let bytes = std::fs::read(&path).unwrap();
            (path, bytes)
        })
        .collect();
    assert!(!saved.is_empty());
    client.post("/v1/flush", "").send().await.unwrap();
    assert_eq!(client.stats().await["wal_segments"], 0);
    server.abort();
    for (path, bytes) in &saved {
        std::fs::write(path, bytes).unwrap();
    }

    let server = start(with_packs(dir.path())).await.unwrap();
    let client = Client::new(&server);
    assert_eq!(
        (client.count_in("sshd").await, client.count("").await),
        (4, 3)
    );
    let stats = client.stats().await;
    assert_eq!(stats["replayed_segments"], 0);
    assert_eq!(stats["wal_segments"], 0, "what the tables hold is removed");
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_pack_waits_while_the_log_cannot_be_emptied_and_records_are_still_taken() {
    // A store with no packs, a record in the log, and a table of records
    // that cannot be written to.
    let dir = tempfile::tempdir().unwrap();
    let server = start(config(dir.path())).await.unwrap();
    let client = Client::new(&server);
    client.ingest("app", r#"{"n":1}"#).await;
    client.wait_for_counts(0, 1).await;
    client.post("/v1/flush", "").send().await.unwrap();
    client.ingest("app", r#"{"n":2}"#).await;
    client.wait_for_counts(0, 2).await;
    server.abort();
    let data = dir.path().join("warehouse/helios/records/data");
    let aside = dir.path().join("aside");
    std::fs::rename(&data, &aside).unwrap();
    std::fs::write(&data, b"in the way").unwrap();

    // Started with a pack. The log cannot be emptied, so sshd gets no table
    // yet; Helios starts all the same and keeps what it is sent.
    let server = start(with_packs(dir.path())).await.unwrap();
    let client = Client::new(&server);
    let stats = client.stats().await;
    assert_eq!(stats["datasets"], serde_json::json!({}));
    assert_eq!(stats["flush_failures"], 1);
    client.syslog(&server, &[ACCEPTED]).await;
    for _ in 0..200 {
        if client.stats().await["buffered_rows"] == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(client.stats().await["buffered_rows"], 2);
    server.abort();

    // Put right. Everything is where the routes of the time sent it, once,
    // and the pack takes what comes after.
    std::fs::remove_file(&data).unwrap();
    std::fs::rename(&aside, &data).unwrap();
    let server = start(with_packs(dir.path())).await.unwrap();
    let client = Client::new(&server);
    assert_eq!(
        (client.count_in("sshd").await, client.count("").await),
        (0, 3)
    );
    assert_eq!(client.stats().await["wal_segments"], 0);
    client.syslog(&server, &[FAILED]).await;
    client.wait_for_counts(1, 3).await;
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_flush_that_fails_for_one_table_keeps_the_log_and_duplicates_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(with_packs(dir.path())).await.unwrap();
    let client = Client::new(&server);
    client.syslog(&server, &[ACCEPTED, CRON]).await;
    client.wait_for_counts(1, 1).await;
    client.post("/v1/flush", "").send().await.unwrap();

    // The table of records cannot be written to: where its files go there
    // is now a file.
    let data = dir.path().join("warehouse/helios/records/data");
    let aside = dir.path().join("aside");
    assert!(data.is_dir(), "{}", data.display());
    std::fs::rename(&data, &aside).unwrap();
    std::fs::write(&data, b"in the way").unwrap();

    // One segment of the log with a row for each table. The flush commits
    // the event, fails on the record, and says so.
    client.syslog(&server, &[FAILED, CRON]).await;
    for _ in 0..200 {
        if client.stats().await["buffered_rows"] == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let flush = client.post("/v1/flush", "").send().await.unwrap();
    assert_eq!(flush.status(), 500);
    let why = flush.text().await.unwrap();
    assert!(why.contains("flushing the table records"), "{why}");
    let stats = client.stats().await;
    assert_eq!(stats["flush_failures"], 1);
    assert!(
        stats["wal_segments"].as_u64().unwrap() >= 1,
        "the log is kept"
    );
    // The event is committed. The record is still buffered, and still in
    // the log.
    assert_eq!(client.count_in("sshd").await, 2);
    assert_eq!(stats["buffered_rows"], 1);
    server.abort();

    // Put right, and started again. The log is replayed: the table of events
    // has its row of that segment and is not given it twice; the table of
    // records does not and is.
    std::fs::remove_file(&data).unwrap();
    std::fs::rename(&aside, &data).unwrap();
    let server = start(with_packs(dir.path())).await.unwrap();
    let client = Client::new(&server);
    assert_eq!(
        (client.count_in("sshd").await, client.count("").await),
        (2, 2)
    );
    assert!(client.stats().await["replayed_segments"].as_u64().unwrap() >= 1);
    let flush = client.post("/v1/flush", "").send().await.unwrap();
    assert_eq!(flush.status(), 200);
    assert_eq!(client.stats().await["wal_segments"], 0);
    assert_eq!(
        (client.count_in("sshd").await, client.count("").await),
        (2, 2)
    );
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_pack_added_later_takes_what_comes_after_and_one_removed_keeps_its_table() {
    let dir = tempfile::tempdir().unwrap();
    // No packs yet. What sshd writes is a record like any other, and here it
    // is still in the log when Helios stops.
    let mut plain = config(dir.path());
    plain.syslog_tcp = Some("127.0.0.1:0".parse().unwrap());
    let server = start(plain.clone()).await.unwrap();
    let client = Client::new(&server);
    client.syslog(&server, &[ACCEPTED]).await;
    client.wait_for("", 1).await;
    server.abort();

    // Started again with the pack. What the log held was sent to the table of
    // records when it arrived, and goes there now: where a record goes does
    // not change while it is in the log. What comes after is an event.
    let server = start(with_packs(dir.path())).await.unwrap();
    let client = Client::new(&server);
    assert_eq!(
        (client.count_in("sshd").await, client.count("").await),
        (0, 1)
    );
    assert_eq!(client.stats().await["wal_segments"], 0);
    client.syslog(&server, &[FAILED]).await;
    client.wait_for_counts(1, 1).await;
    server.shutdown().await.unwrap();

    // Started without the pack. The table is still there and still takes
    // what sshd writes: as events that say only what the parser found.
    let server = start(plain).await.unwrap();
    let client = Client::new(&server);
    client.syslog(&server, &[ACCEPTED]).await;
    client.wait_for_counts(2, 1).await;
    let rows = client
        .query(
            "SELECT class_name, \"user\".name AS who, json_get(unmapped, 'app') AS app, raw_data \
             FROM sshd ORDER BY class_uid",
        )
        .await;
    assert_eq!(rows[0]["class_name"], "Base Event");
    assert_eq!(rows[0]["who"], Value::Null);
    assert_eq!(rows[0]["app"], "sshd");
    assert_eq!(rows[0]["raw_data"], ACCEPTED);
    assert_eq!(rows[1]["class_name"], "Authentication");
    assert_eq!(rows[1]["who"], "root");
    let stats = client.stats().await;
    assert_eq!(stats["datasets"]["sshd"]["mapped"], 0);
    assert_eq!(stats["datasets"]["sshd"]["base_events"], 1);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn packs_that_cannot_be_used_stop_helios_starting_and_say_why() {
    let write = |dir: &Path, name: &str, dataset: &str, mapping: &str| {
        let pack = dir.join(name);
        std::fs::create_dir_all(&pack).unwrap();
        let manifest = format!(
            "name = \"{name}\"\nversion = \"1\"\nocsf = \"1.9.0\"\n\n\
             [[dataset]]\nname = \"{dataset}\"\nmapping = \"m.vrl\"\nsyslog_app = [\"door\"]\n"
        );
        std::fs::write(pack.join("pack.toml"), manifest).unwrap();
        std::fs::write(pack.join("m.vrl"), mapping).unwrap();
    };
    let refused = |packs: std::path::PathBuf| async move {
        let data = tempfile::tempdir().unwrap();
        let mut config = config(data.path());
        config.packs = Some(packs);
        match start(config).await {
            Ok(_) => panic!("started"),
            Err(e) => format!("{e:#}"),
        }
    };
    let ok = ".class_uid = 3002";

    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "one", "door", ".class_uid = ");
    let why = refused(dir.path().to_path_buf()).await;
    assert!(why.contains("does not compile"), "{why}");

    // Names Helios keeps for itself.
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "one", "events", ok);
    let why = refused(dir.path().to_path_buf()).await;
    assert!(why.contains("a name Helios keeps"), "{why}");

    // Two datasets whose tables would have one name.
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "one", "front.door", ok);
    write(dir.path(), "two", "front-door", ok);
    let why = refused(dir.path().to_path_buf()).await;
    assert!(
        why.contains("would both have the table front_door"),
        "{why}"
    );

    // Two datasets claiming one program's syslog messages.
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "one", "front", ok);
    write(dir.path(), "two", "back", ok);
    let why = refused(dir.path().to_path_buf()).await;
    assert!(why.contains("claimed by both"), "{why}");

    let why = refused(dir.path().join("not-there")).await;
    assert!(why.contains("loading the packs"), "{why}");
}

#[tokio::test]
async fn every_pack_here_takes_its_samples_and_events_reads_them_together() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(with_packs(dir.path())).await.unwrap();
    let client = Client::new(&server);

    // Each pack's own samples, sent as that dataset's records arrive.
    let mut sent = std::collections::BTreeMap::new();
    for pack in std::fs::read_dir(packs()).unwrap() {
        let samples = pack.unwrap().path().join("samples");
        let Ok(files) = std::fs::read_dir(samples) else {
            continue;
        };
        for file in files {
            let file = file.unwrap().path();
            let dataset = file.file_stem().unwrap().to_str().unwrap().to_string();
            let samples: Vec<serde_json::Value> =
                serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
            let lines: Vec<String> = samples
                .iter()
                .map(|sample| match &sample["record"] {
                    serde_json::Value::String(text) => text.clone(),
                    json => json.to_string(),
                })
                .collect();
            let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
            client.lines(&dataset, &lines).await;
            sent.insert(dataset, lines.len() as i64);
        }
    }
    assert!(sent.len() >= 4, "{sent:?}");
    let total: i64 = sent.values().sum();
    client.wait_for_counts(total, 0).await;

    // Counted together, before and after they are committed: the tables
    // have different columns, and `events` is what they share.
    for _ in 0..2 {
        let rows = client
            .query(
                "SELECT dataset, count(*) AS n, count(DISTINCT class_name) AS classes \
                 FROM events GROUP BY dataset ORDER BY dataset",
            )
            .await;
        let found: std::collections::BTreeMap<String, i64> = rows
            .iter()
            .map(|r| {
                (
                    r["dataset"].as_str().unwrap().to_string(),
                    r["n"].as_i64().unwrap(),
                )
            })
            .collect();
        assert_eq!(found, sent);
        assert!(
            rows.iter().all(|r| r["classes"].as_i64().unwrap() >= 2),
            "{rows:?}"
        );
        assert_eq!(
            client.post("/v1/flush", "").send().await.unwrap().status(),
            200
        );
    }
    // Nothing a pack's own samples hold is beyond its table's columns.
    let stats = client.stats().await;
    for (dataset, counts) in stats["datasets"].as_object().unwrap() {
        assert_eq!(counts["unplaced"], 0, "{dataset}");
    }
    server.shutdown().await.unwrap();
}
