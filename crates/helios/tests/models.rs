//! A model end to end: tried over what is stored before it can be turned
//! on, asked once it is, and what it finds a signal said once.

use std::fmt::Write;
use std::path::Path;
use std::time::Duration;

use helios_server::{Config, Running, start};
use serde_json::{Value, json};

const MODEL: &str = "/v1/models/ai-api/order_of_requests";
const MINUTE: i64 = 60_000_000;
const DAY: i64 = 1_440 * MINUTE;

fn config(data: &Path) -> Config {
    let mut config = Config::new(data);
    config.http = "127.0.0.1:0".parse().unwrap();
    config.ingest.linger = Duration::from_millis(5);
    config.flush_interval = Duration::from_secs(3600);
    config.packs = Some(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs"));
    config
}

async fn post(server: &Running, path: &str, body: String) -> (u16, Value) {
    post_as(server, None, path, body).await
}

async fn post_as(server: &Running, token: Option<&str>, path: &str, body: String) -> (u16, Value) {
    let request = reqwest::Client::new().post(format!("http://{}{path}", server.http));
    let request = match token {
        Some(token) => request.bearer_auth(token),
        None => request,
    };
    let response = request.body(body).send().await.unwrap();
    let status = response.status().as_u16();
    let text = response.text().await.unwrap();
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

async fn get(server: &Running, path: &str) -> Value {
    let response = reqwest::get(format!("http://{}{path}", server.http))
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    response.json().await.unwrap()
}

async fn rows(server: &Running, sql: &str) -> Vec<Value> {
    let (status, found) = post(server, "/v1/query", sql.to_string()).await;
    assert_eq!(status, 200, "{found}");
    match found {
        Value::String(lines) => lines
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect(),
        one => vec![one],
    }
}

/// One model of those a server lists.
fn listed_as<'a>(listed: &'a Value, id: &str) -> &'a Value {
    listed["models"]
        .as_array()
        .unwrap()
        .iter()
        .find(|one| one["id"] == id)
        .unwrap_or_else(|| panic!("{id} is not in {listed}"))
}

fn request(out: &mut String, at: i64, account: &str, model: &str, output: u32) {
    let at = chrono::DateTime::from_timestamp_micros(at)
        .unwrap()
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    writeln!(
        out,
        r#"{{"timestamp":"{at}","type":"request","request_id":"req_{account}_{}","account_id":"{account}","key_id":"key_{account}","client_ip":"192.0.2.7","method":"POST","path":"/v1/messages","operation":"messages.create","model":"{model}","status":200,"input_tokens":300,"output_tokens":{output},"latency_ms":90}}"#,
        out.len()
    )
    .unwrap();
}

/// A month of forty accounts that each ask eight short things of one
/// model once a day, seconds apart; and one account that in the last half
/// hour asked two models in turn for all they would give.
fn a_month(now: i64) -> String {
    let mut out = String::new();
    for day in 1..=30 {
        for account in 0..40 {
            let began = now - day * DAY - (account % 12) * 60 * MINUTE - 90 * MINUTE;
            for step in 0..8 {
                request(
                    &mut out,
                    began + step * 7_000_000,
                    &format!("acct_{account:02}"),
                    "small-1",
                    120,
                );
            }
        }
    }
    for step in 0..6 {
        let model = if step % 2 == 0 { "large-2" } else { "small-1" };
        request(
            &mut out,
            now - 30 * MINUTE + step * 4 * MINUTE,
            "acct_x",
            model,
            4096,
        );
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn a_model_is_tried_and_turned_on_and_what_it_finds_is_said_once() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(config(dir.path())).await.unwrap();
    let now = chrono::Utc::now().timestamp_micros();
    let (status, took) = post(&server, "/v1/ingest/ai.api?source=test", a_month(now)).await;
    assert_eq!(status, 200, "{took}");
    assert_eq!(took["accepted"], 30 * 40 * 8 + 6);
    let (status, _) = post(&server, "/v1/flush", String::new()).await;
    assert_eq!(status, 200);

    // It is there, and off; and cannot be turned on before it is tried.
    let listed = get(&server, "/v1/models").await;
    let one = listed_as(&listed, "ai-api/order_of_requests");
    assert_eq!(one["kind"], "sequence");
    assert_eq!(one["enabled"], false);
    let decision = json!({"by": "ada", "note": "tried"}).to_string();
    let (status, refused) = post(&server, &format!("{MODEL}/enable"), decision.clone()).await;
    assert_eq!(status, 409, "{refused}");
    assert!(
        refused["error"]
            .as_str()
            .unwrap()
            .contains("has not been tried"),
        "{refused}"
    );
    let (status, refused) = post(&server, &format!("{MODEL}/run"), String::new()).await;
    assert_eq!(status, 409, "{refused}");

    // Tried over the last hour: it says so of the one account, shows the
    // run it rests on, and makes no signal.
    let asked = json!({"by": "ada", "back_seconds": 3600}).to_string();
    let (status, tried) = post(&server, &format!("{MODEL}/try"), asked).await;
    assert_eq!(status, 200, "{tried}");
    assert!(tried["line"].is_number(), "{tried}");
    assert!(tried["usual_periods"].as_u64().unwrap() >= 100, "{tried}");
    assert_eq!(tried["entities"]["model"], 1, "{tried}");
    let example = &tried["examples"][0];
    assert_eq!(example["about"], "user:acct_x", "{tried}");
    assert_eq!(example["run"].as_array().unwrap().len(), 5);
    assert!(example["score"].as_f64().unwrap() > tried["line"].as_f64().unwrap());
    assert!(
        rows(
            &server,
            "SELECT count(*) AS n FROM signals WHERE kind = 'model'"
        )
        .await[0]["n"]
            == 0
    );
    let (status, no) = post(&server, "/v1/models/ai-api/nothing/try", decision.clone()).await;
    assert_eq!(status, 404, "{no}");

    // Turned on and asked: a signal of the account, which nobody is told.
    let (status, on) = post(&server, &format!("{MODEL}/enable"), decision.clone()).await;
    assert_eq!(status, 200, "{on}");
    assert_eq!(on["enabled"], true);
    assert_eq!(on["tried"]["model"], 1);
    let (status, ran) = post(&server, &format!("{MODEL}/run"), String::new()).await;
    assert_eq!(status, 200, "{ran}");
    assert_eq!(ran["found"], 1, "{ran}");
    assert_eq!(ran["new"], 1, "{ran}");
    let (status, _) = post(&server, "/v1/flush", String::new()).await;
    assert_eq!(status, 200);
    let signals = rows(
        &server,
        "SELECT detection, severity, dataset, entities, event FROM signals WHERE kind = 'model'",
    )
    .await;
    assert_eq!(signals.len(), 1, "{signals:?}");
    assert_eq!(signals[0]["detection"], "ai-api/order_of_requests");
    assert_eq!(signals[0]["dataset"], "ai.api");
    assert_eq!(signals[0]["entities"], json!(["user:acct_x"]));
    let event: Value = serde_json::from_str(signals[0]["event"].as_str().unwrap()).unwrap();
    assert_eq!(event["about"], "user:acct_x");
    assert_eq!(event["run"].as_array().unwrap().len(), 5);
    assert!(event["baseline"]["says"].is_boolean());

    // The account asks on. Asked again the model finds it again, and
    // says nothing new: it was said.
    let mut more = String::new();
    for step in 0..5 {
        let model = if step % 2 == 0 { "small-1" } else { "large-2" };
        let at = chrono::Utc::now().timestamp_micros() + step * 1_000;
        request(&mut more, at, "acct_x", model, 4096);
    }
    let (status, took) = post(&server, "/v1/ingest/ai.api?source=test", more).await;
    assert_eq!(status, 200, "{took}");
    let (status, _) = post(&server, "/v1/flush", String::new()).await;
    assert_eq!(status, 200);
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (status, again) = post(&server, &format!("{MODEL}/run"), String::new()).await;
    assert_eq!(status, 200, "{again}");
    assert_eq!(again["found"], 1, "{again}");
    assert_eq!(again["new"], 0, "{again}");
    let listed = get(&server, "/v1/models").await;
    let one = listed_as(&listed, "ai-api/order_of_requests");
    assert_eq!(one["ran"]["found"], 1, "{listed}");
    assert_eq!(one["ran"]["apart"], 1, "{listed}");
    let stats = get(&server, "/v1/stats").await;
    assert_eq!(stats["models"], json!({"models": 2, "on": 1}));

    // Off, it is not asked.
    let (status, off) = post(&server, &format!("{MODEL}/disable"), decision).await;
    assert_eq!(status, 200, "{off}");
    let (status, refused) = post(&server, &format!("{MODEL}/run"), String::new()).await;
    assert_eq!(status, 409, "{refused}");
    server.shutdown().await.unwrap();
}

const OPERATOR: &str = "operator-token-0123456789";
const ANA: &str = "ana-token-0123456789";
const BEN: &str = "ben-token-0123456789";

#[tokio::test(flavor = "multi_thread")]
async fn a_model_is_asked_only_by_whoever_may_read_what_it_reads() {
    let dir = tempfile::tempdir().unwrap();
    let people = dir.path().join("people.json");
    std::fs::write(
        &people,
        r#"{"people": [
          {"name": "ana", "token_sha256": "4d9fb633a40bd967e2bd2f53eda8e8dd37ee6d079f10a73ee6f9f1c2b1f32238"},
          {"name": "ben", "token_sha256": "756581d42b75df83b36d39dc2634fff3d368bb318b08826b8fe8d56d9f7fdbce"}
         ],
         "datasets": {"ai.api": ["ana"], "sshd": ["ben"], "queries": ["ana"]}}"#,
    )
    .unwrap();
    let mut config = config(&dir.path().join("data"));
    config.token = Some(OPERATOR.to_string());
    config.people = Some(people);
    let server = start(config).await.unwrap();

    let asked = json!({"by": "ben", "back_seconds": 3600}).to_string();
    let path = format!("{MODEL}/try");
    let (status, refused) = post_as(&server, Some(BEN), &path, asked.clone()).await;
    assert_eq!(status, 403, "{refused}");
    assert_eq!(refused["error"], "ben may not read ai.api");
    let (status, refused) =
        post_as(&server, Some(BEN), &format!("{MODEL}/run"), String::new()).await;
    assert_eq!(status, 403, "{refused}");
    let (status, refused) = post_as(&server, None, &path, asked.clone()).await;
    assert_eq!(status, 401, "{refused}");

    // ana may, and with nothing stored there is nothing usual to go by.
    let (status, tried) = post_as(&server, Some(ANA), &path, asked).await;
    assert_eq!(status, 200, "{tried}");
    assert!(tried["line"].is_null(), "{tried}");
    assert_eq!(tried["entities"]["model"], 0);

    // Who asked, and who was kept from it, is kept.
    let mut kept = Vec::new();
    for _ in 0..100 {
        let sql = "SELECT \"by\", asked, read, outcome FROM queries WHERE asked LIKE 'models/%' \
                   ORDER BY \"by\", asked";
        let (status, found) = post_as(&server, Some(ANA), "/v1/query", sql.to_string()).await;
        assert_eq!(status, 200, "{found}");
        kept = match found {
            Value::String(lines) => lines
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).unwrap())
                .collect(),
            one => vec![one],
        };
        if kept.len() >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let said: Vec<(&str, &str, &str)> = kept
        .iter()
        .map(|row| {
            assert_eq!(row["read"], json!(["ai.api"]), "{row}");
            (
                row["by"].as_str().unwrap(),
                row["asked"].as_str().unwrap(),
                row["outcome"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        said,
        [
            ("ana", "models/ai-api/order_of_requests/try", "answered"),
            ("ben", "models/ai-api/order_of_requests/run", "refused"),
            ("ben", "models/ai-api/order_of_requests/try", "refused"),
        ]
    );
    server.shutdown().await.unwrap();
}

const TEXTS: &str = "/v1/models/ai-api/client_unlike_its_own";
const OURS: &str = "acme-sdk/1.4 python/3.12";
const NEXT: &str = "acme-sdk/1.5 python/3.12";
const THEIRS: &str = "python-httpx/0.27";

fn request_by(out: &mut String, at: i64, account: &str, agent: &str) {
    let at = chrono::DateTime::from_timestamp_micros(at)
        .unwrap()
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    writeln!(
        out,
        r#"{{"timestamp":"{at}","type":"request","request_id":"req_{account}_{}","account_id":"{account}","key_id":"key_{account}","client_ip":"192.0.2.7","user_agent":"{agent}","method":"POST","path":"/v1/messages","operation":"messages.create","model":"small-1","status":200,"input_tokens":300,"output_tokens":120,"latency_ms":90}}"#,
        out.len()
    )
    .unwrap();
}

/// A month of forty accounts that each ask something once a day by one
/// client, three of which went over to its next version two days ago; and
/// one of them that ten minutes ago was used by another make of client.
fn a_month_of_clients(now: i64) -> String {
    let mut out = String::new();
    for day in 1..=30 {
        for account in 0..40 {
            let agent = if account >= 37 && day <= 2 {
                NEXT
            } else {
                OURS
            };
            let at = now - day * DAY - (account % 12) * 60 * MINUTE - 90 * MINUTE;
            request_by(&mut out, at, &format!("acct_{account:02}"), agent);
        }
    }
    for step in 0..3 {
        request_by(&mut out, now - (10 - step) * MINUTE, "acct_00", THEIRS);
    }
    out
}

/// Something that answers as Ollama does for embeddings, by the embedder
/// that is in Helios: where it listens, and how many texts it was sent.
async fn an_embedder(
    token: &'static str,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use axum::http::{HeaderMap, StatusCode};
    let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = sent.clone();
    let app = axum::Router::new().route(
        "/api/embed",
        axum::routing::post(
            move |headers: HeaderMap, axum::Json(asked): axum::Json<Value>| {
                let seen = seen.clone();
                async move {
                    let bearer = format!("Bearer {token}");
                    if headers.get("authorization").and_then(|v| v.to_str().ok())
                        != Some(bearer.as_str())
                    {
                        return (
                            StatusCode::UNAUTHORIZED,
                            axum::Json(json!({"error": "who"})),
                        );
                    }
                    assert_eq!(asked["model"], "stand-in");
                    let texts: Vec<String> = asked["input"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|text| text.as_str().unwrap().to_string())
                        .collect();
                    let embeddings: Vec<Vec<f32>> = texts
                        .iter()
                        .map(|text| helios_model::embed::local(text))
                        .collect();
                    seen.lock().unwrap().extend(texts);
                    (
                        StatusCode::OK,
                        axum::Json(json!({"model": "stand-in", "embeddings": embeddings})),
                    )
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, sent)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_model_that_weighs_texts_is_asked_by_the_embedder_helios_is_given() {
    let (url, sent) = an_embedder("t0ken").await;
    let dir = tempfile::tempdir().unwrap();
    let mut with = config(dir.path());
    with.embedder = Some(helios_server::embedder::Settings {
        url: url.clone(),
        model: "stand-in".to_string(),
        token: Some("t0ken".to_string()),
    });
    let server = start(with).await.unwrap();
    let now = chrono::Utc::now().timestamp_micros();
    let (status, took) = post(
        &server,
        "/v1/ingest/ai.api?source=test",
        a_month_of_clients(now),
    )
    .await;
    assert_eq!(status, 200, "{took}");
    let (status, _) = post(&server, "/v1/flush", String::new()).await;
    assert_eq!(status, 200);

    let listed = get(&server, "/v1/models").await;
    let one = listed_as(&listed, "ai-api/client_unlike_its_own");
    assert_eq!(
        (&one["kind"], &one["against"]),
        (&json!("embedding"), &json!("own"))
    );
    let version = one["version"].as_str().unwrap().to_string();

    // Tried over the last hour: the one account, by what it was used by
    // and what that is nearest of its own. Its baseline says nothing,
    // since accounts do go over to new versions.
    let asked = json!({"by": "ada", "back_seconds": 3600}).to_string();
    let (status, tried) = post(&server, &format!("{TEXTS}/try"), asked.clone()).await;
    assert_eq!(status, 200, "{tried}");
    assert_eq!(tried["embedder"], format!("stand-in at {url}"), "{tried}");
    assert_eq!(tried["against"], "own");
    assert_eq!(
        tried["entities"],
        json!({"model": 1, "baseline": 0, "both": 0}),
        "{tried}"
    );
    assert_eq!(tried["baseline_line"], 1.0);
    let line = tried["line"].as_f64().unwrap();
    assert!(line > 0.0 && line < 0.3, "{tried}");
    let example = &tried["examples"][0];
    assert_eq!(example["about"], "user:acct_00", "{tried}");
    assert_eq!(example["against"], "own");
    let run = &example["run"][0];
    assert_eq!(
        (&run["did"], &run["nearest"]),
        (&json!(THEIRS), &json!(OURS))
    );
    assert_eq!((&run["followed_this"], &run["of"]), (&json!(3), &json!(3)));
    assert!(run["bits"].as_f64().unwrap() > 0.5, "{tried}");

    // Each text was sent once, with nothing of who used it or when; and
    // is not sent again when the model is asked again.
    let mut texts = sent.lock().unwrap().clone();
    texts.sort();
    assert_eq!(texts, [OURS, NEXT, THEIRS]);
    let (status, _) = post(&server, &format!("{TEXTS}/try"), asked.clone()).await;
    assert_eq!(status, 200);
    assert_eq!(sent.lock().unwrap().len(), 3);

    // Turned on and asked: a signal, with what it rests on.
    let decision = json!({"by": "ada", "note": "tried"}).to_string();
    let (status, on) = post(&server, &format!("{TEXTS}/enable"), decision.clone()).await;
    assert_eq!(status, 200, "{on}");
    let (status, ran) = post(&server, &format!("{TEXTS}/run"), String::new()).await;
    assert_eq!(status, 200, "{ran}");
    assert_eq!(
        (&ran["found"], &ran["new"]),
        (&json!(1), &json!(1)),
        "{ran}"
    );
    let (status, _) = post(&server, "/v1/flush", String::new()).await;
    assert_eq!(status, 200);
    let signals = rows(
        &server,
        "SELECT kind, detection, event FROM signals WHERE kind = 'model'",
    )
    .await;
    assert_eq!(signals.len(), 1, "{signals:?}");
    assert_eq!(signals[0]["detection"], "ai-api/client_unlike_its_own");
    let event: Value = serde_json::from_str(signals[0]["event"].as_str().unwrap()).unwrap();
    assert_eq!(event["model"], "embedding");
    assert_eq!(event["run"][0]["nearest"], OURS);
    server.shutdown().await.unwrap();

    // By another embedder it is another model: the one that is here gives
    // it another version, and it is off until it is tried again.
    let server = start(config(dir.path())).await.unwrap();
    let listed = get(&server, "/v1/models").await;
    let one = listed_as(&listed, "ai-api/client_unlike_its_own");
    assert_ne!(one["version"], version.as_str());
    assert_eq!(one["enabled"], false, "{listed}");
    assert_eq!(one["changed_since_enabled"], true);
    let (status, refused) = post(&server, &format!("{TEXTS}/run"), String::new()).await;
    assert_eq!(status, 409, "{refused}");
    // And by that one it says the same of the same account.
    let (status, tried) = post(&server, &format!("{TEXTS}/try"), asked.clone()).await;
    assert_eq!(status, 200, "{tried}");
    assert!(
        tried["embedder"].as_str().unwrap().starts_with("local"),
        "{tried}"
    );
    assert_eq!(tried["examples"][0]["about"], "user:acct_00", "{tried}");
    server.shutdown().await.unwrap();

    // An embedder that does not answer, or will not: the model says why
    // and nothing else.
    for (url, token, why) in [
        (
            "http://127.0.0.1:9".to_string(),
            "t0ken",
            "asking the embedder",
        ),
        (url, "another", "answered 401"),
    ] {
        let mut with = config(dir.path());
        with.embedder = Some(helios_server::embedder::Settings {
            url,
            model: "other".to_string(),
            token: Some(token.to_string()),
        });
        let server = start(with).await.unwrap();
        let (status, failed) = post(&server, &format!("{TEXTS}/try"), asked.clone()).await;
        assert_ne!(status, 200, "{failed}");
        assert!(failed["error"].as_str().unwrap().contains(why), "{failed}");
        server.shutdown().await.unwrap();
    }
}
