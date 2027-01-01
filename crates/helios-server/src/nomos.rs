//! Reading Nomos (DESIGN 5.3, 13.1): what the estate is, from the feeds
//! Nomos publishes, kept beside what Helios has seen happen.
//!
//! Helios reads; it writes nothing to Nomos. Each feed is read by the
//! family's convention (Nomos FEEDS 2): a snapshot once, then the changes
//! after the cursor the last answer ended at. An answer is taken whole or
//! not at all: one without its trailer was cut short, and is asked for
//! again.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use helios_graph::estate::{Estate, FEEDS};
use helios_graph::{Entity, Kind};
use serde_json::{Value, json};
use tokio::sync::watch;

/// The most one answer may be. A page of changes is ten thousand lines at
/// most; a snapshot is everything there is.
const MOST_BYTES: usize = 512 * 1024 * 1024;
/// The most pages of changes followed in one reading of a feed, so that
/// one feed that never ends does not keep the others from being read.
const MOST_PAGES: usize = 1_000;

/// Where Nomos is, and how to be let in.
#[derive(Debug, Clone)]
pub struct Settings {
    /// As `https://nomos.example`: what `/feeds/v1/…` is under.
    pub url: String,
    pub token: Option<String>,
    /// How often its feeds are asked for what is new.
    pub every: Duration,
}

impl Settings {
    /// Whether these may be used, and why not. A token is a secret, and
    /// is sent only where the line is private or goes nowhere.
    pub fn check(&self) -> Result<()> {
        let url = reqwest::Url::parse(&self.url)
            .with_context(|| format!("{:?} is not a URL", self.url))?;
        let host = url.host_str().unwrap_or_default();
        let local = host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        match url.scheme() {
            "https" => Ok(()),
            "http" if local || self.token.is_none() => Ok(()),
            "http" => bail!(
                "Nomos is at {}, which is not this machine, over http: the token would be \
                 sent in the clear. Use https",
                self.url
            ),
            other => bail!("Nomos is read over https, and not over {other}"),
        }
    }
}

/// How the last reading of one feed went.
#[derive(Debug, Clone, Default)]
struct Read {
    at: Option<i64>,
    /// Why it failed, where it did. What was held before is still held.
    error: Option<String>,
    lines: u64,
}

pub struct Nomos {
    estate: RwLock<Estate>,
    path: PathBuf,
    read: Mutex<BTreeMap<&'static str, Read>>,
    /// Where it is read from, for saying so. `None`: it is not read.
    from: Mutex<Option<String>>,
}

impl Nomos {
    /// What was kept of Nomos at the last reading, or nothing.
    pub fn open(data_dir: &Path) -> Result<Nomos> {
        let path = data_dir.join("nomos.json");
        let estate = match std::fs::read(&path) {
            Ok(kept) => serde_json::from_slice::<Estate>(&kept)
                .with_context(|| {
                    format!(
                        "{} is not what Helios keeps of Nomos; move it away and Helios \
                         will read Nomos again from the start",
                        path.display()
                    )
                })?
                .restored(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Estate::default(),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        Ok(Nomos {
            estate: RwLock::new(estate),
            path,
            read: Mutex::new(BTreeMap::new()),
            from: Mutex::new(None),
        })
    }

    /// Whether Nomos is read. Where it is not, what was read before is
    /// kept for when it is again, and said of nothing: nothing would say
    /// how old it had become.
    pub fn is_read(&self) -> bool {
        self.from.lock().unwrap().is_some()
    }

    /// The estate as Nomos last said it, or `None` where Nomos is not
    /// read.
    pub fn with_estate<R>(&self, ask: impl FnOnce(Option<&Estate>) -> R) -> R {
        let estate = self.estate.read().unwrap();
        ask(self.is_read().then_some(&*estate))
    }

    /// What Nomos says of an entity, as kind:name. `None` where Nomos is
    /// not read at all; `Some(null)` where it is and the entity matches
    /// nothing in it.
    pub fn of(&self, entity: &str) -> Option<Value> {
        if !self.is_read() {
            return None;
        }
        let estate = self.estate.read().unwrap();
        let found = Entity::parse(entity)
            .ok()
            .filter(|entity| entity.kind == Kind::Interface)
            .and_then(|entity| estate.of(&entity));
        Some(found.unwrap_or(Value::Null))
    }

    /// Says of every entity an answer names what Nomos says of it: under
    /// `nomos` beside each `entity`, and under `<end>_nomos` for the ends
    /// of an answer about two.
    pub fn annotated(&self, mut answer: Value) -> Value {
        self.annotate(&mut answer);
        answer
    }

    fn annotate(&self, answer: &mut Value) {
        if !self.is_read() {
            return;
        }
        let of = |entity: &Value| entity.as_str().and_then(|entity| self.of(entity));
        if let Some(found) = of(&answer["entity"]) {
            answer["nomos"] = found;
        }
        for end in ["subject", "object", "resolves_to"] {
            if let Some(found) = of(&answer[end]) {
                answer[format!("{end}_nomos")] = found;
            }
        }
        // A step of a walk or a path: only where Nomos has something to
        // say, since most ends of most steps are nothing it knows.
        if let Some(steps) = answer["steps"].as_array_mut() {
            for step in steps {
                for end in ["subject", "object"] {
                    if let Some(found) = of(&step[end]).filter(|found| !found.is_null()) {
                        step[format!("{end}_nomos")] = found;
                    }
                }
            }
        }
        if let Some(neighbours) = answer["neighbours"].as_array_mut() {
            for neighbour in neighbours {
                if let Some(found) = of(&neighbour["entity"]) {
                    neighbour["nomos"] = found;
                }
            }
        }
    }

    /// Where the reading stands.
    pub fn status(&self) -> Value {
        let estate = self.estate.read().unwrap();
        let read = self.read.lock().unwrap();
        let time = |micros: i64| {
            chrono::DateTime::from_timestamp_micros(micros)
                .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        };
        let feeds: serde_json::Map<String, Value> = FEEDS
            .iter()
            .map(|feed| {
                let last = read.get(feed).cloned().unwrap_or_default();
                let said = json!({
                    "cursor": estate.cursors.get(*feed),
                    "read_at": last.at.and_then(time),
                    "lines_last_read": last.lines,
                    "error": last.error,
                });
                (feed.to_string(), said)
            })
            .collect();
        json!({
            "reads": *self.from.lock().unwrap(),
            "systems": estate.systems(),
            "items": estate.items(),
            "relations": estate.relations(),
            "lines_taken": estate.counts.taken,
            "lines_not_understood": estate.counts.not_understood,
            "lines_not_held": estate.counts.over,
            "feeds": feeds,
        })
    }

    /// Starts reading every feed: now, and then every so often, until
    /// told to stop. Refused where the settings are not ones to read by.
    pub fn start(
        self: std::sync::Arc<Self>,
        settings: Settings,
        stop: watch::Receiver<bool>,
    ) -> Result<tokio::task::JoinHandle<()>> {
        let client = client(&settings)?;
        *self.from.lock().unwrap() = Some(settings.url.clone());
        Ok(tokio::spawn(self.read_periodically(client, settings, stop)))
    }

    async fn read_periodically(
        self: std::sync::Arc<Self>,
        client: reqwest::Client,
        settings: Settings,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut tick = tokio::time::interval(settings.every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = stop.changed() => return,
            }
            self.read_all(&client, &settings).await;
        }
    }

    /// Reads every feed once. A feed that cannot be read is said and
    /// left as it was; the others are read all the same.
    pub async fn read_all(&self, client: &reqwest::Client, settings: &Settings) {
        for feed in FEEDS {
            let outcome = self.read_feed(client, settings, feed).await;
            let mut last = Read {
                at: Some(helios_types::now_micros()),
                ..Read::default()
            };
            match outcome {
                Ok(lines) => last.lines = lines,
                Err(e) => {
                    let why = format!("{e:#}");
                    tracing::warn!(feed, error = %why, "a feed of Nomos was not read");
                    last.error = Some(why);
                }
            }
            self.read.lock().unwrap().insert(feed, last);
        }
    }

    /// Reads one feed up to where it now ends. Returns how many lines
    /// were taken.
    async fn read_feed(
        &self,
        client: &reqwest::Client,
        settings: &Settings,
        feed: &'static str,
    ) -> Result<u64> {
        let base = settings.url.trim_end_matches('/');
        let mut taken = 0;
        for _ in 0..MOST_PAGES {
            let cursor = self.estate.read().unwrap().cursors.get(feed).cloned();
            let mut request = match &cursor {
                None => client.get(format!("{base}/feeds/v1/{feed}/snapshot")),
                Some(after) => client
                    .get(format!("{base}/feeds/v1/{feed}/changes"))
                    .query(&[("after", after.as_str())]),
            };
            if let Some(token) = &settings.token {
                request = request.bearer_auth(token);
            }
            let mut response = request.send().await.context("asking")?;
            if !response.status().is_success() {
                bail!("Nomos answered {}", response.status());
            }
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.context("reading the answer")? {
                if body.len() + chunk.len() > MOST_BYTES {
                    bail!("the answer is more than {MOST_BYTES} bytes, and is not taken");
                }
                body.extend_from_slice(&chunk);
            }
            let answer = Answer::read(feed, &body)?;
            let more = answer.more;
            let count = answer.lines.len() as u64;
            let unchanged = cursor.as_deref() == Some(answer.cursor.as_str());
            self.take(feed, answer)?;
            taken += count;
            if !more || (unchanged && count == 0) {
                return Ok(taken);
            }
        }
        Ok(taken)
    }

    /// Takes one whole answer, and keeps what is then held.
    fn take(&self, feed: &'static str, answer: Answer) -> Result<()> {
        let kept = {
            let mut estate = self.estate.write().unwrap();
            for line in &answer.lines {
                // Each was read as a line of this feed already.
                let _ = estate.take(feed, line);
            }
            let moved = estate.cursors.get(feed) != Some(&answer.cursor);
            estate.cursors.insert(feed.to_string(), answer.cursor);
            (moved || !answer.lines.is_empty())
                .then(|| serde_json::to_vec(&*estate))
                .transpose()?
        };
        if let Some(kept) = kept {
            let partial = self.path.with_extension("json.partial");
            std::fs::write(&partial, kept)
                .and_then(|()| std::fs::rename(&partial, &self.path))
                .with_context(|| format!("keeping {}", self.path.display()))?;
        }
        Ok(())
    }
}

/// One answer of a feed, whole: its lines, and what its trailer says.
#[derive(Debug)]
struct Answer {
    lines: Vec<Value>,
    cursor: String,
    more: bool,
}

impl Answer {
    /// Reads an answer, or says why it is not one to take: a line that is
    /// not JSON, a line of another feed, or no trailer at its end.
    fn read(feed: &str, body: &[u8]) -> Result<Answer> {
        let text = std::str::from_utf8(body).context("the answer is not UTF-8")?;
        let mut lines = Vec::new();
        let mut trailer = None;
        let mut try_estate = Estate::default();
        for (number, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            if trailer.is_some() {
                bail!("line {}: there is more after the trailer", number + 1);
            }
            let line: Value = serde_json::from_str(line)
                .with_context(|| format!("line {} is not JSON", number + 1))?;
            // Whether it is a line of this feed at all, asked of an
            // estate that is thrown away.
            match try_estate.take(feed, &line) {
                Ok(true) => trailer = Some(line),
                Ok(false) => lines.push(line),
                Err(why) => bail!("line {}: {why}", number + 1),
            }
        }
        let Some(trailer) = trailer else {
            bail!("the answer has no trailer: it was cut short");
        };
        let Some(cursor) = trailer["cursor"].as_str().filter(|c| !c.is_empty()) else {
            bail!("the trailer names no cursor");
        };
        if cursor.len() > 256 {
            bail!("the trailer's cursor is longer than a cursor is");
        }
        Ok(Answer {
            lines,
            cursor: cursor.to_string(),
            more: trailer["more"].as_bool().unwrap_or(false),
        })
    }
}

fn client(settings: &Settings) -> Result<reqwest::Client> {
    settings.check()?;
    reqwest::Client::builder()
        // The token goes where it was sent, and nowhere it is sent on to.
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(300))
        .user_agent(concat!("helios/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("making the client that reads Nomos")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(url: &str, token: Option<&str>) -> Settings {
        Settings {
            url: url.to_string(),
            token: token.map(str::to_string),
            every: Duration::from_secs(60),
        }
    }

    #[test]
    fn a_token_is_not_sent_in_the_clear_to_another_machine() {
        assert!(settings("https://nomos.example", Some("t")).check().is_ok());
        assert!(settings("http://127.0.0.1:8000", Some("t")).check().is_ok());
        assert!(settings("http://localhost:8000", Some("t")).check().is_ok());
        assert!(settings("http://[::1]:8000", Some("t")).check().is_ok());
        assert!(settings("http://nomos.example", None).check().is_ok());
        let refused = settings("http://nomos.example", Some("t"))
            .check()
            .unwrap_err();
        assert!(refused.to_string().contains("in the clear"), "{refused}");
        assert!(settings("file:///etc/passwd", None).check().is_err());
        assert!(settings("nomos", None).check().is_err());
    }

    #[test]
    fn an_answer_is_whole_or_is_not_taken() {
        let line = r#"{"feed":"catalog","v":1,"cursor":"7","op":"upsert","key":{"system":"sys_A"},"record":{"name":"A","status":"active","attributes":{}}}"#;
        let trailer =
            r#"{"feed":"catalog","v":1,"trailer":true,"cursor":"7","count":1,"more":true}"#;
        let answer = Answer::read("catalog", format!("{line}\n\n{trailer}\n").as_bytes()).unwrap();
        assert_eq!(
            (answer.lines.len(), answer.cursor.as_str(), answer.more),
            (1, "7", true)
        );

        let cut = Answer::read("catalog", format!("{line}\n").as_bytes()).unwrap_err();
        assert!(cut.to_string().contains("cut short"), "{cut}");
        let after = Answer::read("catalog", format!("{trailer}\n{line}\n").as_bytes()).unwrap_err();
        assert!(after.to_string().contains("after the trailer"), "{after}");
        let other = Answer::read("structure", format!("{line}\n{trailer}\n").as_bytes());
        assert!(other.unwrap_err().to_string().contains("not of the feed"));
        let torn = Answer::read(
            "catalog",
            format!("{}\n{trailer}\n", &line[..40]).as_bytes(),
        );
        assert!(torn.unwrap_err().to_string().contains("not JSON"));
        let page = Answer::read("catalog", b"<html>sign in</html>");
        assert!(page.is_err());
    }

    #[test]
    fn what_was_read_is_kept_and_said_of_what_it_matches() {
        let dir = tempfile::tempdir().unwrap();
        let nomos = Nomos::open(dir.path()).unwrap();
        // Not read: nothing is said, which is not saying there is nothing.
        assert_eq!(nomos.of("interface:aa:bb:cc:00:11:22"), None);
        let mut answer = json!({"entity": "interface:aa:bb:cc:00:11:22", "neighbours": []});
        nomos.annotate(&mut answer);
        assert!(answer.get("nomos").is_none());

        let lines = [
            r#"{"feed":"inventory-changes","v":1,"cursor":"30","op":"upsert","key":{"event":"evt_1"},"record":{"type":"asset.added","system":"sys_A","subject":{"item":"itm_1","class":"Host","type":"unifi_client","label":"Laptop","mac":"AA:BB:CC:00:11:22"},"sources":[],"initial":false}}"#,
            r#"{"feed":"inventory-changes","v":1,"trailer":true,"cursor":"30","count":1,"more":false}"#,
        ]
        .join("\n");
        let read = Answer::read("inventory-changes", lines.as_bytes()).unwrap();
        nomos.take("inventory-changes", read).unwrap();
        // Held, and said of nothing until Nomos is read.
        assert_eq!(nomos.of("interface:aa:bb:cc:00:11:22"), None);
        *nomos.from.lock().unwrap() = Some("https://nomos.example".to_string());

        let mut answer = json!({
            "entity": "host:web-1",
            "neighbours": [{"entity": "interface:aa:bb:cc:00:11:22"}, {"entity": "user:root"}],
        });
        nomos.annotate(&mut answer);
        assert_eq!(answer["nomos"], Value::Null);
        assert_eq!(answer["neighbours"][0]["nomos"]["label"], "Laptop");
        assert_eq!(answer["neighbours"][1]["nomos"], Value::Null);
        let mut two = json!({"subject": "interface:aa:bb:cc:00:11:22", "object": "host:web-1"});
        nomos.annotate(&mut two);
        assert_eq!(two["subject_nomos"]["item"], "itm_1");
        assert_eq!(two["object_nomos"], Value::Null);

        // Opened again, it is what it was, and knows where to ask from.
        let again = Nomos::open(dir.path()).unwrap();
        *again.from.lock().unwrap() = Some("https://nomos.example".to_string());
        assert_eq!(again.status()["items"], 1);
        assert_eq!(again.status()["feeds"]["inventory-changes"]["cursor"], "30");
        assert_eq!(
            again.of("interface:aa-bb-cc-00-11-22").unwrap()["label"],
            "Laptop"
        );
        // What is not what Helios keeps is said to be, and not read over.
        std::fs::write(dir.path().join("nomos.json"), b"[]").unwrap();
        assert!(Nomos::open(dir.path()).is_err());
    }
}
