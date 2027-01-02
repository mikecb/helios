//! What turns texts into numbers for the models that weigh texts (DESIGN
//! 9.3).
//!
//! There is one that is here and needs nothing: it knows how texts are
//! spelled and no more. And there is one reached over the network, on the
//! machine that has the GPU, since that is not where the data is: it is
//! asked as Ollama is asked for embeddings, which is what the rest of the
//! family runs there (Horae 6.4).
//!
//! What is sent to it is the texts of the column a model names and the
//! texts the model is to find likenesses of, and nothing else of any event:
//! not who used a text, nor when. Whoever runs it sees those texts. What
//! comes back is kept by text for as long as Helios runs, so that a text is
//! sent once and not each time a model is asked.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use helios_model::{Definition, Sequences, Vectors};
use serde_json::{Value, json};

/// The most different texts a model of this kind weighs at one asking. It
/// is for what a source has thousands of, as it has clients; a column that
/// is different in every event is not for it.
pub const MOST_TEXTS: usize = 50_000;
/// How many texts are sent in one request.
const TOGETHER: usize = 128;
/// How many texts' numbers are kept before the keeping starts again.
const MOST_KEPT: usize = 500_000;

/// Where an embedder is, and which of its models is asked.
#[derive(Debug, Clone)]
pub struct Settings {
    /// As http://gpu.example:11434: where Ollama listens.
    pub url: String,
    pub model: String,
    /// A token to send as a bearer, where something in front of it wants
    /// one. Ollama itself wants none.
    pub token: Option<String>,
}

impl Settings {
    /// Whether these can be used: a token is not sent in the clear to
    /// another machine.
    pub fn check(&self) -> Result<()> {
        let url = reqwest::Url::parse(&self.url)
            .with_context(|| format!("{:?} is not a URL", self.url))?;
        let host = url.host_str().unwrap_or_default();
        let local = host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        if self.model.trim().is_empty() {
            bail!("the embedder at {} is given no model to ask", self.url);
        }
        match url.scheme() {
            "https" => Ok(()),
            "http" if local || self.token.is_none() => Ok(()),
            "http" => bail!(
                "the embedder is at {}, which is not this machine, over http: the token would \
                 be sent in the clear. Use https",
                self.url
            ),
            other => bail!("an embedder is asked over http or https, and not over {other}"),
        }
    }
}

pub struct Remote {
    settings: Settings,
    endpoint: reqwest::Url,
    client: reqwest::Client,
    kept: Mutex<HashMap<String, Arc<Vec<f32>>>>,
}

pub enum Embedder {
    /// The one that is here.
    Local,
    Remote(Box<Remote>),
}

impl Embedder {
    pub fn open(settings: Option<Settings>) -> Result<Embedder> {
        let Some(settings) = settings else {
            return Ok(Embedder::Local);
        };
        settings.check()?;
        let mut endpoint = reqwest::Url::parse(&settings.url)?;
        endpoint
            .path_segments_mut()
            .map_err(|()| anyhow::anyhow!("{:?} cannot have a path", settings.url))?
            .pop_if_empty()
            .extend(["api", "embed"]);
        let client = reqwest::Client::builder()
            // The token goes where it was sent, and nowhere it is sent on to.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(300))
            .user_agent(concat!("helios/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("making the client that asks the embedder")?;
        Ok(Embedder::Remote(Box::new(Remote {
            settings,
            endpoint,
            client,
            kept: Mutex::new(HashMap::new()),
        })))
    }

    /// What it is called where it is said which was used. A model that
    /// weighs texts is a different model by a different embedder, and is
    /// tried again before it is on.
    pub fn name(&self) -> String {
        match self {
            Embedder::Local => helios_model::embed::LOCAL.to_string(),
            Embedder::Remote(remote) => {
                format!("{} at {}", remote.settings.model, remote.settings.url)
            }
        }
    }

    /// How many texts' numbers are kept.
    pub fn kept(&self) -> usize {
        match self {
            Embedder::Local => 0,
            Embedder::Remote(remote) => remote.kept.lock().unwrap().len(),
        }
    }

    /// The numbers for the texts a model read and those it is to find
    /// likenesses of. Nothing, by the one that is here: that is worked out
    /// where the model is asked.
    pub async fn vectors(
        &self,
        definition: &Definition,
        sequences: &Sequences,
    ) -> Result<Option<Vectors>> {
        let Embedder::Remote(remote) = self else {
            return Ok(None);
        };
        let values = remote.embed(sequences.symbols.all()).await?;
        let like = remote.embed(&definition.like).await?;
        Vectors::new(values, like)
            .map(Some)
            .map_err(|why| anyhow::anyhow!("the embedder {}: {why}", self.name()))
    }
}

impl Remote {
    async fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>> {
        let mut found: Vec<Option<Arc<Vec<f32>>>> = {
            let kept = self.kept.lock().unwrap();
            texts.iter().map(|text| kept.get(text).cloned()).collect()
        };
        let wanted: Vec<usize> = (0..texts.len()).filter(|at| found[*at].is_none()).collect();
        for some in wanted.chunks(TOGETHER) {
            let input: Vec<&str> = some.iter().map(|at| texts[*at].as_str()).collect();
            let mut request = self
                .client
                .post(self.endpoint.clone())
                .json(&json!({"model": self.settings.model, "input": input}));
            if let Some(token) = &self.settings.token {
                request = request.bearer_auth(token);
            }
            let response = request
                .send()
                .await
                .with_context(|| format!("asking the embedder at {}", self.settings.url))?;
            let status = response.status();
            if !status.is_success() {
                let said = response.text().await.unwrap_or_default();
                bail!(
                    "the embedder at {} answered {status}: {}",
                    self.settings.url,
                    said.chars().take(300).collect::<String>()
                );
            }
            let answer: Value = response.json().await.with_context(|| {
                format!("reading what the embedder at {} said", self.settings.url)
            })?;
            let Some(vectors) = answer["embeddings"].as_array() else {
                bail!(
                    "the embedder at {} answered with no embeddings",
                    self.settings.url
                );
            };
            if vectors.len() != some.len() {
                bail!(
                    "the embedder at {} was sent {} texts and answered for {}",
                    self.settings.url,
                    some.len(),
                    vectors.len()
                );
            }
            let mut kept = self.kept.lock().unwrap();
            if kept.len() + some.len() > MOST_KEPT {
                kept.clear();
            }
            for (at, vector) in some.iter().zip(vectors) {
                let numbers: Option<Vec<f32>> = vector.as_array().and_then(|numbers| {
                    numbers
                        .iter()
                        .map(|number| number.as_f64().map(|number| number as f32))
                        .collect()
                });
                let Some(numbers) = numbers else {
                    bail!(
                        "the embedder at {} answered with what are not numbers",
                        self.settings.url
                    );
                };
                let numbers = Arc::new(numbers);
                kept.insert(texts[*at].clone(), numbers.clone());
                found[*at] = Some(numbers);
            }
        }
        Ok(found
            .into_iter()
            .map(|vector| vector.map_or_else(Vec::new, |vector| vector.to_vec()))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_not_sent_in_the_clear_to_another_machine() {
        let at = |url: &str, token: Option<&str>| Settings {
            url: url.to_string(),
            model: "all-minilm".to_string(),
            token: token.map(str::to_string),
        };
        assert!(at("http://gpu.example:11434", None).check().is_ok());
        assert!(at("http://127.0.0.1:11434", Some("t")).check().is_ok());
        assert!(at("https://gpu.example", Some("t")).check().is_ok());
        let why = at("http://gpu.example:11434", Some("t"))
            .check()
            .unwrap_err();
        assert!(format!("{why:#}").contains("in the clear"), "{why:#}");
        assert!(at("ftp://gpu.example", None).check().is_err());
        assert!(at("gpu", None).check().is_err());
        let mut none = at("http://gpu.example:11434", None);
        none.model = " ".to_string();
        assert!(none.check().is_err());

        let Embedder::Remote(remote) =
            Embedder::open(Some(at("http://gpu.example:11434/", None))).unwrap()
        else {
            panic!("not the one that was asked for");
        };
        assert_eq!(
            remote.endpoint.as_str(),
            "http://gpu.example:11434/api/embed"
        );
        assert!(Embedder::open(None).unwrap().name().starts_with("local"));
    }
}
