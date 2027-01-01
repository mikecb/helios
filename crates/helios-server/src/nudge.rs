//! Nudges (DESIGN 13.4).
//!
//! The systems beside Helios read its feeds every few minutes, which is
//! right for everything but a request to contain something. The request
//! is published on a feed, and the feed stays the record. Beside it goes a
//! nudge: a message that carries nothing of the request and says only
//! which feed to read now.
//!
//! A nudge is sent once and not again. One that is lost costs the minutes
//! until the feed is next read, and no more. It carries no secret and is
//! not signed: all a forged one can do is have a feed read early.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

/// Where nudges go, and how they have fared.
pub struct Nudges {
    to: Vec<reqwest::Url>,
    client: reqwest::Client,
    sent: AtomicU64,
    failed: AtomicU64,
}

impl Nudges {
    /// `to` is where each is sent, as `https://nomos.example/nudge`.
    pub fn new(to: &[String]) -> Result<Arc<Nudges>> {
        let mut urls = Vec::new();
        for url in to {
            let parsed =
                reqwest::Url::parse(url).with_context(|| format!("{url:?} is not a URL"))?;
            if !matches!(parsed.scheme(), "http" | "https") {
                bail!("a nudge is sent over http or https, and not to {url:?}");
            }
            urls.push(parsed);
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(5))
            .user_agent(concat!("helios/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("making the client that sends nudges")?;
        Ok(Arc::new(Nudges {
            to: urls,
            client,
            sent: AtomicU64::new(0),
            failed: AtomicU64::new(0),
        }))
    }

    /// Says to each that a feed has something to read now. It does not
    /// wait for any of them.
    pub fn send(self: &Arc<Self>, feed: &'static str) {
        for to in &self.to {
            let (all, to) = (self.clone(), to.clone());
            tokio::spawn(async move {
                let answered = all
                    .client
                    .post(to.clone())
                    .json(&json!({ "read": feed }))
                    .send()
                    .await
                    .and_then(|answer| answer.error_for_status());
                match answered {
                    Ok(_) => all.sent.fetch_add(1, Ordering::Relaxed),
                    Err(e) => {
                        // The address may hold a secret in its path.
                        let host = to.host_str().unwrap_or_default();
                        tracing::warn!(
                            feed,
                            host,
                            "a nudge was not taken, and the feed will be read when it next is: {}",
                            e.without_url()
                        );
                        all.failed.fetch_add(1, Ordering::Relaxed)
                    }
                };
            });
        }
    }

    /// Says so where any of what was just published is a request made,
    /// changed or withdrawn.
    pub fn of(self: &Arc<Self>, published: &[crate::feeds::Line]) {
        if published
            .iter()
            .any(|line| line.feed == crate::feeds::REQUESTS)
        {
            self.send(crate::feeds::REQUESTS);
        }
    }

    pub fn stats(&self) -> Value {
        json!({
            "to": self.to.len(),
            "sent": self.sent.load(Ordering::Relaxed),
            "failed": self.failed.load(Ordering::Relaxed),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_nudge_goes_over_http_and_nowhere_else() {
        assert!(Nudges::new(&["https://nomos.example/nudge".to_string()]).is_ok());
        assert!(Nudges::new(&["http://127.0.0.1:9/nudge".to_string()]).is_ok());
        assert!(Nudges::new(&["file:///etc/passwd".to_string()]).is_err());
        assert!(Nudges::new(&["nomos".to_string()]).is_err());
        assert_eq!(Nudges::new(&[]).unwrap().stats()["to"], 0);
    }
}
