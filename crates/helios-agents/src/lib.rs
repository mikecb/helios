//! The jobs Helios gives a model (DESIGN 12).
//!
//! A run is one role, one task and a loop: the model asks for a tool, Helios
//! runs it and the model reads the answer, until it has nothing more to ask.
//! The loop is here, in Helios, and not with the model's provider, because
//! every tool is Helios's own: what a role may call is decided by this code
//! before a request is sent, and checked again on every call that comes
//! back, whatever the model was persuaded of in between (12.4).
//!
//! This crate knows the model and the roles. It does not know Helios: the
//! tools are behind [`Tools`], which the server implements, so that a tool an
//! agent calls is the same code a caller over MCP reaches.

use std::future::Future;
use std::str::FromStr;
use std::time::{Duration, Instant};

use anthropic::types::beta::messages::{
    BetaCacheControl, BetaContentBlock, BetaEffortLevel, BetaFallbacksParam, BetaMessageParam,
    BetaOutputConfig, BetaStopReason, BetaThinkingConfigAdaptive, BetaTool, BetaToolInputSchema,
    BetaToolResultBlockParam, MessageCreateParams,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use anthropic::Client;

pub mod casedraft;
pub mod evals;
mod roles;
pub use roles::{DETECTION, ONBOARDING, ROLES, Role, SCHEMA, TRIAGE, TUNING, role};

/// The model a run asks unless told otherwise.
pub const MODEL: &str = "claude-opus-5-6";

/// What lets the API hand a request it declines to another model.
const FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";

/// A client that finds its credentials where the SDK looks for them: the
/// environment, then a signed-in profile.
pub fn client() -> Result<Client, String> {
    Client::from_env().map_err(|e| e.to_string())
}

/// One tool, as the model is told of it.
#[derive(Debug, Clone)]
pub struct Spec {
    pub name: String,
    pub description: String,
    /// A JSON Schema of an object.
    pub input: Value,
}

/// What a tool answered.
#[derive(Debug, Clone)]
pub struct Answer {
    pub content: Value,
    /// The tool could not do what was asked. The model reads why, and may
    /// ask again.
    pub failed: bool,
}

/// Helios's tools, as a run reaches them.
pub trait Tools: Sync {
    /// Every tool there is. A run offers the model only its role's.
    fn specs(&self) -> Vec<Spec>;

    /// Runs one tool as `by`.
    fn call(&self, by: &str, name: &str, input: &Value) -> impl Future<Output = Answer> + Send;
}

/// How hard the model is asked to think.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effort {
    Low,
    Medium,
    High,
    Xhigh,
    Max,
}

impl Effort {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Xhigh => "xhigh",
            Self::Max => "max",
        }
    }

    fn level(self) -> BetaEffortLevel {
        match self {
            Self::Low => BetaEffortLevel::Low,
            Self::Medium => BetaEffortLevel::Medium,
            Self::High => BetaEffortLevel::High,
            Self::Xhigh => BetaEffortLevel::XHigh,
            Self::Max => BetaEffortLevel::Max,
        }
    }
}

impl FromStr for Effort {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        [Self::Low, Self::Medium, Self::High, Self::Xhigh, Self::Max]
            .into_iter()
            .find(|effort| effort.as_str() == s)
            .ok_or_else(|| "one of low, medium, high, xhigh, max".to_string())
    }
}

/// How a run is made.
#[derive(Debug, Clone)]
pub struct Settings {
    pub model: String,
    pub effort: Effort,
    /// The most the model may write in one answer.
    pub max_tokens: i64,
    /// The most requests in a run. A model that asks without end is stopped
    /// here, and the run says so.
    pub most_turns: u32,
    /// The longest a run may take by the clock, looked at between requests.
    pub most_time: Duration,
    /// Whether a request the model declines may be answered by another that
    /// the API chooses. Logs of attacks read like attacks.
    pub fallbacks: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            model: MODEL.to_string(),
            // Writing a mapping for input an adversary chose is the careful
            // end of the work; the default of the model is a step below.
            effort: Effort::High,
            max_tokens: 16_000,
            most_turns: 40,
            most_time: Duration::from_secs(30 * 60),
            fallbacks: true,
        }
    }
}

/// How a run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The model had nothing more to ask.
    Finished,
    /// The model declined, and so did whatever it was handed to.
    Refused,
    /// An answer ran to the limit on its length. Nothing in it was run.
    CutOff,
    OutOfTurns,
    OutOfTime,
    /// The API could not be asked, or answered what a run cannot go on from.
    Failed,
}

/// One thing that happened in a run, in order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum Step {
    /// The model wrote something for a person.
    Said { turn: u32, untrusted_text: String },
    /// The model called a tool, and this is what it was given back.
    Called {
        turn: u32,
        tool: String,
        input: Value,
        failed: bool,
        result: Value,
    },
}

/// What a run cost.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub requests: u32,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_input_tokens: i64,
    pub cache_creation_input_tokens: i64,
}

/// A run, whole: what it was given, everything it asked and was told, and
/// what it said at the end (12.4: each run records its inputs and outputs).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Run {
    pub role: String,
    /// Who its proposals are by.
    pub by: String,
    pub model: String,
    pub effort: String,
    /// The message the run began with.
    pub task: String,
    pub outcome: Outcome,
    /// Why it ended as it did, where that is not plain from `outcome`.
    pub why: String,
    /// The model's last words, for a person. Not evidence of anything.
    pub untrusted_said: String,
    /// The models that answered. More than one where a request was declined
    /// and handed on.
    pub answered_by: Vec<String>,
    pub usage: Usage,
    pub steps: Vec<Step>,
}

impl Run {
    fn ended(mut self, outcome: Outcome, why: impl Into<String>) -> Self {
        self.outcome = outcome;
        self.why = why.into();
        self
    }
}

/// Takes out of a reply what the API will not take back. Thinking and tool
/// calls ahead of the last `fallback` block are a declined model's, and the
/// block itself stays where it is. An empty text block is refused in a
/// request wherever it stands.
fn echoable(content: &mut Vec<BetaContentBlock>) {
    let handed_on = content.iter().rposition(|block| block.kind() == "fallback");
    let mut at = 0;
    content.retain(|block| {
        let before = handed_on.is_some_and(|boundary| at < boundary);
        at += 1;
        match block {
            BetaContentBlock::Text(text) => !text.text.is_empty(),
            BetaContentBlock::Thinking(_)
            | BetaContentBlock::RedactedThinking(_)
            | BetaContentBlock::ToolUse(_) => !before,
            _ => true,
        }
    });
}

/// Runs `role` on `task` until the model is done or a limit is met. A run
/// never fails as a function: what went wrong is in what it returns, which is
/// kept either way.
pub async fn run<T: Tools>(
    client: &Client,
    role: &Role,
    task: &str,
    tools: &T,
    settings: &Settings,
) -> Run {
    let mut run = Run {
        role: role.name.to_string(),
        by: role.by.to_string(),
        model: settings.model.clone(),
        effort: settings.effort.as_str().to_string(),
        task: task.to_string(),
        outcome: Outcome::Failed,
        why: String::new(),
        untrusted_said: String::new(),
        answered_by: Vec::new(),
        usage: Usage::default(),
        steps: Vec::new(),
    };

    // The tools, the instructions and the task go first and never change, so
    // every request after the first reads them from the cache.
    let mut params = MessageCreateParams::new(
        settings.model.as_str(),
        [BetaMessageParam::user(task)],
        settings.max_tokens,
    )
    .system(role.system)
    .thinking(BetaThinkingConfigAdaptive::new())
    .output_config(BetaOutputConfig::new().effort(settings.effort.level()))
    .cache_control(BetaCacheControl::ephemeral());
    let there_are = tools.specs();
    for name in role.tools {
        let Some(spec) = there_are.iter().find(|spec| spec.name == *name) else {
            return run.ended(
                Outcome::Failed,
                format!("the role's tool {name} is not one Helios has"),
            );
        };
        let schema = match BetaToolInputSchema::try_from(spec.input.clone()) {
            Ok(schema) => schema,
            Err(e) => {
                return run.ended(Outcome::Failed, format!("the schema of {name}: {e}"));
            }
        };
        params =
            params.add_tool(BetaTool::new(*name, schema).description(spec.description.clone()));
    }
    if settings.fallbacks {
        params = params
            .add_beta(FALLBACK_BETA)
            .fallbacks(BetaFallbacksParam::Default);
    }

    let began = Instant::now();
    for turn in 1.. {
        if turn > settings.most_turns {
            return run.ended(
                Outcome::OutOfTurns,
                format!("no end after {} requests", settings.most_turns),
            );
        }
        if began.elapsed() > settings.most_time {
            return run.ended(
                Outcome::OutOfTime,
                format!("no end after {} seconds", settings.most_time.as_secs()),
            );
        }
        // The SDK tries again by itself where trying again can help.
        let mut reply = match client.beta().messages().create(&params).await {
            Ok(reply) => reply,
            Err(e) => return run.ended(Outcome::Failed, e.to_string()),
        };
        run.usage.requests += 1;
        run.usage.input_tokens += reply.usage.input_tokens;
        run.usage.output_tokens += reply.usage.output_tokens;
        run.usage.cache_read_input_tokens += reply.usage.cache_read_input_tokens.unwrap_or(0);
        run.usage.cache_creation_input_tokens +=
            reply.usage.cache_creation_input_tokens.unwrap_or(0);
        let model = reply.model.to_string();
        if !run.answered_by.contains(&model) {
            run.answered_by.push(model);
        }
        let said = reply.text();
        if !said.is_empty() {
            run.steps.push(Step::Said {
                turn,
                untrusted_text: said.clone(),
            });
        }

        match &reply.stop_reason {
            Some(BetaStopReason::ToolUse) => {
                let mut results: Vec<BetaToolResultBlockParam> = Vec::new();
                for call in reply.tool_uses() {
                    // What the role may call was settled before the run read
                    // anything. A call to anything else does not reach Helios.
                    let answer = if role.tools.contains(&call.name.as_str()) {
                        tools.call(role.by, &call.name, &call.input).await
                    } else {
                        Answer {
                            content: serde_json::json!({
                                "error": "not_yours",
                                "message": format!("{} is not a tool of the {} role", call.name, role.name),
                            }),
                            failed: true,
                        }
                    };
                    let text = answer.content.to_string();
                    results.push(if answer.failed {
                        call.error_result(text)
                    } else {
                        call.result(text)
                    });
                    run.steps.push(Step::Called {
                        turn,
                        tool: call.name.clone(),
                        input: call.input.clone(),
                        failed: answer.failed,
                        result: answer.content,
                    });
                }
                echoable(&mut reply.content);
                params = params
                    .add_message(reply)
                    .add_message(BetaMessageParam::user(results));
            }
            Some(BetaStopReason::PauseTurn) => {
                echoable(&mut reply.content);
                params = params.add_message(reply);
            }
            Some(BetaStopReason::EndTurn) => {
                run.untrusted_said = said;
                return run.ended(Outcome::Finished, "");
            }
            Some(BetaStopReason::Refusal) => {
                let why = serde_json::to_string(&reply.stop_details).unwrap_or_default();
                return run.ended(Outcome::Refused, why);
            }
            // A tool call in an answer that was cut off may be half a call
            // that happens to parse. None of it is run.
            Some(BetaStopReason::MaxTokens) => {
                return run.ended(
                    Outcome::CutOff,
                    format!("an answer reached {} tokens", settings.max_tokens),
                );
            }
            other => {
                let reason = other
                    .as_ref()
                    .map_or("nothing".to_string(), |reason| reason.as_str().to_string());
                return run.ended(Outcome::Failed, format!("the model stopped for {reason}"));
            }
        }
    }
    unreachable!("the loop ends by returning")
}
