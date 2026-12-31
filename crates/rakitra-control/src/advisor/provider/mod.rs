// SPDX-License-Identifier: AGPL-3.0-only
//! Talks to a language model (EZ-13).
//!
//! Each provider has its own file with its fixed address. What we send is always [`Safe`], which
//! only `mask.rs` can make. Requests go straight to the provider: proxy variables of the system are
//! not read, redirects are not followed, and the certificate is always checked.

mod anthropic;
mod deepseek;
mod google;
mod openai;

use std::path::Path;
use std::time::Duration;

use axum::http::StatusCode;
use rakitra_client::{ModelInfo, ProviderInfo};
use rakitra_rules::AdvisorProvider;
use serde_json::{Value, json};
use tokio::time::Instant;

use super::mask::Safe;
use crate::outgoing::{self, Call as Request};
use crate::secrets;

/// Largest answer that is read.
const MAX_ANSWER: usize = 1024 * 1024;
/// Largest file with a key. That of a service account has a few KB.
const MAX_KEY: usize = 16 * 1024;
/// Words that a model may write in one turn, with its thoughts.
const MAX_TOKENS: u32 = 16_000;
/// Between a server error and the only other attempt.
const PAUSE: Duration = Duration::from_secs(2);

/// Models that met the targets of section 8 of the plan.
const TESTED: [(AdvisorProvider, &str); 1] = [(AdvisorProvider::Deepseek, "deepseek-flash")];

pub(super) fn is_tested(provider: &str, model: &str) -> bool {
    TESTED
        .iter()
        .any(|(known, name)| known.id() == provider && *name == model)
}

/// Why there is no answer, and what to do. For the person who asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Failure(pub String);

/// Something the model wants to do.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Call {
    /// Given by the provider, to match the result.
    pub id: String,
    pub name: String,
    pub input: Value,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct Reply {
    pub calls: Vec<Call>,
    pub text: String,
}

/// A function that the model can call.
pub(super) struct Tool {
    pub name: &'static str,
    pub about: &'static str,
    /// JSON Schema. Every property is required, which strict modes ask for.
    pub schema: Value,
}

/// Where to go, and what lets us in.
#[derive(Clone)]
pub(super) struct Account {
    pub provider: AdvisorProvider,
    pub model: String,
    key: String,
    /// Project and region, only for Google Cloud.
    place: Option<(String, String)>,
    #[cfg(test)]
    pretend: Option<String>,
}

/// What differs between providers.
trait Wire: Sync {
    /// Always the same, or made of parts that were checked letter by letter.
    fn url(&self, account: &Account) -> String;
    fn headers(&self, account: &Account, token: &str) -> Vec<(&'static str, String)>;
    fn body(&self, talk: &Talk) -> Value;
    /// Takes over what has to be sent back, and tells what the model wants.
    fn read(&self, answer: Value, history: &mut Vec<Value>) -> Result<Reply, String>;
    fn say(&self, text: &Safe) -> Value;
    /// The results of all calls of one turn.
    fn results(&self, results: &[(Call, Safe)]) -> Vec<Value>;
}

fn wire(provider: AdvisorProvider) -> &'static dyn Wire {
    match provider {
        AdvisorProvider::Openai => &openai::OpenAi,
        AdvisorProvider::Anthropic => &anthropic::Anthropic,
        AdvisorProvider::GoogleVertex => &google::Google,
        AdvisorProvider::Deepseek => &deepseek::DeepSeek,
    }
}

/// What an administrator reads before agreeing. It is what the companies say themselves, and has to
/// be read again now and then.
pub(super) fn providers() -> Vec<ProviderInfo> {
    AdvisorProvider::ALL.map(info).into()
}

fn info(provider: AdvisorProvider) -> ProviderInfo {
    let (host, models, training, kept, place, warning, source): (_, &[&str], _, _, _, _, _) =
        match provider {
            AdvisorProvider::Openai => (
                "api.openai.com",
                &[
                    "gpt-6.3-astra",
                    "gpt-6.2-sol",
                    "gpt-6.1-terra",
                    "gpt-6-luna",
                ],
                "Not used, unless you agree to it at OpenAI",
                "Up to 30 days, to find abuse",
                "Not stated on that page",
                None,
                "https://developers.openai.com/api/docs/guides/your-data",
            ),
            AdvisorProvider::Anthropic => (
                "api.anthropic.com",
                &["claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5"],
                "Not used without your permission",
                "Depends on the model. Claude Opus 5.6 requires 30 days, and flagged text may be \
                 kept up to 2 years",
                "Not stated on that page",
                None,
                "https://platform.claude.com/docs/en/manage-claude/api-and-data-retention",
            ),
            AdvisorProvider::GoogleVertex => (
                "REGION-aiplatform.googleapis.com",
                &["gemini-3.8-flash", "gemini-3.5-flash"],
                "Not used without your permission",
                "Up to 24 hours in a cache. Google may log requests to find abuse, without saying \
                 how long",
                "Processed in the region you choose. With \"global\" it can be anywhere",
                None,
                "https://docs.cloud.google.com/vertex-ai/generative-ai/docs/data-governance",
            ),
            AdvisorProvider::Deepseek => (
                "api.deepseek.com",
                &["deepseek-flash", "deepseek-v4-pro"],
                "Not ruled out. The terms for the API do not say, and the general privacy policy \
                 names training as a purpose",
                "As long as you have an account, by the privacy policy. No number of days is given",
                "The People's Republic of China, under its law",
                Some(
                    "DeepSeek promises less than the other companies here: it does not rule out \
                     training with your data, and gives no end date for keeping it. Check first \
                     whether your rules about personal data allow this.",
                ),
                "https://cdn.deepseek.com/policies/en-US/deepseek-privacy-policy.html",
            ),
        };
    let models = models.iter().map(|model| ModelInfo {
        id: (*model).into(),
        tested: is_tested(provider.id(), model),
    });
    ProviderInfo {
        id: provider,
        name: provider.name().into(),
        host: host.into(),
        models: models.collect(),
        training: training.into(),
        kept: kept.into(),
        place: place.into(),
        warning: warning.map(str::to_owned),
        source: source.into(),
        read_on: "2026-12-29".into(),
    }
}

impl Account {
    /// `key` is what an administrator entered, or what is in the file.
    pub fn new(
        provider: AdvisorProvider,
        model: &str,
        key: &str,
        place: Option<(String, String)>,
    ) -> Result<Self, String> {
        Ok(Self {
            provider,
            model: model.into(),
            key: check_key(provider, key)?,
            place,
            #[cfg(test)]
            pretend: None,
        })
    }

    /// Sends everything to a server of the tests. This does not exist outside of them.
    #[cfg(test)]
    pub fn pretend(mut self, base: Option<String>) -> Self {
        self.pretend = base;
        self
    }

    fn address(&self, url: String) -> String {
        #[cfg(test)]
        if let Some(base) = &self.pretend {
            let path = url.splitn(4, '/').nth(3).unwrap_or_default();
            return format!("{base}/{path}");
        }
        url
    }
}

/// The key in the form in which it is stored. Errors never contain it.
pub(crate) fn check_key(provider: AdvisorProvider, text: &str) -> Result<String, String> {
    match provider {
        AdvisorProvider::GoogleVertex => google::check_key(text),
        _ => secrets::check(text),
    }
}

/// The project that a key belongs to, when it says so.
pub(crate) fn project_of(key: &str) -> Option<String> {
    google::project_of(key)
}

/// Read each time, so that it can be replaced at any moment.
pub(crate) async fn read_key(provider: AdvisorProvider, path: &Path) -> Result<String, String> {
    let shown = path.display();
    let bytes = tokio::fs::read(path)
        .await
        .map_err(|error| format!("cannot read {shown}: {error}"))?;
    let text = String::from_utf8(bytes).unwrap_or_default();
    if text.len() > MAX_KEY {
        return Err(format!("{shown}: too large for a key"));
    }
    check_key(provider, &text).map_err(|problem| format!("{shown}: {problem}"))
}

/// One conversation with a model.
pub(super) struct Talk {
    account: Account,
    system: Safe,
    tools: Vec<Tool>,
    history: Vec<Value>,
    /// Google gives one for an hour in exchange for the key.
    token: Option<String>,
    deadline: Instant,
    /// The model that really answered.
    pub answered: Option<String>,
}

impl Talk {
    pub fn new(account: Account, system: Safe, tools: Vec<Tool>, patience: Duration) -> Self {
        Self {
            account,
            system,
            tools,
            history: Vec::new(),
            token: None,
            deadline: Instant::now() + patience,
            answered: None,
        }
    }

    pub fn say(&mut self, text: &Safe) {
        let message = wire(self.account.provider).say(text);
        self.history.push(message);
    }

    /// One result for every call of the last turn, in the same order.
    pub fn results(&mut self, results: &[(Call, Safe)]) {
        let messages = wire(self.account.provider).results(results);
        self.history.extend(messages);
    }

    /// Lets the model go on.
    pub async fn turn(&mut self) -> Result<Reply, Failure> {
        let wire = wire(self.account.provider);
        let token = self.token().await?;
        let url = self.account.address(wire.url(&self.account));
        let headers = wire.headers(&self.account, &token);
        let body = wire.body(self).to_string().into_bytes();
        let mut answer = self.send(&url, &headers, body.clone()).await?;
        if matches!(answer.0.as_u16(), 500 | 502 | 503 | 529) {
            tokio::time::sleep(PAUSE).await;
            answer = self.send(&url, &headers, body).await?;
        }
        let (status, bytes) = answer;
        if status != StatusCode::OK {
            return Err(self.refused(status, &bytes));
        }
        let name = self.account.provider.name();
        let answer: Value = serde_json::from_slice(&bytes)
            .map_err(|_| Failure(format!("{name} sent an answer that cannot be read")))?;
        let model = answer["model"].as_str().or(answer["modelVersion"].as_str());
        if let Some(model) = model.filter(|model| is_name(model)) {
            self.answered = Some(model.into());
        }
        wire.read(answer, &mut self.history).map_err(Failure)
    }

    async fn token(&mut self) -> Result<String, Failure> {
        if self.account.provider != AdvisorProvider::GoogleVertex {
            return Ok(self.account.key.clone());
        }
        if let Some(token) = &self.token {
            return Ok(token.clone());
        }
        let form = google::exchange(&self.account.key).map_err(Failure)?;
        let url = self.account.address(google::TOKENS.into());
        let headers = [("content-type", "application/x-www-form-urlencoded".into())];
        let (status, bytes) = self.send(&url, &headers, form).await?;
        if status != StatusCode::OK {
            return Err(self.refused(status, &bytes));
        }
        let answer: Value = serde_json::from_slice(&bytes).unwrap_or_default();
        let token = answer["access_token"].as_str().unwrap_or_default();
        let token = secrets::check(token)
            .map_err(|_| Failure("Google Cloud did not give access to this key".into()))?;
        self.token = Some(token.clone());
        Ok(token)
    }

    async fn send(
        &self,
        url: &str,
        headers: &[(&str, String)],
        body: Vec<u8>,
    ) -> Result<(StatusCode, Vec<u8>), Failure> {
        let sent = outgoing::call(Request {
            url,
            headers,
            method: None,
            body: Some(body),
            ca: None,
            limit: MAX_ANSWER,
            patience: self.deadline.saturating_duration_since(Instant::now()),
        });
        let name = self.account.provider.name();
        sent.await.map_err(|error| {
            Failure(format!(
                "{name} could not be reached: {error}. Check that this server may open HTTPS \
                 connections"
            ))
        })
    }

    /// The message of the provider can repeat a part of the key, so only its code is shown.
    fn refused(&self, status: StatusCode, body: &[u8]) -> Failure {
        let name = self.account.provider.name();
        let answer: Value = serde_json::from_slice(body).unwrap_or_default();
        let error = &answer["error"];
        let codes = [
            &error["details"]["error_code"],
            &error["code"],
            &error["status"],
            &error["type"],
            error,
        ];
        let code = codes
            .into_iter()
            .filter_map(Value::as_str)
            .find(|code| is_name(code));
        let limits = ["balance", "billing", "quota", "spend", "usage_limit"];
        let paid = code.is_some_and(|code| limits.iter().any(|part| code.contains(part)));
        let what = match status.as_u16() {
            _ if paid => {
                format!("the balance or spending limit at {name} is used up. Check it there")
            }
            402 => format!("the balance or spending limit at {name} is used up. Check it there"),
            _ if status == StatusCode::UNAUTHORIZED || code == Some("invalid_grant") => {
                format!("{name} refused the API key. Enter another one in the settings")
            }
            403 => format!("{name} does not allow this. Check what the API key may do"),
            404 => format!(
                "{name} does not know the model \"{}\", or the key may not use it",
                self.account.model
            ),
            429 => format!(
                "{name} got too many requests, or a spending limit was reached. Try again later"
            ),
            300..=399 => format!("{name} pointed to another address, which is not followed"),
            500..=599 => format!("{name} has a problem at the moment. Try again later"),
            _ => format!("{name} did not accept the request"),
        };
        let code = code.map_or(String::new(), |code| format!(", {code}"));
        Failure(format!("{what} (HTTP {}{code})", status.as_u16()))
    }
}

/// Whether a text of the provider can be shown and stored.
fn is_name(text: &str) -> bool {
    let known = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_');
    (1..=100).contains(&text.len()) && text.bytes().all(known) && !text.starts_with("sk-")
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

/// Arguments that arrive as text. What cannot be read is refused later, as a wrong question.
fn arguments(value: &Value) -> Value {
    serde_json::from_str(text(value)).unwrap_or(Value::Null)
}

const REFUSED: &str = "the model refused to answer. That can happen with real attacks. Look at \
                       the facts, or ask again";
const CUT: &str = "the answer of the model became too long. Ask again, or choose another model";
const BROKEN: &str = "the model did not finish its answer. Ask again";

/// The list of functions for providers that take them as in OpenAI's first API.
fn functions(tools: &[Tool], strict: bool) -> Value {
    let one = |tool: &Tool| {
        let mut function = json!({
            "name": tool.name, "description": tool.about, "parameters": tool.schema,
        });
        if strict {
            function["strict"] = json!(true);
            function["type"] = json!("function");
            return function;
        }
        json!({ "type": "function", "function": function })
    };
    tools.iter().map(one).collect()
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
