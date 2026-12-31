// SPDX-License-Identifier: AGPL-3.0-only
//! Requests to a provider, and what its refusals mean. Secrets never get into an error.

use std::time::Duration;

use axum::http::{HeaderMap, Method, StatusCode, header};
use serde_json::Value;

use super::Outcome;
use crate::manager::Refusal;
use crate::outgoing::{self, Call};

pub(super) const PATIENCE: Duration = Duration::from_secs(20);
/// Enough for the records of a very large domain.
const MOST: usize = 32 * 1024 * 1024;
/// Lists are read in pages. This only ends a loop that would not end by itself.
pub(super) const PAGES: u32 = 200;

/// The account of a provider, without the way it proves who it is.
pub(super) struct Wire {
    /// The name that people gave it.
    pub name: String,
    pub api: String,
    pub needs: &'static str,
    /// What must never be shown.
    pub secrets: Vec<String>,
}

pub(super) struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_default()
    }
}

pub(super) type Headers<'a> = Vec<(&'a str, String)>;

pub(super) fn bearer(token: &str) -> Headers<'static> {
    vec![("authorization", format!("Bearer {token}"))]
}

pub(super) fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().into()
}

/// A number, which some providers send as text.
pub(super) fn number(value: &Value) -> Option<u32> {
    match value {
        Value::String(text) => text.parse().ok(),
        value => value.as_u64()?.try_into().ok(),
    }
}

/// An id, whether it is a number or text.
pub(super) fn id(value: &Value) -> Option<String> {
    match value {
        Value::Number(number) => Some(number.to_string()),
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        _ => None,
    }
}

pub(super) fn list(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

pub(super) fn escaped(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte.into());
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Every message in an answer. The providers put them in different places.
fn messages(answer: &Value) -> String {
    let places = [
        &answer["message"],
        &answer["Message"],
        &answer["detail"],
        &answer["error_description"],
        &answer["error"]["message"],
        &answer["error"]["description"],
        &answer["Response"]["Error"]["Message"],
    ];
    let single = places.into_iter().map(text);
    let many = list(&answer["errors"]).map(|error| text(&error["message"]));
    let more = list(&answer["data"]).map(|error| {
        let (field, details) = (text(&error["field"]), text(&error["details"]));
        format!("{field} {details}").trim().to_owned()
    });
    let mut all: Vec<_> = single.chain(many).chain(more).collect();
    all.retain(|text| !text.is_empty());
    all.dedup();
    all.join("; ")
}

impl Wire {
    pub async fn send(
        &self,
        method: Method,
        url: &str,
        headers: &Headers<'_>,
        body: Option<Vec<u8>>,
    ) -> Outcome<Reply> {
        let call = Call {
            url,
            headers,
            method: Some(method),
            body,
            ca: None,
            limit: MOST,
            patience: PATIENCE,
        };
        let (status, headers, body) = outgoing::exchange(call).await.map_err(|error| {
            Refusal::Unavailable(format!("{} could not be reached: {error}", self.name))
        })?;
        Ok(Reply {
            status,
            headers,
            body,
        })
    }

    /// What a provider said, without secrets and at a sensible length.
    fn clean(&self, said: &str) -> String {
        let mut said = said.to_owned();
        for secret in &self.secrets {
            // It should not repeat them, but that is not in our hands.
            said = said.replace(secret, "…");
        }
        said.chars().filter(|c| !c.is_control()).take(300).collect()
    }

    pub fn denied(&self, said: &str) -> Refusal {
        let (name, said, needs) = (&self.name, self.clean(said), self.needs);
        Refusal::Invalid(format!("{name} refused the credentials: {said}. {needs}"))
    }

    pub fn throttled(&self, wait: Option<u32>) -> Refusal {
        Refusal::Throttled(format!(
            "{} accepts no more requests for now. Try again in {} seconds",
            self.name,
            wait.unwrap_or(300)
        ))
    }

    pub fn unexpected(&self) -> Refusal {
        Refusal::Unavailable(format!("{} sent an unexpected answer", self.name))
    }

    pub fn says(&self, said: &str) -> Refusal {
        Refusal::Invalid(format!("{}: {}", self.name, self.clean(said)))
    }

    pub fn refused(&self, reply: &Reply) -> Refusal {
        self.refused_with(reply, &messages(&reply.json()))
    }

    pub fn refused_with(&self, reply: &Reply, said: &str) -> Refusal {
        let status = reply.status;
        match status {
            StatusCode::TOO_MANY_REQUESTS => {
                let wait = reply.headers.get(header::RETRY_AFTER);
                self.throttled(wait.and_then(|wait| wait.to_str().ok()?.parse().ok()))
            }
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => self.denied(said),
            _ if status.is_server_error() => {
                Refusal::Unavailable(format!("{} answered HTTP {}", self.name, status.as_u16()))
            }
            _ if said.is_empty() => {
                Refusal::Invalid(format!("{} answered HTTP {}", self.name, status.as_u16()))
            }
            _ => self.says(said),
        }
    }

    /// For providers that say with the status whether it went well.
    pub async fn json(
        &self,
        method: Method,
        path: &str,
        headers: &Headers<'_>,
        body: Option<&Value>,
    ) -> Outcome<Value> {
        let body = body.map(|body| body.to_string().into_bytes());
        let url = format!("{}{path}", self.api);
        let reply = self.send(method, &url, headers, body).await?;
        if !reply.status.is_success() {
            return Err(self.refused(&reply));
        }
        if reply.body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&reply.body).map_err(|_| self.unexpected())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn never_shows_a_secret() {
        let wire = Wire {
            name: "main".into(),
            api: String::new(),
            needs: "It needs more",
            secrets: vec!["hidden-token".into(), "hidden-key".into()],
        };
        let body = json!({ "errors": [{ "message": "bad hidden-token here" }],
            "message": "and hidden-key", "Response": { "Error": { "Message": "x" } } });
        for status in [400, 401, 403, 404, 429, 500] {
            let mut headers = HeaderMap::new();
            headers.insert(header::RETRY_AFTER, 7.into());
            let reply = Reply {
                status: StatusCode::from_u16(status).unwrap(),
                headers,
                body: body.to_string().into_bytes(),
            };
            let error = wire.refused(&reply);
            assert!(!error.to_string().contains("hidden"), "{error}");
            if status == 429 {
                assert!(error.to_string().contains("7 seconds"), "{error}");
            }
        }
    }

    #[test]
    fn escapes_what_people_search_for() {
        assert_eq!(escaped("a&b=c d*.é"), "a%26b%3Dc%20d%2A.%C3%A9");
    }
}
