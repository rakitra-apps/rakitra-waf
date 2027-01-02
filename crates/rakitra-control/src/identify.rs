// SPDX-License-Identifier: AGPL-3.0-only
//! Finds out who sent a request, and stops requests that are not allowed.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::connect_info::{ConnectInfo, Connected};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::serve::IncomingStream;
use rakitra_client::{INTERFACE_HEADER, USER_HEADER};
use rakitra_proxy::PANEL_CLIENT_HEADER;
use tokio::net::UnixListener;

use crate::Status;
use crate::access::{Caller, Scope};
use crate::api::Problem;
use crate::manager::Refusal;

pub(crate) const COOKIE: &str = "rakitra_waf_session";

/// The process on the other side of the Unix socket, as the system reports it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Peer(Option<u32>);

impl Connected<IncomingStream<'_, UnixListener>> for Peer {
    fn connect_info(stream: IncomingStream<'_, UnixListener>) -> Self {
        Self(stream.io().peer_cred().ok().map(|peer| peer.uid()))
    }
}

/// For the Unix socket. The user id is certain, the name next to it is what the client says.
pub(crate) async fn local(
    ConnectInfo(Peer(uid)): ConnectInfo<Peer>,
    mut request: Request,
    next: Next,
) -> Response {
    let account = match uid {
        Some(0) => "root".into(),
        Some(uid) => format!("uid {uid}"),
        None => "unknown uid".into(),
    };
    let name = match text(request.headers(), USER_HEADER) {
        Some(user) if user != account => format!("{user} ({account})"),
        _ => account,
    };
    let interface = interface(request.headers()).unwrap_or("cli");
    request
        .extensions_mut()
        .insert(Caller::local(name, interface));
    next.run(request).await
}

/// What the CLI and the TUI say about themselves.
fn interface(headers: &HeaderMap) -> Option<&'static str> {
    match text(headers, INTERFACE_HEADER)?.as_str() {
        "tui" => Some("tui"),
        "cli" => Some("cli"),
        _ => None,
    }
}

fn text(headers: &HeaderMap, name: &str) -> Option<String> {
    let value = headers.get(name)?.to_str().ok()?.trim();
    (!value.is_empty()).then(|| value.chars().take(64).collect())
}

/// In front of [`remote`], for requests that the proxy passed on. Only the proxy can open the
/// socket they arrive at, so what it says about the visitor is certain.
pub(crate) async fn forwarded(mut request: Request, next: Next) -> Response {
    let client = text(request.headers(), PANEL_CLIENT_HEADER);
    let Some(ip) = client.and_then(|client| client.parse::<IpAddr>().ok()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let address = ConnectInfo(SocketAddr::new(ip, 0));
    request.extensions_mut().insert(address);
    next.run(request).await
}

/// For the web panel, API clients, and the CLI and TUI on other computers. The state says whether
/// connections are encrypted.
pub(crate) async fn remote(
    State((status, tls)): State<(Arc<Status>, bool)>,
    ConnectInfo(address): ConnectInfo<SocketAddr>,
    mut request: Request,
    next: Next,
) -> Response {
    let address = address.ip().to_canonical().to_string();
    let headers = request.headers();
    let bearer = headers
        .get(header::AUTHORIZATION)
        .map(|value| value.to_str().unwrap_or_default());
    let nobody = |interface_otherwise| Caller {
        tls,
        ..Caller::nobody(interface(headers).unwrap_or(interface_otherwise), address)
    };
    let caller = if let Some(bearer) = bearer {
        let nobody = nobody("api");
        match bearer.split_once(' ') {
            Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => {
                let found = status.accounts.by_token(token.trim(), nobody.clone());
                found
                    .await
                    .unwrap_or_else(|problem| unknown(nobody, problem))
            }
            _ => nobody,
        }
    } else {
        // Browsers send the cookie with requests that other pages make, for example those of
        // another service on localhost. Their origin is different.
        if !matches!(*request.method(), Method::GET | Method::HEAD) && !is_same_origin(headers) {
            let refusal = Refusal::Forbidden("the request came from another page".into());
            return Problem(refusal).into_response();
        }
        let nobody = nobody("web");
        match cookie(headers, COOKIE) {
            Some(secret) => {
                let found = status.accounts.by_session(secret, nobody.clone());
                found
                    .await
                    .unwrap_or_else(|problem| unknown(nobody, problem))
            }
            None => nobody,
        }
    };
    request.extensions_mut().insert(caller);
    next.run(request).await
}

fn unknown(nobody: Caller, problem: Refusal) -> Caller {
    Caller {
        problem: Some(problem),
        ..nobody
    }
}

fn is_same_origin(headers: &HeaderMap) -> bool {
    let text = |name| headers.get(name).and_then(|value| value.to_str().ok());
    let (Some(origin), Some(host)) = (text(header::ORIGIN), text(header::HOST)) else {
        return false;
    };
    let authority = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"));
    authority.is_some_and(|authority| authority.eq_ignore_ascii_case(host))
}

pub(crate) fn cookie<'a>(headers: &'a HeaderMap, wanted: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == wanted)
        .map(|(_, value)| value)
}

/// Runs in front of every route that is not public.
pub(crate) async fn permit(
    State((status, scope)): State<(Arc<Status>, Scope)>,
    request: Request,
    next: Next,
) -> Response {
    let Some(caller) = request.extensions().get::<Caller>().cloned() else {
        return Problem(Refusal::Unauthenticated("sign in first".into())).into_response();
    };
    let Err(refusal) = caller.permit(scope) else {
        // What is changed elsewhere would be overwritten by the next synchronisation.
        if request.method() != Method::GET
            && scope.changes_configuration()
            && let Some(source) = status.manager.follows()
        {
            let reason = format!("this server follows {source}; make changes there");
            return Problem(Refusal::Invalid(reason)).into_response();
        }
        return next.run(request).await;
    };
    if matches!(refusal, Refusal::Forbidden(_)) && request.method() != Method::GET {
        let path = request.uri().path().to_owned();
        status
            .record(&caller, "denied", &path, "denied", scope.name())
            .await;
    }
    Problem(refusal).into_response()
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn headers(list: &[(header::HeaderName, &'static str)]) -> HeaderMap {
        let pairs = list.iter().cloned();
        pairs
            .map(|(name, value)| (name, HeaderValue::from_static(value)))
            .collect()
    }

    #[test]
    fn compares_the_whole_origin() {
        let check = |origin| {
            is_same_origin(&headers(&[
                (header::HOST, "127.0.0.1:9180"),
                (header::ORIGIN, origin),
            ]))
        };
        assert!(check("http://127.0.0.1:9180"));
        for other in [
            "http://127.0.0.1:3000",
            "http://localhost:9180",
            "http://127.0.0.1:9180.evil.example",
            "null",
        ] {
            assert!(!check(other), "{other}");
        }
        assert!(!is_same_origin(&headers(&[(header::HOST, "localhost")])));
    }

    #[test]
    fn finds_the_cookie_between_others() {
        let headers = headers(&[(header::COOKIE, "a=1; rakitra_waf_session=abc; b=2")]);
        assert_eq!(cookie(&headers, COOKIE), Some("abc"));
    }
}
