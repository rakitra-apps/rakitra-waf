// SPDX-License-Identifier: AGPL-3.0-only

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

/// Output of `pnpm build`. The binary also compiles without it, see [`file`].
#[derive(RustEmbed)]
#[folder = "../../web/dist"]
#[exclude = ".vite/*"]
#[allow_missing = true]
struct Files;

/// Names that a request may be for. Others are refused, which stops DNS rebinding.
#[derive(Debug)]
pub(crate) enum Hosts {
    Loopback,
    Named(Vec<String>),
    /// The proxy only passes requests on that are for the panel.
    Checked,
}

impl Hosts {
    fn accept(&self, host: &str) -> bool {
        let name = match host.rsplit_once(':') {
            Some((name, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => name,
            _ => host,
        };
        match self {
            Self::Loopback => {
                matches!(name, "localhost" | "[::1]")
                    || name.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
            }
            Self::Checked => true,
            Self::Named(names) => {
                let address = name
                    .strip_prefix('[')
                    .and_then(|name| name.strip_suffix(']'));
                match address.map(str::parse::<Ipv6Addr>) {
                    Some(Ok(ip)) => names.iter().any(|known| known.parse() == Ok(ip)),
                    Some(Err(_)) => false,
                    None => names.iter().any(|known| known.eq_ignore_ascii_case(name)),
                }
            }
        }
    }
}

/// Adds the pages of the web panel.
pub(crate) fn add_to(api: Router) -> Router {
    api.fallback(file)
}

/// Checks the host name, and adds security headers.
pub(crate) fn guarded(router: Router, hosts: Hosts) -> Router {
    router.layer(middleware::from_fn_with_state(Arc::new(hosts), guard))
}

async fn file(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path.starts_with("api/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Some(found) = Files::get(path) {
        // Vite puts a content hash in the names of files in assets/.
        let cache = if path.starts_with("assets/") {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        return with_type(path, cache, found);
    }
    if path.starts_with("assets/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    // Any other path is a page of the single-page application.
    match Files::get("index.html") {
        Some(index) => with_type("index.html", "no-cache", index),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            "The web panel has not been built. Run `pnpm build` in web/, then rebuild.",
        )
            .into_response(),
    }
}

fn with_type(path: &str, cache: &'static str, file: rust_embed::EmbeddedFile) -> Response {
    let content_type = match path.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        _ => "application/octet-stream",
    };
    let headers = [
        (header::CONTENT_TYPE, content_type),
        (header::CACHE_CONTROL, cache),
    ];
    (headers, file.data).into_response()
}

async fn guard(State(hosts): State<Arc<Hosts>>, request: Request, next: Next) -> Response {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|host| host.to_str().ok());
    if !host.is_some_and(|host| hosts.accept(host)) {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    }
    let is_api = request.uri().path().starts_with("/api/");
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    if is_api {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    // The preview of a block page has a stricter one.
    headers
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static(
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ));
    for (name, value) in [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        // With `no-referrer` browsers do not say where a form comes from, and it is refused.
        (header::REFERRER_POLICY, "same-origin"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::Hosts;

    #[test]
    fn only_accepts_local_hosts() {
        for host in [
            "localhost",
            "localhost:9180",
            "127.0.0.1:9180",
            "[::1]:9180",
        ] {
            assert!(Hosts::Loopback.accept(host), "{host}");
        }
        for host in [
            "evil.example",
            "127.0.0.1.evil.example:9180",
            "192.168.1.2",
            "",
        ] {
            assert!(!Hosts::Loopback.accept(host), "{host}");
        }
    }

    #[test]
    fn only_accepts_configured_names() {
        let hosts = ["waf.example.com", "203.0.113.5", "2001:db8::5"];
        let hosts = Hosts::Named(hosts.map(Into::into).to_vec());
        for host in [
            "waf.example.com",
            "WAF.example.com:9443",
            "203.0.113.5:9443",
            "[2001:db8:0::5]:9443",
        ] {
            assert!(hosts.accept(host), "{host}");
        }
        for host in ["localhost", "evil.example:9443", "[2001:db8::6]", "[", ""] {
            assert!(!hosts.accept(host), "{host}");
        }
    }
}
