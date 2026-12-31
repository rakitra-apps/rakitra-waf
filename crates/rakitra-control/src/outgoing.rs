// SPDX-License-Identifier: AGPL-3.0-only
//! Connections to other servers, for notifications and syslog.

use std::path::Path;
use std::pin::Pin;
use std::time::Duration;

use axum::http::{HeaderMap, Method, Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use openssl::error::ErrorStack;
use openssl::ssl::{SslConnector, SslMethod};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_openssl::SslStream;

/// For connecting, and for a whole request.
pub(crate) const PATIENCE: Duration = Duration::from_secs(10);
/// Only the beginning of an answer is interesting.
const MAX_ANSWER: usize = 64 * 1024;

pub(crate) trait Stream: AsyncRead + AsyncWrite + Unpin + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync> Stream for T {}

/// The name of this computer, to tell servers apart.
pub(crate) fn hostname() -> String {
    let name = rustix::system::uname();
    let name = name.nodename().to_string_lossy();
    let name: String = name.chars().filter(char::is_ascii_graphic).collect();
    if name.is_empty() { "-".into() } else { name }
}

/// Connects with TLS when `tls` is set. `ca` replaces the authorities that the system trusts.
pub(crate) async fn connect(
    host: &str,
    port: u16,
    tls: bool,
    ca: Option<&Path>,
) -> Result<Box<dyn Stream>, String> {
    let connecting = async {
        let stream = TcpStream::connect((host, port))
            .await
            .map_err(|error| format!("cannot connect: {error}"))?;
        let _ = stream.set_nodelay(true);
        if !tls {
            return Ok(Box::new(stream) as Box<dyn Stream>);
        }
        let failed = |error: ErrorStack| format!("TLS: {error}");
        let connector = connector(ca)?;
        let ssl = connector.configure().map_err(failed)?;
        let ssl = ssl.into_ssl(host).map_err(failed)?;
        let mut stream = SslStream::new(ssl, stream).map_err(failed)?;
        if let Err(error) = Pin::new(&mut stream).connect().await {
            let verified = stream.ssl().verify_result();
            return Err(match verified.as_raw() {
                0 => format!("TLS failed: {error}"),
                _ => format!(
                    "the server certificate was rejected: {}",
                    verified.error_string()
                ),
            });
        }
        Ok(Box::new(stream) as Box<dyn Stream>)
    };
    timeout(PATIENCE, connecting)
        .await
        .unwrap_or_else(|_| Err("the server did not answer".into()))
}

fn connector(ca: Option<&Path>) -> Result<SslConnector, String> {
    let mut builder = SslConnector::builder(SslMethod::tls_client()).map_err(|e| e.to_string())?;
    // The OpenSSL in this binary does not know where the system keeps them.
    let system = rakitra_rules::system_authorities();
    if let Some(file) = ca.or(system.as_deref()) {
        builder
            .set_ca_file(file)
            .map_err(|error| format!("{}: {error}", file.display()))?;
    }
    Ok(builder.build())
}

/// The parts of an address, when requests can be sent to it.
fn parts(url: &str) -> Option<(Uri, bool, String, u16)> {
    let uri: Uri = url.parse().ok()?;
    let tls = match uri.scheme_str()? {
        "https" => true,
        "http" => false,
        _ => return None,
    };
    let authority = uri.authority()?;
    // A name and password would have to be sent in a header.
    if authority.as_str().contains('@') {
        return None;
    }
    let host = authority.host().trim_matches(['[', ']']).to_owned();
    let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
    (!host.is_empty() && port != 0).then_some((uri, tls, host, port))
}

/// What may be shown of an address. The rest is often a secret.
pub(crate) fn origin(url: &str) -> Option<String> {
    let (uri, ..) = parts(url)?;
    Some(format!("{}://{}", uri.scheme_str()?, uri.authority()?))
}

/// Sends JSON, and returns the status and the beginning of the answer. Errors never contain the
/// address, because it often has a secret. Redirects are not followed.
pub(crate) async fn post(url: &str, body: Vec<u8>) -> Result<(StatusCode, Bytes), String> {
    let (uri, tls, host, port) = parts(url).ok_or("invalid address")?;
    let sending = async {
        let stream = connect(&host, port, tls, None).await?;
        let failed = |error: hyper::Error| format!("sending failed: {error}");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(failed)?;
        let authority = uri.authority().map_or("", |authority| authority.as_str());
        let request = Request::post(uri.path_and_query().map_or("/", |path| path.as_str()))
            .header(header::HOST, authority)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::USER_AGENT, "rakitra-waf")
            .header(header::CONNECTION, "close")
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| "invalid address")?;
        let answering = async {
            let response = sender.send_request(request).await.map_err(failed)?;
            let status = response.status();
            let body = Limited::new(response.into_body(), MAX_ANSWER)
                .collect()
                .await;
            Ok((status, body.map(|body| body.to_bytes()).unwrap_or_default()))
        };
        let mut answering = std::pin::pin!(answering);
        tokio::select! {
            answer = &mut answering => answer,
            // It is over, but the answer may already be here.
            _ = connection => answering.await,
        }
    };
    timeout(PATIENCE, sending)
        .await
        .unwrap_or_else(|_| Err("the server did not answer".into()))
}

/// A request with headers of its own. It is sent as JSON when they do not say otherwise.
pub(crate) struct Call<'a> {
    pub url: &'a str,
    pub headers: &'a [(&'a str, String)],
    /// POST with a body and GET without one, when it is absent.
    pub method: Option<Method>,
    pub body: Option<Vec<u8>>,
    /// Replaces the authorities that the system trusts.
    pub ca: Option<&'a Path>,
    pub limit: usize,
    pub patience: Duration,
}

/// Returns the status and the body. Redirects are not followed, and errors never contain the
/// address.
pub(crate) async fn call(call: Call<'_>) -> Result<(StatusCode, Vec<u8>), String> {
    let (status, _, body) = exchange(call).await?;
    Ok((status, body))
}

/// Like [`call`], with the headers of the answer.
pub(crate) async fn exchange(call: Call<'_>) -> Result<(StatusCode, HeaderMap, Vec<u8>), String> {
    let (uri, tls, host, port) = parts(call.url).ok_or("invalid address")?;
    let calling = async {
        let stream = connect(&host, port, tls, call.ca).await?;
        let failed = |error: hyper::Error| format!("the request failed: {error}");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(failed)?;
        let authority = uri.authority().map_or("", |authority| authority.as_str());
        let path = uri.path_and_query().map_or("/", |path| path.as_str());
        let typed = call.headers.iter().any(|(name, _)| *name == "content-type");
        let usual = match call.body {
            Some(_) => Method::POST,
            None => Method::GET,
        };
        let mut request = Request::builder()
            .method(call.method.unwrap_or(usual))
            .uri(path)
            .header(header::HOST, authority)
            .header(header::USER_AGENT, "rakitra-waf")
            .header(header::CONNECTION, "close");
        if call.body.is_some() && !typed {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        for (name, value) in call.headers {
            request = request.header(*name, value);
        }
        let request = request
            .body(Full::new(Bytes::from(call.body.unwrap_or_default())))
            .map_err(|_| "invalid request")?;
        let answering = async {
            let response = sender.send_request(request).await.map_err(failed)?;
            let status = response.status();
            let headers = response.headers().clone();
            let body = Limited::new(response.into_body(), call.limit)
                .collect()
                .await;
            let body = body.map_err(|error| format!("cannot read the answer: {error}"))?;
            Ok((status, headers, body.to_bytes().into()))
        };
        let mut answering = std::pin::pin!(answering);
        tokio::select! {
            answer = &mut answering => answer,
            _ = connection => answering.await,
        }
    };
    timeout(call.patience, calling)
        .await
        .unwrap_or_else(|_| Err("the server did not answer".into()))
}

/// Gets something of at most `limit` bytes. Redirects are not followed.
pub(crate) async fn get(url: &str, limit: usize, patience: Duration) -> Result<Vec<u8>, String> {
    let (uri, tls, host, port) = parts(url).ok_or("invalid address")?;
    let getting = async {
        let stream = connect(&host, port, tls, None).await?;
        let failed = |error: hyper::Error| format!("the download failed: {error}");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(failed)?;
        let authority = uri.authority().map_or("", |authority| authority.as_str());
        let request = Request::get(uri.path_and_query().map_or("/", |path| path.as_str()))
            .header(header::HOST, authority)
            .header(header::USER_AGENT, "rakitra-waf")
            .header(header::CONNECTION, "close")
            .body(Full::new(Bytes::new()))
            .map_err(|_| "invalid address")?;
        let answering = async {
            let response = sender.send_request(request).await.map_err(failed)?;
            let status = response.status();
            if status != StatusCode::OK {
                return Err(format!("the server answered HTTP {}", status.as_u16()));
            }
            let body = Limited::new(response.into_body(), limit).collect().await;
            let body = body.map_err(|error| format!("the download failed: {error}"))?;
            Ok(body.to_bytes().into())
        };
        let mut answering = std::pin::pin!(answering);
        tokio::select! {
            answer = &mut answering => answer,
            _ = connection => answering.await,
        }
    };
    timeout(patience, getting)
        .await
        .unwrap_or_else(|_| Err("the server did not answer".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shows_addresses_without_their_secrets() {
        let shown = |url| origin(url);
        assert_eq!(
            shown("https://discord.com/api/webhooks/1/secret"),
            Some("https://discord.com".into())
        );
        assert_eq!(
            shown("http://127.0.0.1:8080/x?token=secret"),
            Some("http://127.0.0.1:8080".into())
        );
        for url in ["https://ana:secret@a", "ftp://a", "/a", "https://a:0", ""] {
            assert_eq!(shown(url), None, "{url}");
        }
    }

    #[test]
    fn knows_its_name() {
        let name = hostname();
        assert!(!name.is_empty() && !name.contains(' '));
    }
}
