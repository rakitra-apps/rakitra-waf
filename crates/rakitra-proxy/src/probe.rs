// SPDX-License-Identifier: AGPL-3.0-only
//! Sends single requests, to find out whether an upstream or this proxy answers.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use pingora::connectors::http::Connector;
use pingora::prelude::{Error, ErrorType, HttpPeer, RequestHeader, Result};
use rakitra_rules::{AppConfig, Technology, UpstreamAddress};
use tokio::time::{Instant, timeout};

use crate::pool::template;
use crate::state::upstream_ca;

/// People wait for the result.
const LONGEST: Duration = Duration::from_secs(10);

/// Enough of a page to see what it is built with.
const PAGE: usize = 128 * 1024;
/// The rest of a slow page is not worth waiting for.
const PAGE_TIME: Duration = Duration::from_secs(2);

/// The answer to one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub address: SocketAddr,
    pub status: u16,
    /// From the first packet to the header of the response.
    pub milliseconds: u64,
    /// What an upstream seems to be built with.
    pub technology: Option<&'static Technology>,
}

/// Asks an upstream for the page of its health check, connecting like the proxy would with the
/// settings of the application. Explains in the language of the user why there is no answer.
pub async fn probe(app: &AppConfig, address: &UpstreamAddress) -> Result<Answer, String> {
    let ca = upstream_ca(app)?;
    let ca = ca.map(|list| Arc::new(list.into_boxed_slice()));
    let mut peer = template(app, address, ca);
    let host = (address.host.as_str(), address.port);
    let mut found = match timeout(LONGEST, tokio::net::lookup_host(host)).await {
        Ok(Ok(found)) => found,
        _ => return Err(format!("{} was not found in DNS", address.host)),
    };
    let Some(place) = found.next() else {
        return Err(format!("{} has no IP address", address.host));
    };
    peer._address = place.into();
    let path = app.health_check.as_ref().map_or("/", |check| &check.path);
    let name = app.host().unwrap_or_else(|| address.host.clone());
    send(&peer, place, &name, path, true).await
}

/// Sends a request to this proxy itself, as a visitor of `domain`. Whether the certificate is
/// valid does not matter here.
pub async fn visit(
    listener: SocketAddr,
    tls: bool,
    domain: &str,
    target: &str,
) -> Result<Answer, String> {
    let mut place = listener;
    if place.ip().is_unspecified() {
        place.set_ip(if place.is_ipv4() {
            std::net::Ipv4Addr::LOCALHOST.into()
        } else {
            std::net::Ipv6Addr::LOCALHOST.into()
        });
    }
    let mut peer = HttpPeer::new(place, tls, domain.to_owned());
    peer.options.verify_cert = false;
    peer.options.verify_hostname = false;
    send(&peer, place, domain, target, false).await
}

async fn send(
    peer: &HttpPeer,
    address: SocketAddr,
    host: &str,
    target: &str,
    guess: bool,
) -> Result<Answer, String> {
    match timeout(LONGEST, exchange(peer, address, host, target, guess)).await {
        Ok(Ok(answer)) => Ok(answer),
        Ok(Err(error)) => Err(explain(&error, address)),
        Err(_) => Err(format!(
            "{address} did not answer within {} seconds",
            LONGEST.as_secs()
        )),
    }
}

async fn exchange(
    peer: &HttpPeer,
    address: SocketAddr,
    host: &str,
    target: &str,
    guess: bool,
) -> Result<Answer> {
    let started = Instant::now();
    let connector = Connector::new(None);
    let (mut session, _) = connector.get_http_session(peer).await?;
    let mut request = RequestHeader::build("GET", target.as_bytes(), Some(4))?;
    request.insert_header("Host", host)?;
    request.insert_header("User-Agent", "rakitra-waf-check")?;
    session.write_request_header(Box::new(request)).await?;
    session.finish_request_body().await?;
    session.read_response_header().await?;
    let milliseconds = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let header = session.response_header();
    let status = header.map(|header| header.status.as_u16());
    let headers: String = header
        .iter()
        .flat_map(|header| &header.headers)
        .map(|(name, value)| format!("{name}: {}\n", String::from_utf8_lossy(value.as_bytes())))
        .collect();
    let mut page = Vec::new();
    if guess {
        // Without a page there still are the headers.
        let _ = timeout(PAGE_TIME, async {
            while page.len() < PAGE
                && let Ok(Some(part)) = session.read_response_body().await
            {
                page.extend_from_slice(&part[..part.len().min(PAGE - page.len())]);
            }
        })
        .await;
    }
    // Closes the connection, because the rest of the response is not wanted.
    session.shutdown().await;
    Ok(Answer {
        address,
        status: status.ok_or_else(|| Error::new(ErrorType::ConnectionClosed))?,
        milliseconds,
        technology: guess
            .then(|| Technology::recognize(&headers, &String::from_utf8_lossy(&page)))
            .flatten(),
    })
}

fn explain(error: &Error, address: SocketAddr) -> String {
    use ErrorType::{
        ConnectNoRoute, ConnectRefused, ConnectTimedout, ConnectionClosed, H1Error, H2Downgrade,
        H2Error, HandshakeError, InvalidCert, InvalidH2, InvalidHTTPHeader, ReadTimedout,
        TLSHandshakeFailure, TLSHandshakeTimedout,
    };
    match error.etype() {
        ConnectRefused => format!("{address} refused the connection. Is the application running?"),
        ConnectTimedout => format!("cannot reach {address}. Check the address and the firewall"),
        ConnectNoRoute => format!("there is no network route to {address}"),
        InvalidCert => format!("the certificate of {address} is not trusted ({error})"),
        TLSHandshakeFailure | TLSHandshakeTimedout | HandshakeError => {
            format!("the TLS connection to {address} failed ({error})")
        }
        ReadTimedout => format!("{address} accepted the connection but did not answer"),
        ConnectionClosed | H1Error | InvalidHTTPHeader | H2Error | H2Downgrade | InvalidH2 => {
            format!("the answer from {address} is not valid HTTP ({error})")
        }
        _ => format!("{address}: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    use rakitra_rules::Config;

    use super::*;

    /// Answers one connection.
    fn serve(answer: &'static str) -> String {
        serve_on("127.0.0.1", answer)
    }

    fn serve_on(host: &str, answer: &'static str) -> String {
        let listener = TcpListener::bind((host, 0)).unwrap();
        let address = format!("{host}:{}", listener.local_addr().unwrap().port());
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.read(&mut [0; 1024]);
            let _ = stream.write_all(answer.as_bytes());
        });
        address
    }

    async fn ask(address: &str) -> Result<Answer, String> {
        let config = Config::parse(&format!(
            "version: 1\nproxy: {{listen: ['127.0.0.1:80']}}\n\
             apps: [{{name: a, domains: [a.test], upstreams: ['{address}']}}]"
        ))
        .unwrap();
        probe(&config.apps[0], &UpstreamAddress::parse(address).unwrap()).await
    }

    #[tokio::test]
    async fn guesses_what_the_application_is_built_with() {
        let page = "HTTP/1.1 200 OK\r\nContent-Length: 27\r\n\r\n<img src=/wp-content/a.png>";
        let guess = |answer: Answer| answer.technology.map(|found| found.id);
        assert_eq!(guess(ask(&serve(page)).await.unwrap()), Some("wordpress"));
        let hidden = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        assert_eq!(guess(ask(&serve(hidden)).await.unwrap()), None);
        // The page ends too early, but the header was enough.
        let cut = "HTTP/1.1 200 OK\r\nX-Powered-By: Next.js\r\nContent-Length: 9\r\n\r\nok";
        assert_eq!(guess(ask(&serve(cut)).await.unwrap()), Some("nextjs"));
    }

    #[tokio::test]
    async fn tells_what_is_wrong() {
        let busy = serve("HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n");
        assert_eq!(ask(&busy).await.unwrap().status, 503);

        let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr();
        let error = ask(&closed.unwrap().to_string()).await.unwrap_err();
        assert!(error.contains("refused the connection"), "{error}");
        let error = ask(&serve("SSH-2.0-OpenSSH_9.9\r\n")).await.unwrap_err();
        assert!(error.contains("not valid HTTP"), "{error}");
        let plain = serve_on("localhost", "HTTP/1.1 400 Bad\r\n\r\n");
        let error = ask(&format!("https://{plain}")).await.unwrap_err();
        assert!(error.contains("TLS"), "{error}");
        let error = ask("missing.invalid:80").await.unwrap_err();
        assert!(error.contains("DNS"), "{error}");
    }
}
