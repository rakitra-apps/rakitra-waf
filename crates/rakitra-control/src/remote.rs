// SPDX-License-Identifier: AGPL-3.0-only
//! Access from other computers, always with TLS.
//!
//! Usually the proxy passes requests on, and this only takes care of the certificate. With an
//! address of its own, everyone on the network may reach the port, so it limits how many
//! connections there are and how long they take before a request arrives.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arc_swap::ArcSwap;
use axum::Router;
use axum::extract::ConnectInfo;
use axum::http::Request;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::ssl::{Ssl, SslAcceptor, SslMethod};
use openssl::x509::extension::{BasicConstraints, ExtendedKeyUsage, SubjectAlternativeName};
use openssl::x509::{X509, X509NameBuilder};
use rakitra_proxy::{CertificateInfo, check_certificate, panel_certificate};
use rakitra_rules::{Config, RemoteConfig};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{interval, sleep, timeout};
use tokio_openssl::SslStream;
use tower::ServiceExt;

use crate::Manager;

const CONNECTIONS: usize = 256;
const CONNECTIONS_PER_ADDRESS: usize = 32;
/// For the handshake, and for the head of each request.
const PATIENCE: Duration = Duration::from_secs(10);
/// How often the files are read again, because certificates are renewed.
const REFRESH: Duration = Duration::from_secs(60);
/// The same behind the proxy, where the panel can be opened at any moment.
const REFRESH_SHARED: Duration = Duration::from_secs(2);
/// People compare the fingerprint of the server's own certificate once, so it stays for long.
const DAYS: u32 = 3650;

/// PEM of a certificate and its key.
#[derive(Debug, PartialEq, Eq)]
struct Pem {
    chain: Vec<u8>,
    key: Vec<u8>,
}

/// Where the server's own certificate is, next to the database.
fn own_path(config: &Config) -> PathBuf {
    let directory = config.storage.path.parent().unwrap_or(Path::new("."));
    directory.join("remote").join("panel.pem")
}

/// The certificate in use, and whether the server made it.
fn read(config: &Config, remote: &RemoteConfig) -> Result<(Pem, bool), String> {
    let read =
        |path: &Path| std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()));
    if let (Some(chain), Some(key)) = (&remote.certificate, &remote.key) {
        let pem = Pem {
            chain: read(chain)?,
            key: read(key)?,
        };
        return Ok((pem, false));
    }
    let both = |path: &Path| {
        read(path).map(|both| Pem {
            chain: both.clone(),
            key: both,
        })
    };
    // The server's own certificate is used until the first one from the issuer is there.
    let issued = (config.acme.as_ref())
        .filter(|_| remote.acme)
        .and_then(|acme| both(&panel_certificate(&acme.storage)).ok())
        .filter(|pem| check(pem, remote).is_ok_and(|info| info.uncovered.is_empty()));
    match issued {
        Some(pem) => Ok((pem, false)),
        None => Ok((both(&own_path(config))?, true)),
    }
}

fn check(pem: &Pem, remote: &RemoteConfig) -> Result<CertificateInfo, String> {
    check_certificate(&pem.chain, &pem.key, &remote.names)
}

/// What the certificate is like, and whether the server made it.
pub(crate) fn inspect(
    config: &Config,
    remote: &RemoteConfig,
) -> Result<(CertificateInfo, bool), String> {
    let (pem, own) = read(config, remote)?;
    Ok((check(&pem, remote)?, own))
}

/// Makes a certificate when none is configured, unless the last one still fits.
fn prepare(config: &Config, remote: &RemoteConfig) -> Result<Pem, String> {
    if remote.certificate.is_none() {
        let fits = inspect(config, remote)
            .is_ok_and(|(info, _)| info.uncovered.is_empty() && info.days_left > 0);
        if !fits {
            let pem = generate(&remote.names).map_err(|error| error.to_string())?;
            let path = own_path(config);
            store(&path, &pem).map_err(|error| format!("{}: {error}", path.display()))?;
        }
    }
    read(config, remote).map(|(pem, _)| pem)
}

fn generate(names: &[String]) -> Result<Vec<u8>, ErrorStack> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", "Rakitra WAF")?;
    let name = name.build();
    let mut serial = BigNum::new()?;
    serial.rand(127, MsbOption::MAYBE_ZERO, false)?;
    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    builder.set_serial_number(&*serial.to_asn1_integer()?)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(&key)?;
    builder.set_not_before(&*Asn1Time::days_from_now(0)?)?;
    builder.set_not_after(&*Asn1Time::days_from_now(DAYS)?)?;
    let mut alternatives = SubjectAlternativeName::new();
    for name in names {
        if name.parse::<IpAddr>().is_ok() {
            alternatives.ip(name);
        } else {
            alternatives.dns(name);
        }
    }
    let alternatives = alternatives.build(&builder.x509v3_context(None, None))?;
    builder.append_extension(alternatives)?;
    builder.append_extension(BasicConstraints::new().critical().build()?)?;
    builder.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;
    builder.sign(&key, MessageDigest::sha256())?;
    let mut pem = builder.build().to_pem()?;
    pem.extend(key.private_key_to_pem_pkcs8()?);
    Ok(pem)
}

/// Only the service may read it. A half-written file never gets the final name.
fn store(path: &Path, pem: &[u8]) -> std::io::Result<()> {
    if let Some(directory) = path.parent() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700).create(directory)?;
    }
    let new = path.with_extension("new");
    let _ = std::fs::remove_file(&new);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new)?;
    file.write_all(pem)?;
    file.sync_all()?;
    std::fs::rename(new, path)
}

fn acceptor(pem: &Pem) -> Result<SslAcceptor, ErrorStack> {
    // TLS 1.2 and newer.
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())?;
    builder.set_private_key(&*PKey::private_key_from_pem(&pem.key)?)?;
    let mut chain = X509::stack_from_pem(&pem.chain)?.into_iter();
    if let Some(certificate) = chain.next() {
        builder.set_certificate(&certificate)?;
    }
    for certificate in chain {
        builder.add_extra_chain_cert(certificate)?;
    }
    builder.check_private_key()?;
    Ok(builder.build())
}

/// Connections that are open, by address.
#[derive(Debug, Default)]
struct Open(Mutex<HashMap<IpAddr, usize>>);

struct Place {
    open: Arc<Open>,
    ip: IpAddr,
}

impl Open {
    fn enter(self: &Arc<Self>, ip: IpAddr) -> Option<Place> {
        let mut open = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let own = open.get(&ip).copied().unwrap_or(0);
        if own >= CONNECTIONS_PER_ADDRESS || open.values().sum::<usize>() >= CONNECTIONS {
            return None;
        }
        open.insert(ip, own + 1);
        Some(Place {
            open: self.clone(),
            ip,
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut open = self.open.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = open.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.ip);
            }
        }
    }
}

/// Gives the proxy the certificate of the panel, and each new one, until `shutdown` becomes true.
pub(crate) async fn keep_certificate(manager: &Manager, shutdown: watch::Receiver<bool>) {
    let mut last = None;
    let mut refresh = interval(REFRESH_SHARED);
    let mut stop = pin!(crate::stopped(shutdown));
    loop {
        tokio::select! {
            _ = refresh.tick() => {}
            () = &mut stop => return,
        }
        let config = manager.config().await;
        let new = config.shared_panel().map(|remote| prepare(&config, remote));
        if new == last {
            continue;
        }
        let used = match &new {
            Some(Ok(pem)) => manager.set_panel_certificate(&pem.chain, &pem.key),
            Some(Err(error)) => Err(error.clone()),
            None => Ok(()),
        };
        match used {
            Ok(()) if new.is_some() => tracing::info!("remote access: new certificate"),
            Ok(()) => {}
            Err(error) => tracing::error!(error, "remote access: certificate"),
        }
        last = new;
    }
}

pub(crate) async fn serve(
    config: &Config,
    remote: &RemoteConfig,
    router: Router,
    shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let mut pem = prepare(config, remote)?;
    let info = check(&pem, remote)?;
    let current = acceptor(&pem).map_err(|error| error.to_string())?;
    let current = Arc::new(ArcSwap::from_pointee(current));
    let listener = TcpListener::bind(remote.listen)
        .await
        .map_err(|error| format!("{}: {error}", remote.listen))?;
    tracing::info!(listen = %remote.listen, fingerprint = info.fingerprint, "remote access");
    let open = Arc::new(Open::default());
    // Everyone drops their half when their connection ends.
    let (alive, mut ended) = tokio::sync::mpsc::channel::<()>(1);
    let mut refresh = interval(REFRESH);
    let mut stop = pin!(crate::stopped(shutdown.clone()));
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, address)) => {
                    let ip = address.ip().to_canonical();
                    let allowed = remote.allow.is_empty()
                        || remote.allow.iter().any(|network| network.contains(&ip));
                    if !allowed {
                        tracing::debug!(%ip, "remote access refused");
                        continue;
                    }
                    let Some(place) = open.enter(ip) else { continue };
                    let ssl = Ssl::new(current.load().context());
                    let (router, shutdown) = (router.clone(), shutdown.clone());
                    let alive = alive.clone();
                    tokio::spawn(async move {
                        if let Ok(ssl) = ssl {
                            connection(ssl, stream, address, router, shutdown).await;
                        }
                        drop((place, alive));
                    });
                }
                Err(error) => {
                    // For example too many open files.
                    tracing::warn!(%error, "remote access: accept");
                    sleep(Duration::from_secs(1)).await;
                }
            },
            _ = refresh.tick() => match read(config, remote) {
                Ok((new, _)) if new != pem => {
                    let checked = check(&new, remote)
                        .and_then(|_| acceptor(&new).map_err(|error| error.to_string()));
                    match checked {
                        Ok(acceptor) => {
                            current.store(Arc::new(acceptor));
                            tracing::info!("remote access: new certificate");
                        }
                        Err(error) => {
                            tracing::error!(error, "remote access: new certificate not used");
                        }
                    }
                    pem = new;
                }
                Ok(_) => {}
                Err(error) => tracing::error!(error, "remote access: certificate"),
            },
            () = &mut stop => break,
        }
    }
    drop((alive, listener));
    let _ = ended.recv().await;
    Ok(())
}

async fn connection(
    ssl: Ssl,
    stream: TcpStream,
    address: SocketAddr,
    router: Router,
    shutdown: watch::Receiver<bool>,
) {
    let _ = stream.set_nodelay(true);
    let Ok(mut stream) = SslStream::new(ssl, stream) else {
        return;
    };
    let accepted = timeout(PATIENCE, std::pin::Pin::new(&mut stream).accept()).await;
    if !matches!(accepted, Ok(Ok(()))) {
        return;
    }
    let service = service_fn(move |mut request: Request<Incoming>| {
        request.extensions_mut().insert(ConnectInfo(address));
        router.clone().oneshot(request)
    });
    let serving = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(PATIENCE)
        .serve_connection(TokioIo::new(stream), service);
    let mut serving = pin!(serving);
    tokio::select! {
        _ = serving.as_mut() => return,
        () = crate::stopped(shutdown) => serving.as_mut().graceful_shutdown(),
    }
    let _ = serving.await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_address_cannot_use_all_connections() {
        let open = Arc::new(Open::default());
        let ip = |last| IpAddr::from([203, 0, 113, last]);
        let mut places: Vec<_> = (0..CONNECTIONS_PER_ADDRESS)
            .map(|_| open.enter(ip(1)).unwrap())
            .collect();
        assert!(open.enter(ip(1)).is_none());
        assert!(open.enter(ip(2)).is_some());
        places.pop();
        assert!(open.enter(ip(1)).is_some());
        drop(places);
        assert!(open.0.lock().unwrap().is_empty());
    }

    #[test]
    fn its_own_certificate_fits_the_names() {
        let names = ["waf.example.com", "203.0.113.5", "2001:db8::5"].map(String::from);
        let pem = generate(&names).unwrap();
        let info = check_certificate(&pem, &pem, &names).unwrap();
        assert!(info.uncovered.is_empty(), "{info:?}");
        assert!(info.days_left > 3600);
        let other = ["203.0.113.6".to_owned(), "example.com".into()];
        let info = check_certificate(&pem, &pem, &other).unwrap();
        assert_eq!(info.uncovered, other);
        assert!(
            acceptor(&Pem {
                chain: pem.clone(),
                key: pem
            })
            .is_ok()
        );
    }
}
