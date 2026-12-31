// SPDX-License-Identifier: AGPL-3.0-only
//! The web panel inside of a VPN, without TLS, because the VPN encrypts already.
//!
//! It listens only on the address that the server has in the VPN. That address is missing while the
//! VPN is off, so this waits for it, and nothing else depends on it.

use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::extract::ConnectInfo;
use axum::http::Request;
use axum::{Extension, Router};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rakitra_client::Interface;
use rakitra_rules::{AdminConfig, VpnConfig, is_internal};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
use tower::ServiceExt;

use crate::remote::{CONNECTIONS_PER_ADDRESS, Open, PATIENCE};
use crate::{Api, Manager};

/// How often the address is looked for while the VPN is off.
const RETRY: Duration = Duration::from_secs(5);

/// What the configuration asks for, and how it went.
pub(crate) struct Listener {
    config: watch::Sender<Option<VpnConfig>>,
    error: Mutex<Option<String>>,
}

fn wanted(admin: &AdminConfig) -> Option<VpnConfig> {
    admin.vpn.clone().filter(|_| admin.web_ui)
}

impl Listener {
    pub fn new(admin: &AdminConfig) -> Self {
        Self {
            config: watch::Sender::new(wanted(admin)),
            error: Mutex::default(),
        }
    }

    pub fn configure(&self, admin: &AdminConfig) {
        let new = wanted(admin);
        self.config.send_if_modified(|old| {
            let changed = *old != new;
            *old = new;
            changed
        });
    }

    pub fn error(&self) -> Option<String> {
        let error = self.error.lock();
        error.unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Returns whether it is something new.
    fn report(&self, error: Option<String>) -> bool {
        let mut known = self.error.lock().unwrap_or_else(PoisonError::into_inner);
        let new = *known != error;
        *known = error;
        new
    }
}

pub(crate) async fn serve(api: &Api, manager: &Manager, shutdown: watch::Receiver<bool>) {
    let state = manager.vpn();
    let port = manager.panel_port();
    let mut settings = state.config.subscribe();
    let mut stop = pin!(crate::stopped(shutdown));
    loop {
        let config = settings.borrow_and_update().clone();
        // Connections that are open when the settings change end after their request, so that the
        // person who changed them still gets the answer.
        let (end, ended) = watch::channel(false);
        let serve = async {
            let Some(config) = config else {
                state.report(None);
                return std::future::pending().await;
            };
            let address = SocketAddr::new(config.address, port);
            match TcpListener::bind(address).await {
                Ok(listener) => {
                    state.report(None);
                    tracing::info!(%address, "panel in the VPN");
                    let router = api.vpn(config.address).layer(Extension(ended.clone()));
                    accept(listener, &config, router, ended).await;
                }
                Err(error) => {
                    if state.report(Some(error.to_string())) {
                        tracing::warn!(%error, %address, "panel in the VPN: waiting for the address");
                    }
                    sleep(RETRY).await;
                }
            }
        };
        let done = tokio::select! {
            () = serve => false,
            _ = settings.changed() => false,
            () = &mut stop => true,
        };
        let _ = end.send(true);
        if done {
            return;
        }
    }
}

async fn accept(
    listener: TcpListener,
    config: &VpnConfig,
    router: Router,
    ended: watch::Receiver<bool>,
) {
    let open = Arc::new(Open::default());
    loop {
        match listener.accept().await {
            Ok((stream, address)) => {
                let ip = address.ip().to_canonical();
                if !config.admits(ip) {
                    tracing::info!(%ip, "not in admin.vpn.allow");
                    continue;
                }
                let Some(place) = open.enter(ip, CONNECTIONS_PER_ADDRESS) else {
                    continue;
                };
                let (router, ended) = (router.clone(), ended.clone());
                tokio::spawn(async move {
                    connection(stream, address, router, ended).await;
                    drop(place);
                });
            }
            Err(error) => {
                // For example too many open files.
                tracing::warn!(%error, "panel in the VPN: accept");
                sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

async fn connection(
    stream: TcpStream,
    address: SocketAddr,
    router: Router,
    ended: watch::Receiver<bool>,
) {
    let _ = stream.set_nodelay(true);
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
        () = crate::stopped(ended) => serving.as_mut().graceful_shutdown(),
    }
    let _ = timeout(PATIENCE, serving).await;
}

/// Private addresses of this computer. `outgoing` are those that lead to the internet.
pub(crate) fn interfaces(outgoing: &[IpAddr]) -> Vec<Interface> {
    let Ok(found) = nix::ifaddrs::getifaddrs() else {
        return Vec::new();
    };
    let ip = |address: &nix::sys::socket::SockaddrStorage| {
        let v4 = address.as_sockaddr_in().map(|address| address.ip().into());
        v4.or_else(|| address.as_sockaddr_in6().map(|address| address.ip().into()))
    };
    let mut all: Vec<_> = found
        .filter_map(|interface| {
            let address: IpAddr = ip(interface.address.as_ref()?)?;
            if address.is_loopback() || !is_internal(&address.into()) {
                return None;
            }
            let mask = interface.netmask.as_ref().and_then(ip);
            let network = mask.and_then(|mask| ipnet::IpNet::with_netmask(address, mask).ok());
            let network = network.unwrap_or_else(|| address.into());
            Some(Interface {
                name: interface.interface_name,
                address: address.to_string(),
                network: network.trunc().to_string(),
                outgoing: outgoing.contains(&address),
            })
        })
        .collect();
    all.sort_by(|a, b| (a.outgoing, &a.name).cmp(&(b.outgoing, &b.name)));
    all
}
