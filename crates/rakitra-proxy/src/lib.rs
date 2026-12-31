// SPDX-License-Identifier: AGPL-3.0-only
//! Data plane built on Pingora.

mod acme;
mod block_page;
mod client_ip;
mod framing;
mod gateway;
mod geo;
mod maintenance;
mod messages;
mod observer;
mod outbound;
mod pages;
mod pool;
mod probe;
mod shared;
mod shield;
mod state;
mod tls;

use std::net::{SocketAddr, TcpListener};

pub use acme::{DnsProof, panel_certificate};
pub use block_page::{Logo, preview_block_page};
pub use client_ip::{is_trusted, panel_refusal, resolve as client_ip};
pub use gateway::{AppStatus, CertificateStatus, Gateway, IssueProblem, PANEL_CLIENT_HEADER};
pub use geo::{GeoDatabase, Origin, check_database};
pub use observer::{Finished, Observation, Observer, Visitor};
use pingora::prelude::{Result, Server, background_service, http_proxy_service};
pub use pool::EndpointStatus;
pub use probe::{Answer, probe, visit};
pub use rakitra_bot::Locked;
use rakitra_rules::ProxyConfig;
pub use state::StateError;
pub use tls::{CertificateInfo, Trust, check_certificate, self_signed, trust};

/// Checks that an address can be bound, because Pingora itself panics on a port conflict.
pub fn check_address(address: SocketAddr) -> std::io::Result<()> {
    TcpListener::bind(address).map(drop)
}

/// Adds the proxy, health checks and certificate renewal to a bootstrapped server.
pub fn add_to_server(server: &mut Server, gateway: Gateway, config: &ProxyConfig) -> Result<()> {
    let mut service = http_proxy_service(&server.configuration, gateway.clone());
    for address in &config.listen {
        service.add_tcp(&address.to_string());
    }
    for address in &config.listen_tls {
        let settings = tls::settings(gateway.clone())?;
        service.add_tls_with_settings(&address.to_string(), None, settings);
    }
    server.add_service(service);
    server.add_service(background_service(
        "upstreams",
        maintenance::Upstreams(gateway.clone()),
    ));
    server.add_service(background_service(
        "certificates",
        maintenance::Certificates(gateway),
    ));
    Ok(())
}
