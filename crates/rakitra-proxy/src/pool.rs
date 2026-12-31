// SPDX-License-Identifier: AGPL-3.0-only
//! Upstream selection, health checks and name resolution of one application.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use openssl::x509::X509;
use pingora::lb::Backend;
use pingora::lb::health_check::{HealthCheck, HttpHealthCheck};
use pingora::prelude::{Error, ErrorType, HttpPeer};
use pingora::protocols::ALPN;
use rakitra_rules::{AppConfig, Balance, UpstreamAddress};
use tokio::time::Instant;

const DNS_INTERVAL: Duration = Duration::from_secs(30);

pub(crate) struct Pool {
    app: String,
    upstreams: Vec<Arc<Upstream>>,
    endpoints: ArcSwap<Vec<Arc<Endpoint>>>,
    balance: Balance,
    counter: AtomicUsize,
    health_interval: Option<Duration>,
    failures: u32,
    schedule: std::sync::Mutex<Schedule>,
}

struct Schedule {
    health: Instant,
    dns: Instant,
}

/// One configured upstream. A host name may resolve to several endpoints.
struct Upstream {
    address: UpstreamAddress,
    weight: u32,
    backup: bool,
    /// Everything needed to connect, except for the address.
    template: HttpPeer,
    health_path: Option<HealthRequest>,
}

struct HealthRequest {
    path: String,
    host: String,
    timeout: Duration,
}

pub(crate) struct Endpoint {
    pub address: SocketAddr,
    upstream: Arc<Upstream>,
    check: Option<HttpHealthCheck>,
    healthy: AtomicBool,
    failed: AtomicU32,
    active: AtomicUsize,
}

/// State of one endpoint, for display.
#[derive(Debug, Clone)]
pub struct EndpointStatus {
    pub address: SocketAddr,
    pub backup: bool,
    pub healthy: bool,
    pub active: usize,
}

/// Counts a request towards its endpoint for as long as it exists.
pub(crate) struct Lease(Arc<Endpoint>);

impl Lease {
    pub fn address(&self) -> SocketAddr {
        self.0.address
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Pool {
    /// Resolves all names, so this blocks. A name that does not resolve is reported in
    /// `warnings` and tried again later, so that one DNS problem does not stop everything.
    /// Health of endpoints that also exist in `previous` is kept.
    pub fn new(
        app: &AppConfig,
        ca: Option<Vec<X509>>,
        previous: Option<&Self>,
        warnings: &mut Vec<String>,
    ) -> Self {
        let ca = ca.map(|certificates| Arc::new(certificates.into_boxed_slice()));
        let upstreams: Vec<_> = app
            .upstreams
            .iter()
            .filter_map(|upstream| {
                let address = UpstreamAddress::parse(&upstream.address)?;
                let template = template(app, &address, ca.clone());
                let health_path = app.health_check.as_ref().map(|check| HealthRequest {
                    path: check.path.clone(),
                    host: app.host().unwrap_or_default(),
                    timeout: Duration::from_secs(check.timeout_seconds),
                });
                Some(Arc::new(Upstream {
                    address,
                    weight: upstream.weight,
                    backup: upstream.backup,
                    template,
                    health_path,
                }))
            })
            .collect();

        let mut endpoints = Vec::new();
        for upstream in &upstreams {
            let UpstreamAddress { host, port, .. } = &upstream.address;
            match (host.as_str(), *port).to_socket_addrs() {
                Ok(addresses) => add_endpoints(&mut endpoints, upstream, addresses, &[]),
                Err(error) => warnings.push(format!(
                    "application \"{}\": upstream address {host} was not found ({error}), will \
                     try again",
                    app.name
                )),
            }
        }
        if let Some(previous) = previous {
            for endpoint in &endpoints {
                let old = previous.endpoints.load();
                if let Some(old) = old.iter().find(|old| old.address == endpoint.address)
                    && endpoint.check.is_some()
                {
                    endpoint.healthy.store(old.is_healthy(), Ordering::Relaxed);
                }
            }
        }
        let now = Instant::now();
        Self {
            app: app.name.clone(),
            upstreams,
            endpoints: ArcSwap::from_pointee(endpoints),
            balance: app.balance,
            counter: AtomicUsize::new(0),
            health_interval: app
                .health_check
                .as_ref()
                .map(|check| Duration::from_secs(check.interval_seconds)),
            failures: app.health_check.as_ref().map_or(1, |check| check.failures),
            schedule: std::sync::Mutex::new(Schedule {
                health: now,
                dns: now + DNS_INTERVAL,
            }),
        }
    }

    /// Picks a healthy endpoint that is not in `tried`. Backups are only used without others.
    pub fn select(
        &self,
        client: Option<IpAddr>,
        tried: &[SocketAddr],
    ) -> Option<(HttpPeer, Lease)> {
        let endpoints = self.endpoints.load();
        let usable = |backup: bool| -> Vec<&Arc<Endpoint>> {
            endpoints
                .iter()
                .filter(|endpoint| {
                    endpoint.upstream.backup == backup
                        && endpoint.is_healthy()
                        && !tried.contains(&endpoint.address)
                })
                .collect()
        };
        let mut candidates = usable(false);
        if candidates.is_empty() {
            candidates = usable(true);
        }
        let chosen = match self.balance {
            Balance::RoundRobin => self.round_robin(&candidates),
            Balance::LeastConnections => candidates
                .iter()
                .min_by(|a, b| a.load().total_cmp(&b.load())),
            Balance::IpHash => candidates
                .iter()
                .max_by(|a, b| a.affinity(client).total_cmp(&b.affinity(client))),
        }?;
        chosen.active.fetch_add(1, Ordering::Relaxed);
        let mut peer = chosen.upstream.template.clone();
        peer._address = chosen.address.into();
        Some((peer, Lease(Arc::clone(chosen))))
    }

    fn round_robin<'a>(
        &self,
        candidates: &'a [&'a Arc<Endpoint>],
    ) -> Option<&'a &'a Arc<Endpoint>> {
        let total: usize = candidates
            .iter()
            .map(|endpoint| endpoint.upstream.weight as usize)
            .sum();
        let mut position = self
            .counter
            .fetch_add(1, Ordering::Relaxed)
            .checked_rem(total)?;
        candidates.iter().find(|endpoint| {
            let weight = endpoint.upstream.weight as usize;
            let found = position < weight;
            position = position.saturating_sub(weight);
            found
        })
    }

    pub fn status(&self) -> Vec<EndpointStatus> {
        self.endpoints
            .load()
            .iter()
            .map(|endpoint| EndpointStatus {
                address: endpoint.address,
                backup: endpoint.upstream.backup,
                healthy: endpoint.is_healthy(),
                active: endpoint.active.load(Ordering::Relaxed),
            })
            .collect()
    }

    /// Runs whatever is due. Called about once a second.
    pub async fn maintain(&self) {
        let now = Instant::now();
        let (check_health, resolve) = {
            let mut schedule = self
                .schedule
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let health = self.health_interval.filter(|_| schedule.health <= now);
            if let Some(interval) = health {
                schedule.health = now + interval;
            }
            let dns = schedule.dns <= now
                && self
                    .upstreams
                    .iter()
                    .any(|upstream| upstream.address.ip().is_none());
            if dns {
                schedule.dns = now + DNS_INTERVAL;
            }
            (health.is_some(), dns)
        };
        if resolve {
            self.resolve().await;
        }
        if check_health {
            let checks = self
                .endpoints
                .load()
                .iter()
                .cloned()
                .map(|endpoint| {
                    let (app, failures) = (self.app.clone(), self.failures);
                    tokio::spawn(async move { endpoint.check(&app, failures).await })
                })
                .collect::<Vec<_>>();
            for check in checks {
                let _ = check.await;
            }
        }
    }

    async fn resolve(&self) {
        let old = self.endpoints.load_full();
        let mut endpoints = Vec::new();
        for upstream in &self.upstreams {
            let UpstreamAddress { host, port, .. } = &upstream.address;
            match tokio::net::lookup_host((host.as_str(), *port)).await {
                Ok(addresses) => add_endpoints(&mut endpoints, upstream, addresses, &old),
                Err(error) => {
                    tracing::warn!(target: "rakitra_waf::upstream", app = self.app, host, %error,
                        "name lookup failed, keeping the previous addresses");
                    let kept = old
                        .iter()
                        .filter(|old| Arc::ptr_eq(&old.upstream, upstream));
                    endpoints.extend(kept.cloned());
                }
            }
        }
        self.endpoints.store(Arc::new(endpoints));
    }
}

/// Everything needed to connect to an upstream, except for its address.
pub(crate) fn template(
    app: &AppConfig,
    address: &UpstreamAddress,
    ca: Option<Arc<Box<[X509]>>>,
) -> HttpPeer {
    let name = app.upstream_tls.server_name.clone();
    let sni = if address.tls {
        name.unwrap_or_else(|| address.host.clone())
    } else {
        String::new()
    };
    let placeholder = SocketAddr::from(([0, 0, 0, 0], 1));
    let mut template = HttpPeer::new(placeholder, address.tls, sni);
    let options = &mut template.options;
    let connect = Duration::from_secs(app.timeouts.connect_seconds);
    options.connection_timeout = Some(connect);
    options.total_connection_timeout = Some(connect.saturating_mul(2));
    options.read_timeout = Some(Duration::from_secs(app.timeouts.read_seconds));
    options.verify_cert = app.upstream_tls.verify;
    options.verify_hostname = app.upstream_tls.verify;
    options.ca = ca;
    options.alpn = match (app.upstream_http2, address.tls) {
        (true, true) => ALPN::H2H1,
        (true, false) => ALPN::H2,
        (false, _) => ALPN::H1,
    };
    template
}

/// Adds the addresses of one upstream, reusing endpoints that already exist.
fn add_endpoints(
    endpoints: &mut Vec<Arc<Endpoint>>,
    upstream: &Arc<Upstream>,
    addresses: impl Iterator<Item = SocketAddr>,
    old: &[Arc<Endpoint>],
) {
    for address in addresses {
        let is_same = |endpoint: &&Arc<Endpoint>| {
            endpoint.address == address && Arc::ptr_eq(&endpoint.upstream, upstream)
        };
        if endpoints.iter().any(|endpoint| is_same(&endpoint)) {
            continue;
        }
        let endpoint = old.iter().find(is_same).cloned();
        endpoints.push(endpoint.unwrap_or_else(|| Arc::new(Endpoint::new(address, upstream))));
    }
}

impl Endpoint {
    fn new(address: SocketAddr, upstream: &Arc<Upstream>) -> Self {
        let check = upstream.health_path.as_ref().map(|request| {
            let mut check = HttpHealthCheck::new(&request.host, upstream.address.tls);
            check.peer_template = upstream.template.clone();
            let options = &mut check.peer_template.options;
            options.connection_timeout = Some(request.timeout);
            options.total_connection_timeout = Some(request.timeout);
            options.read_timeout = Some(request.timeout);
            if let Ok(uri) = request.path.parse() {
                check.req.set_uri(uri);
            }
            check.validator = Some(Box::new(|response| {
                if response.status.is_success() || response.status.is_redirection() {
                    Ok(())
                } else {
                    let status = response.status;
                    Err(Error::explain(
                        ErrorType::CustomCode("status", status.as_u16()),
                        "unhealthy",
                    ))
                }
            }));
            check
        });
        Self {
            address,
            upstream: Arc::clone(upstream),
            check,
            healthy: AtomicBool::new(true),
            failed: AtomicU32::new(0),
            active: AtomicUsize::new(0),
        }
    }

    fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }

    fn load(&self) -> f64 {
        self.active.load(Ordering::Relaxed) as f64 / f64::from(self.upstream.weight)
    }

    /// Weighted rendezvous hashing: when an endpoint disappears, only its clients move.
    fn affinity(&self, client: Option<IpAddr>) -> f64 {
        let mut hasher = DefaultHasher::new();
        (client, self.address).hash(&mut hasher);
        let uniform = (hasher.finish() >> 11) as f64 / (1u64 << 53) as f64;
        -f64::from(self.upstream.weight) / uniform.max(f64::MIN_POSITIVE).ln()
    }

    async fn check(&self, app: &str, failures: u32) {
        let Some(check) = &self.check else { return };
        let Ok(backend) = Backend::new(&self.address.to_string()) else {
            return;
        };
        match check.check(&backend).await {
            Ok(()) => {
                self.failed.store(0, Ordering::Relaxed);
                if !self.healthy.swap(true, Ordering::Relaxed) {
                    tracing::info!(target: "rakitra_waf::upstream", app, address = %self.address,
                        "upstream is healthy again");
                }
            }
            Err(error) => {
                let failed = self
                    .failed
                    .fetch_add(1, Ordering::Relaxed)
                    .saturating_add(1);
                if failed >= failures && self.healthy.swap(false, Ordering::Relaxed) {
                    tracing::error!(target: "rakitra_waf::upstream", app, address = %self.address,
                        %error, "upstream failed its health checks");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use rakitra_rules::Config;

    use super::*;

    fn pool(balance: &str, upstreams: &str) -> Pool {
        let config = Config::parse(&format!(
            "version: 1\nproxy: {{listen: ['127.0.0.1:80']}}\n\
             apps: [{{name: a, domains: [a.test], balance: {balance}, upstreams: [{upstreams}]}}]"
        ))
        .unwrap();
        Pool::new(&config.apps[0], None, None, &mut Vec::new())
    }

    fn port(pool: &Pool, client: [u8; 4], tried: &[SocketAddr]) -> Option<u16> {
        pool.select(Some(client.into()), tried)
            .map(|(_, lease)| lease.address().port())
    }

    const THREE: &str = "{address: '127.0.0.1:1', weight: 3}, '127.0.0.1:2', \
                         {address: '127.0.0.1:3', backup: true}";

    #[test]
    fn round_robin_follows_the_weights() {
        let pool = pool("round_robin", THREE);
        let mut counts = HashMap::new();
        for _ in 0..40 {
            *counts.entry(port(&pool, [1; 4], &[]).unwrap()).or_insert(0) += 1;
        }
        assert_eq!(counts, HashMap::from([(1, 30), (2, 10)]));
    }

    #[test]
    fn backup_is_the_last_resort() {
        let pool = pool("round_robin", THREE);
        let tried = [1, 2].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
        assert_eq!(port(&pool, [1; 4], &tried), Some(3));
        for endpoint in pool.endpoints.load().iter().take(2) {
            endpoint.healthy.store(false, Ordering::Relaxed);
        }
        assert_eq!(port(&pool, [1; 4], &[]), Some(3));
        pool.endpoints.load()[2]
            .healthy
            .store(false, Ordering::Relaxed);
        assert_eq!(port(&pool, [1; 4], &[]), None);
    }

    #[test]
    fn least_connections_counts_requests_in_progress() {
        let pool = pool("least_connections", "'127.0.0.1:1', '127.0.0.1:2'");
        let (_, first) = pool.select(None, &[]).unwrap();
        let (_, second) = pool.select(None, &[]).unwrap();
        assert_ne!(first.address(), second.address());
        let freed = first.address();
        drop(first);
        assert_eq!(pool.select(None, &[]).unwrap().1.address(), freed);
    }

    #[test]
    fn ip_hash_only_moves_clients_of_a_lost_endpoint() {
        let pool = pool("ip_hash", "'127.0.0.1:1', '127.0.0.1:2', '127.0.0.1:4'");
        let lost = SocketAddr::from(([127, 0, 0, 1], 1));
        let mut used = std::collections::HashSet::new();
        for n in 0..100 {
            let client = [10, 0, 0, n];
            let before = port(&pool, client, &[]).unwrap();
            assert_eq!(port(&pool, client, &[]), Some(before));
            if before != 1 {
                assert_eq!(port(&pool, client, &[lost]), Some(before));
            }
            used.insert(before);
        }
        assert_eq!(used.len(), 3);
    }
}
