// SPDX-License-Identifier: AGPL-3.0-only
//! Keeps the networks of Cloudflare up to date where they are trusted, and looks at DNS for the
//! security check. Nothing is changed without someone who agrees.

use std::collections::HashMap;
use std::sync::PoisonError;
use std::time::Duration;

use ipnet::IpNet;
use rakitra_client::{DnsLinkRequest, DnsNetworks, DnsNetworksChange, DnsQuery, Finding, Plan};
use rakitra_rules::{ClientIpConfig, Config, DnsKind, edit_app, edit_remote};

use super::{Manager, Outcome, Refusal, Target, running};
use crate::dns::cloudflare;
use crate::doctor::problem;
use crate::store::{DAY, HOUR, now};

const HEADER: &str = "cf-connecting-ip";
/// The security check does not wait longer for providers.
const PATIENCE: Duration = Duration::from_secs(20);
/// Domains that the security check looks up.
const DOMAINS: usize = 100;

/// What was seen last.
#[derive(Default)]
pub(crate) struct Watch {
    next: i64,
    networks: Vec<IpNet>,
    /// When people were told about something.
    told: HashMap<&'static str, i64>,
}

/// Trusts some networks of Cloudflare, but not all.
fn is_stale(trusted: &ClientIpConfig, networks: &[IpNet]) -> bool {
    let has = |network: &IpNet| trusted.trusted_proxies.contains(network);
    networks.iter().any(has) && !networks.iter().all(has)
}

fn stale(config: &Config, networks: &[IpNet]) -> DnsNetworks {
    let apps = config.apps.iter();
    let apps = apps.filter(|app| is_stale(&app.client_ip, networks));
    let panel = config.admin.remote.as_ref();
    DnsNetworks {
        networks: networks.iter().map(ToString::to_string).collect(),
        apps: apps.map(|app| app.name.clone()).collect(),
        panel: panel.is_some_and(|panel| is_stale(&panel.client_ip, networks)),
    }
}

fn add(trusted: &mut ClientIpConfig, networks: &[IpNet]) {
    // A header that was chosen for another proxy stays.
    if trusted.trusted_proxies.is_empty() {
        trusted.header = HEADER.into();
    }
    for network in networks {
        if !trusted.trusted_proxies.contains(network) {
            trusted.trusted_proxies.push(*network);
        }
    }
}

/// Whether anything here has to do with Cloudflare. Otherwise it is not asked.
fn concerns(config: &Config) -> bool {
    let header = |trusted: &ClientIpConfig| trusted.header.eq_ignore_ascii_case(HEADER);
    let panel = config.admin.remote.as_ref();
    let mut kinds = config.dns.providers.iter().map(|one| one.kind);
    kinds.any(|kind| kind == DnsKind::Cloudflare)
        || config.apps.iter().any(|app| header(&app.client_ip))
        || panel.is_some_and(|panel| header(&panel.client_ip))
}

pub(super) fn api(config: &Config) -> String {
    let mut providers = config.dns.providers.iter();
    let provider = providers.find(|one| one.kind == DnsKind::Cloudflare);
    provider
        .map_or(DnsKind::Cloudflare.api(), |one| one.api())
        .into()
}

impl Manager {
    pub(crate) async fn dns_networks(&self) -> Outcome<DnsNetworks> {
        let config = self.config().await;
        let networks = cloudflare::networks(&api(&config)).await?;
        Ok(stale(&config, &networks))
    }

    pub(crate) async fn trust_dns(&self, change: &DnsNetworksChange, actor: &str) -> Outcome<Plan> {
        let networks = cloudflare::networks(&api(&self.config().await)).await?;
        let mut active = self.active.lock().await;
        let store = self.store()?;
        let mut wanted = DnsNetworks {
            apps: change.apps.clone(),
            panel: change.panel,
            ..DnsNetworks::default()
        };
        if wanted.apps.is_empty() && !wanted.panel {
            wanted = stale(&active.config, &networks);
        }
        let mut yaml = active.yaml.clone();
        for name in &wanted.apps {
            let mut app = super::apps::find(&active.config, name)?.clone();
            add(&mut app.client_ip, &networks);
            yaml = edit_app(&yaml, name, Some(&app))?;
        }
        if wanted.panel {
            let Some(mut panel) = active.config.admin.remote.clone() else {
                return Err(Refusal::Invalid("remote access is closed".into()));
            };
            add(&mut panel.client_ip, &networks);
            yaml = edit_remote(&yaml, Some(&panel))?;
        }
        let all = store.exceptions().await?;
        let target = Target {
            yaml: &yaml,
            exceptions: running(&all),
            note: "trusted the networks of Cloudflare",
            actor,
        };
        let (dry_run, accept) = (change.dry_run, change.accept_loosening);
        self.change(&mut active, store, all, target, dry_run, accept)
            .await
    }

    /// Whether it is time to tell something again.
    fn tells(&self, topic: &'static str) -> bool {
        let mut watch = self.watch.lock().unwrap_or_else(PoisonError::into_inner);
        let old = watch.told.get(topic).is_none_or(|told| now() - told >= DAY);
        if old {
            watch.told.insert(topic, now());
        }
        old
    }

    /// Looks once a day whether Cloudflare has new networks, and tells people. Also tells when the
    /// panel gets no certificate.
    pub(super) async fn watch_dns(&self, follows: bool) {
        let alerts = &self.recorder.alerts;
        if let Some(problem) = self.plane.panel_problem()
            && alerts.certificates()
            && self.tells("panel")
        {
            let error: String = problem.error.chars().take(200).collect();
            alerts.notice(
                "certificate",
                format!("The certificate of this panel cannot be issued yet: {error}"),
            );
        }
        let due = {
            let watch = self.watch.lock().unwrap_or_else(PoisonError::into_inner);
            watch.next <= now()
        };
        if !due || follows {
            return;
        }
        let config = self.config().await;
        let found = match concerns(&config) {
            true => cloudflare::networks(&api(&config)).await,
            false => Ok(Vec::new()),
        };
        let networks = {
            let mut watch = self.watch.lock().unwrap_or_else(PoisonError::into_inner);
            watch.next = now() + if found.is_ok() { DAY } else { HOUR };
            if let Ok(found) = found {
                watch.networks = found;
            }
            watch.networks.clone()
        };
        let old = stale(&config, &networks);
        if (old.panel || !old.apps.is_empty()) && self.tells("networks") {
            alerts.notice(
                "networks",
                "Cloudflare has new addresses that are not trusted here yet. Visitors who come \
                 through them seem to have the same address. Update them under DNS Provider"
                    .into(),
            );
        }
    }

    /// What DNS says about the domains, for the security check.
    pub(super) async fn look_at_dns(&self, config: &Config) -> Vec<Finding> {
        let looking = tokio::time::timeout(PATIENCE, self.dns_findings(config)).await;
        looking.unwrap_or_else(|_| {
            vec![problem(
                "info",
                "DNS could not be checked",
                "the DNS provider did not answer in time".into(),
                "Nobody knows whether the domains still lead here.",
                "Try again later, or test the connection under DNS Provider.",
            )]
        })
    }

    async fn dns_findings(&self, config: &Config) -> Vec<Finding> {
        let mut findings = Vec::new();
        // Without them it is not certain what leads here.
        if config.dns.providers.is_empty() && config.dns.addresses.is_empty() {
            return findings;
        }
        let zones = self.dns_zones().await;
        for error in &zones.problems {
            findings.push(problem(
                "medium",
                "The DNS provider cannot be used",
                error.clone(),
                "Records cannot be changed here, and certificates that need DNS are not renewed.",
                "Test the connection under DNS Provider, and enter new credentials when they expired.",
            ));
        }
        let networks = {
            let watch = self.watch.lock().unwrap_or_else(PoisonError::into_inner);
            stale(config, &watch.networks)
        };
        let mut outdated = networks.apps;
        outdated.extend(networks.panel.then(|| "panel".into()));
        if !outdated.is_empty() {
            findings.push(problem(
                "medium",
                "New addresses of Cloudflare are not trusted yet",
                outdated.join(", "),
                "Visitors who come through them seem to have the same address, so a block can hit \
                 all of them.",
                "Update the addresses under DNS Provider, or with `rakitra-waf dns trust`.",
            ));
        }
        let domains = config.apps.iter().flat_map(|app| &app.domains);
        let request = DnsLinkRequest {
            domains: domains.take(DOMAINS).cloned().collect(),
            ..DnsLinkRequest::default()
        };
        if config.dns.addresses.is_empty() || request.domains.is_empty() {
            return findings;
        }
        let Ok(links) = self.link_dns(&request, false).await else {
            return findings;
        };
        for link in &links.domains {
            let domain = &link.domain;
            let app = config.apps.iter().find(|app| {
                let mut names = app.domains.iter();
                names.any(|name| name.eq_ignore_ascii_case(domain))
            });
            let evidence = match link.state.as_str() {
                "elsewhere" => {
                    let old = link.before.iter();
                    let old = old.map(|one| format!("{} {}", one.kind, one.content));
                    format!("{domain}: {}", old.collect::<Vec<_>>().join(", "))
                }
                "manual" if link.note.is_some() => {
                    format!("{domain}: {}", link.note.as_deref().unwrap_or_default())
                }
                "add" | "manual" => format!("{domain} has no DNS record"),
                _ => continue,
            };
            findings.push(Finding {
                app: app.map(|app| app.name.clone()),
                ..problem(
                    "medium",
                    "A domain does not lead to this server",
                    evidence,
                    "Its visitors do not come here, so they are not protected.",
                    "Change the record under DNS Provider or at your DNS provider, or remove the \
                     domain from the application.",
                )
            });
        }
        let hidden = links
            .domains
            .iter()
            .filter(|link| link.state == "here" && link.proxied);
        let mut hidden: Vec<_> = hidden.filter_map(|link| link.zone.clone()).collect();
        hidden.sort();
        hidden.dedup();
        let mut open = Vec::new();
        for zone in &hidden {
            for address in &config.dns.addresses {
                let address = address.to_string();
                let query = DnsQuery {
                    search: Some(address.clone()),
                    proxied: Some(false),
                    ..DnsQuery::default()
                };
                let found = self.dns_records(zone, &query).await;
                let records = found.map(|found| found.records).unwrap_or_default();
                open.extend(records.into_iter().filter_map(|one| {
                    let leads = matches!(one.kind.as_str(), "A" | "AAAA");
                    (leads && one.content == address && !one.proxied).then_some(one.name)
                }));
            }
        }
        if !open.is_empty() {
            open.sort();
            open.dedup();
            findings.push(problem(
                "info",
                "A DNS record shows the address of this server",
                format!("DNS only: {}", open.join(", ")),
                "Other domains hide the address behind a proxy, but attackers find it with this \
                 record and can come here directly.",
                "Turn on the proxy for this record, or let the firewall accept web traffic only \
                 from Cloudflare.",
            ));
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn networks() -> Vec<IpNet> {
        ["192.0.2.0/24", "2001:db8::/32"]
            .map(|text| text.parse().unwrap())
            .into()
    }

    #[test]
    fn notices_only_those_that_trust_a_part() {
        let mut trusted = ClientIpConfig::default();
        assert!(
            !is_stale(&trusted, &networks()),
            "it is not behind Cloudflare"
        );
        trusted.trusted_proxies = vec!["10.0.0.1/32".parse().unwrap(), networks()[0]];
        trusted.header = "x-real-ip".into();
        assert!(is_stale(&trusted, &networks()));
        add(&mut trusted, &networks());
        assert!(!is_stale(&trusted, &networks()));
        assert_eq!(trusted.trusted_proxies.len(), 3);
        assert_eq!(trusted.header, "x-real-ip");
        assert!(!is_stale(&trusted, &[]));
    }

    #[test]
    fn uses_the_header_of_cloudflare_when_there_was_no_proxy() {
        let mut trusted = ClientIpConfig::default();
        add(&mut trusted, &networks());
        assert_eq!(trusted.header, HEADER);
        assert_eq!(trusted.trusted_proxies, networks());
    }
}
