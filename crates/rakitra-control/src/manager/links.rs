// SPDX-License-Identifier: AGPL-3.0-only
//! Makes domains lead to this server, and tells where they lead now.

use std::net::IpAddr;

use async_trait::async_trait;
use ipnet::IpNet;
use rakitra_client::{
    DnsDifference, DnsLink, DnsLinkRequest, DnsLinks, DnsPlan, DnsProxy, DnsRecord,
    DnsUnlinkRequest,
};
use rakitra_proxy::DnsProof;
use rakitra_rules::Config;

use super::{Manager, Outcome, Refusal};
use crate::dns::kinds::Facts;
use crate::dns::{Account, MARK, Zone, asks, cloudflare, settle, within};
use crate::doctor::{is_public, own_addresses, resolve};
use crate::store::{DAY, now};

/// The comment of records that only exist while a certificate is requested.
const PROOF: &str = "Made by Rakitra WAF for a certificate";
const UNKNOWN: &str =
    "the public address of this server is not known. Enter it under DNS Provider, Addresses first";
const MOST: usize = 100;
/// A CNAME may lead to another one.
const HOPS: usize = 8;
/// Ports of HTTPS that the proxy of Cloudflare passes on.
const PORTS: [u16; 6] = [443, 2053, 2083, 2087, 2096, 8443];

type Place = (Account, Zone);

/// What a request is about, the same for every domain.
struct Goal {
    /// Where they should lead.
    addresses: Vec<IpAddr>,
    vpn: bool,
    domains: Vec<String>,
}

fn invalid<T>(text: &str) -> Outcome<T> {
    Err(Refusal::Invalid(text.into()))
}

fn plain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn domains(given: &[String]) -> Outcome<Vec<String>> {
    let mut domains: Vec<_> = given.iter().map(|domain| plain(domain)).collect();
    domains.retain(|domain| !domain.is_empty());
    domains.sort();
    domains.dedup();
    match domains.len() {
        0 => invalid("choose at least one domain"),
        1..=MOST => Ok(domains),
        _ => invalid(&format!("choose at most {MOST} domains at once")),
    }
}

/// Everything that decides where visitors of a name go.
fn leading(records: Vec<DnsRecord>) -> Vec<DnsRecord> {
    let leads = |record: &DnsRecord| {
        !record.off && matches!(record.kind.as_str(), "A" | "AAAA" | "CNAME" | "ALIAS")
    };
    records.into_iter().filter(leads).collect()
}

/// The comment, where the provider can have one.
fn comment(facts: &Facts, text: &str) -> String {
    facts.comment.map(|_| text.into()).unwrap_or_default()
}

fn address(record: &DnsRecord) -> Option<IpAddr> {
    record.content.parse().ok()
}

impl Goal {
    fn has(&self, record: &DnsRecord) -> bool {
        // A proxy cannot reach a VPN.
        !(self.vpn && record.proxied)
            && address(record).is_some_and(|ip| self.addresses.contains(&ip))
    }

    /// The records that are missing next to those that stay.
    fn missing(&self, domain: &str, stay: &[&DnsRecord], usual: &DnsRecord) -> Vec<DnsRecord> {
        let there = |ip: &&IpAddr| !stay.iter().any(|record| address(record) == Some(**ip));
        let new = |ip: &IpAddr| DnsRecord {
            kind: if ip.is_ipv4() { "A" } else { "AAAA" }.into(),
            name: domain.into(),
            content: ip.to_string(),
            ..usual.clone()
        };
        self.addresses.iter().filter(there).map(new).collect()
    }

    /// Whether a record leads here, also through other names.
    async fn reached(&self, (account, zone): &Place, record: &DnsRecord) -> Outcome<bool> {
        let another = |record: &DnsRecord| matches!(record.kind.as_str(), "CNAME" | "ALIAS");
        if !another(record) {
            return Ok(self.has(record));
        }
        if self.vpn && record.proxied {
            return Ok(false);
        }
        let mut target = plain(&record.content);
        for _ in 0..HOPS {
            if !within(&target, &zone.shown.name) {
                let found = resolve(&target, 443).await;
                return Ok(!found.is_empty() && found.iter().all(|ip| self.addresses.contains(ip)));
            }
            let next = leading(account.named(zone, &target).await?);
            match next.as_slice() {
                // It is one of the names that are about to lead here.
                [] => return Ok(self.domains.contains(&target)),
                [one] if another(one) => target = plain(&one.content),
                all => return Ok(all.iter().all(|record| self.has(record))),
            }
        }
        Ok(false)
    }
}

/// Records for all names below another one, when there are no records for the name itself.
async fn wildcard((account, zone): &Place, domain: &str) -> Outcome<Vec<DnsRecord>> {
    let mut rest = domain;
    while let Some((_, parent)) = rest.split_once('.') {
        if !within(parent, &zone.shown.name) {
            break;
        }
        let name = format!("*.{parent}");
        if name != domain {
            let found = leading(account.named(zone, &name).await?);
            if !found.is_empty() {
                return Ok(found);
            }
        }
        rest = parent;
    }
    Ok(Vec::new())
}

/// The proxy that is usual for the provider, unless visitors could not pass it.
fn usual(config: &Config, facts: &Facts, domain: &str) -> bool {
    if !facts.proxy {
        return false;
    }
    let panel = config.admin.remote.as_ref();
    match panel.filter(|panel| panel.names.iter().any(|name| plain(name) == domain)) {
        // Without them, `allow` would refuse the proxy.
        Some(panel) => {
            !panel.client_ip.trusted_proxies.is_empty() && PORTS.contains(&panel.listen.port())
        }
        None => true,
    }
}

impl Manager {
    /// The domains at the providers that have some names, and why some of them did not answer.
    async fn places(&self, config: &Config, names: &[String]) -> (Vec<Place>, Vec<String>) {
        let mut places = Vec::new();
        let mut problems = Vec::new();
        for provider in &config.dns.providers {
            let zones = async {
                let account = Account::open(provider).await?;
                let zones = account.zones().await?;
                Ok::<_, Refusal>((account, zones))
            };
            match zones.await {
                Ok((account, zones)) => {
                    let has = |zone: &Zone| names.iter().any(|name| within(name, &zone.shown.name));
                    for zone in zones.into_iter().filter(has) {
                        places.push((account.clone(), settle(&account, zone).await));
                    }
                }
                Err(error) => problems.push(error.to_string()),
            }
        }
        // The longest name is the one that counts, and then the one that the internet asks.
        places.sort_by_key(|(_, zone)| {
            let shown = &zone.shown;
            (
                std::cmp::Reverse(shown.name.len()),
                shown.status != "active",
            )
        });
        (places, problems)
    }

    fn goal(&self, config: &Config, request: &DnsLinkRequest) -> Outcome<Goal> {
        let addresses = if request.vpn {
            let Some(vpn) = &config.admin.vpn else {
                return invalid("open the panel in the VPN first, with admin.vpn");
            };
            vec![vpn.address]
        } else if config.dns.addresses.is_empty() {
            own_addresses()
                .into_iter()
                .filter(|ip| is_public(*ip))
                .collect()
        } else {
            config.dns.addresses.clone()
        };
        Ok(Goal {
            addresses,
            vpn: request.vpn,
            domains: domains(&request.domains)?,
        })
    }

    /// Where domains lead. With `act`, also makes the records that are missing, and replaces
    /// those that someone agreed to.
    pub(crate) async fn link_dns(&self, request: &DnsLinkRequest, act: bool) -> Outcome<DnsLinks> {
        let config = self.config().await;
        let goal = self.goal(&config, request)?;
        let (places, problems) = self.places(&config, &goal.domains).await;
        let api = super::networks::api(&config);
        let mut networks: Option<Outcome<Vec<IpNet>>> = None;
        let mut links = DnsLinks::default();
        for domain in &goal.domains {
            let place = places
                .iter()
                .find(|(_, zone)| within(domain, &zone.shown.name));
            let link = match place {
                Some(place) => {
                    let link = self.link(&config, &goal, place, domain, request, act).await;
                    link.unwrap_or_else(|error| DnsLink {
                        domain: domain.clone(),
                        state: "failed".into(),
                        zone: Some(place.1.shown.name.clone()),
                        note: Some(error.to_string()),
                        ..DnsLink::default()
                    })
                }
                // It may well be there.
                None if !problems.is_empty() => DnsLink {
                    domain: domain.clone(),
                    state: "failed".into(),
                    note: Some(problems.join("\n")),
                    ..DnsLink::default()
                },
                None => {
                    if networks.is_none() {
                        networks = Some(cloudflare::networks(&api).await);
                    }
                    let known = networks.as_ref().and_then(|known| known.as_ref().ok());
                    let known = known.map(Vec::as_slice).unwrap_or_default();
                    outside(&goal, domain, &resolve(domain, 443).await, known)
                }
            };
            links.domains.push(link);
        }
        if links.domains.iter().any(|link| link.proxied) {
            let networks = match networks {
                Some(networks) => networks,
                None => cloudflare::networks(&api).await,
            };
            // The records are there already, so what was done has to be told.
            if act && networks.is_err() {
                return Ok(links);
            }
            links.proxy = Some(DnsProxy {
                header: "cf-connecting-ip".into(),
                networks: networks?.iter().map(ToString::to_string).collect(),
            });
        }
        Ok(links)
    }

    async fn link(
        &self,
        config: &Config,
        goal: &Goal,
        place: &Place,
        domain: &str,
        request: &DnsLinkRequest,
        act: bool,
    ) -> Outcome<DnsLink> {
        let (account, zone) = place;
        let facts = account.facts();
        let mut link = DnsLink {
            domain: domain.into(),
            zone: Some(zone.shown.name.clone()),
            ..DnsLink::default()
        };
        let present = account.named(zone, domain).await?;
        if domain != zone.shown.name && present.iter().any(|record| record.kind == "NS") {
            link.state = "manual".into();
            link.after = goal.missing(domain, &[], &DnsRecord::default());
            link.note = Some("Its NS records say that it is managed somewhere else".into());
            return Ok(link);
        }
        let mut present = leading(present);
        if present.is_empty() {
            present = wildcard(place, domain).await?;
        }
        let mut stay = Vec::new();
        for record in &present {
            if goal.reached(place, record).await? {
                stay.push(record);
            } else {
                link.before.push(record.clone());
            }
        }
        if !asks(&zone.shown.status) {
            let servers = match zone.shown.name_servers.as_slice() {
                [] => format!("those that {} shows", facts.title),
                some => some.join(" and "),
            };
            link.note = Some(format!(
                "The internet does not ask this provider yet. Set the name servers of {} to \
                 {servers} at the company where you bought it",
                zone.shown.name,
            ));
        }
        if link.before.is_empty() && !stay.is_empty() {
            link.state = "here".into();
            link.proxied = stay.iter().any(|record| record.proxied);
            return Ok(link);
        }
        if goal.addresses.is_empty() {
            return invalid(UNKNOWN);
        }
        link.proxiable = facts.proxy && !goal.vpn;
        let wanted = request
            .proxied
            .unwrap_or_else(|| usual(config, facts, domain));
        link.proxied = link.proxiable && wanted;
        let new = DnsRecord {
            ttl: facts.ttl.usual,
            proxied: link.proxied,
            comment: comment(facts, MARK),
            ..DnsRecord::default()
        };
        link.after = goal.missing(domain, &stay, &new);
        let own = |old: &&DnsRecord| old.name == domain;
        let mut locked = link.before.iter().filter(own);
        if let Some(why) = locked.find_map(|old| old.locked.as_ref()) {
            link.state = "manual".into();
            link.note = Some(why.clone());
            return Ok(link);
        }
        let labels = |name: &str| name.split('.').count();
        if link.proxied && labels(domain) > labels(&zone.shown.name) + 1 && link.note.is_none() {
            link.note = Some(
                "The free certificate of Cloudflare does not cover names this deep. Use DNS only, \
                 or order a certificate there"
                    .into(),
            );
        }
        let agreed = link.before.iter().all(|old| request.replace.contains(old));
        link.state = if link.before.is_empty() {
            "add"
        } else {
            "elsewhere"
        }
        .into();
        if act && agreed {
            // A record for all names below stays, because other names may need it.
            let gone: Vec<_> = link.before.iter().filter(own).cloned().collect();
            let made = account.batch(zone, &link.after, &[], &gone).await;
            self.forget_records();
            made?;
            link.state = "done".into();
        }
        Ok(link)
    }

    /// Removes records with the mark for domains that nothing here uses any more.
    pub(crate) async fn unlink_dns(&self, request: &DnsUnlinkRequest) -> Outcome<DnsPlan> {
        let config = self.config().await;
        let mut plan = DnsPlan::default();
        let wanted = domains(&request.domains)?;
        let (places, problems) = self.places(&config, &wanted).await;
        let mut unsure = Vec::new();
        let apps = config.apps.iter().flat_map(|app| &app.domains);
        let panel = config.admin.remote.iter().flat_map(|panel| &panel.names);
        let used: Vec<_> = apps.chain(panel).map(|name| plain(name)).collect();
        for domain in wanted {
            // The preview is for before they are given up.
            if !request.dry_run && used.contains(&domain) {
                continue;
            }
            let found = places
                .iter()
                .find(|(_, zone)| within(&domain, &zone.shown.name));
            let Some((account, zone)) = found else {
                if !problems.is_empty() {
                    return Err(Refusal::Unavailable(problems.join("\n")));
                }
                continue;
            };
            let mut old = leading(account.named(zone, &domain).await?);
            if account.facts().comment.is_none() {
                // Nothing tells who made them, so someone has to decide.
                let here = |one: &&DnsRecord| {
                    address(one).is_some_and(|ip| config.dns.addresses.contains(&ip))
                };
                let left = old.iter().filter(here);
                unsure.extend(left.map(|one| format!("{} {}", one.kind, one.name)));
                continue;
            }
            old.retain(|record| record.comment == MARK && record.locked.is_none());
            if old.is_empty() {
                continue;
            }
            if !request.dry_run {
                let removed = account.batch(zone, &[], &[], &old).await;
                self.forget_records();
                removed?;
            }
            plan.changes.extend(old.iter().map(|old| DnsDifference {
                action: "remove".into(),
                kind: old.kind.clone(),
                name: old.name.clone(),
                before: Some(old.text()),
                after: None,
            }));
        }
        if !unsure.is_empty() {
            unsure.dedup();
            plan.note = Some(format!(
                "These records lead here too, but the provider keeps no comments that tell who \
                 made them. Remove them under DNS Provider when nobody needs them: {}",
                unsure.join(", ")
            ));
        }
        plan.applied = !request.dry_run && !plan.changes.is_empty();
        Ok(plan)
    }
}

#[async_trait]
impl DnsProof for Manager {
    async fn manages(&self, domains: &[String]) -> Result<bool, String> {
        let config = self.config().await;
        if config.dns.providers.is_empty() {
            return Ok(false);
        }
        let names: Vec<_> = domains.iter().map(|name| plain(name)).collect();
        let (places, problems) = self.places(&config, &names).await;
        // Nobody asks a provider that a domain does not use yet.
        let active = |name: &String| {
            let place = places
                .iter()
                .find(|(_, zone)| within(name, &zone.shown.name));
            place.is_some_and(|(_, zone)| asks(&zone.shown.status))
        };
        match names.iter().all(active) {
            false if !problems.is_empty() => Err(problems.join("; ")),
            all => Ok(all),
        }
    }

    async fn publish(&self, name: &str, value: &str) -> Result<(), String> {
        let (account, zone) = self.of(name).await?;
        let facts = account.facts();
        let record = DnsRecord {
            kind: "TXT".into(),
            name: name.into(),
            content: format!("\"{value}\""),
            ttl: facts.ttl.min.max(60),
            comment: comment(facts, PROOF),
            ..DnsRecord::default()
        };
        // Left behind when the server stopped in the middle of a request. Another server may be
        // asking for a certificate right now, so only old ones go.
        let yesterday = super::date(now() - DAY).replacen(' ', "T", 1);
        let found = account.named(&zone, name).await.unwrap_or_default();
        let old = |one: &DnsRecord| {
            // Not every provider tells when, or writes it like this.
            let dated = one.modified.as_bytes().get(4) == Some(&b'-');
            one.kind == "TXT" && one.comment == PROOF && dated && *one.modified < *yesterday
        };
        let old: Vec<_> = found.into_iter().filter(old).collect();
        let written = account.batch(&zone, &[record], &[], &old).await;
        written.map_err(|error| error.to_string())
    }

    async fn withdraw(&self, name: &str, value: &str) -> Result<(), String> {
        let (account, zone) = self.of(name).await?;
        let failed = |error: Refusal| error.to_string();
        let found = account.named(&zone, name).await.map_err(failed)?;
        let ours = |one: &DnsRecord| one.kind == "TXT" && one.content.trim_matches('"') == value;
        let ours: Vec<_> = found.into_iter().filter(ours).collect();
        if ours.is_empty() {
            return Ok(());
        }
        let removed = account.batch(&zone, &[], &[], &ours).await;
        removed.map_err(failed)
    }
}

impl Manager {
    async fn of(&self, name: &str) -> Result<Place, String> {
        let name = plain(name);
        let names = std::slice::from_ref(&name);
        let (places, problems) = self.places(&self.config().await, names).await;
        let place = places
            .into_iter()
            .find(|(_, zone)| within(&name, &zone.shown.name));
        place.ok_or_else(|| match problems.as_slice() {
            [] => format!("no DNS provider here has {name}"),
            some => some.join("; "),
        })
    }
}

/// A domain that no provider here has. Only public DNS can tell something about it.
fn outside(goal: &Goal, domain: &str, found: &[IpAddr], networks: &[IpNet]) -> DnsLink {
    let mut link = DnsLink {
        domain: domain.into(),
        state: "here".into(),
        ..DnsLink::default()
    };
    if found.iter().any(|ip| goal.addresses.contains(ip)) {
        return link;
    }
    if found
        .iter()
        .any(|ip| networks.iter().any(|network| network.contains(ip)))
    {
        link.state = "unknown".into();
        // Trusting it does no harm when it leads elsewhere.
        link.proxied = !goal.vpn;
        link.note = Some(
            "It goes through Cloudflare, which hides where it leads. Look there, or connect the \
             account under DNS Provider"
                .into(),
        );
        return link;
    }
    link.state = "manual".into();
    link.after = goal.missing(domain, &[], &DnsRecord::default());
    if !found.is_empty() {
        let found: Vec<_> = found.iter().map(ToString::to_string).collect();
        link.note = Some(format!("Now it leads to {}", found.join(", ")));
    } else if goal.addresses.is_empty() {
        link.note = Some(UNKNOWN.into());
    }
    link
}

#[cfg(test)]
mod tests {
    use super::*;

    fn goal(vpn: bool) -> Goal {
        Goal {
            addresses: vec![
                "203.0.113.7".parse().unwrap(),
                "2001:db8::7".parse().unwrap(),
            ],
            vpn,
            domains: vec!["shop.test".into()],
        }
    }

    #[test]
    fn adds_only_what_is_missing() {
        let goal = goal(false);
        let usual = DnsRecord {
            proxied: true,
            comment: MARK.into(),
            ..DnsRecord::default()
        };
        let all = goal.missing("shop.test", &[], &usual);
        let kinds: Vec<_> = all.iter().map(|record| record.kind.as_str()).collect();
        assert_eq!(kinds, ["A", "AAAA"]);
        assert!(
            all.iter()
                .all(|record| record.proxied && record.comment == MARK)
        );
        let rest = goal.missing("shop.test", &[&all[0]], &usual);
        assert_eq!(rest, all[1..]);
        assert!(goal.has(&all[0]));
        let vpn = self::goal(true);
        assert!(!vpn.has(&all[0]), "a proxy cannot reach a VPN");
    }

    #[test]
    fn says_what_public_dns_shows() {
        let networks = ["192.0.2.0/24".parse().unwrap()];
        let look = |found: &[&str]| {
            let found: Vec<_> = found.iter().map(|ip| ip.parse().unwrap()).collect();
            outside(&goal(false), "shop.test", &found, &networks)
        };
        assert_eq!(look(&["203.0.113.7"]).state, "here");
        assert_eq!(look(&["192.0.2.9"]).state, "unknown");
        let other = look(&["198.51.100.1"]);
        assert_eq!((other.state.as_str(), other.after.len()), ("manual", 2));
        assert!(other.note.unwrap().contains("198.51.100.1"));
        assert_eq!(look(&[]).note, None);
    }

    #[test]
    fn names_are_compared_without_their_writing() {
        let list = ["Shop.Test.".to_owned(), "shop.test".into(), " ".into()];
        assert_eq!(domains(&list).unwrap(), ["shop.test"]);
        assert!(domains(&[]).is_err());
    }
}
