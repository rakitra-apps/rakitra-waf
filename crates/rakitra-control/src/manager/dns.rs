// SPDX-License-Identifier: AGPL-3.0-only
//! DNS providers, and changes to the records there. These happen at the provider, so they are not
//! part of the configuration and its history.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::PoisonError;
use std::time::{Duration, Instant};

use rakitra_client::{
    DnsAddresses, DnsChange, DnsDifference, DnsImport, DnsOverview, DnsPlan, DnsProvider, DnsQuery,
    DnsRecord, DnsRecords, DnsSettingsChange, DnsTest, DnsZoneChange, DnsZoneDetail, DnsZones,
    Done, Plan,
};
use rakitra_rules::{Config, DnsKind, DnsProviderConfig, edit_dns};

use super::certificates::Saved;
use super::{Manager, Outcome, Refusal, Target, running};
use crate::dns::{Account, BATCH, Zone, kinds, select, settle};
use crate::dns::{checked, lines, public_addresses, read_file};
use crate::secrets;

/// Largest zone file that every description of the API allows.
const FILE: usize = 256 * 1024;
/// Domains whose name servers are looked up for a list, and how many at once.
const LOOKED: usize = 100;
const TOGETHER: usize = 4;
/// How long records are remembered for searching, where the provider cannot search.
const REMEMBERED: Duration = Duration::from_secs(60);

/// All records of a domain, at which provider, and when they were read.
pub(crate) type Listed = std::sync::Mutex<HashMap<(String, String), (Instant, Vec<DnsRecord>)>>;

fn invalid<T>(text: impl Into<String>) -> Outcome<T> {
    Err(Refusal::Invalid(text.into()))
}

impl Manager {
    pub(crate) async fn dns(&self) -> DnsOverview {
        let dns = self.config().await.dns;
        let mut providers = Vec::new();
        for provider in &dns.providers {
            providers.push(DnsProvider {
                name: provider.name.clone(),
                kind: provider.kind.name().into(),
                error: Account::open(provider).await.err().map(|e| e.to_string()),
            });
        }
        DnsOverview {
            addresses: dns.addresses.iter().map(ToString::to_string).collect(),
            providers,
            kinds: kinds::all(),
        }
    }

    pub(crate) async fn set_dns(&self, change: &DnsSettingsChange, actor: &str) -> Outcome<Plan> {
        let mut active = self.active.lock().await;
        let store = self.store()?;
        let mut dns = active.config.dns.clone();
        let mut secret = None;
        if let Some(addresses) = &change.addresses {
            let parse = |text: &String| {
                let text = text.trim();
                text.parse::<IpAddr>()
                    .map_err(|_| Refusal::Invalid(format!("\"{text}\" is not an IP address")))
            };
            dns.addresses = addresses.iter().map(parse).collect::<Outcome<_>>()?;
        }
        if let Some(name) = &change.remove {
            let before = dns.providers.len();
            dns.providers.retain(|provider| provider.name != *name);
            if dns.providers.len() == before {
                return Err(Refusal::NotFound(format!(
                    "there is no DNS provider \"{name}\""
                )));
            }
        }
        if let Some(wanted) = &change.provider {
            let name = wanted.name.trim();
            let kind = kind(&wanted.kind)?;
            let token_file = match &wanted.credentials {
                Some(credentials) => {
                    let credentials = kinds::check(kind, credentials)?;
                    let token = secrets::check(&kinds::write(&credentials)).map_err(|problem| {
                        Refusal::Invalid(format!("the credentials of the DNS provider {problem}"))
                    })?;
                    let path = self.secret_path("dns")?;
                    secret = Some((path.clone(), token));
                    Some(path)
                }
                None => None,
            };
            let old = dns.providers.iter_mut().find(|old| old.name == name);
            match (old, token_file) {
                (Some(old), Some(token_file)) => {
                    // An address of one's own is for the API of the old kind.
                    old.api = old.api.take().filter(|_| old.kind == kind);
                    old.token_file = token_file;
                    old.kind = kind;
                }
                (Some(old), None) if old.kind == kind => {}
                (Some(_), None) => {
                    return invalid("another provider needs credentials of its own");
                }
                (None, Some(token_file)) => dns.providers.push(DnsProviderConfig {
                    name: name.into(),
                    kind,
                    token_file,
                    api: None,
                }),
                (None, None) => return invalid("enter the credentials of the DNS provider"),
            }
        }
        let yaml = edit_dns(&active.yaml, &dns)?;
        let mut saved = Saved::default();
        if let Some((path, token)) = secret.filter(|_| !change.dry_run) {
            saved.add(&path, token.as_bytes())?;
        }
        let all = store.exceptions().await?;
        let target = Target {
            yaml: &yaml,
            exceptions: running(&all),
            note: "changed DNS settings",
            actor,
        };
        let (dry_run, accept) = (change.dry_run, change.accept_loosening);
        let plan = self
            .change(&mut active, store, all, target, dry_run, accept)
            .await?;
        if plan.applied {
            saved.keep();
        }
        Ok(plan)
    }

    pub(crate) async fn dns_addresses(&self) -> DnsAddresses {
        DnsAddresses {
            found: public_addresses().await,
        }
    }

    /// Whether credentials work. Whether they may change records only shows at the first change.
    pub(crate) async fn test_dns(&self, test: &DnsTest) -> Outcome<Done> {
        let providers = self.config().await.dns.providers;
        let named = test.provider.as_deref();
        let known = providers
            .into_iter()
            .find(|one| Some(one.name.as_str()) == named);
        let account = match (known, &test.credentials) {
            (known, Some(credentials)) => {
                let kind = match (&test.kind, &known) {
                    (Some(wanted), _) => kind(wanted)?,
                    (None, Some(known)) => known.kind,
                    (None, None) => return invalid("choose the DNS provider"),
                };
                let credentials = kinds::check(kind, credentials)?;
                let config = known.filter(|known| known.kind == kind);
                let config = config.unwrap_or_else(|| DnsProviderConfig {
                    name: kinds::facts(kind).title.into(),
                    kind,
                    token_file: Default::default(),
                    api: None,
                });
                Account::with(&config, credentials)
            }
            (Some(known), None) => Account::open(&known).await?,
            (None, None) => return invalid("enter the credentials of the DNS provider"),
        };
        let zones = account.zones().await?;
        let Some(first) = zones.first() else {
            return invalid("the connection works, but it does not reach any domain");
        };
        // Some providers list domains that they have no records for.
        account.named(first, &first.shown.name).await?;
        let names = zones.iter().take(5).map(|zone| zone.shown.name.as_str());
        let more = if zones.len() > 5 { ", …" } else { "" };
        Ok(Done {
            message: format!(
                "It works. Domains: {}{more}",
                names.collect::<Vec<_>>().join(", ")
            ),
        })
    }

    pub(crate) async fn dns_zones(&self) -> DnsZones {
        let mut found = DnsZones::default();
        for provider in self.config().await.dns.providers {
            let zones = async {
                let account = Account::open(&provider).await?;
                let mut zones = account.zones().await?;
                let rest = zones.split_off(zones.len().min(LOOKED));
                let mut done = Vec::new();
                for some in zones.chunks(TOGETHER) {
                    let looking = some.iter().map(|zone| settle(&account, zone.clone()));
                    done.extend(futures_util::future::join_all(looking).await);
                }
                done.extend(rest.into_iter().map(|mut zone| {
                    if zone.shown.status.is_empty() {
                        zone.shown.status = "unknown".into();
                    }
                    zone
                }));
                Ok::<_, Refusal>(done)
            };
            match zones.await {
                Ok(zones) => found.zones.extend(zones.into_iter().map(|zone| zone.shown)),
                Err(error) => found.problems.push(error.to_string()),
            }
        }
        found.zones.sort_by(|a, b| a.name.cmp(&b.name));
        found
    }

    /// The account of a domain. One that the internet really asks comes first.
    async fn zone(&self, name: &str) -> Outcome<(Account, Zone)> {
        let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut others = Vec::new();
        let mut problem = None;
        for provider in self.config().await.dns.providers {
            let found = async {
                let account = Account::open(&provider).await?;
                let zones = account.find(&name).await?;
                Ok::<_, Refusal>((account, zones))
            };
            match found.await {
                Ok((account, zones)) => {
                    others.extend(zones.into_iter().map(|zone| (account.clone(), zone)));
                }
                Err(error) => problem = Some(error),
            }
        }
        if others.len() > 1 {
            for one in &mut others {
                one.1 = settle(&one.0, one.1.clone()).await;
            }
            others.sort_by_key(|(_, zone)| zone.shown.status != "active");
        }
        others.into_iter().next().ok_or_else(|| {
            problem.unwrap_or_else(|| {
                Refusal::NotFound(format!("no DNS provider here has the domain \"{name}\""))
            })
        })
    }

    pub(crate) async fn dns_zone(&self, name: &str) -> Outcome<DnsZoneDetail> {
        let (account, zone) = self.zone(name).await?;
        let zone = settle(&account, zone).await;
        let (dnssec, flatten) = tokio::join!(account.dnssec(&zone), account.flattens(&zone));
        let mut problems = Vec::new();
        let mut keep = |error: Refusal| problems.push(error.to_string());
        Ok(DnsZoneDetail {
            dnssec: dnssec.map_err(&mut keep).unwrap_or_default(),
            flatten_all: flatten.map_err(&mut keep).unwrap_or_default(),
            zone: zone.shown,
            problems,
        })
    }

    pub(crate) async fn dns_records(&self, name: &str, query: &DnsQuery) -> Outcome<DnsRecords> {
        let (account, zone) = self.zone(name).await?;
        if let Some(page) = account.page(&zone, query).await? {
            return Ok(page);
        }
        let key = (zone.shown.provider.clone(), zone.id.clone());
        // Loading again shows what is new. Searching and turning pages must be quick.
        let plain = DnsQuery {
            page: query.page.filter(|page| *page > 1),
            ..query.clone()
        } == DnsQuery::default();
        let known = {
            let mut listed = self.listed.lock().unwrap_or_else(PoisonError::into_inner);
            listed.retain(|_, (when, _)| when.elapsed() < REMEMBERED);
            let known = listed.get(&key).filter(|_| !plain);
            known.map(|(_, records)| select(records, query))
        };
        if let Some(found) = known {
            return Ok(found);
        }
        let records = account.all(&zone).await?;
        let found = select(&records, query);
        let mut listed = self.listed.lock().unwrap_or_else(PoisonError::into_inner);
        listed.insert(key, (Instant::now(), records));
        Ok(found)
    }

    /// After every change, so that nobody sees old records.
    pub(super) fn forget_records(&self) {
        let mut listed = self.listed.lock().unwrap_or_else(PoisonError::into_inner);
        listed.clear();
    }

    pub(crate) async fn change_dns(&self, name: &str, change: &DnsChange) -> Outcome<DnsPlan> {
        let count = change.add.len() + change.change.len() + change.remove.len();
        if count == 0 {
            return invalid("choose at least one record");
        }
        if count > BATCH {
            return invalid(format!("change at most {BATCH} records at once"));
        }
        let (account, zone) = self.zone(name).await?;
        let domain = &zone.shown.name;
        let facts = account.facts();
        let check = |record| checked(record, domain, facts);
        let add = change.add.iter().map(check).collect::<Outcome<Vec<_>>>()?;
        let mut replaced = Vec::new();
        for one in &change.change {
            replaced.push((one.before.clone(), check(&one.after)?));
        }
        // Someone else may have changed them at the provider in the meantime.
        let seen: Vec<_> = (replaced.iter().map(|(before, _)| before))
            .chain(&change.remove)
            .collect();
        if seen.iter().any(|one| one.id.is_none()) {
            return invalid("the record to change has no id");
        }
        let present = account.present(&zone, &seen).await?;
        for one in &seen {
            let now = one.id.as_ref().and_then(|id| present.get(id));
            if now != Some(*one) {
                return invalid(format!(
                    "{} {} was changed at the provider in the meantime. Load the records again",
                    one.kind, one.name
                ));
            }
            if let Some(why) = &one.locked {
                return invalid(format!("{} {}: {why}", one.kind, one.name));
            }
        }
        let config = self.config().await;
        let mut plan = DnsPlan::default();
        let mut note = |action: &str, before: Option<&DnsRecord>, after: Option<&DnsRecord>| {
            let Some(shown) = after.or(before) else {
                return;
            };
            plan.changes.push(DnsDifference {
                action: action.into(),
                kind: shown.kind.clone(),
                name: shown.name.clone(),
                before: before.map(DnsRecord::text),
                after: after.map(DnsRecord::text),
            });
            for warning in warnings(&config, before, after) {
                if !plan.warnings.contains(&warning) {
                    plan.warnings.push(warning);
                }
            }
        };
        change
            .remove
            .iter()
            .for_each(|old| note("remove", Some(old), None));
        for (before, after) in &replaced {
            note("change", Some(before), Some(after));
        }
        add.iter().for_each(|new| note("add", None, Some(new)));
        if facts.sets {
            plan.warnings
                .extend(shared_ttl(facts.title, &add, &replaced));
        }
        if !agreed(&plan, change.dry_run, change.accept_warnings)? {
            return Ok(plan);
        }
        let changed = account.batch(&zone, &add, &replaced, &change.remove).await;
        self.forget_records();
        changed?;
        plan.applied = true;
        Ok(plan)
    }

    pub(crate) async fn import_dns(&self, name: &str, import: &DnsImport) -> Outcome<DnsPlan> {
        if lines(&import.file).is_empty() {
            return invalid("the file has no records");
        }
        if import.file.len() > FILE {
            return invalid(format!("the file may have at most {} KB", FILE / 1024));
        }
        let (account, zone) = self.zone(name).await?;
        if !account.imports() {
            return self.import_records(&account, &zone, import).await;
        }
        let changes = lines(&import.file).into_iter().map(|line| DnsDifference {
            action: "add".into(),
            kind: String::new(),
            name: String::new(),
            before: None,
            after: Some(line),
        });
        let mut plan = DnsPlan {
            changes: changes.collect(),
            warnings: vec![STAY.into()],
            ..DnsPlan::default()
        };
        if !agreed(&plan, import.dry_run, import.accept_warnings)? {
            return Ok(plan);
        }
        let (added, all) = account.import(&zone, &import.file, import.proxied).await?;
        plan.applied = true;
        plan.note = Some(format!("Added {added} of {all} records."));
        Ok(plan)
    }

    /// For providers that cannot read a zone file themselves.
    async fn import_records(
        &self,
        account: &Account,
        zone: &Zone,
        import: &DnsImport,
    ) -> Outcome<DnsPlan> {
        let facts = account.facts();
        let domain = &zone.shown.name;
        if import.proxied {
            return invalid(format!("{} has no proxy", facts.title));
        }
        let found = read_file(&import.file, domain).map_err(Refusal::Invalid)?;
        let present = account.all(zone).await?;
        let mut new: Vec<DnsRecord> = Vec::new();
        let all = found.len();
        for record in found {
            // The name servers of the domain itself belong to the provider.
            if record.kind == "NS" && record.name == *domain {
                continue;
            }
            let mut record = record;
            let limits = &facts.ttl;
            if record.ttl != 1 {
                record.ttl = record.ttl.clamp(limits.min, limits.max);
            }
            let record = checked(&record, domain, facts)?;
            let there = |one: &DnsRecord| crate::dns::same(one, &record);
            if !present.iter().any(there) && !new.iter().any(there) {
                new.push(record);
            }
        }
        let changes = new.iter().map(|record| DnsDifference {
            action: "add".into(),
            kind: record.kind.clone(),
            name: record.name.clone(),
            before: None,
            after: Some(record.text()),
        });
        let mut plan = DnsPlan {
            changes: changes.collect(),
            ..DnsPlan::default()
        };
        if new.is_empty() {
            plan.note = Some("Every record of the file is there already.".into());
            return Ok(plan);
        }
        plan.warnings.push(STAY.into());
        if !agreed(&plan, import.dry_run, import.accept_warnings)? {
            return Ok(plan);
        }
        let mut added = 0;
        for some in new.chunks(BATCH) {
            let done = account.batch(zone, some, &[], &[]).await;
            self.forget_records();
            done.map_err(|error| match added {
                0 => error,
                _ => Refusal::Unavailable(format!("{error}. {added} records were added before")),
            })?;
            added += some.len();
        }
        plan.applied = true;
        plan.note = Some(format!("Added {added} of {all} records."));
        Ok(plan)
    }

    pub(crate) async fn export_dns(&self, name: &str) -> Outcome<Vec<u8>> {
        let (account, zone) = self.zone(name).await?;
        account.export(&zone).await
    }

    pub(crate) async fn change_zone(&self, name: &str, change: &DnsZoneChange) -> Outcome<DnsPlan> {
        let (account, zone) = self.zone(name).await?;
        let facts = account.facts();
        let lacks =
            |what: &str| invalid(format!("{what} cannot be changed here for {}", facts.title));
        if change.dnssec.is_some() && !facts.dnssec {
            return lacks("DNSSEC");
        }
        if change.flatten_all.is_some() && !facts.proxy {
            return lacks("CNAME flattening");
        }
        let mut plan = DnsPlan::default();
        let difference = |kind: &str, before: &str, after: bool| DnsDifference {
            action: "change".into(),
            kind: kind.into(),
            name: zone.shown.name.clone(),
            before: Some(before.into()),
            after: Some(if after { "on" } else { "off" }.into()),
        };
        // Only what is different.
        let mut secure = None;
        if let Some(on) = change.dnssec {
            let now = account.dnssec(&zone).await?.unwrap_or_default();
            if on != matches!(now.status.as_str(), "active" | "pending") {
                plan.changes.push(difference("DNSSEC", &now.status, on));
                secure = Some(on);
            }
        }
        if secure == Some(false) {
            plan.warnings.push(
                "Remove the DS record first at the company where you bought the domain, and wait \
                 a day. Otherwise the domain stops working for many visitors"
                    .into(),
            );
        }
        let mut flatten = None;
        if let Some(on) = change.flatten_all {
            let now = account.flattens(&zone).await?.unwrap_or_default();
            if on != now {
                let before = if now { "on" } else { "off" };
                plan.changes
                    .push(difference("CNAME flattening", before, on));
                flatten = Some(on);
            }
        }
        if plan.changes.is_empty() {
            plan.note = Some("Nothing changes.".into());
            return Ok(plan);
        }
        if !agreed(&plan, change.dry_run, change.accept_warnings)? {
            return Ok(plan);
        }
        if let Some(on) = flatten {
            account.set_flattening(&zone, on).await?;
        }
        if let Some(on) = secure {
            let now = account.set_dnssec(&zone, on).await?;
            plan.note = now.ds.filter(|_| on).map(|ds| {
                format!("Add this DS record at the company where you bought the domain: {ds}")
            });
        }
        plan.applied = true;
        Ok(plan)
    }
}

const STAY: &str = "Records that are there already stay, also when the file has another value for \
                    the same name";

fn kind(name: &str) -> Outcome<DnsKind> {
    DnsKind::find(name).ok_or_else(|| {
        let known = DnsKind::ALL.map(DnsKind::name).join(", ");
        Refusal::Invalid(format!("unknown DNS provider \"{name}\", use {known}"))
    })
}

/// Where all records of a name and type have one TTL, a change of it is one for all of them.
fn shared_ttl(title: &str, add: &[DnsRecord], change: &[(DnsRecord, DnsRecord)]) -> Option<String> {
    let new = change.iter().any(|(old, new)| old.ttl != new.ttl);
    (new || !add.is_empty()).then(|| {
        format!(
            "{title} has one TTL for all records of the same name and type, so it counts for all"
        )
    })
}

/// Whether to go on after the preview.
fn agreed(plan: &DnsPlan, dry_run: bool, accept: bool) -> Outcome<bool> {
    if !dry_run && !accept && !plan.warnings.is_empty() {
        return Err(Refusal::NeedsConsent(plan.warnings.join("\n")));
    }
    Ok(!dry_run)
}

/// What else a change means.
fn warnings(config: &Config, before: Option<&DnsRecord>, after: Option<&DnsRecord>) -> Vec<String> {
    let mut found = Vec::new();
    let Some(old) = before else {
        if let Some(new) = after.filter(|new| new.kind == "NS") {
            found.push(format!(
                "NS: another provider will answer for {} and every name below it",
                new.name
            ));
        }
        return found;
    };
    let name = &old.name;
    // A comment or a TTL does not lead anyone elsewhere.
    let leads = |record: &DnsRecord| (record.name.clone(), record.content.clone(), record.proxied);
    let moved = after.is_none_or(|new| {
        new.kind != old.kind
            || leads(new) != leads(old)
            || new.data != old.data && old.data.is_some()
    });
    if !moved {
        return found;
    }
    match old.kind.as_str() {
        "NS" => found.push(format!(
            "NS: {name} and every name below it may stop working"
        )),
        "MX" => found.push(format!("MX: email for {name} may stop arriving")),
        "A" | "AAAA" | "CNAME" => {
            let panel = config.admin.remote.as_ref();
            if panel.is_some_and(|panel| panel.names.contains(name)) {
                found.push(format!(
                    "{name} is the address of this panel. You may not be able to open it any more"
                ));
            }
            let app = config.apps.iter().find(|app| app.domains.contains(name));
            if let Some(app) = app {
                found.push(format!(
                    "visitors of the application {} use {name}",
                    app.name
                ));
            }
            if old.proxied && after.is_some_and(|new| !new.proxied) {
                found.push(format!(
                    "{name}: without the proxy, everyone can see the address of the server"
                ));
            }
        }
        _ => {}
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: &str, content: &str, proxied: bool) -> DnsRecord {
        DnsRecord {
            kind: kind.into(),
            name: "shop.test".into(),
            content: content.into(),
            proxied,
            ttl: 1,
            ..DnsRecord::default()
        }
    }

    #[test]
    fn warns_about_what_visitors_notice() {
        let config = Config::parse(
            "version: 1\nproxy: {listen: ['127.0.0.1:80']}\napps:\n  - {name: shop, domains: \
             [shop.test], upstreams: ['http://127.0.0.1:3000']}\n",
        )
        .unwrap();
        let old = record("A", "192.0.2.1", true);
        let count = |before: Option<&DnsRecord>, after: Option<&DnsRecord>| {
            warnings(&config, before, after).len()
        };
        let mut new = old.clone();
        new.comment = "mine".into();
        assert_eq!(count(Some(&old), Some(&new)), 0);
        new.content = "192.0.2.2".into();
        assert_eq!(count(Some(&old), Some(&new)), 1);
        new.proxied = false;
        assert_eq!(count(Some(&old), Some(&new)), 2);
        assert_eq!(count(Some(&old), None), 1);
        assert_eq!(count(None, Some(&old)), 0);
        assert_eq!(count(None, Some(&record("NS", "ns.test", false))), 1);
        assert_eq!(count(Some(&record("MX", "mail.test", false)), None), 1);
        assert_eq!(count(Some(&record("TXT", "\"x\"", false)), None), 0);
    }

    #[test]
    fn needs_consent_for_warnings() {
        let plan = DnsPlan {
            warnings: vec!["careful".into()],
            ..DnsPlan::default()
        };
        assert_eq!(agreed(&plan, true, false), Ok(false));
        assert!(matches!(
            agreed(&plan, false, false),
            Err(Refusal::NeedsConsent(_))
        ));
        assert_eq!(agreed(&plan, false, true), Ok(true));
    }
}
