// SPDX-License-Identifier: AGPL-3.0-only
//! What every provider can do, whatever its API looks like.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use rakitra_client::{DnsQuery, DnsRecord, DnsRecords, DnsZone, Dnssec};
use rakitra_rules::{DnsKind, DnsProviderConfig};

use super::kinds::{self, Credentials, Facts};
use super::wire::Wire;
use super::{Outcome, lookup, text};
use super::{
    alibaba, azure, cloudflare, digitalocean, hetzner, infomaniak, ovhcloud, porkbun, route53,
    spaceship, tencent,
};
use crate::manager::Refusal;
use crate::secrets;

/// Records on one page.
const PAGE: usize = 100;
/// Up to so many names are looked up one by one instead of reading all records.
const FEW: usize = 5;

/// A domain and where it is.
#[derive(Debug, Clone, Default)]
pub(crate) struct Zone {
    pub id: String,
    pub shown: DnsZone,
}

#[async_trait]
pub(super) trait Provider: Send + Sync {
    /// Without a status, it is found out by asking DNS.
    async fn zones(&self) -> Outcome<Vec<Zone>>;

    /// Adds what the list of domains does not tell.
    async fn complete(&self, _zone: &mut Zone) -> Outcome<()> {
        Ok(())
    }

    /// More than one when a provider allows the same name twice.
    async fn find(&self, name: &str) -> Outcome<Vec<Zone>> {
        let mut zones = self.zones().await?;
        zones.retain(|zone| zone.shown.name == name);
        Ok(zones)
    }

    /// Every record, without SOA.
    async fn all(&self, zone: &Zone) -> Outcome<Vec<DnsRecord>>;

    /// Every record with exactly this name.
    async fn named(&self, zone: &Zone, name: &str) -> Outcome<Vec<DnsRecord>> {
        let mut records = self.all(zone).await?;
        records.retain(|record| record.name == name);
        Ok(records)
    }

    /// Some records as they are now. Those that are gone are missing.
    async fn present(
        &self,
        zone: &Zone,
        seen: &[&DnsRecord],
    ) -> Outcome<HashMap<String, DnsRecord>> {
        let mut names: Vec<_> = seen.iter().map(|one| one.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        let mut found = Vec::new();
        if names.len() <= FEW {
            for name in names {
                found.extend(self.named(zone, name).await?);
            }
        } else {
            found = self.all(zone).await?;
        }
        let found = found.into_iter();
        Ok(found
            .filter_map(|one| Some((one.id.clone()?, one)))
            .collect())
    }

    /// Everything happens, or nothing does. Each change has the old record and the new one.
    async fn batch(
        &self,
        zone: &Zone,
        add: &[DnsRecord],
        change: &[(DnsRecord, DnsRecord)],
        remove: &[DnsRecord],
    ) -> Outcome<()>;

    /// For providers that search themselves.
    async fn page(&self, _zone: &Zone, _query: &DnsQuery) -> Outcome<Option<DnsRecords>> {
        Ok(None)
    }

    /// For providers that write zone files themselves.
    async fn export(&self, _zone: &Zone) -> Outcome<Option<Vec<u8>>> {
        Ok(None)
    }

    /// For providers that read zone files themselves. Returns how many records were added, and
    /// how many were in the file.
    async fn import(&self, _zone: &Zone, _file: &str, _proxied: bool) -> Outcome<(u64, u64)> {
        Err(self.lacks())
    }

    async fn dnssec(&self, _zone: &Zone) -> Outcome<Option<Dnssec>> {
        Ok(None)
    }

    async fn set_dnssec(&self, _zone: &Zone, _on: bool) -> Outcome<Dnssec> {
        Err(self.lacks())
    }

    async fn flattens(&self, _zone: &Zone) -> Outcome<Option<bool>> {
        Ok(None)
    }

    async fn set_flattening(&self, _zone: &Zone, _on: bool) -> Outcome<()> {
        Err(self.lacks())
    }

    fn lacks(&self) -> Refusal {
        Refusal::Invalid("this provider cannot do that here".into())
    }
}

/// One account. Neither its secrets nor what contains them ever leave the folder of this file.
#[derive(Clone)]
pub(crate) struct Account {
    pub kind: DnsKind,
    provider: Arc<dyn Provider>,
}

impl Account {
    pub async fn open(config: &DnsProviderConfig) -> Outcome<Self> {
        let failed = |error: String| {
            Refusal::Unavailable(format!("the credentials of {}: {error}", config.name))
        };
        let text = secrets::read(&config.token_file).await.map_err(failed)?;
        let credentials = kinds::read(config.kind, &text).map_err(failed)?;
        Ok(Self::with(config, credentials))
    }

    /// For credentials that were checked, but maybe not saved yet.
    pub fn with(config: &DnsProviderConfig, mut credentials: Credentials) -> Self {
        let kind = config.kind;
        let region = credentials.get("region");
        let region = kinds::REGIONS
            .iter()
            .find(|(one, ..)| Some(*one) == region.map(|x| &**x));
        let api = match (&config.api, region) {
            (None, Some((.., api))) => (*api).into(),
            _ => config.api().to_owned(),
        };
        let mut secrets: Vec<_> = credentials.values().cloned().collect();
        // A region is a word that errors may well have.
        secrets.retain(|secret| secret.len() > 6);
        let wire = Wire {
            name: config.name.clone(),
            api,
            needs: kinds::facts(kind).needs,
            secrets,
        };
        let mut take = |name: &str| credentials.remove(name).unwrap_or_default();
        let provider: Arc<dyn Provider> = match kind {
            DnsKind::Cloudflare => Arc::new(cloudflare::Cloudflare::new(wire, take("token"))),
            DnsKind::Route53 => Arc::new(route53::Route53 {
                id: take("access_key_id"),
                secret: take("secret_access_key"),
                wire,
            }),
            DnsKind::Porkbun => Arc::new(porkbun::Porkbun {
                key: take("api_key"),
                secret: take("secret_api_key"),
                wire,
            }),
            DnsKind::Infomaniak => Arc::new(infomaniak::Infomaniak {
                token: take("token"),
                wire,
            }),
            DnsKind::Ovhcloud => Arc::new(ovhcloud::Ovhcloud::new(
                wire,
                take("application_key"),
                take("application_secret"),
                take("consumer_key"),
            )),
            DnsKind::Digitalocean => Arc::new(digitalocean::Digitalocean {
                token: take("token"),
                wire,
            }),
            DnsKind::Azure => {
                let login = match &config.api {
                    // Then both are behind it.
                    Some(_) => wire.api.clone(),
                    None => azure::LOGIN.into(),
                };
                Arc::new(azure::Azure::new(
                    wire,
                    login,
                    take("subscription_id"),
                    take("tenant_id"),
                    take("client_id"),
                    take("client_secret"),
                ))
            }
            DnsKind::Alibaba => Arc::new(alibaba::Alibaba {
                id: take("access_key_id"),
                secret: take("access_key_secret"),
                wire,
            }),
            DnsKind::Tencent => Arc::new(tencent::Tencent {
                id: take("secret_id"),
                key: take("secret_key"),
                wire,
            }),
            DnsKind::Spaceship => Arc::new(spaceship::Spaceship {
                key: take("api_key"),
                secret: take("api_secret"),
                wire,
            }),
            DnsKind::Hetzner => Arc::new(hetzner::Hetzner {
                token: take("token"),
                wire,
            }),
        };
        Self { kind, provider }
    }

    pub fn facts(&self) -> &'static Facts {
        kinds::facts(self.kind)
    }

    fn own(&self, mut zones: Vec<Zone>) -> Vec<Zone> {
        for zone in &mut zones {
            zone.shown.kind = self.kind.name().into();
        }
        zones
    }

    pub async fn zones(&self) -> Outcome<Vec<Zone>> {
        Ok(self.own(self.provider.zones().await?))
    }

    pub async fn find(&self, name: &str) -> Outcome<Vec<Zone>> {
        Ok(self.own(self.provider.find(name).await?))
    }

    /// Whether the provider searches itself. Otherwise all records have to be read for a page.
    pub async fn page(&self, zone: &Zone, query: &DnsQuery) -> Outcome<Option<DnsRecords>> {
        self.provider.page(zone, query).await
    }

    /// Every record, sorted by name.
    pub async fn all(&self, zone: &Zone) -> Outcome<Vec<DnsRecord>> {
        let mut records = self.provider.all(zone).await?;
        // The domain itself comes first, and then its names.
        let order = |one: &DnsRecord| {
            let name = text::short(&one.name, &zone.shown.name);
            (name.to_owned(), one.kind.clone())
        };
        records.sort_by_cached_key(order);
        Ok(records)
    }

    pub async fn named(&self, zone: &Zone, name: &str) -> Outcome<Vec<DnsRecord>> {
        self.provider.named(zone, name).await
    }

    pub async fn present(
        &self,
        zone: &Zone,
        seen: &[&DnsRecord],
    ) -> Outcome<HashMap<String, DnsRecord>> {
        self.provider.present(zone, seen).await
    }

    pub async fn batch(
        &self,
        zone: &Zone,
        add: &[DnsRecord],
        change: &[(DnsRecord, DnsRecord)],
        remove: &[DnsRecord],
    ) -> Outcome<()> {
        self.provider.batch(zone, add, change, remove).await
    }

    pub async fn export(&self, zone: &Zone) -> Outcome<Vec<u8>> {
        if let Some(file) = self.provider.export(zone).await? {
            return Ok(file);
        }
        let records = self.all(zone).await?;
        Ok(text::file(&records, &zone.shown.name).into_bytes())
    }

    /// Whether the provider reads zone files itself.
    pub fn imports(&self) -> bool {
        self.kind == DnsKind::Cloudflare
    }

    pub async fn import(&self, zone: &Zone, file: &str, proxied: bool) -> Outcome<(u64, u64)> {
        self.provider.import(zone, file, proxied).await
    }

    pub async fn dnssec(&self, zone: &Zone) -> Outcome<Option<Dnssec>> {
        self.provider.dnssec(zone).await
    }

    pub async fn set_dnssec(&self, zone: &Zone, on: bool) -> Outcome<Dnssec> {
        self.provider.set_dnssec(zone, on).await
    }

    pub async fn flattens(&self, zone: &Zone) -> Outcome<Option<bool>> {
        self.provider.flattens(zone).await
    }

    pub async fn set_flattening(&self, zone: &Zone, on: bool) -> Outcome<()> {
        self.provider.set_flattening(zone, on).await
    }
}

/// Finds out whether the internet asks this provider about the domain.
pub(crate) async fn settle(account: &Account, mut zone: Zone) -> Zone {
    if !zone.shown.status.is_empty() {
        return zone;
    }
    // Without the name servers of the provider there is nothing to compare.
    let known = account.provider.complete(&mut zone).await.is_ok();
    let shown = &mut zone.shown;
    if !shown.status.is_empty() {
        return zone;
    }
    let found = match known && !shown.name_servers.is_empty() {
        true => lookup::name_servers(&shown.name).await,
        false => None,
    };
    shown.status = match found {
        None => "unknown",
        Some(found) if found.iter().any(|one| shown.name_servers.contains(one)) => "active",
        Some(_) => "pending",
    }
    .into();
    zone
}

/// Whether the internet asks the provider, as far as that is known.
pub(crate) fn asks(status: &str) -> bool {
    matches!(status, "active" | "unknown")
}

/// A page of all records, for providers that cannot search.
pub(crate) fn select(all: &[DnsRecord], query: &DnsQuery) -> DnsRecords {
    let given = |text: &Option<String>| {
        let text = text.as_deref().map(str::trim).unwrap_or_default();
        text.to_lowercase()
    };
    let (search, kind) = (given(&query.search), given(&query.kind));
    let matches = |one: &&DnsRecord| {
        let has = |text: &str| text.to_lowercase().contains(&search);
        (search.is_empty() || has(&one.name) || has(&text::full(one)) || has(&one.comment))
            && (kind.is_empty() || one.kind.eq_ignore_ascii_case(&kind))
            && query.proxied.is_none_or(|proxied| one.proxied == proxied)
    };
    let found: Vec<_> = all.iter().filter(matches).collect();
    let pages = found.len().div_ceil(PAGE).max(1);
    let page = query.page.unwrap_or(1).max(1);
    let start = (page as usize - 1).saturating_mul(PAGE);
    DnsRecords {
        total: found.len() as u64,
        records: found.into_iter().skip(start).take(PAGE).cloned().collect(),
        page,
        pages: pages.try_into().unwrap_or(u32::MAX),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_records_and_makes_pages() {
        let record = |number: usize| DnsRecord {
            kind: if number.is_multiple_of(2) { "A" } else { "TXT" }.into(),
            name: format!("n{number}.shop.test"),
            content: "192.0.2.1".into(),
            ..DnsRecord::default()
        };
        let all: Vec<_> = (0..250).map(record).collect();
        let look = |search: &str, kind: &str, page: u32| {
            let query = DnsQuery {
                search: Some(search.into()),
                kind: Some(kind.into()),
                page: Some(page),
                ..DnsQuery::default()
            };
            let found = select(&all, &query);
            (found.records.len(), found.total, found.pages)
        };
        assert_eq!(look("", "", 1), (100, 250, 3));
        assert_eq!(look("", "", 3), (50, 250, 3));
        assert_eq!(look("", "", 9), (0, 250, 3));
        assert_eq!(look("N249", "txt", 1), (1, 1, 1));
        assert_eq!(look("192.0", "a", 2), (25, 125, 2));
    }
}
