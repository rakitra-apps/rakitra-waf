// SPDX-License-Identifier: AGPL-3.0-only
//! The API of Infomaniak, version 2. Values are like in a zone file.

use async_trait::async_trait;
use axum::http::Method;
use rakitra_client::{DnsRecord, DnsZone, Dnssec};
use serde_json::{Value, json};

use super::account::{Provider, Zone};
use super::singles::{self, Singles};
use super::wire::{PAGES, Wire, bearer, escaped, id, list, number, text};
use super::{Outcome, text as words};

pub(super) struct Infomaniak {
    pub wire: Wire,
    pub token: String,
}

fn record(value: &Value, zone: &str) -> DnsRecord {
    let source = text(&value["source"]);
    // The domain itself is empty, a dot or @.
    let name = words::long(&source, zone);
    DnsRecord {
        id: id(&value["id"]),
        ttl: number(&value["ttl"]).unwrap_or(3600),
        modified: id(&value["updated_at"]).unwrap_or_default(),
        ..words::record(name, &text(&value["type"]), &text(&value["target"]), None)
    }
}

impl Infomaniak {
    async fn call(&self, method: Method, path: &str, body: Option<&Value>) -> Outcome<Value> {
        let headers = bearer(&self.token);
        let answer = self.wire.json(method, path, &headers, body).await?;
        match answer["result"].as_str() {
            Some("error") => Err(self.wire.says(&text(&answer["error"]["description"]))),
            _ => Ok(answer),
        }
    }

    async fn pages(&self, path: &str) -> Outcome<Vec<Value>> {
        let mut found = Vec::new();
        for page in 1..=PAGES {
            let path = format!("{path}?page={page}&per_page=100");
            let answer = self.call(Method::GET, &path, None).await?;
            let before = found.len();
            found.extend(list(&answer["data"]).cloned());
            let pages = number(&answer["pages"]).unwrap_or(1);
            if page >= pages || found.len() == before {
                break;
            }
        }
        Ok(found)
    }
}

#[async_trait]
impl Provider for Infomaniak {
    async fn zones(&self) -> Outcome<Vec<Zone>> {
        let found = self.pages("/2/domains/domains").await?;
        let names = found.iter().map(|domain| text(&domain["name"]));
        let zones = names.map(|name| Zone {
            id: escaped(&name),
            shown: DnsZone {
                provider: self.wire.name.clone(),
                name,
                ..DnsZone::default()
            },
        });
        Ok(zones.collect())
    }

    async fn complete(&self, zone: &mut Zone) -> Outcome<()> {
        let path = format!("/2/zones/{}", zone.id);
        let answer = self.call(Method::GET, &path, None).await?;
        let servers = list(&answer["data"]["nameservers"]);
        let servers = servers.map(|one| text(one).trim_end_matches('.').to_lowercase());
        zone.shown.name_servers = servers.collect();
        Ok(())
    }

    async fn all(&self, zone: &Zone) -> Outcome<Vec<DnsRecord>> {
        let found = self.pages(&format!("/2/zones/{}/records", zone.id)).await?;
        let found = found.iter().filter(|value| value["type"] != "SOA");
        Ok(found.map(|value| record(value, &zone.shown.name)).collect())
    }

    async fn batch(
        &self,
        zone: &Zone,
        add: &[DnsRecord],
        change: &[(DnsRecord, DnsRecord)],
        remove: &[DnsRecord],
    ) -> Outcome<()> {
        singles::batch(self, zone, add, change, remove).await
    }

    async fn dnssec(&self, zone: &Zone) -> Outcome<Option<Dnssec>> {
        let path = format!("/2/domains/domains/{}/dnssec/check", zone.id);
        let answer = self.call(Method::GET, &path, None).await?;
        let on = answer["data"]["has_dnssec"] == true;
        // The registrar is the same company, so there is no DS record to add by hand.
        Ok(Some(Dnssec {
            status: if on { "active" } else { "disabled" }.into(),
            ..Dnssec::default()
        }))
    }

    async fn set_dnssec(&self, zone: &Zone, on: bool) -> Outcome<Dnssec> {
        let action = if on { "enable" } else { "disable" };
        let path = format!("/2/domains/domains/{}/dnssec/{action}", zone.id);
        self.call(Method::POST, &path, Some(&json!({}))).await?;
        Ok(Dnssec {
            status: if on { "pending" } else { "pending-disabled" }.into(),
            ..Dnssec::default()
        })
    }
}

#[async_trait]
impl Singles for Infomaniak {
    async fn add(&self, zone: &Zone, new: &DnsRecord) -> Outcome<String> {
        let mut body = json!({ "type": new.kind, "target": words::full(new), "ttl": new.ttl });
        let source = words::short(&new.name, &zone.shown.name);
        if !source.is_empty() {
            body["source"] = source.into();
        }
        let path = format!("/2/zones/{}/records", zone.id);
        let answer = self.call(Method::POST, &path, Some(&body)).await?;
        id(&answer["data"]["id"]).ok_or_else(|| self.wire.unexpected())
    }

    async fn edit(&self, zone: &Zone, old: &DnsRecord, new: &DnsRecord) -> Outcome<()> {
        let id = escaped(old.id.as_deref().unwrap_or_default());
        let path = format!("/2/zones/{}/records/{id}", zone.id);
        let body = json!({ "target": words::full(new), "ttl": new.ttl });
        self.call(Method::PUT, &path, Some(&body)).await.map(|_| ())
    }

    async fn remove(&self, zone: &Zone, old: &DnsRecord) -> Outcome<()> {
        let id = escaped(old.id.as_deref().unwrap_or_default());
        let path = format!("/2/zones/{}/records/{id}", zone.id);
        self.call(Method::DELETE, &path, None).await.map(|_| ())
    }

    /// Only the value and the TTL can be changed.
    fn edits(&self, old: &DnsRecord, new: &DnsRecord) -> bool {
        old.kind == new.kind && old.name == new.name
    }
}
