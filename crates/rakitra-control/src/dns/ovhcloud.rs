// SPDX-License-Identifier: AGPL-3.0-only
//! The API of OVHcloud, version 1. Requests are signed with the time of its own clock, and changes
//! only count after the domain was refreshed.

use async_trait::async_trait;
use axum::http::Method;
use rakitra_client::{DnsRecord, DnsZone, Dnssec};
use serde_json::{Value, json};
use tokio::sync::OnceCell;

use super::account::{Provider, Zone};
use super::sign::ovh;
use super::singles::{self, Singles};
use super::wire::{Wire, escaped, id, list, number, text};
use super::{Outcome, text as words};
use crate::store::now;

/// Records that are read at the same time. Each needs a request of its own.
const TOGETHER: usize = 12;

pub(super) struct Ovhcloud {
    wire: Wire,
    key: String,
    secret: String,
    consumer: String,
    /// How far its clock is ahead of this one.
    ahead: OnceCell<i64>,
}

fn record(value: &Value, zone: &str) -> DnsRecord {
    let name = words::long(&text(&value["subDomain"]), zone);
    let (kind, target) = (text(&value["fieldType"]), text(&value["target"]));
    DnsRecord {
        id: id(&value["id"]),
        // 0 is the usual one of the domain.
        ttl: number(&value["ttl"]).unwrap_or_default().max(1),
        // Names without a dot at the end are names in the domain.
        ..words::record(name, &kind, &target, Some(zone))
    }
}

fn written(record: &DnsRecord, zone: &str) -> Value {
    json!({
        "subDomain": words::short(&record.name, zone),
        "target": words::full(record),
        "ttl": if record.ttl == 1 { 0 } else { record.ttl },
    })
}

impl Ovhcloud {
    pub fn new(wire: Wire, key: String, secret: String, consumer: String) -> Self {
        Self {
            wire,
            key,
            secret,
            consumer,
            ahead: OnceCell::new(),
        }
    }

    async fn call(&self, method: Method, path: &str, body: Option<&Value>) -> Outcome<Value> {
        // Their clock is the one that counts.
        let ahead = self.ahead.get_or_try_init(async || {
            let none = Vec::new();
            let time = self
                .wire
                .json(Method::GET, "/auth/time", &none, None)
                .await?;
            let time = time.as_i64().ok_or_else(|| self.wire.unexpected())?;
            Ok::<_, crate::manager::Refusal>(time - now())
        });
        let time = ahead.await? + now();
        let path = format!("/domain/zone{path}");
        let url = format!("{}{path}", self.wire.api);
        let text = body.map(Value::to_string).unwrap_or_default();
        let (secret, consumer) = (&self.secret, &self.consumer);
        let signature = ovh(secret, consumer, method.as_str(), &url, &text, time)?;
        let headers = vec![
            ("x-ovh-application", self.key.clone()),
            ("x-ovh-consumer", consumer.clone()),
            ("x-ovh-timestamp", time.to_string()),
            ("x-ovh-signature", signature),
        ];
        self.wire.json(method, &path, &headers, body).await
    }

    async fn records(&self, zone: &Zone, query: &str) -> Outcome<Vec<DnsRecord>> {
        let base = format!("/{}/record", zone.id);
        let ids = self
            .call(Method::GET, &format!("{base}{query}"), None)
            .await?;
        let ids: Vec<_> = list(&ids).filter_map(id).collect();
        let mut found = Vec::new();
        for some in ids.chunks(TOGETHER) {
            let reading = some.iter().map(async |id| {
                let path = format!("{base}/{id}");
                self.call(Method::GET, &path, None).await
            });
            for value in futures_util::future::join_all(reading).await {
                found.push(record(&value?, &zone.shown.name));
            }
        }
        found.retain(|record| record.kind != "SOA");
        Ok(found)
    }
}

#[async_trait]
impl Provider for Ovhcloud {
    async fn zones(&self) -> Outcome<Vec<Zone>> {
        let names = self.call(Method::GET, "", None).await?;
        let zones = list(&names).map(|name| Zone {
            id: escaped(&text(name)),
            shown: DnsZone {
                provider: self.wire.name.clone(),
                name: text(name),
                ..DnsZone::default()
            },
        });
        Ok(zones.collect())
    }

    async fn complete(&self, zone: &mut Zone) -> Outcome<()> {
        let path = format!("/{}", zone.id);
        let answer = self.call(Method::GET, &path, None).await?;
        let servers = list(&answer["nameServers"]);
        let servers = servers.map(|one| text(one).trim_end_matches('.').to_lowercase());
        zone.shown.name_servers = servers.collect();
        Ok(())
    }

    async fn all(&self, zone: &Zone) -> Outcome<Vec<DnsRecord>> {
        self.records(zone, "").await
    }

    async fn named(&self, zone: &Zone, name: &str) -> Outcome<Vec<DnsRecord>> {
        let short = words::short(name, &zone.shown.name);
        let query = format!("?subDomain={}", escaped(short));
        let mut found = self.records(zone, &query).await?;
        // The search may also find similar names.
        found.retain(|record| record.name == name);
        Ok(found)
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
        let path = format!("/{}/dnssec", zone.id);
        let answer = self.call(Method::GET, &path, None).await?;
        let status = match answer["status"].as_str() {
            Some("enabled") => "active",
            Some("enableInProgress") => "pending",
            Some("disableInProgress") => "pending-disabled",
            Some("disabled") => "disabled",
            _ => "error",
        };
        Ok(Some(Dnssec {
            status: status.into(),
            ..Dnssec::default()
        }))
    }

    async fn set_dnssec(&self, zone: &Zone, on: bool) -> Outcome<Dnssec> {
        let method = if on { Method::POST } else { Method::DELETE };
        let path = format!("/{}/dnssec", zone.id);
        self.call(method, &path, None).await?;
        Ok(Dnssec {
            status: if on { "pending" } else { "pending-disabled" }.into(),
            ..Dnssec::default()
        })
    }
}

#[async_trait]
impl Singles for Ovhcloud {
    async fn add(&self, zone: &Zone, new: &DnsRecord) -> Outcome<String> {
        let mut body = written(new, &zone.shown.name);
        body["fieldType"] = new.kind.clone().into();
        let path = format!("/{}/record", zone.id);
        let answer = self.call(Method::POST, &path, Some(&body)).await?;
        if let Some(id) = id(&answer["id"]).filter(|id| id != "0") {
            return Ok(id);
        }
        // Sometimes the answer has no id, although the record was made.
        let found = self.named(zone, &new.name).await?;
        let found = found.into_iter().filter(|one| words::same(one, new));
        let ids = found.filter_map(|one| one.id?.parse::<u64>().ok());
        let newest = ids.max().map(|id| id.to_string());
        newest.ok_or_else(|| self.wire.unexpected())
    }

    async fn edit(&self, zone: &Zone, old: &DnsRecord, new: &DnsRecord) -> Outcome<()> {
        let id = escaped(old.id.as_deref().unwrap_or_default());
        let path = format!("/{}/record/{id}", zone.id);
        let body = written(new, &zone.shown.name);
        self.call(Method::PUT, &path, Some(&body)).await.map(|_| ())
    }

    async fn remove(&self, zone: &Zone, old: &DnsRecord) -> Outcome<()> {
        let id = escaped(old.id.as_deref().unwrap_or_default());
        let path = format!("/{}/record/{id}", zone.id);
        self.call(Method::DELETE, &path, None).await.map(|_| ())
    }

    async fn finish(&self, zone: &Zone) -> Outcome<()> {
        let path = format!("/{}/refresh", zone.id);
        self.call(Method::POST, &path, None).await.map(|_| ())
    }
}
