// SPDX-License-Identifier: AGPL-3.0-only
//! The API of Spaceship, version 1. Records have no id, and every type has fields of its own.

use async_trait::async_trait;
use axum::http::Method;
use rakitra_client::{DnsRecord, DnsZone};
use serde_json::{Value, json};

use super::account::{Provider, Zone};
use super::singles::{self, Singles};
use super::wire::{PAGES, Wire, escaped, list, number, text};
use super::{Outcome, text as words};
use crate::manager::Refusal;

const SERVERS: [&str; 2] = ["launch1.spaceship.net", "launch2.spaceship.net"];
const PAGE: usize = 100;

pub(super) struct Spaceship {
    pub wire: Wire,
    pub key: String,
    pub secret: String,
}

/// The fields that belong in front of the name, such as `_sip._tcp`.
fn prefix(kind: &str) -> Option<(&'static str, &'static str)> {
    match kind {
        "SRV" => Some(("service", "protocol")),
        "TLSA" => Some(("port", "protocol")),
        "HTTPS" | "SVCB" => Some(("port", "scheme")),
        _ => None,
    }
}

/// The field of types that have only one.
fn field(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "A" | "AAAA" => "address",
        "CNAME" => "cname",
        "ALIAS" => "aliasName",
        "NS" => "nameserver",
        "PTR" => "pointer",
        "TXT" => "value",
        _ => return None,
    })
}

/// The name of the parts here, and at Spaceship.
fn parts(kind: &str) -> &'static [(&'static str, &'static str)] {
    match kind {
        "SRV" => &[
            ("priority", "priority"),
            ("weight", "weight"),
            ("port", "port"),
            ("target", "target"),
        ],
        "CAA" => &[("flags", "flag"), ("tag", "tag"), ("value", "value")],
        "HTTPS" | "SVCB" => &[
            ("priority", "svcPriority"),
            ("target", "targetName"),
            ("value", "svcParams"),
        ],
        "TLSA" => &[
            ("usage", "usage"),
            ("selector", "selector"),
            ("matching_type", "matching"),
            ("certificate", "associationData"),
        ],
        _ => &[],
    }
}

fn record(value: &Value, zone: &str) -> DnsRecord {
    let kind = text(&value["type"]);
    let mut name = text(&value["name"]);
    if let Some((first, second)) = prefix(&kind) {
        let front = [text(&value[first]), text(&value[second])];
        if front.iter().all(|part| !part.is_empty()) {
            let front = front.join(".");
            name = match name.as_str() {
                "@" => front,
                name => format!("{front}.{name}"),
            };
        }
    }
    let raw = match (field(&kind), kind.as_str()) {
        (Some(field), _) => text(&value[field]),
        (None, "MX") => format!("{} {}", value["preference"], text(&value["exchange"])),
        (None, kind) => {
            let all = parts(kind)
                .iter()
                .map(|(here, there)| match &value[*there] {
                    Value::String(text) if *here == "value" && kind == "CAA" => {
                        super::quoted_all(text)
                    }
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                });
            all.collect::<Vec<_>>().join(" ")
        }
    };
    let mut record = words::record(words::long(&name, zone), &kind, &raw, None);
    record.id = Some(words::id(&kind, &record.name, &raw));
    record.ttl = number(&value["ttl"]).unwrap_or(3600);
    let group = &value["group"]["type"];
    if group.as_str().is_some_and(|group| group != "custom") {
        record.locked = Some("It belongs to a product of Spaceship. Change it there.".into());
    }
    record
}

fn written(record: &DnsRecord, zone: &str) -> Outcome<Value> {
    let kind = record.kind.as_str();
    let mut name = words::at(&record.name, zone);
    let mut body = json!({ "type": kind });
    if let Some((first, second)) = prefix(kind) {
        let mut split = name.splitn(3, '.');
        let front = (split.next(), split.next());
        match front {
            (Some(one), Some(two)) if one.starts_with('_') && two.starts_with('_') => {
                body[first] = one.into();
                body[second] = two.into();
                name = split.next().unwrap_or("@");
            }
            // The usual port needs nothing in front.
            _ if matches!(kind, "HTTPS" | "SVCB") => {}
            _ => {
                return Err(Refusal::Invalid(format!(
                    "{kind} {}: the name must begin like _443._tcp",
                    record.name
                )));
            }
        }
    }
    body["name"] = name.into();
    match field(kind) {
        Some(field) if kind == "TXT" => body[field] = words::text(&record.content).into(),
        Some(field) => body[field] = record.content.clone().into(),
        None if kind == "MX" => {
            body["preference"] = record.priority.into();
            body["exchange"] = record.content.clone().into();
        }
        None => {
            for (here, there) in parts(kind) {
                let part = record.data.as_ref().and_then(|data| data.get(*here));
                body[*there] = part.cloned().unwrap_or_default();
            }
        }
    }
    Ok(body)
}

impl Spaceship {
    async fn call(&self, method: Method, path: &str, body: Option<&Value>) -> Outcome<Value> {
        let headers = vec![
            ("x-api-key", self.key.clone()),
            ("x-api-secret", self.secret.clone()),
        ];
        self.wire.json(method, path, &headers, body).await
    }

    async fn pages(&self, path: &str) -> Outcome<Vec<Value>> {
        let mut found: Vec<Value> = Vec::new();
        for _ in 0..PAGES {
            let path = format!("{path}?take={PAGE}&skip={}", found.len());
            let answer = self.call(Method::GET, &path, None).await?;
            let before = found.len();
            found.extend(list(&answer["items"]).cloned());
            let total = answer["total"].as_u64().unwrap_or_default();
            if found.len() == before || found.len() as u64 >= total {
                break;
            }
        }
        Ok(found)
    }

    async fn put(&self, zone: &Zone, new: &DnsRecord) -> Outcome<()> {
        let mut item = written(new, &zone.shown.name)?;
        item["ttl"] = new.ttl.into();
        let body = json!({ "items": [item] });
        let path = format!("/v1/dns/records/{}", zone.id);
        self.call(Method::PUT, &path, Some(&body)).await.map(|_| ())
    }
}

#[async_trait]
impl Provider for Spaceship {
    async fn zones(&self) -> Outcome<Vec<Zone>> {
        let found = self.pages("/v1/domains").await?;
        let zones = found.iter().map(|domain| {
            let name = text(&domain["name"]);
            Zone {
                id: escaped(&name),
                shown: DnsZone {
                    provider: self.wire.name.clone(),
                    name,
                    status: match domain["nameservers"]["provider"].as_str() {
                        Some("basic") => "active".into(),
                        Some(_) => "pending".into(),
                        None => String::new(),
                    },
                    name_servers: SERVERS.map(Into::into).into(),
                    ..DnsZone::default()
                },
            }
        });
        Ok(zones.collect())
    }

    async fn all(&self, zone: &Zone) -> Outcome<Vec<DnsRecord>> {
        let found = self.pages(&format!("/v1/dns/records/{}", zone.id)).await?;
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
}

#[async_trait]
impl Singles for Spaceship {
    async fn add(&self, zone: &Zone, new: &DnsRecord) -> Outcome<String> {
        self.put(zone, new).await?;
        // It is found by its value again, so this only has to be there.
        Ok(words::id(&new.kind, &new.name, &words::full(new)))
    }

    async fn edit(&self, zone: &Zone, _old: &DnsRecord, new: &DnsRecord) -> Outcome<()> {
        self.put(zone, new).await
    }

    async fn remove(&self, zone: &Zone, old: &DnsRecord) -> Outcome<()> {
        let body = json!([written(old, &zone.shown.name)?]);
        let path = format!("/v1/dns/records/{}", zone.id);
        self.call(Method::DELETE, &path, Some(&body))
            .await
            .map(|_| ())
    }

    /// Only the TTL can be changed. Everything else makes another record.
    fn edits(&self, old: &DnsRecord, new: &DnsRecord) -> bool {
        words::same(old, new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_what_it_read() {
        for value in [
            json!({ "type": "A", "name": "@", "address": "192.0.2.1" }),
            json!({ "type": "ALIAS", "name": "@", "aliasName": "a.example.com" }),
            json!({ "type": "TXT", "name": "www", "value": "v=spf1 -all" }),
            json!({ "type": "MX", "name": "@", "preference": 10, "exchange": "a.example.com" }),
            json!({ "type": "CAA", "name": "@", "flag": 0, "tag": "issue", "value": "ca.test" }),
            json!({ "type": "SRV", "name": "voice", "service": "_sip", "protocol": "_tcp",
                "priority": 1, "weight": 2, "port": 3, "target": "a.example.com" }),
            json!({ "type": "TLSA", "name": "@", "port": "_443", "protocol": "_tcp", "usage": 3,
                "selector": 1, "matching": 1, "associationData": "abcd" }),
            json!({ "type": "HTTPS", "name": "www", "svcPriority": 1, "targetName": ".",
                "svcParams": "alpn=h2" }),
        ] {
            let read = record(&value, "shop.test");
            assert_eq!(read.locked, None, "{value}");
            assert_eq!(written(&read, "shop.test").unwrap(), value);
        }
        let mut srv = record(&json!({ "type": "SRV", "name": "a" }), "shop.test");
        srv.locked = None;
        assert!(written(&srv, "shop.test").is_err());
        let parked = json!({ "type": "A", "name": "@", "address": "192.0.2.1",
            "group": { "type": "product" } });
        assert!(record(&parked, "shop.test").locked.is_some());
    }
}
