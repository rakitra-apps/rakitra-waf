// SPDX-License-Identifier: AGPL-3.0-only
//! The API of Porkbun, version 3. Numbers come as text, and a priority is not in the value.

use async_trait::async_trait;
use axum::http::Method;
use rakitra_client::{DnsRecord, DnsZone};
use serde_json::{Value, json};

use super::account::{Provider, Zone};
use super::singles::{self, Singles};
use super::wire::{PAGES, Wire, escaped, id, list, number, text};
use super::{Outcome, text as words};

const SERVERS: [&str; 4] = [
    "curitiba.ns.porkbun.com",
    "fortaleza.ns.porkbun.com",
    "maceio.ns.porkbun.com",
    "salvador.ns.porkbun.com",
];
/// Domains on one page.
const PAGE: usize = 1000;

pub(super) struct Porkbun {
    pub wire: Wire,
    pub key: String,
    pub secret: String,
}

fn record(value: &Value) -> DnsRecord {
    let kind = text(&value["type"]);
    let content = text(&value["content"]);
    let raw = match kind.as_str() {
        "MX" | "SRV" => format!("{} {content}", number(&value["prio"]).unwrap_or_default()),
        _ => content,
    };
    let name = text(&value["name"]).to_lowercase();
    DnsRecord {
        id: id(&value["id"]),
        ttl: number(&value["ttl"]).unwrap_or(600),
        comment: text(&value["notes"]),
        ..words::record(name, &kind, &raw, None)
    }
}

fn written(record: &DnsRecord, zone: &str) -> Value {
    let mut body = json!({ "name": words::short(&record.name, zone), "type": record.kind,
        "ttl": record.ttl, "notes": record.comment });
    let value = match record.kind.as_str() {
        "TXT" => words::text(&record.content),
        kind if words::is_host(kind) => record.content.clone(),
        _ => words::full(record),
    };
    let priority = record.priority.map(|priority| priority.to_string());
    let (priority, value) = match (record.kind.as_str(), value.split_once(' ')) {
        ("SRV", Some((priority, rest))) => (Some(priority.to_owned()), rest.to_owned()),
        _ => (priority, value),
    };
    body["prio"] = json!(priority);
    body["content"] = match record.kind.as_str() {
        "SRV" => value.trim_end_matches('.').into(),
        _ => value.into(),
    };
    body
}

impl Porkbun {
    async fn call(&self, path: &str, body: &Value) -> Outcome<Value> {
        let headers = vec![
            ("x-api-key", self.key.clone()),
            ("x-secret-api-key", self.secret.clone()),
        ];
        let answer = self.wire.json(Method::POST, path, &headers, Some(body));
        let answer = answer.await?;
        match answer["status"].as_str() {
            Some("SUCCESS") => Ok(answer),
            _ => Err(self.wire.says(&text(&answer["message"]))),
        }
    }
}

#[async_trait]
impl Provider for Porkbun {
    async fn zones(&self) -> Outcome<Vec<Zone>> {
        let (mut zones, mut closed) = (Vec::new(), 0);
        for page in 0..PAGES as usize {
            let body = json!({ "start": page * PAGE });
            let answer = self.call("/domain/listAll", &body).await?;
            let found: Vec<_> = list(&answer["domains"]).collect();
            for one in &found {
                // Its records are at another company.
                if number(&one["notLocal"]) == Some(1) {
                    continue;
                }
                if number(&one["apiAccess"]) == Some(0) {
                    closed += 1;
                    continue;
                }
                let name = text(&one["domain"]);
                zones.push(Zone {
                    id: escaped(&name),
                    shown: DnsZone {
                        provider: self.wire.name.clone(),
                        name,
                        name_servers: SERVERS.map(Into::into).into(),
                        ..DnsZone::default()
                    },
                });
            }
            if found.len() < PAGE {
                break;
            }
        }
        if zones.is_empty() && closed > 0 {
            return Err(self.wire.says(
                "the keys work, but API Access is off for every domain. Turn it on at Porkbun in \
                 the details of the domains",
            ));
        }
        Ok(zones)
    }

    async fn all(&self, zone: &Zone) -> Outcome<Vec<DnsRecord>> {
        let path = format!("/dns/retrieve/{}", zone.id);
        let answer = self.call(&path, &json!({})).await?;
        let found = list(&answer["records"]).filter(|value| value["type"] != "SOA");
        Ok(found.map(record).collect())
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
impl Singles for Porkbun {
    async fn add(&self, zone: &Zone, new: &DnsRecord) -> Outcome<String> {
        let path = format!("/dns/create/{}", zone.id);
        let answer = self.call(&path, &written(new, &zone.shown.name)).await?;
        id(&answer["id"]).ok_or_else(|| self.wire.unexpected())
    }

    async fn edit(&self, zone: &Zone, old: &DnsRecord, new: &DnsRecord) -> Outcome<()> {
        let id = escaped(old.id.as_deref().unwrap_or_default());
        let path = format!("/dns/edit/{}/{id}", zone.id);
        let body = written(new, &zone.shown.name);
        self.call(&path, &body).await.map(|_| ())
    }

    async fn remove(&self, zone: &Zone, old: &DnsRecord) -> Outcome<()> {
        let id = escaped(old.id.as_deref().unwrap_or_default());
        let path = format!("/dns/delete/{}/{id}", zone.id);
        self.call(&path, &json!({})).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_priority_apart() {
        let srv = json!({ "id": "5", "name": "_sip._tcp.shop.test", "type": "SRV",
            "content": "5 5060 sip.example.com", "ttl": "600", "prio": "10", "notes": null });
        let read = record(&srv);
        assert_eq!(read.data.as_ref().unwrap()["priority"], 10);
        let body = written(&read, "shop.test");
        assert_eq!(body["name"], "_sip._tcp");
        assert_eq!(
            (&body["prio"], &body["content"]),
            (&srv["prio"], &srv["content"])
        );
        let mx = json!({ "id": "6", "name": "shop.test", "type": "MX", "content": "a.test",
            "ttl": "600", "prio": "0", "notes": "mine" });
        let body = written(&record(&mx), "shop.test");
        assert_eq!(
            (&body["name"], &body["content"]),
            (&json!(""), &json!("a.test"))
        );
        assert_eq!(
            (&body["prio"], &body["notes"]),
            (&json!("0"), &json!("mine"))
        );
    }
}
