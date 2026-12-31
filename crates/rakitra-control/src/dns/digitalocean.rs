// SPDX-License-Identifier: AGPL-3.0-only
//! The API of DigitalOcean, version 2. The parts of a value have fields of their own.

use async_trait::async_trait;
use axum::http::Method;
use rakitra_client::{DnsRecord, DnsZone};
use serde_json::{Value, json};

use super::account::{Provider, Zone};
use super::singles::{self, Singles};
use super::wire::{PAGES, Wire, bearer, escaped, id, list, number, text};
use super::{Outcome, text as words};

const SERVERS: [&str; 3] = [
    "ns1.digitalocean.com",
    "ns2.digitalocean.com",
    "ns3.digitalocean.com",
];

pub(super) struct Digitalocean {
    pub wire: Wire,
    pub token: String,
}

fn record(value: &Value, zone: &str) -> DnsRecord {
    let kind = text(&value["type"]);
    let data = match text(&value["data"]) {
        // The domain itself.
        data if data == "@" => zone.into(),
        data => data,
    };
    let part = |name: &str| number(&value[name]).unwrap_or_default();
    let raw = match kind.as_str() {
        "MX" => format!("{} {data}", part("priority")),
        "SRV" => format!(
            "{} {} {} {data}",
            part("priority"),
            part("weight"),
            part("port")
        ),
        "CAA" => format!(
            "{} {} {}",
            part("flags"),
            text(&value["tag"]),
            super::quoted_all(data.trim_end_matches('.'))
        ),
        _ => data,
    };
    let name = words::long(&text(&value["name"]), zone);
    DnsRecord {
        id: id(&value["id"]),
        ttl: number(&value["ttl"]).unwrap_or(1800),
        ..words::record(name, &kind, &raw, None)
    }
}

fn written(record: &DnsRecord, zone: &str) -> Value {
    let mut body = json!({ "type": record.kind, "name": words::at(&record.name, zone),
        "ttl": record.ttl });
    let part = |name: &str| {
        let part = record.data.as_ref().and_then(|data| data.get(name));
        part.cloned().unwrap_or_default()
    };
    // Names need a dot at the end, also the name of an authority.
    let dotted = |name: &str| format!("{}.", name.trim_end_matches('.'));
    match record.kind.as_str() {
        "SRV" => {
            for name in ["priority", "weight", "port"] {
                body[name] = part(name);
            }
            body["data"] = dotted(&text(&part("target"))).into();
        }
        "CAA" => {
            body["flags"] = part("flags");
            body["tag"] = part("tag");
            let value = text(&part("value"));
            let name = part("tag") != "iodef" && !value.contains(';');
            body["data"] = if name { dotted(&value) } else { value }.into();
        }
        "TXT" => body["data"] = words::text(&record.content).into(),
        kind if words::is_host(kind) => body["data"] = dotted(&record.content).into(),
        _ => body["data"] = record.content.clone().into(),
    }
    if let Some(priority) = record.priority {
        body["priority"] = priority.into();
    }
    body
}

impl Digitalocean {
    async fn call(&self, method: Method, path: &str, body: Option<&Value>) -> Outcome<Value> {
        let headers = bearer(&self.token);
        let path = format!("/v2/domains{path}");
        self.wire.json(method, &path, &headers, body).await
    }

    async fn pages(&self, path: &str, more: &str, name: &str) -> Outcome<Vec<Value>> {
        let mut found = Vec::new();
        for page in 1..=PAGES {
            let path = format!("{path}?per_page=200&page={page}{more}");
            let answer = self.call(Method::GET, &path, None).await?;
            found.extend(list(&answer[name]).cloned());
            if text(&answer["links"]["pages"]["next"]).is_empty() {
                break;
            }
        }
        Ok(found)
    }

    async fn records(&self, zone: &Zone, more: &str) -> Outcome<Vec<DnsRecord>> {
        let path = format!("/{}/records", zone.id);
        let found = self.pages(&path, more, "domain_records").await?;
        let found = found.iter().filter(|value| value["type"] != "SOA");
        Ok(found.map(|value| record(value, &zone.shown.name)).collect())
    }
}

#[async_trait]
impl Provider for Digitalocean {
    async fn zones(&self) -> Outcome<Vec<Zone>> {
        let found = self.pages("", "", "domains").await?;
        let zones = found.iter().map(|zone| Zone {
            id: escaped(&text(&zone["name"])),
            shown: DnsZone {
                provider: self.wire.name.clone(),
                name: text(&zone["name"]),
                name_servers: SERVERS.map(Into::into).into(),
                ..DnsZone::default()
            },
        });
        Ok(zones.collect())
    }

    async fn all(&self, zone: &Zone) -> Outcome<Vec<DnsRecord>> {
        self.records(zone, "").await
    }

    async fn named(&self, zone: &Zone, name: &str) -> Outcome<Vec<DnsRecord>> {
        let more = format!("&name={}", escaped(name));
        let mut found = self.records(zone, &more).await?;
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
}

#[async_trait]
impl Singles for Digitalocean {
    async fn add(&self, zone: &Zone, new: &DnsRecord) -> Outcome<String> {
        let path = format!("/{}/records", zone.id);
        let body = written(new, &zone.shown.name);
        let answer = self.call(Method::POST, &path, Some(&body)).await?;
        id(&answer["domain_record"]["id"]).ok_or_else(|| self.wire.unexpected())
    }

    async fn edit(&self, zone: &Zone, old: &DnsRecord, new: &DnsRecord) -> Outcome<()> {
        let id = old.id.as_deref().unwrap_or_default();
        let path = format!("/{}/records/{}", zone.id, escaped(id));
        let body = written(new, &zone.shown.name);
        self.call(Method::PUT, &path, Some(&body)).await.map(|_| ())
    }

    async fn remove(&self, zone: &Zone, old: &DnsRecord) -> Outcome<()> {
        let id = old.id.as_deref().unwrap_or_default();
        let path = format!("/{}/records/{}", zone.id, escaped(id));
        self.call(Method::DELETE, &path, None).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn puts_the_parts_where_they_belong() {
        let mx = json!({ "id": 7, "type": "MX", "name": "@", "data": "mail.example.com",
            "priority": 10, "port": null, "ttl": 60, "weight": null });
        let read = record(&mx, "shop.test");
        assert_eq!((read.name.as_str(), read.priority), ("shop.test", Some(10)));
        assert_eq!(read.id.as_deref(), Some("7"));
        let body = written(&read, "shop.test");
        assert_eq!(body["data"], "mail.example.com.");
        assert_eq!(
            (&body["name"], &body["priority"]),
            (&json!("@"), &json!(10))
        );

        let caa = json!({ "id": 8, "type": "CAA", "name": "@", "data": "letsencrypt.org",
            "flags": 0, "tag": "issue", "ttl": 60 });
        let body = written(&record(&caa, "shop.test"), "shop.test");
        assert_eq!(
            (&body["data"], &body["flags"]),
            (&json!("letsencrypt.org."), &json!(0))
        );

        let cname = json!({ "id": 9, "type": "CNAME", "name": "www", "data": "@", "ttl": 60 });
        assert_eq!(record(&cname, "shop.test").content, "shop.test");
        let txt = json!({ "id": 9, "type": "TXT", "name": "www", "data": "v=spf1 -all" });
        assert_eq!(
            written(&record(&txt, "shop.test"), "shop.test")["data"],
            "v=spf1 -all"
        );
    }
}
