// SPDX-License-Identifier: AGPL-3.0-only
//! The API of Alibaba Cloud DNS, version 2015-01-09. Everything is in the address, and a remark has
//! a request of its own.

use async_trait::async_trait;
use axum::http::Method;
use rakitra_client::{DnsRecord, DnsZone};
use serde_json::Value;

use super::account::{Provider, Zone};
use super::sign::{Request, alibaba};
use super::singles::{self, Singles};
use super::wire::{PAGES, Wire, escaped, id, list, number, text};
use super::{Outcome, text as words};
use crate::manager::Refusal;
use crate::outgoing;
use crate::store::now;

const VERSION: &str = "2015-01-09";

pub(super) struct Alibaba {
    pub wire: Wire,
    pub id: String,
    pub secret: String,
}

type Parts<'a> = Vec<(&'a str, String)>;

fn record(value: &Value, zone: &str) -> DnsRecord {
    let kind = text(&value["Type"]);
    let content = text(&value["Value"]);
    let raw = match kind.as_str() {
        "MX" => format!("{} {content}", number(&value["Priority"]).unwrap_or(1)),
        _ => content,
    };
    let mut record = DnsRecord {
        id: id(&value["RecordId"]),
        ttl: number(&value["TTL"]).unwrap_or(600),
        comment: text(&value["Remark"]),
        modified: id(&value["UpdateTimestamp"]).unwrap_or_default(),
        off: value["Status"]
            .as_str()
            .is_some_and(|status| status.eq_ignore_ascii_case("disable")),
        ..words::record(words::long(&text(&value["RR"]), zone), &kind, &raw, None)
    };
    let line = text(&value["Line"]);
    if value["Locked"] == true {
        record.locked = Some("It is locked at Alibaba Cloud.".into());
    } else if record.off {
        record.locked = Some("It is turned off. Turn it on at Alibaba Cloud first.".into());
    } else if !line.is_empty() && line != "default" {
        record.locked = Some("Only some visitors get it. Change it at Alibaba Cloud.".into());
    }
    record
}

fn written<'a>(record: &DnsRecord, zone: &str) -> Parts<'a> {
    let value = match record.kind.as_str() {
        "TXT" => words::text(&record.content),
        _ => words::value(record).trim_end_matches('.').into(),
    };
    let mut parts = vec![
        ("RR", words::at(&record.name, zone).into()),
        ("Type", record.kind.clone()),
        ("Value", value),
        ("TTL", record.ttl.to_string()),
        ("Line", "default".into()),
    ];
    let priority = record.priority.map(|priority| priority.to_string());
    parts.extend(priority.map(|priority| ("Priority", priority)));
    parts
}

impl Alibaba {
    async fn call(&self, action: &str, mut parts: Parts<'_>) -> Outcome<Value> {
        parts.push(("Lang", "en".into()));
        parts.sort_unstable();
        let query = parts
            .iter()
            .map(|(name, value)| format!("{name}={}", escaped(value)));
        let query = query.collect::<Vec<_>>().join("&");
        let mut random = [0; 16];
        getrandom::fill(&mut random)
            .map_err(|error| Refusal::Unavailable(format!("random number: {error}")))?;
        let nonce = format!("{:032x}", u128::from_ne_bytes(random));
        let origin = outgoing::origin(&self.wire.api).unwrap_or_default();
        let request = Request {
            method: "POST",
            host: origin.split_once("://").map_or("", |(_, host)| host),
            path: "/",
            query: &query,
            body: b"",
            now: now(),
        };
        let headers = alibaba(&request, action, VERSION, &nonce, &self.id, &self.secret)?;
        let url = format!("{}/?{query}", self.wire.api);
        let reply = self.wire.send(Method::POST, &url, &headers, None).await?;
        if reply.status.is_success() {
            return Ok(reply.json());
        }
        let answer = reply.json();
        let (code, said) = (text(&answer["Code"]), text(&answer["Message"]));
        let denied = ["AccessKey", "Signature", "Forbidden", "NoPermission"];
        Err(if code.contains("Throttling") {
            self.wire.throttled(Some(60))
        } else if denied.iter().any(|part| code.contains(part)) {
            self.wire.denied(&said)
        } else {
            self.wire.refused_with(&reply, &said)
        })
    }

    async fn pages(&self, action: &str, more: &Parts<'_>, size: usize) -> Outcome<Vec<Value>> {
        let (list_in, one) = match action {
            "DescribeDomains" => ("Domains", "Domain"),
            _ => ("DomainRecords", "Record"),
        };
        let mut found = Vec::new();
        for page in 1..=PAGES {
            let mut parts = more.clone();
            parts.push(("PageNumber", page.to_string()));
            parts.push(("PageSize", size.to_string()));
            let answer = self.call(action, parts).await?;
            let before = found.len();
            found.extend(list(&answer[list_in][one]).cloned());
            if found.len() - before < size {
                break;
            }
        }
        Ok(found)
    }

    async fn remark(&self, id: &str, remark: &str) -> Outcome<()> {
        let parts = vec![("RecordId", id.into()), ("Remark", remark.into())];
        self.call("UpdateDomainRecordRemark", parts)
            .await
            .map(|_| ())
    }

    async fn delete(&self, id: &str) -> Outcome<()> {
        let parts = vec![("RecordId", id.into())];
        self.call("DeleteDomainRecord", parts).await.map(|_| ())
    }
}

#[async_trait]
impl Provider for Alibaba {
    async fn zones(&self) -> Outcome<Vec<Zone>> {
        let found = self.pages("DescribeDomains", &Vec::new(), 100).await?;
        let zones = found.iter().map(|zone| {
            let servers = list(&zone["DnsServers"]["DnsServer"]);
            let servers = servers.map(|one| text(one).to_lowercase());
            // Names with other letters also have a form that DNS understands.
            let plain = text(&zone["PunyCode"]);
            let name = if plain.is_empty() {
                text(&zone["DomainName"])
            } else {
                plain
            };
            Zone {
                id: text(&zone["DomainName"]),
                shown: DnsZone {
                    provider: self.wire.name.clone(),
                    name: name.trim().to_lowercase(),
                    name_servers: servers.collect(),
                    ..DnsZone::default()
                },
            }
        });
        Ok(zones.collect())
    }

    async fn all(&self, zone: &Zone) -> Outcome<Vec<DnsRecord>> {
        let domain = vec![("DomainName", zone.id.clone())];
        let found = self.pages("DescribeDomainRecords", &domain, 500).await?;
        Ok(found
            .iter()
            .map(|value| record(value, &zone.shown.name))
            .collect())
    }

    async fn named(&self, zone: &Zone, name: &str) -> Outcome<Vec<DnsRecord>> {
        let wanted = vec![
            ("DomainName", zone.id.clone()),
            ("RRKeyWord", words::at(name, &zone.shown.name).into()),
        ];
        let found = self.pages("DescribeDomainRecords", &wanted, 500).await?;
        let found = found.iter().map(|value| record(value, &zone.shown.name));
        // The search also finds parts of names.
        Ok(found.filter(|record| record.name == name).collect())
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
impl Singles for Alibaba {
    async fn add(&self, zone: &Zone, new: &DnsRecord) -> Outcome<String> {
        let mut parts = written(new, &zone.shown.name);
        parts.push(("DomainName", zone.id.clone()));
        let answer = self.call("AddDomainRecord", parts).await?;
        let id = id(&answer["RecordId"]).ok_or_else(|| self.wire.unexpected())?;
        if !new.comment.is_empty()
            && let Err(error) = self.remark(&id, &new.comment).await
        {
            // Without its remark, nobody would know who made it.
            let _ = self.delete(&id).await;
            return Err(error);
        }
        Ok(id)
    }

    async fn edit(&self, zone: &Zone, old: &DnsRecord, new: &DnsRecord) -> Outcome<()> {
        let id = old.id.clone().unwrap_or_default();
        let (before, mut parts) = (
            written(old, &zone.shown.name),
            written(new, &zone.shown.name),
        );
        // It refuses a change that changes nothing.
        if parts != before {
            parts.push(("RecordId", id.clone()));
            self.call("UpdateDomainRecord", parts).await?;
        }
        if old.comment != new.comment {
            self.remark(&id, &new.comment).await?;
        }
        Ok(())
    }

    async fn remove(&self, _zone: &Zone, old: &DnsRecord) -> Outcome<()> {
        self.delete(old.id.as_deref().unwrap_or_default()).await
    }
}
