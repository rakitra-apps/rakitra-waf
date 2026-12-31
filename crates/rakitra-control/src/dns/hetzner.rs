// SPDX-License-Identifier: AGPL-3.0-only
//! DNS in the API of Hetzner Cloud, version 1. It keeps records in sets.

use std::time::Duration;

use async_trait::async_trait;
use axum::http::Method;
use rakitra_client::{DnsRecord, DnsZone};
use serde_json::{Value, json};

use super::account::{Provider, Zone};
use super::sets::{self, Move, Set, Sets, records};
use super::wire::{PAGES, Wire, bearer, escaped, id, list, number, text};
use super::{Outcome, text as words};

/// A change of the same domain may still be running.
const TRIES: u32 = 6;
const WAIT: Duration = Duration::from_millis(500);

pub(super) struct Hetzner {
    pub wire: Wire,
    pub token: String,
}

fn values(set: &Set) -> Value {
    let values = set.entries.iter().map(|entry| {
        let mut value = json!({ "value": entry.raw });
        if !entry.record.comment.is_empty() {
            value["comment"] = entry.record.comment.clone().into();
        }
        value
    });
    values.collect()
}

/// Absent means the usual one of the domain.
fn ttl(set: &Set) -> Value {
    match set.ttl {
        1 => Value::Null,
        ttl => ttl.into(),
    }
}

fn set(value: &Value, zone: &str) -> Set {
    let mut set = Set {
        name: words::long(&text(&value["name"]), zone),
        kind: text(&value["type"]),
        ttl: number(&value["ttl"]).unwrap_or(1),
        ..Set::default()
    };
    if value["protection"]["change"] == true {
        set.locked = Some("It is protected against changes at Hetzner.".into());
    }
    for one in list(&value["records"]) {
        // Names without a dot at the end are names in the domain.
        set.push(&text(&one["value"]), Some(zone), &text(&one["comment"]));
    }
    set
}

impl Hetzner {
    async fn call(&self, method: Method, path: &str, body: Option<&Value>) -> Outcome<Value> {
        let headers = bearer(&self.token);
        self.wire.json(method, path, &headers, body).await
    }

    /// For changes, that have to wait for each other.
    async fn change(&self, method: Method, path: &str, body: Option<&Value>) -> Outcome<()> {
        let headers = bearer(&self.token);
        let url = format!("{}{path}", self.wire.api);
        let mut tries = 0;
        loop {
            let body = body.map(|body| body.to_string().into_bytes());
            let reply = self.wire.send(method.clone(), &url, &headers, body).await?;
            if reply.status.is_success() {
                return Ok(());
            }
            tries += 1;
            let answer = reply.json();
            let busy = ["locked", "conflict"]
                .iter()
                .any(|code| answer["error"]["code"] == *code);
            if !busy || tries == TRIES {
                return Err(self.wire.refused(&reply));
            }
            tokio::time::sleep(WAIT).await;
        }
    }

    /// All pages of a list.
    async fn pages(&self, path: &str, name: &str) -> Outcome<Vec<Value>> {
        let mark = if path.contains('?') { '&' } else { '?' };
        let mut found = Vec::new();
        for page in 1..=PAGES {
            let path = format!("{path}{mark}per_page=50&page={page}");
            let answer = self.call(Method::GET, &path, None).await?;
            found.extend(list(&answer[name]).cloned());
            if number(&answer["meta"]["pagination"]["next_page"]).is_none() {
                break;
            }
        }
        Ok(found)
    }

    async fn read(&self, zone: &Zone, only: Option<&str>) -> Outcome<Vec<Set>> {
        let domain = &zone.shown.name;
        let only = only.map(|name| format!("?name={}", escaped(words::at(name, domain))));
        let path = format!("/zones/{}/rrsets{}", zone.id, only.unwrap_or_default());
        let found = self.pages(&path, "rrsets").await?;
        let mut sets: Vec<_> = found.iter().map(|value| set(value, domain)).collect();
        sets.retain(|set| set.kind != "SOA");
        Ok(sets)
    }
}

#[async_trait]
impl Provider for Hetzner {
    async fn zones(&self) -> Outcome<Vec<Zone>> {
        let found = self.pages("/zones", "zones").await?;
        // Those that are copied from another server cannot be changed here.
        let own = found.iter().filter(|zone| zone["mode"] != "secondary");
        let zones = own.map(|zone| {
            let servers = &zone["authoritative_nameservers"];
            let assigned = list(&servers["assigned"]);
            let assigned = assigned.map(|one| text(one).trim_end_matches('.').to_lowercase());
            let status = match servers["delegation_status"].as_str() {
                Some("valid" | "partially-valid") => "active",
                Some("invalid" | "lame" | "unregistered") => "pending",
                _ => "",
            };
            Zone {
                id: id(&zone["id"]).unwrap_or_default(),
                shown: DnsZone {
                    provider: self.wire.name.clone(),
                    name: text(&zone["name"]),
                    status: status.into(),
                    name_servers: assigned.collect(),
                    ..DnsZone::default()
                },
            }
        });
        Ok(zones.collect())
    }

    async fn all(&self, zone: &Zone) -> Outcome<Vec<DnsRecord>> {
        Ok(records(self.read(zone, None).await?))
    }

    async fn named(&self, zone: &Zone, name: &str) -> Outcome<Vec<DnsRecord>> {
        let mut found = records(self.read(zone, Some(name)).await?);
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
        sets::batch(self, zone, add, change, remove, words::full).await
    }
}

#[async_trait]
impl Sets for Hetzner {
    async fn sets(&self, zone: &Zone) -> Outcome<Vec<Set>> {
        self.read(zone, None).await
    }

    async fn shift(&self, zone: &Zone, step: &Move) -> Outcome<()> {
        let base = format!("/zones/{}/rrsets", zone.id);
        let Some(shown) = step.after.as_ref().or(step.before.as_ref()) else {
            return Ok(());
        };
        let name = words::at(&shown.name, &zone.shown.name);
        let path = format!("{base}/{}/{}", escaped(name), shown.kind);
        match (&step.before, &step.after) {
            (None, Some(new)) => {
                let body = json!({ "name": name, "type": new.kind, "ttl": ttl(new),
                    "records": values(new) });
                self.change(Method::POST, &base, Some(&body)).await
            }
            (_, None) => self.change(Method::DELETE, &path, None).await,
            (Some(old), Some(new)) => {
                if values(old) != values(new) {
                    let body = json!({ "records": values(new) });
                    let path = format!("{path}/actions/set_records");
                    self.change(Method::POST, &path, Some(&body)).await?;
                }
                if old.ttl != new.ttl {
                    let body = json!({ "ttl": ttl(new) });
                    let path = format!("{path}/actions/change_ttl");
                    self.change(Method::POST, &path, Some(&body)).await?;
                }
                Ok(())
            }
        }
    }
}
