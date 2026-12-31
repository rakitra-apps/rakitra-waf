// SPDX-License-Identifier: AGPL-3.0-only
//! The API of Tencent Cloud DNS (DNSPod), version 2021-03-23. Errors come with HTTP 200.

use async_trait::async_trait;
use axum::http::Method;
use rakitra_client::{DnsRecord, DnsZone};
use serde_json::{Value, json};

use super::account::{Provider, Zone};
use super::sign::{Request, tencent};
use super::singles::{self, Singles};
use super::wire::{PAGES, Wire, id, list, number, text};
use super::{Outcome, text as words};
use crate::outgoing;
use crate::store::now;

const VERSION: &str = "2021-03-23";
const PAGE: usize = 1000;
/// The line for all visitors, by its name and by its id. The id counts.
const LINE: (&str, &str) = ("默认", "0");

pub(super) struct Tencent {
    pub wire: Wire,
    pub id: String,
    pub key: String,
}

/// These have their priority in the field that MX uses.
fn ranked(kind: &str) -> bool {
    matches!(kind, "MX" | "HTTPS" | "SVCB")
}

fn record(value: &Value, zone: &str) -> DnsRecord {
    let kind = text(&value["Type"]);
    let content = text(&value["Value"]);
    let raw = match ranked(&kind) {
        true => format!("{} {content}", number(&value["MX"]).unwrap_or_default()),
        false => content,
    };
    let mut record = DnsRecord {
        id: id(&value["RecordId"]),
        ttl: number(&value["TTL"]).unwrap_or(600),
        comment: text(&value["Remark"]),
        modified: text(&value["UpdatedOn"]),
        off: value["Status"] == "DISABLE",
        ..words::record(words::long(&text(&value["Name"]), zone), &kind, &raw, None)
    };
    if value["DefaultNS"] == true {
        record.locked =
            Some("These name servers belong to the domain and stay as they are.".into());
    } else if record.off {
        record.locked = Some("It is turned off. Turn it on at Tencent Cloud first.".into());
    } else if value["LineId"].as_str().is_some_and(|line| line != LINE.1) {
        record.locked = Some("Only some visitors get it. Change it at Tencent Cloud.".into());
    }
    record
}

fn written(record: &DnsRecord, zone: &Zone) -> Value {
    let kind = record.kind.as_str();
    let whole = match kind {
        "TXT" => words::text(&record.content),
        _ => words::full(record),
    };
    let (priority, value) = match whole.split_once(' ') {
        Some((priority, value)) if ranked(kind) => (priority.parse().ok(), value.to_owned()),
        _ => (None::<u16>, whole),
    };
    let mut body = json!({
        "Domain": zone.id,
        "SubDomain": words::at(&record.name, &zone.shown.name),
        "RecordType": kind,
        "RecordLine": LINE.0,
        "RecordLineId": LINE.1,
        "Value": value,
        "TTL": record.ttl,
        "Remark": record.comment,
    });
    if let Some(priority) = priority {
        body["MX"] = priority.into();
    }
    body
}

/// The ids are numbers here.
fn number_of(record: &DnsRecord) -> Value {
    let id = record.id.as_ref().and_then(|id| id.parse::<u64>().ok());
    id.unwrap_or_default().into()
}

impl Tencent {
    async fn call(&self, action: &str, body: &Value) -> Outcome<Value> {
        let body = body.to_string().into_bytes();
        let origin = outgoing::origin(&self.wire.api).unwrap_or_default();
        let request = Request {
            method: "POST",
            host: origin.split_once("://").map_or("", |(_, host)| host),
            path: "/",
            query: "",
            body: &body,
            now: now(),
        };
        let headers = tencent(&request, action, VERSION, &self.id, &self.key)?;
        let url = format!("{}/", self.wire.api);
        let reply = self
            .wire
            .send(Method::POST, &url, &headers, Some(body))
            .await?;
        if !reply.status.is_success() {
            return Err(self.wire.refused(&reply));
        }
        let answer = reply.json()["Response"].take();
        let error = &answer["Error"];
        if error.is_null() {
            return Ok(answer);
        }
        let (code, said) = (text(&error["Code"]), text(&error["Message"]));
        Err(match code.split('.').next().unwrap_or_default() {
            "AuthFailure" | "UnauthorizedOperation" => self.wire.denied(&said),
            "RequestLimitExceeded" => self.wire.throttled(Some(60)),
            // An empty list is an error for some requests.
            "ResourceNotFound" if code.contains("NoData") => return Ok(Value::Null),
            _ => self.wire.says(&said),
        })
    }

    async fn pages(&self, action: &str, body: &Value, name: &str) -> Outcome<Vec<Value>> {
        let mut found: Vec<Value> = Vec::new();
        for _ in 0..PAGES {
            let mut body = body.clone();
            body["Offset"] = found.len().into();
            body["Limit"] = PAGE.into();
            let answer = self.call(action, &body).await?;
            let before = found.len();
            found.extend(list(&answer[name]).cloned());
            if found.len() - before < PAGE {
                break;
            }
        }
        Ok(found)
    }

    async fn records(&self, zone: &Zone, body: &Value) -> Outcome<Vec<DnsRecord>> {
        let found = self.pages("DescribeRecordList", body, "RecordList").await?;
        let found = found.iter().filter(|value| value["Type"] != "SOA");
        Ok(found.map(|value| record(value, &zone.shown.name)).collect())
    }
}

#[async_trait]
impl Provider for Tencent {
    async fn zones(&self) -> Outcome<Vec<Zone>> {
        let all = json!({});
        let found = self.pages("DescribeDomainList", &all, "DomainList").await?;
        let zones = found.iter().map(|zone| {
            let servers = list(&zone["EffectiveDNS"]);
            let servers = servers.map(|one| text(one).trim_end_matches('.').to_lowercase());
            let plain = text(&zone["Punycode"]);
            let name = text(&zone["Name"]);
            Zone {
                id: name.clone(),
                shown: DnsZone {
                    provider: self.wire.name.clone(),
                    name: if plain.is_empty() { name } else { plain }.to_lowercase(),
                    status: match zone["DNSStatus"].as_str() {
                        Some("DNSERROR") => "pending".into(),
                        _ => "active".into(),
                    },
                    name_servers: servers.collect(),
                    ..DnsZone::default()
                },
            }
        });
        Ok(zones.collect())
    }

    async fn all(&self, zone: &Zone) -> Outcome<Vec<DnsRecord>> {
        let body = json!({ "Domain": zone.id, "ErrorOnEmpty": "no" });
        self.records(zone, &body).await
    }

    async fn named(&self, zone: &Zone, name: &str) -> Outcome<Vec<DnsRecord>> {
        let short = words::at(name, &zone.shown.name);
        let body = json!({ "Domain": zone.id, "SubDomain": short, "ErrorOnEmpty": "no" });
        let mut found = self.records(zone, &body).await?;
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
impl Singles for Tencent {
    async fn add(&self, zone: &Zone, new: &DnsRecord) -> Outcome<String> {
        let answer = self.call("CreateRecord", &written(new, zone)).await?;
        id(&answer["RecordId"]).ok_or_else(|| self.wire.unexpected())
    }

    async fn edit(&self, zone: &Zone, old: &DnsRecord, new: &DnsRecord) -> Outcome<()> {
        let mut body = written(new, zone);
        body["RecordId"] = number_of(old);
        self.call("ModifyRecord", &body).await.map(|_| ())
    }

    async fn remove(&self, zone: &Zone, old: &DnsRecord) -> Outcome<()> {
        let body = json!({ "Domain": zone.id, "RecordId": number_of(old) });
        self.call("DeleteRecord", &body).await.map(|_| ())
    }
}
