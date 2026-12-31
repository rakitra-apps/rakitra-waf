// SPDX-License-Identifier: AGPL-3.0-only
//! The API of Cloudflare, version 4.

use std::collections::HashMap;

use async_trait::async_trait;
use axum::http::Method;
use ipnet::IpNet;
use rakitra_client::{DnsQuery, DnsRecord, DnsRecords, DnsZone, Dnssec};
use serde_json::{Value, json};

use super::Outcome;
use super::account::{Provider, Zone};
use super::wire::{PAGES, PATIENCE, Wire, bearer, escaped, list, text};
use crate::manager::Refusal;
use crate::outgoing;

/// From here on, one request for all records is less than one for each.
const FEW: usize = 5;

pub(super) struct Cloudflare {
    wire: Wire,
    token: String,
}

impl Cloudflare {
    pub fn new(wire: Wire, token: String) -> Self {
        Self { wire, token }
    }

    async fn send_as(
        &self,
        method: Method,
        path: &str,
        kind: &str,
        body: Option<Vec<u8>>,
    ) -> Outcome<Vec<u8>> {
        let mut headers = bearer(&self.token);
        headers.push(("content-type", kind.into()));
        let url = format!("{}{path}", self.wire.api);
        let reply = self.wire.send(method, &url, &headers, body).await?;
        match reply.status.is_success() {
            true => Ok(reply.body),
            false => Err(self.wire.refused(&reply)),
        }
    }

    async fn json(&self, method: Method, path: &str, body: Option<&Value>) -> Outcome<Value> {
        let headers = bearer(&self.token);
        let answer = self.wire.json(method, path, &headers, body).await?;
        if answer["success"] == false {
            let messages = list(&answer["errors"]).map(|error| text(&error["message"]));
            let messages: Vec<_> = messages.collect();
            return Err(self.wire.says(&messages.join("; ")));
        }
        Ok(answer)
    }

    fn zone(&self, zone: &Value) -> Zone {
        let servers = list(&zone["name_servers"]);
        Zone {
            id: text(&zone["id"]),
            shown: DnsZone {
                provider: self.wire.name.clone(),
                kind: String::new(),
                name: text(&zone["name"]),
                status: text(&zone["status"]),
                paused: zone["paused"] == true,
                name_servers: servers.map(text).collect(),
            },
        }
    }
}

#[async_trait]
impl Provider for Cloudflare {
    async fn zones(&self) -> Outcome<Vec<Zone>> {
        let mut zones = Vec::new();
        for page in 1..=PAGES {
            let path = format!("/zones?per_page=50&page={page}&order=name");
            let answer = self.json(Method::GET, &path, None).await?;
            let found = list(&answer["result"]);
            zones.extend(found.map(|zone| self.zone(zone)));
            if u64::from(page) >= pages(&answer) {
                break;
            }
        }
        Ok(zones)
    }

    async fn find(&self, name: &str) -> Outcome<Vec<Zone>> {
        let path = format!("/zones?name={}", escaped(name));
        let answer = self.json(Method::GET, &path, None).await?;
        let found = list(&answer["result"]).filter(|zone| zone["name"] == name);
        Ok(found.map(|zone| self.zone(zone)).collect())
    }

    async fn page(&self, zone: &Zone, query: &DnsQuery) -> Outcome<Option<DnsRecords>> {
        let page = query.page.unwrap_or(1).max(1);
        let mut path = format!(
            "/zones/{}/dns_records?per_page=100&page={page}&order=name",
            zone.id
        );
        let given = |text: &Option<String>| {
            let text = text.as_deref().map(str::trim);
            text.filter(|text| !text.is_empty()).map(escaped)
        };
        if let Some(search) = given(&query.search) {
            path.push_str(&format!("&search={search}"));
        }
        if let Some(kind) = given(&query.kind) {
            path.push_str(&format!("&type={}", kind.to_ascii_uppercase()));
        }
        if let Some(proxied) = query.proxied {
            path.push_str(&format!("&proxied={proxied}"));
        }
        let answer = self.json(Method::GET, &path, None).await?;
        let records = list(&answer["result"]);
        let records: Vec<_> = records.map(record).collect();
        let total = answer["result_info"]["total_count"].as_u64();
        Ok(Some(DnsRecords {
            total: total.unwrap_or(records.len() as u64),
            records,
            page,
            pages: u32::try_from(pages(&answer)).unwrap_or(u32::MAX),
        }))
    }

    async fn named(&self, zone: &Zone, name: &str) -> Outcome<Vec<DnsRecord>> {
        let path = format!(
            "/zones/{}/dns_records?per_page=100&name={}",
            zone.id,
            escaped(name)
        );
        let answer = self.json(Method::GET, &path, None).await?;
        let records = list(&answer["result"]);
        Ok(records.map(record).collect())
    }

    async fn all(&self, zone: &Zone) -> Outcome<Vec<DnsRecord>> {
        let mut found = Vec::new();
        for page in 1..=PAGES {
            let path = format!(
                "/zones/{}/dns_records?per_page=5000&page={page}&order=name",
                zone.id
            );
            let answer = self.json(Method::GET, &path, None).await?;
            found.extend(list(&answer["result"]).map(record));
            if u64::from(page) >= pages(&answer) {
                break;
            }
        }
        Ok(found)
    }

    async fn present(
        &self,
        zone: &Zone,
        seen: &[&DnsRecord],
    ) -> Outcome<HashMap<String, DnsRecord>> {
        let ids: Vec<_> = seen.iter().filter_map(|one| one.id.as_deref()).collect();
        let mut found = Vec::new();
        if ids.len() > FEW {
            found = self.all(zone).await?;
        } else {
            for id in ids {
                let path = format!("/zones/{}/dns_records/{}", zone.id, escaped(id));
                match self.json(Method::GET, &path, None).await {
                    Ok(answer) => found.push(record(&answer["result"])),
                    // It is gone.
                    Err(Refusal::Invalid(error)) if !error.contains("refused the credentials") => {}
                    Err(error) => return Err(error),
                }
            }
        }
        let found = found.into_iter();
        Ok(found
            .filter_map(|one| Some((one.id.clone()?, one)))
            .collect())
    }

    async fn batch(
        &self,
        zone: &Zone,
        add: &[DnsRecord],
        change: &[(DnsRecord, DnsRecord)],
        remove: &[DnsRecord],
    ) -> Outcome<()> {
        let body = json!({
            "deletes": remove.iter().map(|one| json!({ "id": one.id })).collect::<Vec<_>>(),
            "patches": change.iter().map(|(old, new)| written(new, Some(old))).collect::<Vec<_>>(),
            "posts": add.iter().map(|new| written(new, None)).collect::<Vec<_>>(),
        });
        let path = format!("/zones/{}/dns_records/batch", zone.id);
        self.json(Method::POST, &path, Some(&body)).await?;
        Ok(())
    }

    async fn export(&self, zone: &Zone) -> Outcome<Option<Vec<u8>>> {
        let path = format!("/zones/{}/dns_records/export", zone.id);
        let file = self.send_as(Method::GET, &path, "application/json", None);
        file.await.map(Some)
    }

    async fn import(&self, zone: &Zone, file: &str, proxied: bool) -> Outcome<(u64, u64)> {
        let mut random = [0; 16];
        getrandom::fill(&mut random)
            .map_err(|error| Refusal::Unavailable(format!("random number: {error}")))?;
        let mark = format!("rakitra-{:032x}", u128::from_ne_bytes(random));
        let body = format!(
            "--{mark}\r\nContent-Disposition: form-data; name=\"proxied\"\r\n\r\n{proxied}\r\n\
             --{mark}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"zone.txt\"\r\n\
             Content-Type: text/plain\r\n\r\n{file}\r\n--{mark}--\r\n"
        );
        let path = format!("/zones/{}/dns_records/import", zone.id);
        let kind = format!("multipart/form-data; boundary={mark}");
        let body = Some(body.into_bytes());
        let answer = self.send_as(Method::POST, &path, &kind, body).await?;
        let answer: Value = serde_json::from_slice(&answer).unwrap_or_default();
        let number = |name: &str| answer["result"][name].as_u64().unwrap_or_default();
        Ok((number("recs_added"), number("total_records_parsed")))
    }

    async fn dnssec(&self, zone: &Zone) -> Outcome<Option<Dnssec>> {
        let path = format!("/zones/{}/dnssec", zone.id);
        let answer = self.json(Method::GET, &path, None).await?;
        Ok(Some(dnssec(&answer["result"])))
    }

    async fn set_dnssec(&self, zone: &Zone, on: bool) -> Outcome<Dnssec> {
        let path = format!("/zones/{}/dnssec", zone.id);
        let body = json!({ "status": if on { "active" } else { "disabled" } });
        let answer = self.json(Method::PATCH, &path, Some(&body)).await?;
        Ok(dnssec(&answer["result"]))
    }

    async fn flattens(&self, zone: &Zone) -> Outcome<Option<bool>> {
        let path = format!("/zones/{}/dns_settings", zone.id);
        let answer = self.json(Method::GET, &path, None).await?;
        Ok(Some(answer["result"]["flatten_all_cnames"] == true))
    }

    async fn set_flattening(&self, zone: &Zone, on: bool) -> Outcome<()> {
        let path = format!("/zones/{}/dns_settings", zone.id);
        let body = json!({ "flatten_all_cnames": on });
        self.json(Method::PATCH, &path, Some(&body)).await?;
        Ok(())
    }
}

/// The networks that visitors of proxied names come from. Everyone may ask for them.
pub(crate) async fn networks(api: &str) -> Outcome<Vec<IpNet>> {
    let failed = |error: String| {
        Refusal::Unavailable(format!(
            "the addresses of Cloudflare are not known: {error}"
        ))
    };
    let answer = outgoing::get(&format!("{api}/ips"), 64 * 1024, PATIENCE).await;
    let answer: Value = serde_json::from_slice(&answer.map_err(failed)?).unwrap_or_default();
    let lists = ["ipv4_cidrs", "ipv6_cidrs"].map(|name| answer["result"][name].as_array());
    let networks = lists.into_iter().flatten().flatten();
    let networks: Vec<IpNet> = networks
        .filter_map(|network| network.as_str()?.parse().ok())
        .collect();
    // Trusting everyone would be worse than knowing nothing.
    if networks.is_empty() || networks.iter().any(|network| network.prefix_len() < 8) {
        return Err(failed("unexpected answer".into()));
    }
    Ok(networks)
}

fn pages(answer: &Value) -> u64 {
    answer["result_info"]["total_pages"].as_u64().unwrap_or(1)
}

fn dnssec(value: &Value) -> Dnssec {
    let some = |name: &str| match &value[name] {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    };
    Dnssec {
        status: text(&value["status"]),
        ds: some("ds"),
        key_tag: value["key_tag"]
            .as_u64()
            .and_then(|tag| tag.try_into().ok()),
        algorithm: some("algorithm"),
        digest_type: some("digest_type"),
        digest: some("digest"),
    }
}

fn record(value: &Value) -> DnsRecord {
    let settings = &value["settings"];
    let tags = list(&value["tags"]);
    DnsRecord {
        id: value["id"].as_str().map(Into::into),
        kind: text(&value["type"]),
        name: text(&value["name"]),
        content: text(&value["content"]),
        data: value["data"].as_object().cloned(),
        // Kinds with parts have it there.
        priority: value["priority"]
            .as_u64()
            .filter(|_| matches!(value["type"].as_str(), Some("MX" | "URI")))
            .and_then(|number| number.try_into().ok()),
        ttl: value["ttl"].as_u64().map_or(1, |ttl| ttl as u32),
        proxied: value["proxied"] == true,
        comment: text(&value["comment"]),
        tags: tags.map(text).collect(),
        flatten: settings["flatten_cname"] == true,
        ipv4_only: settings["ipv4_only"] == true,
        ipv6_only: settings["ipv6_only"] == true,
        modified: text(&value["modified_on"]),
        locked: None,
        off: false,
    }
}

/// What to send for a record. Things that the plan of a domain may not have are only sent when
/// they are wanted, or when they change.
fn written(new: &DnsRecord, old: Option<&DnsRecord>) -> Value {
    let mut body = json!({ "type": new.kind, "name": new.name, "ttl": new.ttl });
    match &new.data {
        Some(data) => body["data"] = data.clone().into(),
        None => body["content"] = new.content.clone().into(),
    }
    if let Some(priority) = new.priority {
        body["priority"] = priority.into();
    }
    if super::proxiable(&new.kind) {
        body["proxied"] = new.proxied.into();
    }
    let nothing = DnsRecord::default();
    let before = old.unwrap_or(&nothing);
    if new.comment != before.comment {
        body["comment"] = new.comment.clone().into();
    }
    if new.tags != before.tags {
        body["tags"] = json!(new.tags);
    }
    for (name, new, before) in [
        ("flatten_cname", new.flatten, before.flatten),
        ("ipv4_only", new.ipv4_only, before.ipv4_only),
        ("ipv6_only", new.ipv6_only, before.ipv6_only),
    ] {
        if new != before {
            body["settings"][name] = new.into();
        }
    }
    if let Some(id) = old.and_then(|old| old.id.as_ref()) {
        body["id"] = id.clone().into();
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_sends_what_the_plan_may_lack_when_it_changes() {
        let value = json!({
            "id": "1", "type": "A", "name": "a.test", "content": "192.0.2.1", "ttl": 1,
            "proxied": true, "comment": "mine", "tags": ["a:b"], "settings": {"ipv4_only": true},
            "modified_on": "2027-01-01T00:00:00Z",
        });
        let old = record(&value);
        let mut new = old.clone();
        new.content = "192.0.2.2".into();
        let body = written(&new, Some(&old));
        assert_eq!(body["id"], "1");
        assert!(body.get("tags").is_none() && body.get("settings").is_none());
        new.ipv4_only = false;
        new.comment.clear();
        let body = written(&new, Some(&old));
        assert_eq!(body["settings"], json!({ "ipv4_only": false }));
        assert_eq!(body["comment"], "");
        let body = written(&new, None);
        assert_eq!(body["tags"], json!(["a:b"]));
        assert!(body.get("comment").is_none() && body.get("id").is_none());
    }
}
