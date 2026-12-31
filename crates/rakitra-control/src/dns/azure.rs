// SPDX-License-Identifier: AGPL-3.0-only
//! The API of Azure DNS, version 2018-05-01. It keeps records in sets, with a field of its own for
//! each type, and a comment only for the whole set.

use async_trait::async_trait;
use axum::http::Method;
use rakitra_client::{DnsRecord, DnsZone};
use serde_json::{Map, Value, json};
use tokio::sync::Mutex;

use super::account::{Provider, Zone};
use super::sets::{self, Move, Set, Sets, records};
use super::wire::{PAGES, Wire, bearer, escaped, list, number, text};
use super::{MARK, Outcome, text as words};
use crate::store::now;

pub(super) const LOGIN: &str = "https://login.microsoftonline.com";
const VERSION: &str = "api-version=2018-05-01";

pub(super) struct Azure {
    wire: Wire,
    login: String,
    subscription: String,
    tenant: String,
    client: String,
    secret: String,
    /// The token for the API, and when it is too old.
    token: Mutex<Option<(String, i64)>>,
}

/// Where the values of a type are, and what their parts are called.
fn field(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "A" => "ARecords",
        "AAAA" => "AAAARecords",
        "CNAME" => "CNAMERecord",
        "MX" => "MXRecords",
        "NS" => "NSRecords",
        "PTR" => "PTRRecords",
        "SRV" => "SRVRecords",
        "TXT" => "TXTRecords",
        "CAA" => "caaRecords",
        _ => return None,
    })
}

/// The value of a record as Azure wants it.
fn written(record: &DnsRecord) -> Value {
    let host = record.content.as_str();
    let part = |name: &str| {
        let part = record.data.as_ref().and_then(|data| data.get(name));
        part.cloned().unwrap_or_default()
    };
    match record.kind.as_str() {
        "A" => json!({ "ipv4Address": host }),
        "AAAA" => json!({ "ipv6Address": host }),
        "CNAME" => json!({ "cname": host }),
        "MX" => json!({ "preference": record.priority, "exchange": host }),
        "NS" => json!({ "nsdname": host }),
        "PTR" => json!({ "ptrdname": host }),
        "SRV" => json!({ "priority": part("priority"), "weight": part("weight"),
            "port": part("port"), "target": part("target") }),
        "CAA" => json!({ "flags": part("flags"), "tag": part("tag"), "value": part("value") }),
        _ => {
            let parts = words::unquoted(host, 10).into_iter();
            let parts = parts.map(|part| String::from_utf8_lossy(&part).into_owned());
            json!({ "value": parts.collect::<Vec<_>>() })
        }
    }
}

/// The value as a zone file has it.
fn read(kind: &str, value: &Value) -> String {
    let host = |name: &str| format!("{}.", text(&value[name]).trim_end_matches('.'));
    match kind {
        "A" => text(&value["ipv4Address"]),
        "AAAA" => text(&value["ipv6Address"]),
        "CNAME" => host("cname"),
        "MX" => format!("{} {}", value["preference"], host("exchange")),
        "NS" => host("nsdname"),
        "PTR" => host("ptrdname"),
        "SRV" => format!(
            "{} {} {} {}",
            value["priority"],
            value["weight"],
            value["port"],
            host("target")
        ),
        "CAA" => format!(
            "{} {} {}",
            value["flags"],
            text(&value["tag"]),
            super::quoted_all(&text(&value["value"]))
        ),
        _ => {
            let parts = list(&value["value"]).map(|part| super::quoted_all(&text(part)));
            parts.collect::<Vec<_>>().join(" ")
        }
    }
}

fn set(value: &Value, zone: &str) -> Set {
    let properties = &value["properties"];
    let kind = text(&value["type"]);
    let kind = kind.rsplit('/').next().unwrap_or_default().to_uppercase();
    let mut set = Set {
        name: words::long(&text(&value["name"]), zone),
        ttl: number(&properties["TTL"]).unwrap_or(3600),
        rest: properties["metadata"].clone(),
        tag: value["etag"].as_str().map(Into::into),
        kind,
        ..Set::default()
    };
    let target = text(&properties["targetResource"]["id"]);
    if !target.is_empty() {
        set.locked = Some("This alias can only be changed at Azure.".into());
        set.push(&format!("alias of {target}"), None, "");
        return set;
    }
    let comment = text(&properties["metadata"]["comment"]);
    let values = field(&set.kind).map_or(&Value::Null, |field| &properties[field]);
    let values: Vec<_> = match values {
        Value::Array(values) => values.iter().collect(),
        Value::Object(_) => vec![values],
        _ => Vec::new(),
    };
    for value in values {
        set.push(&read(&set.kind.clone(), value), None, &comment);
    }
    set
}

/// The one comment of a set. The mark of Rakitra WAF does not go to records that others made.
fn comment(step: &Move) -> String {
    let of = |set: &Option<Set>| {
        let entries = set.as_ref().map(|set| set.entries.as_slice());
        let entries = entries.unwrap_or_default();
        let last = entries.last().map(|entry| entry.record.comment.clone());
        (entries.len(), last.unwrap_or_default())
    };
    let ((before, old), (after, new)) = (of(&step.before), of(&step.after));
    let added = before > 0 && after > before;
    if added && old != MARK { old } else { new }
}

impl Azure {
    pub fn new(
        wire: Wire,
        login: String,
        subscription: String,
        tenant: String,
        client: String,
        secret: String,
    ) -> Self {
        Self {
            wire,
            login,
            subscription,
            tenant,
            client,
            secret,
            token: Mutex::new(None),
        }
    }

    async fn token(&self) -> Outcome<String> {
        let mut token = self.token.lock().await;
        if let Some((token, until)) = token.as_ref()
            && *until > now()
        {
            return Ok(token.clone());
        }
        let body = format!(
            "client_id={}&scope={}&client_secret={}&grant_type=client_credentials",
            escaped(&self.client),
            escaped("https://management.azure.com/.default"),
            escaped(&self.secret)
        );
        let url = format!("{}/{}/oauth2/v2.0/token", self.login, self.tenant);
        let kind = ("content-type", "application/x-www-form-urlencoded".into());
        let body = Some(body.into_bytes());
        let reply = self
            .wire
            .send(Method::POST, &url, &vec![kind], body)
            .await?;
        let answer = reply.json();
        if !reply.status.is_success() {
            let said = text(&answer["error_description"]);
            // After the first line only numbers for their support follow.
            let said = said.lines().next().unwrap_or_default();
            return Err(match reply.status.is_client_error() && !said.is_empty() {
                true => self.wire.denied(said),
                false => self.wire.refused(&reply),
            });
        }
        let new = text(&answer["access_token"]);
        if new.is_empty() {
            return Err(self.wire.unexpected());
        }
        let life = number(&answer["expires_in"]).unwrap_or(300);
        *token = Some((new.clone(), now() + i64::from(life) - 60));
        Ok(new)
    }

    /// All pages of a list.
    async fn pages(&self, path: &str) -> Outcome<Vec<Value>> {
        let headers = bearer(&self.token().await?);
        let mut path = path.to_owned();
        let mut found = Vec::new();
        for _ in 0..PAGES {
            let answer = self.wire.json(Method::GET, &path, &headers, None).await?;
            found.extend(list(&answer["value"]).cloned());
            let next = text(&answer["nextLink"]);
            if next.is_empty() {
                break;
            }
            // The token only goes to where it belongs.
            let next = next.strip_prefix(&self.wire.api);
            path = next.ok_or_else(|| self.wire.unexpected())?.into();
        }
        Ok(found)
    }
}

#[async_trait]
impl Provider for Azure {
    async fn zones(&self) -> Outcome<Vec<Zone>> {
        let path = format!(
            "/subscriptions/{}/providers/Microsoft.Network/dnszones?{VERSION}",
            self.subscription
        );
        let found = self.pages(&path).await?;
        let public = found
            .iter()
            .filter(|zone| zone["properties"]["zoneType"] != "Private");
        let zones = public.map(|zone| {
            let servers = list(&zone["properties"]["nameServers"]);
            let servers = servers.map(|one| text(one).trim_end_matches('.').to_lowercase());
            Zone {
                id: text(&zone["id"]),
                shown: DnsZone {
                    provider: self.wire.name.clone(),
                    name: text(&zone["name"]).to_lowercase(),
                    name_servers: servers.collect(),
                    ..DnsZone::default()
                },
            }
        });
        Ok(zones.collect())
    }

    async fn all(&self, zone: &Zone) -> Outcome<Vec<DnsRecord>> {
        Ok(records(self.sets(zone).await?))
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
impl Sets for Azure {
    async fn sets(&self, zone: &Zone) -> Outcome<Vec<Set>> {
        let found = self
            .pages(&format!("{}/recordsets?{VERSION}", zone.id))
            .await?;
        let mut sets: Vec<_> = found
            .iter()
            .map(|value| set(value, &zone.shown.name))
            .collect();
        sets.retain(|set| set.kind != "SOA");
        Ok(sets)
    }

    async fn shift(&self, zone: &Zone, step: &Move) -> Outcome<()> {
        let Some(shown) = step.after.as_ref().or(step.before.as_ref()) else {
            return Ok(());
        };
        let name = escaped(words::at(&shown.name, &zone.shown.name));
        let path = format!("{}/{}/{name}?{VERSION}", zone.id, shown.kind);
        let mut headers = bearer(&self.token().await?);
        // Refused when someone else changed it in the meantime.
        match step.before.as_ref().map(|set| set.tag.clone()) {
            Some(Some(tag)) => headers.push(("if-match", tag)),
            Some(None) => {}
            None => headers.push(("if-none-match", "*".into())),
        }
        let Some(new) = &step.after else {
            let gone = self.wire.json(Method::DELETE, &path, &headers, None);
            return gone.await.map(|_| ());
        };
        let mut metadata = new.rest.as_object().cloned().unwrap_or_else(Map::new);
        match comment(step) {
            comment if comment.is_empty() => metadata.remove("comment"),
            comment => metadata.insert("comment".into(), comment.into()),
        };
        let mut values: Vec<_> = new
            .entries
            .iter()
            .map(|entry| written(&entry.record))
            .collect();
        let mut body = json!({ "properties": { "TTL": new.ttl, "metadata": metadata } });
        let field = field(&new.kind).unwrap_or_default();
        body["properties"][field] = match new.kind.as_str() {
            "CNAME" => values.pop().unwrap_or_default(),
            _ => values.into(),
        };
        let put = self.wire.json(Method::PUT, &path, &headers, Some(&body));
        put.await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_what_it_read() {
        for (kind, value) in [
            ("A", json!({ "ipv4Address": "192.0.2.1" })),
            (
                "MX",
                json!({ "preference": 10, "exchange": "mail.example.com" }),
            ),
            ("CNAME", json!({ "cname": "a.example.com" })),
            ("TXT", json!({ "value": ["a \"b\"", "c"] })),
            (
                "SRV",
                json!({ "priority": 1, "weight": 2, "port": 3, "target": "a.example.com" }),
            ),
            (
                "CAA",
                json!({ "flags": 0, "tag": "issue", "value": "letsencrypt.org" }),
            ),
        ] {
            let field = field(kind).unwrap();
            let values = match kind {
                "CNAME" => value.clone(),
                _ => json!([value]),
            };
            let answer = json!({ "name": "www", "type": format!("Microsoft.Network/dnszones/{kind}"),
                "etag": "1", "properties": { "TTL": 60, field: values } });
            let set = set(&answer, "shop.test");
            assert_eq!(set.name, "www.shop.test");
            assert_eq!(set.entries[0].record.locked, None, "{kind}");
            assert_eq!(written(&set.entries[0].record), value, "{kind}");
        }
    }

    #[test]
    fn marks_only_what_was_made_here() {
        let set = |comments: &[&str]| {
            let mut set = Set {
                kind: "A".into(),
                ..Set::default()
            };
            for comment in comments {
                set.push("192.0.2.1", None, comment);
            }
            Some(set)
        };
        let look = |before, after| comment(&Move { before, after });
        assert_eq!(look(None, set(&[MARK])), MARK);
        assert_eq!(
            look(set(&[""]), set(&["", MARK])),
            "",
            "another one's record"
        );
        assert_eq!(look(set(&[MARK]), set(&[MARK, ""])), "");
        assert_eq!(look(set(&["web"]), set(&["web", "other"])), "web");
        assert_eq!(look(set(&["web"]), set(&["shop"])), "shop");
    }
}
