// SPDX-License-Identifier: AGPL-3.0-only
//! The API of Amazon Route 53, version 2013-04-01. It speaks XML and keeps records in sets.

use async_trait::async_trait;
use axum::http::Method;
use rakitra_client::{DnsRecord, DnsZone};

use super::account::{Provider, Zone};
use super::sets::{Move, Set, moves};
use super::sign::{Request, aws};
use super::wire::{PAGES, Wire, escaped};
use super::{Outcome, text};
use crate::outgoing;
use crate::store::now;

const BASE: &str = "/2013-04-01/hostedzone";

pub(super) struct Route53 {
    pub wire: Wire,
    pub id: String,
    pub secret: String,
}

/// An element of XML with everything in it.
#[derive(Debug, Default)]
struct Node {
    name: String,
    text: String,
    children: Vec<Node>,
}

impl Node {
    /// Reads a whole document. Attributes are left out, because the answers use none.
    fn read(xml: &str) -> Option<Self> {
        let mut open = vec![Self::default()];
        let mut rest = xml;
        while let Some((before, after)) = rest.split_once('<') {
            open.last_mut()?.text += &unescaped(before);
            let (tag, after) = after.split_once('>')?;
            rest = after;
            if tag.starts_with(['?', '!']) {
                continue;
            }
            if tag.starts_with('/') {
                let done = open.pop()?;
                open.last_mut()?.children.push(done);
                continue;
            }
            let name = tag.trim_end_matches('/').split_whitespace().next()?;
            let node = Self {
                name: name.into(),
                ..Self::default()
            };
            if tag.ends_with('/') {
                open.last_mut()?.children.push(node);
            } else {
                open.push(node);
            }
        }
        // Everything that was opened has to be closed.
        let mut root = open.pop().filter(|_| open.is_empty())?;
        root.children.pop()
    }

    fn child(&self, name: &str) -> Option<&Self> {
        self.children.iter().find(|child| child.name == name)
    }

    fn list<'a>(&'a self, name: &str, each: &'a str) -> impl Iterator<Item = &'a Self> {
        let all = self.child(name).into_iter().flat_map(|all| &all.children);
        all.filter(move |one| one.name == each)
    }

    fn get(&self, name: &str) -> &str {
        self.child(name).map_or("", |child| child.text.trim())
    }

    /// The text of every element with one of these names, wherever it is.
    fn find(&self, names: &[&str], found: &mut Vec<String>) {
        if names.contains(&self.name.as_str()) && !self.text.trim().is_empty() {
            found.push(self.text.trim().into());
        }
        for child in &self.children {
            child.find(names, found);
        }
    }
}

fn unescaped(text: &str) -> String {
    let text = text.replace("&lt;", "<").replace("&gt;", ">");
    let text = text.replace("&quot;", "\"").replace("&#34;", "\"");
    let text = text.replace("&apos;", "'").replace("&#39;", "'");
    text.replace("&amp;", "&")
}

fn xml(text: &str) -> String {
    let text = text.replace('&', "&amp;").replace('<', "&lt;");
    text.replace('>', "&gt;").replace('"', "&quot;")
}

/// Names have unusual letters as three digits in base 8, also the star.
fn name(text: &str) -> String {
    let quoted = format!("\"{}\"", text.trim_end_matches('.'));
    let bytes = text::unquoted(&quoted, 8).concat();
    String::from_utf8_lossy(&bytes).to_ascii_lowercase()
}

/// The text of a TXT record with everything but plain letters as numbers.
fn octal(content: &str) -> String {
    let part = |bytes: Vec<u8>| {
        let letters = bytes.into_iter().map(|byte| match byte {
            b'"' | b'\\' => format!("\\{}", char::from(byte)),
            b' '..=b'~' => char::from(byte).into(),
            _ => format!("\\{byte:03o}"),
        });
        format!("\"{}\"", letters.collect::<String>())
    };
    let parts = text::unquoted(content, 10).into_iter().map(part);
    parts.collect::<Vec<_>>().join(" ")
}

fn write(record: &DnsRecord) -> String {
    match record.kind.as_str() {
        "TXT" => octal(&record.content),
        _ => text::full(record),
    }
}

fn set(node: &Node) -> Set {
    let mut set = Set {
        name: name(node.get("Name")),
        kind: node.get("Type").into(),
        ttl: node.get("TTL").parse().unwrap_or(300),
        ..Set::default()
    };
    if let Some(alias) = node.child("AliasTarget") {
        set.locked = Some("This alias can only be changed at AWS.".into());
        set.push(
            &format!("alias of {}", name(alias.get("DNSName"))),
            None,
            "",
        );
        return set;
    }
    if !node.get("SetIdentifier").is_empty() || node.child("TrafficPolicyInstanceId").is_some() {
        set.locked =
            Some("It is part of a routing policy, which can only be changed at AWS.".into());
    }
    for one in node.list("ResourceRecords", "ResourceRecord") {
        let raw = one.get("Value");
        set.push(raw, None, "");
        if let Some(entry) = set.entries.last_mut().filter(|_| node.get("Type") == "TXT") {
            let text = text::unquoted(raw, 8).into_iter();
            let text = text.map(|part| super::quoted_all(&String::from_utf8_lossy(&part)));
            entry.record.content = text.collect::<Vec<_>>().join(" ");
        }
    }
    set
}

fn written(set: &Set) -> String {
    let values = set.entries.iter();
    let values = values.map(|entry| {
        format!(
            "<ResourceRecord><Value>{}</Value></ResourceRecord>",
            xml(&entry.raw)
        )
    });
    // The order is part of the format.
    format!(
        "<ResourceRecordSet><Name>{}.</Name><Type>{}</Type><TTL>{}</TTL><ResourceRecords>{}\
         </ResourceRecords></ResourceRecordSet>",
        xml(&set.name),
        set.kind,
        set.ttl,
        values.collect::<String>()
    )
}

fn changes(moves: &[Move]) -> String {
    let mut parts: Vec<_> = moves
        .iter()
        .filter_map(|one| match (&one.before, &one.after) {
            (Some(_), Some(after)) => Some(("UPSERT", after)),
            (None, Some(after)) => Some(("CREATE", after)),
            (Some(before), None) => Some(("DELETE", before)),
            (None, None) => None,
        })
        .collect();
    // A CNAME has to go before other records come.
    parts.sort_by_key(|(action, _)| *action != "DELETE");
    let parts = parts
        .into_iter()
        .map(|(action, set)| format!("<Change><Action>{action}</Action>{}</Change>", written(set)));
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ChangeResourceRecordSetsRequest \
         xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><ChangeBatch><Changes>{}\
         </Changes></ChangeBatch></ChangeResourceRecordSetsRequest>",
        parts.collect::<String>()
    )
}

impl Route53 {
    /// `query` has to be in the order of the alphabet.
    async fn call(&self, path: &str, query: &str, body: Option<String>) -> Outcome<Node> {
        let method = if body.is_some() { "POST" } else { "GET" };
        let body = body.map(String::into_bytes);
        let origin = outgoing::origin(&self.wire.api).unwrap_or_default();
        let request = Request {
            method,
            host: origin.split_once("://").map_or("", |(_, host)| host),
            path,
            query,
            body: body.as_deref().unwrap_or_default(),
            now: now(),
        };
        let mut headers = aws(&request, &self.id, &self.secret)?;
        headers.push(("content-type", "text/xml".into()));
        let mark = if query.is_empty() { "" } else { "?" };
        let url = format!("{}{path}{mark}{query}", self.wire.api);
        let method = if method == "GET" {
            Method::GET
        } else {
            Method::POST
        };
        let reply = self.wire.send(method, &url, &headers, body).await?;
        let answer = Node::read(&String::from_utf8_lossy(&reply.body));
        if reply.status.is_success() {
            return answer.ok_or_else(|| self.wire.unexpected());
        }
        let (mut said, mut codes) = (Vec::new(), Vec::new());
        if let Some(answer) = &answer {
            answer.find(&["Message"], &mut said);
            answer.find(&["Code"], &mut codes);
        }
        let throttled =
            |code: &String| code.contains("Throttl") || code == "PriorRequestNotComplete";
        if codes.iter().any(throttled) {
            return Err(self.wire.throttled(Some(10)));
        }
        Err(self.wire.refused_with(&reply, &said.join("; ")))
    }

    async fn sets(&self, zone: &Zone, only: Option<&str>) -> Outcome<Vec<Set>> {
        let path = format!("{BASE}/{}/rrset", zone.id);
        let mut sets = Vec::new();
        let mut query = match only {
            Some(name) => format!("maxitems=300&name={}", escaped(name)),
            None => "maxitems=300".into(),
        };
        for _ in 0..PAGES {
            let answer = self.call(&path, &query, None).await?;
            let found = answer.list("ResourceRecordSets", "ResourceRecordSet");
            let before = sets.len();
            sets.extend(found.map(set));
            // They are sorted, so everything with this name comes first.
            if let Some(only) = only {
                sets.retain(|set: &Set| set.name == only);
                if sets.len() - before < 300 {
                    break;
                }
            }
            if answer.get("IsTruncated") != "true" {
                break;
            }
            let next = |name: &str| escaped(answer.get(name));
            let identifier = match next("NextRecordIdentifier") {
                id if id.is_empty() => String::new(),
                id => format!("identifier={id}&"),
            };
            query = format!(
                "{identifier}maxitems=300&name={}&type={}",
                next("NextRecordName"),
                next("NextRecordType")
            );
        }
        sets.retain(|set| set.kind != "SOA");
        Ok(sets)
    }
}

fn records(sets: Vec<Set>) -> Vec<DnsRecord> {
    let entries = sets.into_iter().flat_map(|set| set.entries);
    entries.map(|entry| entry.record).collect()
}

#[async_trait]
impl Provider for Route53 {
    async fn zones(&self) -> Outcome<Vec<Zone>> {
        let mut zones = Vec::new();
        let mut query = "maxitems=100".to_owned();
        for _ in 0..PAGES {
            let answer = self.call(BASE, &query, None).await?;
            for one in answer.list("HostedZones", "HostedZone") {
                // Nobody outside of AWS can ask a private one.
                let private = one.child("Config").map(|config| config.get("PrivateZone"));
                if private == Some("true") {
                    continue;
                }
                zones.push(Zone {
                    id: one.get("Id").trim_start_matches("/hostedzone/").into(),
                    shown: DnsZone {
                        provider: self.wire.name.clone(),
                        name: name(one.get("Name")),
                        ..DnsZone::default()
                    },
                });
            }
            if answer.get("IsTruncated") != "true" {
                break;
            }
            query = format!("marker={}&maxitems=100", escaped(answer.get("NextMarker")));
        }
        Ok(zones)
    }

    async fn complete(&self, zone: &mut Zone) -> Outcome<()> {
        let answer = self.call(&format!("{BASE}/{}", zone.id), "", None).await?;
        let servers = answer.child("DelegationSet").into_iter();
        let servers = servers.flat_map(|set| set.list("NameServers", "NameServer"));
        zone.shown.name_servers = servers.map(|server| name(server.text.trim())).collect();
        Ok(())
    }

    async fn all(&self, zone: &Zone) -> Outcome<Vec<DnsRecord>> {
        Ok(records(self.sets(zone, None).await?))
    }

    async fn named(&self, zone: &Zone, name: &str) -> Outcome<Vec<DnsRecord>> {
        Ok(records(self.sets(zone, Some(name)).await?))
    }

    async fn batch(
        &self,
        zone: &Zone,
        add: &[DnsRecord],
        change: &[(DnsRecord, DnsRecord)],
        remove: &[DnsRecord],
    ) -> Outcome<()> {
        let present = self.sets(zone, None).await?;
        let moves = moves(present, add, change, remove, write)?;
        if moves.is_empty() {
            return Ok(());
        }
        let path = format!("{BASE}/{}/rrset/", zone.id);
        self.call(&path, "", Some(changes(&moves))).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SETS: &str = r#"<?xml version="1.0"?>
<R xmlns="x"><ResourceRecordSets>
<ResourceRecordSet><Name>\052.shop.test.</Name><Type>A</Type><TTL>60</TTL><ResourceRecords>
<ResourceRecord><Value>192.0.2.1</Value></ResourceRecord></ResourceRecords></ResourceRecordSet>
<ResourceRecordSet><Name>shop.test.</Name><Type>TXT</Type><TTL>60</TTL><ResourceRecords>
<ResourceRecord><Value>&quot;caf\303\251 &amp; more&quot;</Value></ResourceRecord>
</ResourceRecords></ResourceRecordSet>
<ResourceRecordSet><Name>shop.test.</Name><Type>A</Type><AliasTarget>
<DNSName>lb.amazonaws.com.</DNSName></AliasTarget></ResourceRecordSet>
</ResourceRecordSets><IsTruncated>false</IsTruncated></R>"#;

    #[test]
    fn reads_and_writes_sets() {
        let answer = Node::read(SETS).unwrap();
        assert_eq!(answer.get("IsTruncated"), "false");
        let found = answer.list("ResourceRecordSets", "ResourceRecordSet");
        let sets: Vec<_> = found.map(set).collect();
        assert_eq!(sets[0].name, "*.shop.test");
        let text = &sets[1].entries[0];
        assert_eq!(text.record.content, "\"café & more\"");
        assert_eq!(write(&text.record), text.raw);
        let alias = &sets[2].entries[0].record;
        assert!(alias.locked.as_ref().unwrap().contains("AWS"));
        assert_eq!(alias.content, "alias of lb.amazonaws.com");
        assert!(written(&sets[1]).contains("<Value>&quot;caf\\303\\251 &amp; more&quot;</Value>"));
        for broken in ["<a><b></b>", "text", "</a>", "<a"] {
            assert!(Node::read(broken).is_none(), "{broken}");
        }
    }

    #[test]
    fn removes_before_it_adds() {
        let answer = Node::read(SETS).unwrap();
        let mut sets = answer
            .list("ResourceRecordSets", "ResourceRecordSet")
            .map(set);
        let (first, second) = (sets.next(), sets.next());
        let body = changes(&[
            Move {
                before: None,
                after: first,
            },
            Move {
                before: second,
                after: None,
            },
        ]);
        let (delete, create) = (body.find("DELETE").unwrap(), body.find("CREATE").unwrap());
        assert!(delete < create);
    }
}
