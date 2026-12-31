// SPDX-License-Identifier: AGPL-3.0-only
//! DNS records at a provider: what can be written, and what is worth a warning.

mod account;
mod alibaba;
mod azure;
pub(crate) mod cloudflare;
mod digitalocean;
mod hetzner;
mod infomaniak;
pub(crate) mod kinds;
mod lookup;
mod ovhcloud;
mod porkbun;
mod route53;
mod sets;
mod sign;
mod singles;
mod spaceship;
mod tencent;
mod text;
mod wire;

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use rakitra_client::{DnsField, DnsRecord, DnsType};
use serde_json::{Map, Value};

pub(crate) use self::account::{Account, Zone, asks, select, settle};
use self::kinds::Facts;
pub(crate) use self::text::{read_file, same};
use crate::manager::Refusal;
use crate::outgoing;

type Outcome<T> = Result<T, Refusal>;

/// The comment of records that were made here. Only those are ever removed with an application.
pub(crate) const MARK: &str = "Made by Rakitra WAF";
/// Largest number of changes at once.
pub(crate) const BATCH: usize = 200;

/// A number from 0 to the second value, one of some words, or any text.
enum Field {
    Number(f64),
    Range(f64, f64),
    Choice(&'static [&'static str]),
    Text,
}
use Field::{Choice, Number, Range, Text};

const BYTE: Field = Number(255.0);
const WORD: Field = Number(65535.0);
const METERS: Field = Number(90_000_000.0);

/// Kinds and what their value consists of, most used first. Those without parts are plain text.
/// Taken from the OpenAPI description of Cloudflare, but the DNS standards say the same.
const TYPES: [(&str, &[(&str, Field)]); 23] = [
    ("A", &[]),
    ("AAAA", &[]),
    ("CNAME", &[]),
    ("TXT", &[]),
    ("MX", &[]),
    ("NS", &[]),
    (
        "SRV",
        &[
            ("priority", WORD),
            ("weight", WORD),
            ("port", WORD),
            ("target", Text),
        ],
    ),
    (
        "CAA",
        &[
            ("flags", BYTE),
            ("tag", Choice(&["issue", "issuewild", "iodef"])),
            ("value", Text),
        ],
    ),
    (
        "HTTPS",
        &[("priority", WORD), ("target", Text), ("value", Text)],
    ),
    (
        "SVCB",
        &[("priority", WORD), ("target", Text), ("value", Text)],
    ),
    ("PTR", &[]),
    (
        "TLSA",
        &[
            ("usage", BYTE),
            ("selector", BYTE),
            ("matching_type", BYTE),
            ("certificate", Text),
        ],
    ),
    (
        "SSHFP",
        &[("algorithm", BYTE), ("type", BYTE), ("fingerprint", Text)],
    ),
    (
        "DS",
        &[
            ("key_tag", WORD),
            ("algorithm", BYTE),
            ("digest_type", BYTE),
            ("digest", Text),
        ],
    ),
    (
        "DNSKEY",
        &[
            ("flags", WORD),
            ("protocol", BYTE),
            ("algorithm", BYTE),
            ("public_key", Text),
        ],
    ),
    (
        "NAPTR",
        &[
            ("order", WORD),
            ("preference", WORD),
            ("flags", Text),
            ("service", Text),
            ("regex", Text),
            ("replacement", Text),
        ],
    ),
    ("URI", &[("weight", WORD), ("target", Text)]),
    (
        "SMIMEA",
        &[
            ("usage", BYTE),
            ("selector", BYTE),
            ("matching_type", BYTE),
            ("certificate", Text),
        ],
    ),
    (
        "CERT",
        &[
            ("type", WORD),
            ("key_tag", WORD),
            ("algorithm", BYTE),
            ("certificate", Text),
        ],
    ),
    ("OPENPGPKEY", &[]),
    ("ALIAS", &[]),
    ("DNAME", &[]),
    (
        "LOC",
        &[
            ("lat_degrees", Number(90.0)),
            ("lat_minutes", Number(59.0)),
            ("lat_seconds", Number(59.999)),
            ("lat_direction", Choice(&["N", "S"])),
            ("long_degrees", Number(180.0)),
            ("long_minutes", Number(59.0)),
            ("long_seconds", Number(59.999)),
            ("long_direction", Choice(&["E", "W"])),
            ("altitude", Range(-100_000.0, 42_849_672.95)),
            ("size", METERS),
            ("precision_horz", METERS),
            ("precision_vert", METERS),
        ],
    ),
];

/// Visitors can only go through a proxy with these.
fn proxiable(kind: &str) -> bool {
    matches!(kind, "A" | "AAAA" | "CNAME")
}

/// Those of a provider, in the order that it has them.
fn types(facts: &Facts) -> Vec<DnsType> {
    let field = |(name, field): &(&str, Field)| {
        let (min, max) = match field {
            Number(max) => (0.0, *max),
            Range(min, max) => (*min, *max),
            Choice(_) | Text => (0.0, 0.0),
        };
        DnsField {
            name: (*name).into(),
            number: matches!(field, Number(_) | Range(..)),
            min,
            max,
            choices: match field {
                Choice(choices) => choices.iter().map(ToString::to_string).collect(),
                _ => Vec::new(),
            },
        }
    };
    let kind = |(name, fields): &(&str, &[(&str, Field)])| DnsType {
        name: (*name).into(),
        proxiable: facts.proxy && proxiable(name),
        priority: matches!(*name, "MX" | "URI"),
        priority_max: facts.priority,
        fields: fields.iter().map(field).collect(),
    };
    let known = facts.types.iter();
    let known = known.filter_map(|name| TYPES.iter().find(|(one, _)| one == name));
    known.map(kind).collect()
}

fn invalid(text: String) -> Refusal {
    Refusal::Invalid(text)
}

/// The whole name of what someone wrote for a domain.
pub(crate) fn whole_name(name: &str, zone: &str) -> String {
    let name = name.trim().to_ascii_lowercase();
    // A dot at the end says that nothing is missing.
    if let Some(whole) = name.strip_suffix('.') {
        return whole.into();
    }
    match name.as_str() {
        "" | "@" => zone.into(),
        name if within(name, zone) => name.into(),
        name => format!("{name}.{zone}"),
    }
}

pub(crate) fn within(name: &str, zone: &str) -> bool {
    name.strip_suffix(zone)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// Checks a record that someone wrote, and completes it.
pub(crate) fn checked(record: &DnsRecord, zone: &str, facts: &Facts) -> Outcome<DnsRecord> {
    let kind = record.kind.trim().to_ascii_uppercase();
    let found = TYPES.iter().find(|(name, _)| *name == kind);
    let Some((_, fields)) = found.filter(|_| facts.types.contains(&kind.as_str())) else {
        return Err(invalid(format!(
            "{} has no record type \"{kind}\", use {}",
            facts.title,
            facts.types.join(", ")
        )));
    };
    let mut new = record.clone();
    new.name = whole_name(&record.name, zone);
    let wrong = |what: &str| invalid(format!("{kind} {}: {what}", new.name));
    if !within(&new.name, zone) || new.name.len() > 253 || new.name.contains(char::is_whitespace) {
        return Err(wrong(&format!("the name must end with {zone}")));
    }
    let content = record.content.trim();
    if fields.is_empty() {
        let hostname = || {
            let name = content.trim_end_matches('.');
            let valid = |byte: u8| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte);
            !name.is_empty() && name.len() <= 253 && (name.bytes().all(valid) || !name.is_ascii())
        };
        let problem = match kind.as_str() {
            "A" if content.parse::<Ipv4Addr>().is_err() => "the value must be an IPv4 address",
            "AAAA" if content.parse::<Ipv6Addr>().is_err() => "the value must be an IPv6 address",
            kind if text::is_host(kind) && !hostname() && !(kind == "MX" && content == ".") => {
                "the value must be a name such as server.example.com"
            }
            "CNAME"
                if content
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(&new.name) =>
            {
                "it cannot lead to itself"
            }
            _ if content.is_empty() => "enter a value",
            _ if content.contains(['\n', '\r']) => "the value must be on one line",
            _ => "",
        };
        if !problem.is_empty() {
            return Err(wrong(problem));
        }
        new.content = match kind.as_str() {
            "TXT" => quoted(content),
            _ => content.into(),
        };
        new.data = None;
    } else {
        new.data = Some(data(fields, record.data.as_ref()).map_err(|error| wrong(&error))?);
        // The provider writes it.
        new.content = String::new();
    }
    if matches!(kind.as_str(), "MX" | "URI") {
        let priority = record.priority.ok_or_else(|| wrong("enter a priority"))?;
        if priority > facts.priority {
            let most = facts.priority;
            return Err(wrong(&format!("the priority may be at most {most}")));
        }
        new.priority = Some(priority);
    } else {
        new.priority = None;
    }
    let lacks = |what: &str| wrong(&format!("{} has no {what}", facts.title));
    if !facts.proxy {
        if new.proxied || new.ipv4_only || new.ipv6_only {
            return Err(lacks("proxy"));
        }
        if new.flatten || !new.tags.is_empty() {
            return Err(lacks("tags and no flattening"));
        }
    }
    if new.proxied && !proxiable(&kind) {
        return Err(wrong("only A, AAAA and CNAME can go through the proxy"));
    }
    if new.proxied {
        new.ttl = 1;
    }
    let ttl = &facts.ttl;
    if new.ttl == 1 {
        new.ttl = ttl.usual;
    }
    if !(ttl.min..=ttl.max).contains(&new.ttl) && !(ttl.automatic && new.ttl == 1) {
        let automatic = if ttl.automatic {
            ", or 1 for automatic"
        } else {
            ""
        };
        return Err(wrong(&format!(
            "the TTL must be {} to {} seconds{automatic}",
            ttl.min, ttl.max
        )));
    }
    if new.flatten && kind != "CNAME" {
        return Err(wrong("only a CNAME can be flattened"));
    }
    if (new.ipv4_only || new.ipv6_only) && !new.proxied || (new.ipv4_only && new.ipv6_only) {
        return Err(wrong(
            "choose only IPv4 or only IPv6, and only with the proxy",
        ));
    }
    new.comment = record.comment.trim().into();
    let most = match facts.comment {
        Some((_, most)) => most,
        None if new.comment.is_empty() => 0,
        None => return Err(lacks("comments")),
    };
    if new.comment.contains(['\n', '\r']) || new.comment.chars().count() > most {
        return Err(wrong(&format!(
            "the comment must be one line of at most {most} letters"
        )));
    }
    let tags = record.tags.iter().map(|tag| tag.trim().to_owned());
    new.tags = tags.filter(|tag| !tag.is_empty()).collect();
    new.kind = kind;
    (new.locked, new.off) = (None, false);
    Ok(new)
}

fn data(
    fields: &[(&str, Field)],
    given: Option<&Map<String, Value>>,
) -> Result<Map<String, Value>, String> {
    let empty = Map::new();
    let given = given.unwrap_or(&empty);
    let known = |name: &String| fields.iter().any(|(field, _)| field == name);
    if let Some(unknown) = given.keys().find(|name| !known(name)) {
        return Err(format!("there is no field \"{unknown}\""));
    }
    let mut data = Map::new();
    for (name, field) in fields {
        // Forms and the command line only have text.
        let value = match given.get(*name) {
            Some(Value::String(text)) => text.trim().to_owned(),
            Some(Value::Number(number)) => number.to_string(),
            _ => String::new(),
        };
        let number = |min: f64, max: f64| {
            let number = value.parse::<serde_json::Number>().ok();
            let fits = |number: &serde_json::Number| {
                number.as_f64().is_some_and(|x| (min..=max).contains(&x))
            };
            let number = number.filter(fits).map(Value::Number);
            number.ok_or_else(|| format!("{name} must be a number from {min} to {max}"))
        };
        let value = match field {
            Number(max) => number(0.0, *max)?,
            Range(min, max) => number(*min, *max)?,
            Choice(choices) if !choices.contains(&value.as_str()) => {
                return Err(format!("{name} must be one of {}", choices.join(", ")));
            }
            // An alias has no parameters, and most rules of NAPTR leave something out.
            Text if value.is_empty()
                && !matches!(*name, "value" | "flags" | "service" | "regex") =>
            {
                return Err(format!("enter {name}"));
            }
            Choice(_) | Text => Value::String(value),
        };
        data.insert((*name).into(), value);
    }
    Ok(data)
}

/// The text of a TXT record as DNS writes it, in parts of at most 255 bytes.
fn quoted(text: &str) -> String {
    match text.starts_with('"') {
        true => text.into(),
        false => quoted_all(text),
    }
}

/// [`quoted`], for a text whose own quotation marks belong to it.
fn quoted_all(text: &str) -> String {
    let mut parts = vec![String::new()];
    let mut length = 0;
    for letter in text.chars() {
        length += letter.len_utf8();
        if length > 255 {
            parts.push(String::new());
            length = letter.len_utf8();
        }
        if let Some(part) = parts.last_mut() {
            if matches!(letter, '"' | '\\') {
                part.push('\\');
            }
            part.push(letter);
        }
    }
    let parts = parts.iter().map(|part| format!("\"{part}\""));
    parts.collect::<Vec<_>>().join(" ")
}

/// Records of a zone file, one per line, without comments and settings.
pub(crate) fn lines(file: &str) -> Vec<String> {
    let lines = file.lines().map(str::trim);
    let lines = lines.filter(|line| !line.is_empty() && !line.starts_with([';', '$']));
    lines.map(ToOwned::to_owned).collect()
}

/// The addresses that the internet sees when this server connects to it, IPv4 first.
pub(crate) async fn public_addresses() -> Vec<String> {
    // An address instead of a name, so that it is clear which kind of address is used.
    let ask = async |host: &str| {
        let url = format!("https://{host}/cdn-cgi/trace");
        let answer = outgoing::get(&url, 16 * 1024, Duration::from_secs(5)).await;
        seen(&String::from_utf8_lossy(&answer.ok()?))
    };
    let (v4, v6) = tokio::join!(ask("1.1.1.1"), ask("[2606:4700:4700::1111]"));
    v4.into_iter().chain(v6).collect()
}

fn seen(trace: &str) -> Option<String> {
    let ip = trace.lines().find_map(|line| line.strip_prefix("ip="))?;
    let ip: std::net::IpAddr = ip.trim().parse().ok()?;
    Some(ip.to_string())
}

#[cfg(test)]
mod tests {
    use rakitra_rules::DnsKind;

    use super::*;

    fn check(record: &DnsRecord) -> Outcome<DnsRecord> {
        checked(record, "example.com", kinds::facts(DnsKind::Cloudflare))
    }

    fn record(kind: &str, name: &str, content: &str) -> DnsRecord {
        DnsRecord {
            kind: kind.into(),
            name: name.into(),
            content: content.into(),
            ttl: 1,
            ..DnsRecord::default()
        }
    }

    #[test]
    fn completes_names() {
        for (name, whole) in [
            ("@", "example.com"),
            ("", "example.com"),
            ("Shop", "shop.example.com"),
            ("shop.example.com", "shop.example.com"),
            ("shop.example.com.", "shop.example.com"),
            ("notexample.com", "notexample.com.example.com"),
            ("*", "*.example.com"),
        ] {
            assert_eq!(whole_name(name, "example.com"), whole, "{name}");
        }
        assert!(check(&record("A", "shop.test.", "192.0.2.1")).is_err());
    }

    #[test]
    fn refuses_values_that_do_not_fit() {
        assert!(check(&record("a", "shop", "192.0.2.1")).is_ok());
        for (kind, content) in [
            ("A", "2001:db8::1"),
            ("AAAA", "192.0.2.1"),
            ("CNAME", "shop.example.com"),
            ("CNAME", "two words"),
            ("TXT", ""),
            ("MX", "mail.example.com"),
            ("SOA", "x"),
        ] {
            assert!(
                check(&record(kind, "shop", content)).is_err(),
                "{kind} {content}"
            );
        }
        let mut proxied = record("A", "shop", "192.0.2.1");
        (proxied.proxied, proxied.ttl) = (true, 300);
        assert_eq!(check(&proxied).unwrap().ttl, 1);
        proxied = record("TXT", "shop", "x");
        proxied.proxied = true;
        assert!(check(&proxied).is_err());
    }

    #[test]
    fn checks_the_parts_of_a_value() {
        let mut srv = record("SRV", "_sip._tcp", "");
        let data = |port: &str| {
            let parts = [
                ("priority", "10"),
                ("weight", "5"),
                ("port", port),
                ("target", "a.test"),
            ];
            let parts = parts.map(|(name, value)| (name.to_owned(), Value::from(value)));
            Some(parts.into_iter().collect())
        };
        srv.data = data("5060");
        let done = check(&srv).unwrap();
        assert_eq!(done.data.unwrap()["port"], 5060);
        srv.data = data("70000");
        let error = check(&srv).unwrap_err().to_string();
        assert!(error.contains("port must be a number from 0 to 65535"));
        srv.data = None;
        assert!(check(&srv).is_err());
    }

    #[test]
    fn writes_text_like_dns_does() {
        assert_eq!(quoted("v=spf1 -all"), "\"v=spf1 -all\"");
        assert_eq!(quoted("\"done\""), "\"done\"");
        assert_eq!(quoted("a\"b"), "\"a\\\"b\"");
        let long = quoted(&"x".repeat(300));
        assert_eq!(long.split(' ').next().map(str::len), Some(257));
    }

    #[test]
    fn reads_what_others_see() {
        let trace = "fl=1\nip=203.0.113.7\nts=1\n";
        assert_eq!(seen(trace), Some("203.0.113.7".into()));
        assert_eq!(seen("ip=<script>"), None);
        assert_eq!(
            lines("$TTL 1\n; x\n\na IN A 192.0.2.1\n"),
            ["a IN A 192.0.2.1"]
        );
    }

    #[test]
    fn follows_the_limits_of_each_provider() {
        let at = |kind, record: &DnsRecord| checked(record, "example.com", kinds::facts(kind));
        let mut one = record("A", "shop", "192.0.2.1");
        for (kind, ttl) in [
            (DnsKind::Cloudflare, 1),
            (DnsKind::Porkbun, 600),
            (DnsKind::Spaceship, 3600),
            (DnsKind::Hetzner, 1),
        ] {
            assert_eq!(at(kind, &one).unwrap().ttl, ttl, "{kind:?}");
        }
        one.ttl = 7200;
        assert!(at(DnsKind::Spaceship, &one).is_err());
        one.ttl = 1;
        one.comment = "mine".into();
        assert!(at(DnsKind::Hetzner, &one).is_ok());
        assert!(at(DnsKind::Digitalocean, &one).is_err());
        one.comment.clear();
        one.proxied = true;
        assert!(at(DnsKind::Route53, &one).is_err());
        let mut mail = record("MX", "@", "mail.example.com");
        mail.priority = Some(60);
        assert!(at(DnsKind::Alibaba, &mail).is_err());
        assert!(at(DnsKind::Tencent, &mail).is_ok());
        assert!(at(DnsKind::Azure, &record("ALIAS", "@", "a.test")).is_err());
        assert!(at(DnsKind::Porkbun, &record("ALIAS", "@", "a.test")).is_ok());
    }
}
