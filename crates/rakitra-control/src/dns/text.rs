// SPDX-License-Identifier: AGPL-3.0-only
//! Values of records as text, the way zone files write them. Most providers want them like that.

use rakitra_client::DnsRecord;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::{Field, TYPES, quoted, whole_name, within};

/// The part of a name before the domain. Empty for the domain itself.
pub(super) fn short<'a>(name: &'a str, zone: &str) -> &'a str {
    if !within(name, zone) {
        return name;
    }
    name.strip_suffix(zone)
        .unwrap_or(name)
        .trim_end_matches('.')
}

/// [`short`], with a sign for the domain itself.
pub(super) fn at<'a>(name: &'a str, zone: &str) -> &'a str {
    match short(name, zone) {
        "" => "@",
        short => short,
    }
}

/// The whole name of what a provider sent. Some send it whole, and others only the beginning.
pub(super) fn long(name: &str, zone: &str) -> String {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    match name.as_str() {
        "" | "@" => zone.into(),
        name => format!("{name}.{zone}"),
    }
}

/// Whether the value is only a name.
pub(super) fn is_host(kind: &str) -> bool {
    matches!(kind, "CNAME" | "ALIAS" | "DNAME" | "MX" | "NS" | "PTR")
}

/// Whether this part of a value is a name.
fn is_target(kind: &str, part: &str) -> bool {
    matches!(
        (kind, part),
        ("SRV" | "HTTPS" | "SVCB", "target") | ("NAPTR", "replacement")
    )
}

fn dotted(name: &str) -> String {
    match name {
        "." => name.into(),
        _ => format!("{}.", name.trim_end_matches('.')),
    }
}

/// The name without the dot at the end. Without one, some providers mean a name in the domain.
fn host(name: &str, zone: Option<&str>) -> String {
    match (name, zone) {
        (".", _) => name.into(),
        ("@", Some(zone)) => zone.into(),
        (_, Some(zone)) if !name.ends_with('.') => format!("{name}.{zone}"),
        _ => name.trim_end_matches('.').into(),
    }
}

fn plain(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        value => value.to_string(),
    }
}

fn in_quotes(text: &str) -> String {
    let text = text.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{text}\"")
}

/// The value after the priority of an MX record.
pub(super) fn value(record: &DnsRecord) -> String {
    let kind = record.kind.as_str();
    let Some(data) = &record.data else {
        return match is_host(kind) {
            true => dotted(&record.content),
            false => record.content.clone(),
        };
    };
    let fields = TYPES.iter().find(|(name, _)| *name == kind);
    let fields = fields.map(|(_, fields)| *fields).unwrap_or_default();
    let parts = fields.iter().map(|(name, _)| {
        let part = data.get(*name).map(plain).unwrap_or_default();
        match (kind, *name) {
            _ if is_target(kind, name) => dotted(&part),
            ("CAA", "value") | ("NAPTR", "flags" | "service" | "regex") => in_quotes(&part),
            _ => part,
        }
    });
    let parts: Vec<_> = parts.filter(|part| !part.is_empty()).collect();
    parts.join(" ")
}

/// Everything after the type in a zone file.
pub(super) fn full(record: &DnsRecord) -> String {
    match record.priority {
        Some(priority) => format!("{priority} {}", value(record)),
        None => value(record),
    }
}

/// Splits at spaces, but not in quotation marks. Those stay.
fn words(text: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let (mut inside, mut escaped) = (false, false);
    for letter in text.chars() {
        let space = letter.is_whitespace() && !inside && !escaped;
        if !escaped && letter == '"' {
            inside = !inside;
        }
        escaped = letter == '\\' && !escaped;
        match words.last_mut() {
            Some(word) if !space => word.push(letter),
            Some(word) if !word.is_empty() => words.push(String::new()),
            _ => {}
        }
    }
    words.retain(|word| !word.is_empty());
    words
}

/// The text without quotation marks. Bytes that cannot be seen are numbers: three digits, that
/// DNS writes in base 10 and Route 53 in base 8.
pub(super) fn unquoted(text: &str, base: u32) -> Vec<Vec<u8>> {
    if !text.trim_start().starts_with('"') {
        return vec![text.as_bytes().into()];
    }
    let part = |word: String| {
        let word = word.strip_prefix('"').unwrap_or(&word);
        let word = word.strip_suffix('"').unwrap_or(word).as_bytes();
        let (mut out, mut at) = (Vec::new(), 0);
        while at < word.len() {
            let number = word.get(at + 1..at + 4).filter(|_| word[at] == b'\\');
            let number = number.and_then(|digits| std::str::from_utf8(digits).ok());
            let number = number.and_then(|digits| u8::from_str_radix(digits, base).ok());
            if let Some(byte) = number {
                out.push(byte);
                at += 4;
                continue;
            }
            if word[at] == b'\\' && at + 1 < word.len() {
                at += 1;
            }
            out.push(word[at]);
            at += 1;
        }
        out
    };
    words(text).into_iter().map(part).collect()
}

/// The text of a TXT record without quotation marks, in one piece.
pub(super) fn text(content: &str) -> String {
    String::from_utf8_lossy(&unquoted(content, 10).concat()).into_owned()
}

/// Reads the value of a record. `relative` says whether names without a dot at the end are in
/// the domain. Without a priority in the text, it has to be set afterwards.
fn parsed(record: &mut DnsRecord, value: &str, zone: Option<&str>) -> Option<()> {
    let kind = record.kind.as_str();
    let (_, fields) = TYPES.iter().find(|(name, _)| *name == kind)?;
    let words = words(value);
    if fields.is_empty() {
        record.content = match (kind, words.as_slice()) {
            ("TXT", _) if value.trim_start().starts_with('"') => words.join(" "),
            ("TXT", _) => quoted(value),
            ("MX", [priority, name]) => {
                record.priority = Some(priority.parse().ok()?);
                host(name, zone)
            }
            (_, [name]) if is_host(kind) => host(name, zone),
            ("A" | "AAAA", [ip]) => ip.parse::<std::net::IpAddr>().ok()?.to_string(),
            ("OPENPGPKEY", [_, ..]) => words.concat(),
            _ => return None,
        };
        return Some(());
    }
    let mut data = Map::new();
    let last = fields.len() - 1;
    for (at, (name, field)) in fields.iter().enumerate() {
        let word = match (kind, at == last) {
            // Parameters stay apart, but long numbers may only be split to be read.
            ("HTTPS" | "SVCB", true) => words.get(at..).unwrap_or_default().join(" "),
            ("TLSA" | "SMIMEA" | "SSHFP" | "DS" | "DNSKEY" | "CERT", true) => {
                words.get(at..)?.concat()
            }
            _ => words.get(at)?.clone(),
        };
        let value = match field {
            Field::Number(_) | Field::Range(..) => Value::Number(word.parse().ok()?),
            _ if is_target(kind, name) => host(&word, zone).into(),
            _ if word.starts_with('"') && !matches!(kind, "HTTPS" | "SVCB") => text(&word).into(),
            _ => word.into(),
        };
        data.insert((*name).into(), value);
    }
    if matches!(kind, "SRV" | "CAA" | "NAPTR") && words.len() > fields.len() {
        return None;
    }
    record.data = Some(data);
    Some(())
}

/// A record as a provider sent it. One that is not understood can be seen, but not changed.
pub(super) fn record(name: String, kind: &str, value: &str, zone: Option<&str>) -> DnsRecord {
    let mut record = DnsRecord {
        kind: kind.into(),
        name,
        ttl: 1,
        ..DnsRecord::default()
    };
    if parsed(&mut record, value, zone).is_none() {
        record.content = value.into();
        record.priority = None;
        record.locked = Some(FOREIGN.into());
    }
    record
}

pub(super) const FOREIGN: &str = "This kind of record can only be changed at the provider.";

/// For providers that have no number for each record.
pub(super) fn id(kind: &str, name: &str, value: &str) -> String {
    let hash = Sha256::digest(format!("{kind} {name} {value}"));
    let hash = hash.iter().take(8);
    hash.map(|byte| format!("{byte:02x}")).collect()
}

/// Whether two records say the same, whatever the provider makes of it otherwise.
pub(crate) fn same(a: &DnsRecord, b: &DnsRecord) -> bool {
    a.kind == b.kind && a.name == b.name && full(a).eq_ignore_ascii_case(&full(b))
}

/// A zone file with all records.
pub(super) fn file(records: &[DnsRecord], zone: &str) -> String {
    let mut file = format!("$ORIGIN {zone}.\n");
    for one in records {
        // What only this provider understands would break the file elsewhere.
        let again = record(one.name.clone(), &one.kind, &full(one), None);
        let aside = one.off || again.locked.is_some();
        let mark = if aside { "; " } else { "" };
        let ttl = match one.ttl {
            1 => String::new(),
            ttl => format!("{ttl}\t"),
        };
        let value = full(one).replace(['\r', '\n'], " ");
        file += &format!("{mark}{}.\t{ttl}IN\t{}\t{value}\n", one.name, one.kind);
    }
    file
}

/// Seconds, also written like `1h30m`.
fn seconds(word: &str) -> Option<u32> {
    if !word.starts_with(|letter: char| letter.is_ascii_digit()) {
        return None;
    }
    let (mut all, mut number) = (0_u32, String::new());
    for letter in word.chars() {
        if letter.is_ascii_digit() {
            number.push(letter);
            continue;
        }
        let unit = match letter.to_ascii_lowercase() {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            'w' => 604_800,
            _ => return None,
        };
        all = all.checked_add(number.parse::<u32>().ok()?.checked_mul(unit)?)?;
        number.clear();
    }
    match number.as_str() {
        "" => Some(all),
        rest => all.checked_add(rest.parse().ok()?),
    }
}

/// Lines without comments, where a value in parentheses is on one line. A space at the beginning
/// stays, because it means the name of the line before.
fn joined(file: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let (mut line, mut open) = (String::new(), false);
    for text in file.lines() {
        let (mut inside, mut escaped) = (false, false);
        for letter in text.chars() {
            match letter {
                ';' if !inside && !escaped => break,
                '(' if !inside && !escaped => open = true,
                ')' if !inside && !escaped => open = false,
                _ => {
                    if letter == '"' && !escaped {
                        inside = !inside;
                    }
                    line.push(letter);
                }
            }
            escaped = letter == '\\' && !escaped;
        }
        if open {
            line.push(' ');
        } else if !line.trim().is_empty() {
            lines.push(std::mem::take(&mut line));
        } else {
            line.clear();
        }
    }
    lines.extend((!line.trim().is_empty()).then_some(line));
    lines
}

/// The records of a zone file. SOA is left out, because every provider has its own.
pub(crate) fn read_file(file: &str, zone: &str) -> Result<Vec<DnsRecord>, String> {
    let (mut origin, mut usual) = (zone.to_owned(), 1);
    let mut name = zone.to_owned();
    let mut records = Vec::new();
    for line in joined(file) {
        let wrong = || {
            let start: String = line.trim().chars().take(80).collect();
            format!("this line of the file is not understood: {start}")
        };
        let mut rest = words(&line).into_iter().peekable();
        let first = rest.peek().cloned().unwrap_or_default();
        match first.as_str() {
            "$ORIGIN" => {
                origin = rest.nth(1).ok_or_else(wrong)?.to_ascii_lowercase();
                origin = whole_name(&origin, zone);
                continue;
            }
            "$TTL" => {
                usual = rest
                    .nth(1)
                    .and_then(|ttl| seconds(&ttl))
                    .ok_or_else(wrong)?;
                continue;
            }
            _ if first.starts_with('$') => return Err(wrong()),
            _ => {}
        }
        if !line.starts_with(char::is_whitespace) {
            rest.next();
            name = whole_name(&first, &origin);
        }
        let mut ttl = usual;
        while let Some(word) = rest.peek() {
            match seconds(word) {
                Some(found) => ttl = found,
                None if ["IN", "in", "CH", "HS"].contains(&word.as_str()) => {}
                None => break,
            }
            rest.next();
        }
        let kind = rest.next().ok_or_else(wrong)?.to_ascii_uppercase();
        if kind == "SOA" {
            continue;
        }
        let value = rest.collect::<Vec<_>>().join(" ");
        let mut one = record(name.clone(), &kind, &value, Some(&origin));
        if one.locked.is_some() {
            return Err(wrong());
        }
        one.ttl = ttl;
        records.push(one);
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZONE: &str = "shop.test";

    #[test]
    fn writes_what_it_read() {
        for (kind, value) in [
            ("A", "192.0.2.1"),
            ("AAAA", "2001:db8::1"),
            ("CNAME", "a.example.com."),
            ("MX", "10 mail.example.com."),
            ("TXT", "\"v=spf1 -all\""),
            ("TXT", "\"a \\\"b\\\"\" \"c\""),
            ("SRV", "10 5 5060 sip.example.com."),
            ("CAA", "0 issue \"letsencrypt.org\""),
            ("HTTPS", "1 . alpn=\"h2,h3\" port=8443"),
            ("SVCB", "0 a.example.com."),
            ("TLSA", "3 1 1 abcdef"),
            ("DS", "1 13 2 abcdef"),
            ("NAPTR", "100 10 \"u\" \"E2U+sip\" \"!^.*$!sip:a@b!\" ."),
        ] {
            let read = record("a.shop.test".into(), kind, value, Some(ZONE));
            assert_eq!(read.locked, None, "{kind} {value}");
            assert_eq!(full(&read), value, "{kind}");
        }
        for (kind, value) in [
            ("HINFO", "a b"),
            ("MX", "mail"),
            ("SRV", "1 2 a"),
            ("A", "x"),
        ] {
            let priority = kind == "MX";
            let read = record("a.shop.test".into(), kind, value, None);
            assert_eq!(read.locked.is_some(), !priority, "{kind} {value}");
        }
    }

    #[test]
    fn knows_whose_name_it_is() {
        let read = |value, zone| record("a".into(), "CNAME", value, zone).content;
        assert_eq!(read("www", Some(ZONE)), "www.shop.test");
        assert_eq!(read("@", Some(ZONE)), ZONE);
        assert_eq!(read("www.example.com.", Some(ZONE)), "www.example.com");
        assert_eq!(read("www.example.com", None), "www.example.com");
        assert_eq!((at(ZONE, ZONE), at("a.b.shop.test", ZONE)), ("@", "a.b"));
        assert_eq!(
            (long("@", ZONE), long("A.b", ZONE)),
            (ZONE.into(), "a.b.shop.test".into())
        );
    }

    #[test]
    fn reads_text_with_and_without_quotes() {
        assert_eq!(text("\"a\\\"b\" \"c\""), "a\"bc");
        assert_eq!(text("plain; text"), "plain; text");
        assert_eq!(text("\"\\195\\169\""), "é");
        assert_eq!(unquoted("\"\\303\\251\"", 8).concat(), "é".as_bytes());
        let read = record("a".into(), "TXT", "v=spf1 a \"b\"", None);
        assert_eq!(read.content, "\"v=spf1 a \\\"b\\\"\"");
    }

    #[test]
    fn reads_zone_files() {
        let text = "$TTL 1h\n$ORIGIN shop.test.\n@ IN SOA ns. x. ( 1 2 ; three\n 3 4 5 )\n\
                    @\t300 IN A 192.0.2.1 ; home\n   IN AAAA 2001:db8::1\n\
                    www CNAME @\nt IN TXT ( \"a;b\"\n \"c\" )\nmail.shop.test. MX 5 mx\n";
        let found = read_file(text, ZONE).unwrap();
        let shown = found
            .iter()
            .map(|one| format!("{} {} {} {}", one.name, one.ttl, one.kind, full(one)));
        assert_eq!(
            shown.collect::<Vec<_>>(),
            [
                "shop.test 300 A 192.0.2.1",
                "shop.test 3600 AAAA 2001:db8::1",
                "www.shop.test 3600 CNAME shop.test.",
                "t.shop.test 3600 TXT \"a;b\" \"c\"",
                "mail.shop.test 3600 MX 5 mx.shop.test.",
            ]
        );
        assert_eq!(read_file(&file(&found, ZONE), ZONE).unwrap(), found);
        assert!(read_file("a IN A nonsense\n", ZONE).is_err());
        assert_eq!(seconds("1h30m"), Some(5400));
        assert_eq!(seconds("mx"), None);
    }
}
