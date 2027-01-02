// SPDX-License-Identifier: AGPL-3.0-only
//! Changes one application or rule in the text of a configuration file. People write comments in
//! that file, so only the settings that change are replaced.

use std::ops::Range;

use granit_parser::{Event, Parser, StructureStyle};
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::ConfigError;
use crate::advisor::AdvisorConfig;
use crate::config::{
    AcmeConfig, AdminConfig, AppConfig, BackupConfig, ClientIpConfig, Config, GeoIpConfig,
    LoggingConfig, RemoteConfig, RuleAction, RuleConfig, StorageConfig, VpnConfig,
};
use crate::dns::DnsConfig;
use crate::integrations::{Integrations, MetricsConfig, NotificationsConfig, telegram_api};
use crate::live::LiveTrafficConfig;

/// Longest list that is written on one line.
const LINE: usize = 80;

impl Config {
    /// The configuration with other settings for one application, or without it.
    pub fn with_app(&self, name: &str, new: Option<&AppConfig>) -> Result<Self, ConfigError> {
        let mut config = self.clone();
        let index = config.apps.iter().position(|app| app.name == name);
        match (index, new) {
            (Some(index), Some(new)) => config.apps[index] = new.clone(),
            (Some(index), None) => drop(config.apps.remove(index)),
            (None, Some(new)) => config.apps.push(new.clone()),
            (None, None) => {}
        }
        config.check()
    }

    /// The configuration with another rule in the place of one, or without it. A new rule is the
    /// last one, unless it accepts requests: then the others must not be evaluated first.
    pub fn with_rule(&self, id: &str, new: Option<&RuleConfig>) -> Result<Self, ConfigError> {
        let mut config = self.clone();
        let index = config.rules.iter().position(|rule| rule.id == id);
        match (index, new) {
            (Some(index), Some(new)) => config.rules[index] = new.clone(),
            (Some(index), None) => drop(config.rules.remove(index)),
            (None, Some(new)) if new.action == RuleAction::Allow => {
                config.rules.insert(0, new.clone());
            }
            (None, Some(new)) => config.rules.push(new.clone()),
            (None, None) => {}
        }
        config.check()
    }
}

/// The text of a configuration with other settings for one application, or without it. The
/// application is added when it does not exist.
pub fn edit_app(yaml: &str, name: &str, new: Option<&AppConfig>) -> Result<String, ConfigError> {
    let old = Config::parse(yaml)?;
    let wanted = old.with_app(name, new)?;
    let change = Change {
        index: old.apps.iter().position(|app| app.name == name),
        old: values(&old.apps)?,
        new: new.map(value).transpose()?,
        first: false,
    };
    let text = splice(yaml, &APPS, &defaults(), change).ok_or(ConfigError::Edit)?;
    checked(text, &wanted)
}

/// Like [`edit_app`], for a rule.
pub fn edit_rule(yaml: &str, id: &str, new: Option<&RuleConfig>) -> Result<String, ConfigError> {
    let old = Config::parse(yaml)?;
    let wanted = old.with_rule(id, new)?;
    let change = Change {
        index: old.rules.iter().position(|rule| rule.id == id),
        old: values(&old.rules)?,
        new: new.map(value).transpose()?,
        first: new.is_some_and(|new| new.action == RuleAction::Allow),
    };
    let text = splice(yaml, &RULES, &rule_defaults(), change).ok_or(ConfigError::Edit)?;
    checked(text, &wanted)
}

/// The text of a configuration with other databases for countries and networks.
pub fn edit_geoip(yaml: &str, new: &GeoIpConfig) -> Result<String, ConfigError> {
    let old = Config::parse(yaml)?;
    let wanted = Config {
        geoip: new.clone(),
        ..old.clone()
    }
    .check()?;
    let settings = |geoip: &GeoIpConfig| Ok::<_, ConfigError>(json!({ "geoip": value(geoip)? }));
    let (before, after) = (settings(&old.geoip)?, settings(new)?);
    let mut edits = Vec::new();
    let text = parse(yaml)
        .filter(|root| change(yaml, root, &before, &after, &Value::Null, &mut edits))
        .and_then(|_| replace(yaml, edits));
    checked(text.ok_or(ConfigError::Edit)?, &wanted)
}

/// The text of a configuration with other metrics, notifications and syslog.
pub fn edit_integrations(yaml: &str, new: &Integrations) -> Result<String, ConfigError> {
    let old = Config::parse(yaml)?;
    let wanted = Config {
        metrics: new.metrics.clone(),
        notifications: new.notifications.clone(),
        syslog: new.syslog.clone(),
        ..old.clone()
    }
    .check()?;
    let settings = |parts: &Integrations| {
        let mut settings = value(parts)?;
        if parts.notifications == NotificationsConfig::default() {
            settings["notifications"] = Value::Null;
        }
        Ok::<_, ConfigError>(settings)
    };
    let mut defaults = json!({
        "metrics": value(&MetricsConfig::default())?,
        "notifications": value(&NotificationsConfig::default())?,
        "syslog": { "protocol": "tls", "format": "json" },
    });
    defaults["notifications"]["telegram"] = json!({ "api": telegram_api() });
    let (before, after) = (settings(&old.integrations())?, settings(new)?);
    let mut edits = Vec::new();
    let text = parse(yaml)
        .filter(|root| change(yaml, root, &before, &after, &defaults, &mut edits))
        .and_then(|_| replace(yaml, edits));
    checked(text.ok_or(ConfigError::Edit)?, &wanted)
}

/// The text of a configuration with other DNS providers and addresses.
pub fn edit_dns(yaml: &str, new: &DnsConfig) -> Result<String, ConfigError> {
    let old = Config::parse(yaml)?;
    let wanted = Config {
        dns: new.clone(),
        ..old.clone()
    }
    .check()?;
    let settings = |dns: &DnsConfig| {
        Ok::<_, ConfigError>(match *dns == DnsConfig::default() {
            true => json!({ "dns": null }),
            false => json!({ "dns": value(dns)? }),
        })
    };
    let (before, after) = (settings(&old.dns)?, settings(new)?);
    let mut edits = Vec::new();
    let text = parse(yaml)
        .filter(|root| change(yaml, root, &before, &after, &json!({}), &mut edits))
        .and_then(|_| replace(yaml, edits));
    checked(text.ok_or(ConfigError::Edit)?, &wanted)
}

/// Changes how long data is kept, what is recorded and what is masked.
pub fn edit_data(
    yaml: &str,
    storage: &StorageConfig,
    logging: &LoggingConfig,
) -> Result<String, ConfigError> {
    let old = Config::parse(yaml)?;
    let wanted = Config {
        storage: storage.clone(),
        logging: logging.clone(),
        ..old.clone()
    }
    .check()?;
    let settings = |storage: &StorageConfig, logging: &LoggingConfig| {
        Ok::<_, ConfigError>(json!({ "storage": value(storage)?, "logging": value(logging)? }))
    };
    let defaults = settings(&StorageConfig::default(), &LoggingConfig::default())?;
    let before = settings(&old.storage, &old.logging)?;
    let after = settings(storage, logging)?;
    let mut edits = Vec::new();
    let text = parse(yaml)
        .filter(|root| change(yaml, root, &before, &after, &defaults, &mut edits))
        .and_then(|_| replace(yaml, edits));
    checked(text.ok_or(ConfigError::Edit)?, &wanted)
}

/// Changes when backups are made and how they are encrypted.
pub fn edit_backup(yaml: &str, new: &BackupConfig) -> Result<String, ConfigError> {
    let old = Config::parse(yaml)?;
    let wanted = Config {
        backup: new.clone(),
        ..old.clone()
    }
    .check()?;
    let settings = |backup: &BackupConfig| {
        // As if it was not there, when it says nothing.
        let backup = if *backup == BackupConfig::default() {
            Value::Null
        } else {
            value(backup)?
        };
        Ok::<_, ConfigError>(json!({ "backup": backup }))
    };
    let defaults = json!({ "backup": value(&BackupConfig::default())? });
    let (before, after) = (settings(&old.backup)?, settings(new)?);
    let mut edits = Vec::new();
    let text = parse(yaml)
        .filter(|root| change(yaml, root, &before, &after, &defaults, &mut edits))
        .and_then(|_| replace(yaml, edits));
    checked(text.ok_or(ConfigError::Edit)?, &wanted)
}

/// Changes whether requests are shown while they happen, and to whom.
pub fn edit_live_traffic(yaml: &str, new: &LiveTrafficConfig) -> Result<String, ConfigError> {
    let old = Config::parse(yaml)?;
    let wanted = Config {
        live_traffic: *new,
        ..old.clone()
    }
    .check()?;
    let settings = |live: &LiveTrafficConfig| {
        // As if it was not there, when it says nothing.
        let live = if *live == LiveTrafficConfig::default() {
            Value::Null
        } else {
            value(live)?
        };
        Ok::<_, ConfigError>(json!({ "live_traffic": live }))
    };
    let defaults = json!({ "live_traffic": value(&LiveTrafficConfig::default())? });
    let (before, after) = (settings(&old.live_traffic)?, settings(new)?);
    let mut edits = Vec::new();
    let text = parse(yaml)
        .filter(|root| change(yaml, root, &before, &after, &defaults, &mut edits))
        .and_then(|_| replace(yaml, edits));
    checked(text.ok_or(ConfigError::Edit)?, &wanted)
}

/// Changes which language model explains things, and what it gets.
pub fn edit_advisor(yaml: &str, new: &AdvisorConfig) -> Result<String, ConfigError> {
    let old = Config::parse(yaml)?;
    let wanted = Config {
        advisor: new.clone(),
        ..old.clone()
    }
    .check()?;
    let settings = |advisor: &AdvisorConfig| {
        // As if it was not there, when it says nothing.
        let advisor = if *advisor == AdvisorConfig::default() {
            Value::Null
        } else {
            value(advisor)?
        };
        Ok::<_, ConfigError>(json!({ "advisor": advisor }))
    };
    let defaults = json!({ "advisor": value(&AdvisorConfig::default())? });
    let (before, after) = (settings(&old.advisor)?, settings(new)?);
    let mut edits = Vec::new();
    let text = parse(yaml)
        .filter(|root| change(yaml, root, &before, &after, &defaults, &mut edits))
        .and_then(|_| replace(yaml, edits));
    checked(text.ok_or(ConfigError::Edit)?, &wanted)
}

/// Adds the part about automatic certificates to a configuration that does not have it.
pub fn edit_acme(yaml: &str, new: &AcmeConfig) -> Result<String, ConfigError> {
    let old = Config::parse(yaml)?;
    let wanted = Config {
        acme: Some(new.clone()),
        ..old
    }
    .check()?;
    let settings = prune(&value(new)?, &value(&AcmeConfig::default())?);
    let text = parse(yaml).and_then(|root| {
        // Next to the part it belongs to. It is always there.
        let proxy = root.entry("proxy")?;
        let end = line_end(yaml, proxy.value.range.end);
        let text = format!("\n\n{}", block("acme", &settings, 0));
        replace(yaml, vec![(end..end, text)])
    });
    checked(text.ok_or(ConfigError::Edit)?, &wanted)
}

/// The text of a configuration with other access to the panel from other computers, or without it.
pub fn edit_remote(yaml: &str, new: Option<&RemoteConfig>) -> Result<String, ConfigError> {
    edit_admin(yaml, |admin| admin.remote = new.cloned())
}

/// Opens the panel inside of a VPN, or closes it there.
pub fn edit_vpn(yaml: &str, new: Option<&VpnConfig>) -> Result<String, ConfigError> {
    edit_admin(yaml, |admin| admin.vpn = new.cloned())
}

fn edit_admin(yaml: &str, edit: impl FnOnce(&mut AdminConfig)) -> Result<String, ConfigError> {
    let old = Config::parse(yaml)?;
    let mut wanted = old.clone();
    edit(&mut wanted.admin);
    let wanted = wanted.check()?;
    let settings = |config: &Config| Ok::<_, ConfigError>(json!({"admin": value(&config.admin)?}));
    let mut defaults = json!({ "admin": value(&AdminConfig::default())? });
    defaults["admin"]["remote"] = json!({
        "acme": false, "allow": [], "client_ip": value(&ClientIpConfig::default())?
    });
    let (before, after) = (settings(&old)?, settings(&wanted)?);
    let mut edits = Vec::new();
    let text = parse(yaml)
        .filter(|root| change(yaml, root, &before, &after, &defaults, &mut edits))
        .and_then(|_| replace(yaml, edits));
    checked(text.ok_or(ConfigError::Edit)?, &wanted)
}

/// A rule the way it would be written in the file.
pub fn rule_text(rule: &RuleConfig) -> Result<String, ConfigError> {
    part_text(&RULES, &value(rule)?, &rule_defaults())
}

/// Like [`rule_text`], for an application.
pub fn app_text(app: &AppConfig) -> Result<String, ConfigError> {
    part_text(&APPS, &value(app)?, &defaults())
}

fn part_text(section: &Section, settings: &Value, defaults: &Value) -> Result<String, ConfigError> {
    let settings = prune(settings, defaults);
    let lines = section.ordered(settings.as_object().ok_or(ConfigError::Edit)?);
    Ok(lines
        .map(|(key, value)| block(key, &tidy(key, value), 0) + "\n")
        .collect())
}

fn value(settings: &impl Serialize) -> Result<Value, ConfigError> {
    let mut value = serde_json::to_value(settings).map_err(|_| ConfigError::Edit)?;
    // Written in the order of the alphabet, whatever a dependency chose for JSON objects.
    value.sort_all_objects();
    Ok(value)
}

fn values(list: &[impl Serialize]) -> Result<Vec<Value>, ConfigError> {
    list.iter().map(value).collect()
}

fn checked(text: String, wanted: &Config) -> Result<String, ConfigError> {
    // Anchors and unusual notations are easy to break, so the result is only used when it means
    // exactly what was asked for.
    match Config::parse(&text) {
        Ok(config) if format!("{config:?}") == format!("{wanted:?}") => Ok(text),
        _ => Err(ConfigError::Edit),
    }
}

/// A list in the file.
struct Section {
    key: &'static str,
    /// What is written first, when an item has it.
    first: &'static [&'static str],
    /// Whether there are empty lines between the items.
    spaced: bool,
}

const APPS: Section = Section {
    key: "apps",
    first: &["name", "domains", "upstreams"],
    spaced: true,
};
const RULES: Section = Section {
    key: "rules",
    first: &["id", "name", "note", "detector", "when", "mode"],
    spaced: false,
};

impl Section {
    fn ordered<'a>(
        &self,
        settings: &'a Map<String, Value>,
    ) -> impl Iterator<Item = (&'a String, &'a Value)> {
        let mut entries: Vec<_> = settings.iter().collect();
        let place = |key: &str| self.first.iter().position(|first| *first == key);
        entries.sort_by_key(|(key, _)| place(key).unwrap_or(usize::MAX));
        entries.into_iter()
    }
}

struct Change {
    /// Which item changes. Absent for a new one.
    index: Option<usize>,
    old: Vec<Value>,
    /// Absent when the item goes away.
    new: Option<Value>,
    /// Whether a new item comes before the others.
    first: bool,
}

fn splice(yaml: &str, section: &Section, defaults: &Value, wanted: Change) -> Option<String> {
    let root = parse(yaml)?;
    let list = root.entry(section.key);
    let mut edits = Vec::new();
    match (wanted.index, wanted.new, list) {
        (Some(index), Some(new), Some(list)) => {
            let item = list.value.items()?.get(index)?;
            let old = wanted.old.get(index)?;
            change(yaml, item, old, &new, defaults, &mut edits).then_some(())?;
        }
        (Some(index), None, Some(list)) => remove(yaml, section, list, index, &mut edits)?,
        (None, Some(new), list) => {
            let settings = prune(&new, defaults);
            add(yaml, section, list, &settings, wanted.first, &mut edits)?;
        }
        _ => {}
    }
    replace(yaml, edits)
}

// The text

struct Entry {
    key: String,
    start: usize,
    value: Node,
}

struct Node {
    range: Range<usize>,
    kind: Kind,
}

enum Kind {
    Map { entries: Vec<Entry>, flow: bool },
    List { items: Vec<Node>, flow: bool },
    Other,
}

impl Node {
    fn entry(&self, key: &str) -> Option<&Entry> {
        match &self.kind {
            Kind::Map { entries, .. } => entries.iter().find(|entry| entry.key == key),
            _ => None,
        }
    }

    fn items(&self) -> Option<&[Node]> {
        match &self.kind {
            Kind::List { items, .. } => Some(items),
            _ => None,
        }
    }
}

type Events<'a> = std::vec::IntoIter<(Event<'a>, Range<usize>)>;

fn parse(yaml: &str) -> Option<Node> {
    let mut events = Vec::new();
    for next in Parser::new_from_str(yaml) {
        let (event, span) = next.ok()?;
        let ignored = matches!(
            event,
            Event::Comment { .. } | Event::StreamStart { .. } | Event::DocumentStart { .. }
        );
        if !ignored {
            events.push((event, span.byte_range()?));
        }
    }
    let mut events = events.into_iter();
    let first = events.next()?;
    node(yaml, first, &mut events)
}

fn node<'a>(
    yaml: &str,
    (event, span): (Event<'a>, Range<usize>),
    rest: &mut Events<'a>,
) -> Option<Node> {
    let start = span.start;
    let (kind, end) = match event {
        Event::MappingStart { style, .. } => {
            let mut entries: Vec<Entry> = Vec::new();
            let end = loop {
                let (key, range) = rest.next()?;
                let Event::Scalar { value, .. } = key else {
                    // Keys that are not text do not occur in this file.
                    if matches!(key, Event::MappingEnd { .. }) {
                        break range.end;
                    }
                    return None;
                };
                let next = rest.next()?;
                let mut value_node = node(yaml, next, rest)?;
                // An absent value has no place of its own.
                if value_node.range.is_empty() {
                    let colon = range.end + yaml.get(range.end..)?.find(':')? + 1;
                    value_node.range = colon..colon;
                }
                entries.push(Entry {
                    key: value.into_owned(),
                    start: range.start,
                    value: value_node,
                });
            };
            let flow = matches!(style, StructureStyle::Flow);
            // The end of a block is only noticed at what follows it.
            let last = entries.last().map_or(end, |entry| entry.value.range.end);
            (Kind::Map { entries, flow }, if flow { end } else { last })
        }
        Event::SequenceStart { style, .. } => {
            let mut items = Vec::new();
            let end = loop {
                let next = rest.next()?;
                if matches!(next.0, Event::SequenceEnd { .. }) {
                    break next.1.end;
                }
                items.push(node(yaml, next, rest)?);
            };
            let flow = matches!(style, StructureStyle::Flow);
            let last = items.last().map_or(end, |item: &Node| item.range.end);
            (Kind::List { items, flow }, if flow { end } else { last })
        }
        Event::Scalar { .. } | Event::Alias { .. } => {
            let text = yaml.get(span.clone())?;
            (Kind::Other, start + text.trim_end().len())
        }
        _ => return None,
    };
    Some(Node {
        range: start..end,
        kind,
    })
}

type Edit = (Range<usize>, String);

fn replace(yaml: &str, mut edits: Vec<Edit>) -> Option<String> {
    // Stable: insertions at the same place keep their order.
    edits.sort_by_key(|(range, _)| range.start);
    let mut text = String::new();
    let mut done = 0;
    for (range, new) in edits {
        text.push_str(yaml.get(done..range.start)?);
        text.push_str(&new);
        done = range.end;
    }
    text.push_str(yaml.get(done..)?);
    Some(text)
}

fn line_start(yaml: &str, at: usize) -> usize {
    yaml[..at].rfind('\n').map_or(0, |found| found + 1)
}

/// The end of the line, without its line break.
fn line_end(yaml: &str, at: usize) -> usize {
    let rest = &yaml[at..];
    let line = rest.split('\n').next().unwrap_or(rest);
    at + line.trim_end_matches('\r').len()
}

fn next_line(yaml: &str, at: usize) -> usize {
    yaml[at..]
        .find('\n')
        .map_or(yaml.len(), |found| at + found + 1)
}

/// Makes a mapping go from `old` to `new`. `false` when it has to be written again as a whole.
fn change(
    yaml: &str,
    node: &Node,
    old: &Value,
    new: &Value,
    defaults: &Value,
    edits: &mut Vec<Edit>,
) -> bool {
    let (Kind::Map { entries, flow }, Some(old), Some(new)) =
        (&node.kind, old.as_object(), new.as_object())
    else {
        return false;
    };
    let nothing = Value::Null;
    let differs = |key: &str| old.get(key) != new.get(key);
    // An empty list may be left out of `new` altogether.
    let stays = |key: &str| new.get(key).is_some_and(|value| !value.is_null());
    let kept = |entry: &&Entry| !differs(&entry.key) || stays(&entry.key);
    let Some(last) = entries.iter().rfind(kept) else {
        return false;
    };
    let mut found = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        if !differs(&entry.key) {
            continue;
        }
        let value = new.get(&entry.key).unwrap_or(&nothing);
        if value.is_null() {
            found.push((removal(yaml, entries, index, *flow), String::new()));
            continue;
        }
        let default = defaults.get(&entry.key).unwrap_or(&nothing);
        let before = old.get(&entry.key).unwrap_or(&nothing);
        let mut inner = Vec::new();
        if change(yaml, &entry.value, before, value, default, &mut inner) {
            found.append(&mut inner);
            continue;
        }
        let value = tidy(&entry.key, &prune(value, default));
        let listed = matches!(entry.value.kind, Kind::List { flow: false, .. });
        let text = if *flow {
            format!("{}: {}", scalar(&entry.key), flowing(&value))
        } else {
            let column = entry.start - line_start(yaml, entry.start);
            match value.as_array() {
                // It stays one line per item when it was.
                Some(items) if listed && !items.is_empty() => list(&entry.key, items, column),
                _ => block(&entry.key, &value, column),
            }
        };
        found.push((entry.start..entry.value.range.end, text));
    }

    let mut added = String::new();
    let missing = |key: &&String| !entries.iter().any(|entry| entry.key == **key);
    for key in new.keys().filter(missing).filter(|key| differs(key)) {
        let value = prune(&new[key], defaults.get(key).unwrap_or(&nothing));
        let value = tidy(key, &value);
        if *flow {
            added.push_str(&format!(", {}: {}", scalar(key), flowing(&value)));
        } else {
            let column = last.start - line_start(yaml, last.start);
            let indent = " ".repeat(column);
            added.push_str(&format!("\n{indent}{}", block(key, &value, column)));
        }
    }
    if !added.is_empty() {
        let end = last.value.range.end;
        let at = if *flow { end } else { line_end(yaml, end) };
        found.push((at..at, added));
    }
    edits.append(&mut found);
    true
}

fn removal(yaml: &str, entries: &[Entry], index: usize, flow: bool) -> Range<usize> {
    let entry = &entries[index];
    let start = line_start(yaml, entry.start);
    // `- key: value`, where the dash has to stay.
    let after_dash = yaml[start..entry.start].contains('-');
    match (entries.get(index + 1), index.checked_sub(1)) {
        (Some(next), _) if flow || after_dash => entry.start..next.start,
        (None, Some(previous)) if flow => entries[previous].value.range.end..entry.value.range.end,
        _ => start..next_line(yaml, entry.value.range.end),
    }
}

/// The lines of an item, with the comments that are indented like it.
fn extent(yaml: &str, item: &Node) -> Option<(usize, Range<usize>)> {
    let start = line_start(yaml, item.range.start);
    let line = &yaml[start..item.range.start];
    let column = line.find('-')?;
    line[..column].trim().is_empty().then_some(())?;
    let mut end = next_line(yaml, item.range.end);
    let mut look = end;
    while look < yaml.len() {
        let next = next_line(yaml, look);
        let line = &yaml[look..next];
        let text = line.trim_start();
        if !text.is_empty() {
            if !text.starts_with('#') || line.len() - text.len() <= column {
                break;
            }
            end = next;
        }
        look = next;
    }
    Some((column, start..end))
}

fn remove(
    yaml: &str,
    section: &Section,
    list: &Entry,
    index: usize,
    edits: &mut Vec<Edit>,
) -> Option<()> {
    let Kind::List { items, flow } = &list.value.kind else {
        return None;
    };
    let item = items.get(index)?;
    if items.len() == 1 {
        let end = if *flow {
            list.value.range.end
        } else {
            line_end(yaml, extent(yaml, item)?.1.end.checked_sub(1)?)
        };
        edits.push((list.start..end, format!("{}: []", section.key)));
    } else if *flow {
        let range = match items.get(index + 1) {
            Some(next) => item.range.start..next.range.start,
            None => items[index - 1].range.end..item.range.end,
        };
        edits.push((range, String::new()));
    } else {
        let mut range = extent(yaml, item)?.1;
        // Of the empty lines around it, one stays.
        let before = &yaml[..range.start];
        let after = yaml[range.end..].lines().next().unwrap_or_default();
        if after.trim().is_empty() && before.ends_with("\n\n") {
            range.start -= 1;
        }
        edits.push((range, String::new()));
    }
    Some(())
}

fn add(
    yaml: &str,
    section: &Section,
    list: Option<&Entry>,
    new: &Value,
    first: bool,
    edits: &mut Vec<Edit>,
) -> Option<()> {
    let settings = new.as_object()?;
    let key = section.key;
    let lines = |column: usize| -> String {
        let mut text = format!("{}- ", " ".repeat(column));
        for (index, (key, value)) in section.ordered(settings).enumerate() {
            if index > 0 {
                text.push_str(&" ".repeat(column + 2));
            }
            text.push_str(&block(key, &tidy(key, value), column + 2));
            text.push('\n');
        }
        text
    };
    let gap = if yaml.ends_with('\n') { "" } else { "\n" };
    let Some(list) = list else {
        edits.push((
            yaml.len()..yaml.len(),
            format!("{gap}\n{key}:\n{}", lines(2)),
        ));
        return Some(());
    };
    let items = list.value.items().unwrap_or_default();
    let next = items.first().filter(|_| first);
    match (items.last(), &list.value.kind) {
        (None, _) => {
            let text = format!("{key}:\n{}", lines(2));
            edits.push((list.start..list.value.range.end, text.trim_end().into()));
        }
        (Some(last), Kind::List { flow: true, .. }) => {
            let mut settings = settings.clone();
            for (key, value) in &mut settings {
                *value = tidy(key, value);
            }
            let text = flowing(&Value::Object(settings));
            edits.push(match next {
                Some(next) => (next.range.start..next.range.start, format!("{text}, ")),
                None => (last.range.end..last.range.end, format!(", {text}")),
            });
        }
        (Some(last), _) if next.is_some() => {
            let column = extent(yaml, last)?.0;
            // Not between the next item and the comments above it.
            let at = next_line(yaml, list.start);
            edits.push((at..at, lines(column)));
        }
        (Some(last), _) => {
            let (column, range) = extent(yaml, last)?;
            // The text before it may end without a line break.
            let gap = if range.end == yaml.len() { gap } else { "" };
            let space = if section.spaced { "\n" } else { "" };
            edits.push((
                range.end..range.end,
                format!("{gap}{space}{}", lines(column)),
            ));
        }
    }
    Some(())
}

// Values

/// Settings that do not have to be written.
fn defaults() -> Value {
    serde_json::to_value(AppConfig::example()).unwrap_or_default()
}

fn rule_defaults() -> Value {
    serde_json::to_value(RuleConfig::example()).unwrap_or_default()
}

/// Leaves out what is the default anyway. An object stays, even when it becomes empty.
fn prune(value: &Value, default: &Value) -> Value {
    let Some(settings) = value.as_object() else {
        return value.clone();
    };
    let mut kept = Map::new();
    for (key, value) in settings {
        let default = default.get(key).unwrap_or(&Value::Null);
        if value != default && !value.is_null() {
            kept.insert(key.clone(), prune(value, default));
        }
    }
    kept.into()
}

/// Writes the items of lists the way people do.
fn tidy(key: &str, value: &Value) -> Value {
    let Some(items) = value.as_array() else {
        return value.clone();
    };
    let short = |item: &Value| {
        let Some(settings) = item.as_object() else {
            return item.clone();
        };
        let mut kept = settings.clone();
        kept.retain(|_, value| {
            !(value.is_null()
                || value.as_array().is_some_and(Vec::is_empty)
                || value.as_object().is_some_and(Map::is_empty))
        });
        if key == "upstreams" {
            kept.retain(|key, value| match key.as_str() {
                "weight" => value != 1,
                "backup" => value != false,
                _ => true,
            });
            if let (1, Some(address)) = (kept.len(), kept.get("address")) {
                return address.clone();
            }
        }
        kept.into()
    };
    items.iter().map(short).collect()
}

/// `key: value`, for a key that starts at `column`. Without a line break at the end.
fn block(key: &str, value: &Value, column: usize) -> String {
    let key = scalar(key);
    let indent = " ".repeat(column + 2);
    match value {
        Value::Object(settings) if !settings.is_empty() => {
            let lines = settings
                .iter()
                .map(|(key, value)| format!("\n{indent}{}", block(key, value, column + 2)));
            format!("{key}:{}", lines.collect::<String>())
        }
        Value::Array(items) if !items.is_empty() => {
            let line = flowing(value);
            if line.len() <= LINE && !items.iter().any(Value::is_object) {
                return format!("{key}: {line}");
            }
            list(&key, items, column)
        }
        Value::String(text) if is_readable(text) => {
            let (lines, end) = match text.strip_suffix('\n') {
                Some(lines) => (lines, "|"),
                None => (text.as_str(), "|-"),
            };
            let lines = lines.split('\n').map(|line| match line {
                "" => "\n".into(),
                line => format!("\n{indent}{line}"),
            });
            format!("{key}: {end}{}", lines.collect::<String>())
        }
        _ => format!("{key}: {}", flowing(value)),
    }
}

/// Whether a text, for example a page, can be written line by line.
fn is_readable(text: &str) -> bool {
    let lines = text.strip_suffix('\n').unwrap_or(text);
    lines.contains('\n')
        && !text.starts_with(char::is_whitespace)
        && !lines.ends_with(char::is_whitespace)
        && !text.contains(|c: char| c.is_control() && !matches!(c, '\n' | '\t'))
}

fn list(key: &str, items: &[Value], column: usize) -> String {
    let indent = " ".repeat(column + 2);
    let lines = items
        .iter()
        .map(|item| format!("\n{indent}- {}", flowing(item)));
    format!("{key}:{}", lines.collect::<String>())
}

/// A value on one line.
fn flowing(value: &Value) -> String {
    match value {
        Value::Object(settings) if settings.is_empty() => "{}".into(),
        Value::Object(settings) => {
            let mut keys: Vec<_> = settings.keys().collect();
            // What it is about comes first.
            keys.sort_by_key(|key| !matches!(key.as_str(), "name" | "path" | "address" | "field"));
            let entries: Vec<_> = keys
                .iter()
                .map(|key| format!("{}: {}", scalar(key), flowing(&settings[*key])))
                .collect();
            format!("{{ {} }}", entries.join(", "))
        }
        Value::Array(items) => {
            let items: Vec<_> = items.iter().map(flowing).collect();
            format!("[{}]", items.join(", "))
        }
        Value::String(text) => scalar(text),
        other => other.to_string(),
    }
}

/// Quoted, unless it certainly means the same without quotes.
fn scalar(text: &str) -> String {
    let plain = text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '/')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_./-".contains(&byte))
        && !["true", "false", "null", "yes", "no", "on", "y", "n"]
            .contains(&text.to_ascii_lowercase().as_str());
    if plain {
        text.into()
    } else {
        // A JSON string is also a YAML string.
        Value::from(text).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BackupSchedule;
    use crate::{SyslogConfig, SyslogFormat, SyslogProtocol, TelegramConfig};

    const FILE: &str = "# Owned by the web team
version: 1
proxy: {listen: ['0.0.0.0:80']}

apps:
  # Main shop
  - name: shop
    domains: [shop.test] # keep as is
    upstreams:
      - 127.0.0.1:1 # old
    mode: detect # until January
    limits:
      # Catalog uploads
      body_bytes: 9000000
    # health_check: {}

  - {name: blog, domains: [blog.test], upstreams: ['127.0.0.1:2'], threshold: 7}

# Rules
rules:
  - {id: x, name: x, detector: xss, mode: block}
";

    fn app(yaml: &str, name: &str) -> AppConfig {
        let config = Config::parse(yaml).unwrap();
        config
            .apps
            .into_iter()
            .find(|app| app.name == name)
            .unwrap()
    }

    /// Applies JSON settings on top of the present ones.
    fn set(yaml: &str, name: &str, changes: Value) -> String {
        let mut settings = serde_json::to_value(app(yaml, name)).unwrap();
        for (key, value) in changes.as_object().unwrap() {
            settings[key] = value.clone();
        }
        let new: AppConfig = serde_json::from_value(settings).unwrap();
        edit_app(yaml, name, Some(&new)).unwrap()
    }

    fn json(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn replaces_only_what_changes() {
        let text = set(FILE, "shop", json(r#"{"mode": "block"}"#));
        assert_eq!(text, FILE.replace("mode: detect #", "mode: block #"));
        let text = set(FILE, "blog", json(r#"{"threshold": 9}"#));
        assert_eq!(text, FILE.replace("threshold: 7", "threshold: 9"));
        assert_eq!(set(FILE, "shop", json("{}")), FILE);
    }

    #[test]
    fn writes_long_texts_line_by_line() {
        let page = "<h1>Sorry</h1>\n\n  <p>ID: {{id}}</p>\n";
        let text = set(FILE, "shop", json!({ "block_page": { "html": page } }));
        assert!(
            text.contains(
                "    block_page:\n      html: |\n        <h1>Sorry</h1>\n\n          <p>"
            ),
            "{text}"
        );
        assert!(text.contains("    # health_check: {}"), "{text}");
        for page in [
            "{{id}}\nb",
            "{{id}}\nb\n\n",
            " {{id}}\n",
            "{{id}}\r\nb",
            "{{id}}\n\tb",
        ] {
            let changed = json!({ "block_page": { "html": page, "title": "Sorry: yes" } });
            let text = set(&text, "shop", changed);
            let page_now = app(&text, "shop").block_page.html;
            assert_eq!(page_now.as_deref(), Some(page));
            assert!(text.contains("  - {name: blog"), "{text}");
        }
        let text = set(&text, "shop", json!({ "block_page": { "status": 403 } }));
        assert!(!text.contains("Sorry"), "{text}");
    }

    #[test]
    fn adds_and_removes_settings() {
        let changes = r#"{"threshold": 6, "health_check": {"path": "/health", "interval_seconds": 10,
            "timeout_seconds": 2, "failures": 5}}"#;
        let text = set(FILE, "shop", json(changes));
        let added = "      body_bytes: 9000000\n    health_check:\n      failures: 5\n      path: \
                     /health\n    threshold: 6\n    # health_check: {}\n";
        assert!(text.contains(added), "{text}");
        let back = r#"{"threshold": 5, "health_check": null}"#;
        let text = set(&text, "shop", json(back));
        assert_eq!(
            text,
            FILE.replace("9000000\n", "9000000\n    threshold: 5\n")
        );
        let text = set(FILE, "blog", json(r#"{"websocket": false}"#));
        assert!(text.contains("threshold: 7, websocket: false}"), "{text}");
    }

    #[test]
    fn keeps_comments_inside_groups() {
        let mut limits = serde_json::to_value(app(FILE, "shop").limits).unwrap();
        limits["body_bytes"] = 5.into();
        limits["depth"] = 9.into();
        let text = set(FILE, "shop", serde_json::json!({ "limits": limits }));
        let expected = "# Catalog uploads\n      body_bytes: 5\n      depth: 9\n";
        assert!(text.contains(expected), "{text}");
    }

    #[test]
    fn writes_lists_readably() {
        let changes = r#"{"upstreams": [{"address": "10.0.0.1:80", "weight": 1, "backup": false},
            {"address": "http://b", "weight": 5, "backup": true}],
            "endpoints": [{"path": "/a", "methods": [], "mode": null, "rules": {"x": "off"}}],
            "access": {"default": "allow", "allow": [], "deny": ["192.0.2.0/24"],
            "deny_countries": [], "only_countries": [], "deny_asns": []}}"#;
        let text = set(FILE, "shop", json(changes));
        for expected in [
            "    upstreams:\n      - \"10.0.0.1:80\"\n      - { address: \"http://b\", backup: \
             true, weight: 5 } # old\n",
            "    endpoints:\n      - { path: /a, rules: { x: off } }\n",
            "    access:\n      deny: [\"192.0.2.0/24\"]\n",
        ] {
            assert!(text.contains(expected), "{expected}{text}");
        }
    }

    #[test]
    fn adds_and_removes_applications() {
        let mut new = app(FILE, "blog");
        new.name = "api".into();
        new.domains = vec!["api.test".into()];
        let text = edit_app(FILE, "api", Some(&new)).unwrap();
        let added = "threshold: 7}\n\n  - name: api\n    domains: [api.test]\n    upstreams: \
                     [\"127.0.0.1:2\"]\n    threshold: 7\n\n# Rules";
        assert!(text.contains(added), "{text}");
        assert_eq!(edit_app(&text, "api", None).unwrap(), FILE);

        // The comments of an application go with it, and never to the next one.
        let text = edit_app(FILE, "shop", None).unwrap();
        assert!(!text.contains("health_check") && text.contains("  - {name: blog"));
        let text = edit_app(&text, "blog", None).unwrap();
        assert!(text.contains("\napps: []\n\n# Rules"), "{text}");
        let text = edit_app(&text, "api", Some(&new)).unwrap();
        assert!(text.contains("\napps:\n  - name: api\n"), "{text}");
    }

    fn rule(settings: Value) -> RuleConfig {
        serde_json::from_value(settings).unwrap()
    }

    #[test]
    fn changes_rules() {
        let new = rule(
            json!({ "id": "cust-1", "name": "Close /wp-config", "action": "block",
            "note": "CVE-2026-1", "expires": "2027-01-31", "upload": null,
            "when": { "all": [{ "field": "path", "starts_with": "/wp-config" },
                { "not": { "field": "ip", "in": ["10.0.0.0/8"] } }] } }),
        );
        let text = edit_rule(FILE, "cust-1", Some(&new)).unwrap();
        let added = "  - id: cust-1
    name: \"Close /wp-config\"
    note: CVE-2026-1
    when:
      all:
        - { field: path, starts_with: /wp-config }
        - { not: { field: ip, in: [\"10.0.0.0/8\"] } }
    action: block
    expires: \"2027-01-31\"
";
        assert_eq!(text, format!("{FILE}{added}"));
        assert_eq!(edit_rule(&text, "cust-1", None).unwrap(), FILE);

        let mut changed = new.clone();
        changed.mode = crate::ModeName::Block;
        changed.note = None;
        let text = edit_rule(&text, "cust-1", Some(&changed)).unwrap();
        assert!(text.contains("    action: block\n    expires: \"2027-01-31\"\n    mode: block\n"));
        assert!(!text.contains("CVE"));

        let text = edit_rule(
            FILE,
            "x",
            Some(&rule(json!({ "id": "x", "name": "x",
            "detector": "xss", "mode": "off", "score": 3 }))),
        );
        let wanted = FILE.replace("mode: block}", "mode: off, score: 3}");
        assert_eq!(text.unwrap(), wanted);
        let text = edit_rule(FILE, "x", None).unwrap();
        assert!(text.ends_with("# Rules\nrules: []\n"), "{text}");
    }

    #[test]
    fn rules_that_accept_come_first() {
        let new = rule(json!({ "id": "ok", "name": "ok", "action": "allow",
            "when": { "field": "path", "equals": "/ok" } }));
        let text = edit_rule(FILE, "ok", Some(&new)).unwrap();
        let expected = "rules:\n  - id: ok\n    name: ok\n    when:\n      equals: /ok\n      \
                        field: path\n    action: allow\n  - {id: x,";
        assert!(text.contains(expected), "{text}");
        let flow = "{version: 1, proxy: {listen: ['0.0.0.0:80']}, rules: [{id: x, name: x, \
                    detector: xss}]}";
        let text = edit_rule(flow, "ok", Some(&new)).unwrap();
        assert!(
            text.contains("rules: [{ name: ok, action: allow,"),
            "{text}"
        );
    }

    #[test]
    fn writes_a_rule_that_reads_the_same() {
        let new = rule(json!({ "id": "a", "name": "a: b", "detector": "upload",
            "upload": { "deny_extensions": ["svg"] }, "mode": "block" }));
        let text = rule_text(&new).unwrap();
        assert_eq!(
            text,
            "id: a\nname: \"a: b\"\ndetector: upload\nmode: block\nupload:\n  \
             deny_extensions: [svg]\n"
        );
        let again = RuleConfig::parse(&text).unwrap();
        assert_eq!(format!("{again:?}"), format!("{new:?}"));
    }

    #[test]
    fn changes_databases() {
        let new = GeoIpConfig {
            country: Some("/data/country.mmdb".into()),
            asn: None,
        };
        let text = edit_geoip(FILE, &new).unwrap();
        assert!(
            text.contains("\ngeoip:\n  country: /data/country.mmdb\n"),
            "{text}"
        );
        let new = GeoIpConfig {
            asn: Some("/data/asn.mmdb".into()),
            ..new
        };
        let text = edit_geoip(&text, &new).unwrap();
        let expected = "\ngeoip:\n  country: /data/country.mmdb\n  asn: /data/asn.mmdb\n";
        assert!(text.contains(expected), "{text}");
    }

    #[test]
    fn changes_what_is_kept() {
        let present = format!(
            "{FILE}logging:\n  # Kept.\n  mask: [national_id]\nstorage:\n  # Also kept.\n  event_days: 30\n"
        );
        for file in [FILE.to_owned(), present] {
            let old = Config::parse(&file).unwrap();
            let mut storage = old.storage.clone();
            storage.event_days = 7;
            storage.recording.sample_percent = 50;
            let mut logging = old.logging.clone();
            logging.mask.push("npwp".into());
            let text = edit_data(&file, &storage, &logging).unwrap();
            let new = Config::parse(&text).unwrap();
            assert_eq!(new.storage, storage, "{text}");
            assert_eq!(new.logging.mask, logging.mask, "{text}");
            assert_eq!(text.contains("# Also kept."), file.contains("# Also kept."));
            // Back to what it was.
            let back = edit_data(&text, &old.storage, &old.logging).unwrap();
            assert_eq!(Config::parse(&back).unwrap().storage, old.storage, "{back}");
        }
    }

    #[test]
    fn changes_when_backups_are_made() {
        let new = BackupConfig {
            schedule: BackupSchedule::Daily,
            passphrase_file: Some("/s/passphrase".into()),
            ..BackupConfig::default()
        };
        let text = edit_backup(FILE, &new).unwrap();
        assert_eq!(Config::parse(&text).unwrap().backup, new, "{text}");
        let back = edit_backup(&text, &BackupConfig::default()).unwrap();
        assert_eq!(
            Config::parse(&back).unwrap().backup,
            BackupConfig::default()
        );
        // A schedule cannot do without a passphrase.
        let without = BackupConfig {
            passphrase_file: None,
            ..new
        };
        assert!(edit_backup(FILE, &without).is_err());
    }

    #[test]
    fn changes_integrations() {
        let parts = Integrations {
            metrics: Some(MetricsConfig::default()),
            notifications: NotificationsConfig {
                telegram: Some(TelegramConfig {
                    chat_id: "-100".into(),
                    token_file: "/s/telegram".into(),
                    api: telegram_api(),
                }),
                every_block: true,
                ..NotificationsConfig::default()
            },
            syslog: Some(SyslogConfig {
                address: "siem.test:6514".into(),
                protocol: SyslogProtocol::Tls,
                format: SyslogFormat::Json,
                ca: None,
            }),
        };
        let text = edit_integrations(FILE, &parts).unwrap();
        let added = "\nmetrics: {}\nnotifications:\n  every_block: true\n  telegram:\n    \
                     chat_id: \"-100\"\n    token_file: /s/telegram\nsyslog:\n  address: \
                     \"siem.test:6514\"";
        assert!(text.contains(added), "{text}");
        assert!(text.contains("# keep as is"));

        let less = Integrations {
            syslog: None,
            ..parts
        };
        let fewer = edit_integrations(&text, &less).unwrap();
        assert!(!fewer.contains("syslog") && fewer.contains("telegram"));
        let none = edit_integrations(&text, &Integrations::default()).unwrap();
        assert!(!none.contains("metrics") && !none.contains("notifications"));
    }

    #[test]
    fn adds_automatic_certificates() {
        let acme = AcmeConfig {
            accept_terms: true,
            email: Some("a@shop.test".into()),
            ..AcmeConfig::default()
        };
        let text = edit_acme(FILE, &acme).unwrap();
        let start = "proxy: {listen: ['0.0.0.0:80']}\n\nacme:\n  accept_terms: true\n  \
                     email: \"a@shop.test\"\n\napps:\n";
        assert!(text.contains(start), "{text}");
        let refused = edit_acme(FILE, &AcmeConfig::default()).unwrap_err();
        assert!(refused.to_string().contains("accept_terms"), "{refused}");
    }

    #[test]
    fn connects_and_forgets_dns_providers() {
        let mut dns = DnsConfig {
            addresses: vec!["203.0.113.7".parse().unwrap()],
            providers: vec![crate::DnsProviderConfig {
                name: "main".into(),
                kind: crate::DnsKind::Cloudflare,
                token_file: "/secrets/dns".into(),
                api: None,
            }],
        };
        let yaml = edit_dns(FILE, &dns).unwrap();
        assert!(
            yaml.contains("203.0.113.7") && yaml.contains("cloudflare"),
            "{yaml}"
        );
        assert!(!yaml.contains("api:"), "{yaml}");
        dns.providers.clear();
        dns.addresses.clear();
        assert_eq!(edit_dns(&yaml, &dns).unwrap().trim_end(), FILE.trim_end());
    }

    #[test]
    fn forgets_a_provider_in_any_notation() {
        let one = |text: &str| {
            let mut dns = Config::parse(text).unwrap().dns;
            dns.providers.clear();
            let new = edit_dns(text, &dns).unwrap();
            assert_eq!(Config::parse(&new).unwrap().dns, dns, "{new}");
        };
        let start = "version: 1\nproxy: {listen: ['0.0.0.0:80']}\n";
        let api = "'http://127.0.0.1:1'";
        one(&format!(
            "{start}dns: {{addresses: [203.0.113.7], providers: [{{name: main, kind: cloudflare, \
             token_file: '/t', api: {api}}}]}}\n"
        ));
        one(&format!(
            "{start}dns:\n  addresses: [203.0.113.7]\n  providers:\n    - name: main\n      kind: \
             cloudflare\n      token_file: /t\n"
        ));
    }

    #[test]
    fn opens_and_closes_the_panel_in_the_vpn() {
        let vpn = VpnConfig {
            address: "10.8.0.1".parse().unwrap(),
            allow: vec!["10.8.0.2/32".parse().unwrap()],
        };
        let open = edit_vpn(FILE, Some(&vpn)).unwrap();
        assert_eq!(Config::parse(&open).unwrap().admin.vpn, Some(vpn), "{open}");
        let closed = edit_vpn(&open, None).unwrap();
        assert_eq!(Config::parse(&closed).unwrap().admin.vpn, None);
    }

    #[test]
    fn opens_and_closes_the_panel() {
        let remote = RemoteConfig {
            listen: ([0, 0, 0, 0], 9443).into(),
            names: vec!["waf.shop.test".into()],
            acme: true,
            certificate: None,
            key: None,
            allow: vec!["203.0.113.0/24".parse().unwrap()],
            client_ip: ClientIpConfig::default(),
        };
        // Needs the agreement to the terms first.
        let refused = edit_remote(FILE, Some(&remote)).unwrap_err().to_string();
        assert!(refused.contains("acme section"), "{refused}");
        let acme = AcmeConfig {
            accept_terms: true,
            ..AcmeConfig::default()
        };
        let file = edit_acme(FILE, &acme).unwrap();
        let present = format!("{file}admin:\n  # Kept.\n  web_ui: true\n");
        for file in [file, present] {
            let text = edit_remote(&file, Some(&remote)).unwrap();
            let new = Config::parse(&text).unwrap();
            assert_eq!(new.admin.remote.as_ref(), Some(&remote), "{text}");
            assert_eq!(text.contains("# Kept."), file.contains("# Kept."));
            assert!(!text.contains("certificate"), "{text}");
            assert!(!text.contains("client_ip"), "{text}");
            let mut behind = remote.clone();
            behind.client_ip.trusted_proxies = vec!["198.51.100.0/24".parse().unwrap()];
            let proxied = edit_remote(&text, Some(&behind)).unwrap();
            let new = Config::parse(&proxied).unwrap();
            assert_eq!(new.admin.remote.as_ref(), Some(&behind), "{proxied}");
            let closed = edit_remote(&text, None).unwrap();
            assert_eq!(Config::parse(&closed).unwrap().admin.remote, None);
        }
        let address = RemoteConfig {
            names: vec!["203.0.113.5".into()],
            ..remote
        };
        let file = edit_acme(FILE, &acme).unwrap();
        assert!(edit_remote(&file, Some(&address)).is_err());
    }

    #[test]
    fn works_with_other_notations() {
        let flow = "{version: 1, proxy: {listen: ['0.0.0.0:80']}, apps: [{name: a, domains: \
                    [a.test], upstreams: ['127.0.0.1:1']}]}";
        let mut new = app(flow, "a");
        new.name = "b".into();
        new.domains = vec!["b.test".into()];
        let two = edit_app(flow, "b", Some(&new)).unwrap();
        assert_eq!(edit_app(&two, "b", None).unwrap(), flow);
        assert!(!edit_app(&two, "a", None).unwrap().contains("a.test"));

        let bare = "version: 1\nproxy: {listen: ['0.0.0.0:80']}";
        let text = edit_app(bare, "b", Some(&new)).unwrap();
        assert!(text.ends_with(
            "\n\napps:\n  - name: b\n    domains: [b.test]\n    upstreams: [\"127.0.0.1:1\"]\n"
        ));

        let windows = FILE.replace('\n', "\r\n");
        assert!(set(&windows, "shop", json(r#"{"threshold": 6}"#)).contains("threshold: 6"));
    }

    #[test]
    fn refuses_what_it_cannot_change_exactly() {
        let shared = FILE
            .replace("upstreams:\n", "upstreams: &u\n")
            .replace("['127.0.0.1:2']", "*u");
        let mut new = app(&shared, "shop");
        new.upstreams[0].address = "127.0.0.1:9".into();
        // The other application would change as well.
        let result = edit_app(&shared, "shop", Some(&new));
        assert!(matches!(result, Err(ConfigError::Edit)), "{result:?}");
    }

    #[test]
    fn explains_invalid_settings() {
        let mut new = app(FILE, "shop");
        new.domains = vec!["blog.test".into()];
        let error = edit_app(FILE, "shop", Some(&new)).unwrap_err().to_string();
        assert!(error.contains("blog.test"), "{error}");
    }

    #[test]
    fn quotes_what_could_mean_something_else() {
        for (text, written) in [
            ("off", "off"),
            ("/a/b", "/a/b"),
            ("NO", "\"NO\""),
            ("1.2", "\"1.2\""),
            ("a: b", "\"a: b\""),
            ("", "\"\""),
            ("/api/*", "\"/api/*\""),
        ] {
            assert_eq!(scalar(text), written);
        }
    }

    #[test]
    fn writes_one_application() {
        let shop = app(FILE, "shop");
        let text = app_text(&shop).unwrap();
        assert!(text.starts_with("name: shop\n"), "{text}");
        assert!(!text.contains("threshold"), "{text}");
        let read = AppConfig::parse(&text).unwrap();
        assert_eq!(format!("{read:?}"), format!("{shop:?}"));
    }
}
