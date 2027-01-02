// SPDX-License-Identifier: AGPL-3.0-only
//! The last requests, for whoever watches them. Only in memory, and only when it is turned on.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;

use rakitra_client::{LiveRequest, LiveRule, LiveTraffic};
use rakitra_engine::{Limits, Masker, Request};
use rakitra_proxy::Finished;
use rakitra_rules::Config;

use super::audience::describe_agent;

/// Requests that are kept of each application.
const KEPT: usize = 200;
/// Ordinary requests, and those with a finding, that are kept of one second. The rest is only
/// counted, so that a flood costs next to nothing (NF-04).
const ORDINARY: u32 = 20;
const FOUND: u32 = 50;
/// Requests in one answer.
const ANSWER: usize = 50;
/// Longer paths are cut before they are kept, and again after they were masked.
const LONGEST: usize = 1024;
const SHOWN: usize = 200;

/// A copy of what is shown, masked when someone reads it.
struct Glimpse {
    number: i64,
    time: i64,
    method: String,
    path: Vec<u8>,
    status: Option<u16>,
    milliseconds: Option<u32>,
    client: Option<IpAddr>,
    country: Option<String>,
    browser: &'static str,
    system: &'static str,
    refused: bool,
    found: bool,
    rules: Vec<String>,
    score: u32,
    threshold: u32,
    event: Option<String>,
}

impl Glimpse {
    fn ordinary(&self) -> bool {
        !self.found && !self.refused
    }
}

#[derive(Default)]
struct Ring {
    total: u64,
    flagged: u64,
    blocked: u64,
    second: i64,
    ordinary: u32,
    found: u32,
    entries: VecDeque<Arc<Glimpse>>,
}

#[derive(Default)]
pub(super) struct Feed {
    enabled: bool,
    last: i64,
    apps: HashMap<String, Ring>,
}

impl Feed {
    /// Forgets everything when it is off, and applications that are gone.
    pub fn configure(&mut self, config: &Config) {
        self.enabled = config.live_traffic.enabled;
        let enabled = self.enabled;
        self.apps
            .retain(|name, _| enabled && config.apps.iter().any(|app| app.name == *name));
    }

    /// `time` is in milliseconds.
    pub fn add(&mut self, time: i64, finished: &Finished<'_>) {
        if !self.enabled {
            return;
        }
        // Also increases after a restart, so that those who watch notice nothing.
        self.last = (self.last + 1).max(time * 1000);
        if !self.apps.contains_key(finished.app) {
            self.apps.insert(finished.app.to_owned(), Ring::default());
        }
        let Some(ring) = self.apps.get_mut(finished.app) else {
            return;
        };
        ring.total += 1;
        ring.blocked += u64::from(finished.refused);
        ring.flagged += u64::from(finished.found && !finished.refused);
        if ring.second != time / 1000 {
            (ring.second, ring.ordinary, ring.found) = (time / 1000, 0, 0);
        }
        let interesting = finished.found || finished.refused;
        let (count, most) = match interesting {
            true => (&mut ring.found, FOUND),
            false => (&mut ring.ordinary, ORDINARY),
        };
        if *count >= most {
            return;
        }
        *count += 1;
        if ring.entries.len() >= KEPT {
            ring.entries.pop_front();
        }
        let visitor = &finished.visitor;
        let (browser, system) = describe_agent(visitor.user_agent);
        let milliseconds = finished.total.map(|total| total.as_millis());
        ring.entries.push_back(Arc::new(Glimpse {
            number: self.last,
            time,
            method: finished.method.chars().take(20).collect(),
            path: visitor.path[..visitor.path.len().min(LONGEST)].to_vec(),
            status: finished.status,
            milliseconds: milliseconds.map(|time| u32::try_from(time).unwrap_or(u32::MAX)),
            client: visitor.client,
            country: visitor.country.map(str::to_owned),
            browser,
            system,
            refused: finished.refused,
            found: finished.found,
            rules: finished.rules.to_vec(),
            score: finished.score,
            threshold: finished.threshold,
            event: finished.event.map(str::to_owned),
        }));
    }

    /// What is new for the chosen applications, to be described after the lock is gone.
    pub fn read(&self, after: Option<i64>, chosen: impl Fn(&str) -> bool) -> Glimpses {
        let after = after.unwrap_or(0);
        let (mut total, mut flagged, mut blocked) = (0, 0, 0);
        let mut found = Vec::new();
        for (app, ring) in self.apps.iter().filter(|(app, _)| chosen(app)) {
            total += ring.total;
            flagged += ring.flagged;
            blocked += ring.blocked;
            let new = ring.entries.iter().rev();
            let new = new.take_while(|entry| entry.number > after);
            found.extend(new.map(|entry| (app, entry)));
        }
        found.sort_unstable_by_key(|(_, entry)| entry.number);
        // Many attacks leave room for ordinary requests. Otherwise it looks as if there were none.
        let ordinary = found.iter().filter(|(_, entry)| entry.ordinary()).count();
        let room = (ANSWER - ordinary.min(ORDINARY as usize)).min(found.len() - ordinary);
        let mut skip = [
            ordinary.saturating_sub(ANSWER - room),
            found.len() - ordinary - room,
        ];
        found.retain(|(_, entry)| {
            let skip = &mut skip[usize::from(!entry.ordinary())];
            let keep = *skip == 0;
            *skip = skip.saturating_sub(1);
            keep
        });
        Glimpses {
            enabled: self.enabled,
            next: found.last().map_or(after, |(_, entry)| entry.number),
            total,
            flagged,
            blocked,
            found: (found.into_iter())
                .map(|(app, entry)| (app.clone(), entry.clone()))
                .collect(),
        }
    }
}

pub(super) struct Glimpses {
    enabled: bool,
    next: i64,
    total: u64,
    flagged: u64,
    blocked: u64,
    found: Vec<(String, Arc<Glimpse>)>,
}

impl Glimpses {
    pub fn describe(self, masker: &Masker, rules: &Rules) -> LiveTraffic {
        let requests = self.found.into_iter();
        LiveTraffic {
            enabled: self.enabled,
            next: self.next,
            total: self.total,
            flagged: self.flagged,
            blocked: self.blocked,
            requests: requests
                .map(|(app, entry)| describe(app, &entry, masker, rules))
                .collect(),
        }
    }
}

fn describe(app: String, entry: &Glimpse, masker: &Masker, rules: &Rules) -> LiveRequest {
    let request = Request {
        method: &entry.method,
        path: &entry.path,
        ..Request::default()
    };
    let masked = masker.record(&request, &Limits::default()).target;
    let path = masked.split(|byte| *byte == b'?').next();
    let path = path.unwrap_or_default().escape_ascii().to_string();
    let kinds = entry.rules.iter().map(|rule| rules.kind(rule));
    let kinds: Vec<&str> = kinds.collect();
    let attack = kinds.iter().find(|kind| is_attack(kind));
    LiveRequest {
        number: entry.number,
        time: entry.time,
        app,
        method: entry.method.escape_default().to_string(),
        path: path.chars().take(SHOWN).collect(),
        status: entry.status,
        milliseconds: entry.milliseconds,
        client: entry.client.map(|ip| ip.to_canonical().to_string()),
        country: entry.country.clone(),
        browser: entry.browser.into(),
        system: entry.system.into(),
        action: match (entry.refused, entry.found) {
            (true, _) => "blocked",
            (false, true) => "flagged",
            (false, false) => "passed",
        }
        .into(),
        attack: attack.is_some(),
        category: attack.or(kinds.first()).map(|kind| (*kind).to_owned()),
        rules: (entry.rules.iter())
            .map(|id| LiveRule {
                id: id.clone(),
                name: rules.names.get(id).map(|(_, name)| name.clone()),
            })
            .collect(),
        score: entry.score,
        threshold: entry.threshold,
        event: entry.event.clone(),
    }
}

/// Everything else is a limit or a list that an ordinary visitor can run into, or about what the
/// application answers.
fn is_attack(kind: &str) -> bool {
    !matches!(
        kind,
        "access"
            | "limit"
            | "rate"
            | "login"
            | "bot"
            | "api"
            | "data_leak"
            | "error_leak"
            | "malformed_body"
    )
}

/// What is said about rules.
pub(super) struct Rules {
    /// Kind and name by id.
    names: HashMap<String, (String, String)>,
}

impl Rules {
    pub fn new(config: &Config) -> Self {
        let names = config.rules.iter().map(|rule| {
            let kind = rule.detector.map(serde_json::to_value);
            let kind = kind.and_then(|kind| Some(kind.ok()?.as_str()?.to_owned()));
            let kind = kind.unwrap_or_else(|| "custom".into());
            (rule.id.clone(), (kind, rule.name.clone()))
        });
        Self {
            names: names.collect(),
        }
    }

    /// The same names as in the statistics, and `api` and `rule_set`.
    fn kind(&self, id: &str) -> &str {
        if let Some((kind, _)) = self.names.get(id) {
            return kind;
        }
        match id.split_once(':').map_or(id, |(start, _)| start) {
            "limit" => "limit",
            "rate" => "rate",
            "login" => "login",
            "bot" => "bot",
            "graphql" | "grpc" | "openapi" => "api",
            start if start.starts_with("access-") || start.starts_with("threat-") => "access",
            _ if id.contains(':') => "rule_set",
            _ => "removed",
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rakitra_proxy::Visitor;

    use super::*;

    fn config(live: &str) -> Config {
        Config::parse(&format!(
            "version: 1\nproxy: {{listen: ['127.0.0.1:80']}}\nlive_traffic: {live}\n\
             apps: [{{name: shop, domains: [a.test], upstreams: ['127.0.0.1:81']}}, \
             {{name: blog, domains: [b.test], upstreams: ['127.0.0.1:81']}}]\n\
             rules: [{{id: sqli-001, name: SQL, detector: sql_injection}}]"
        ))
        .unwrap()
    }

    fn finished<'a>(app: &'a str, path: &'a [u8], rules: &'a [String]) -> Finished<'a> {
        Finished {
            app,
            status: Some(200),
            refused: false,
            found: !rules.is_empty(),
            method: "GET",
            event: (!rules.is_empty()).then_some("RKT-0000-0001"),
            rules,
            score: 5,
            threshold: 5,
            inspection: Duration::ZERO,
            total: Some(Duration::from_millis(12)),
            visitor: Visitor {
                client: Some(IpAddr::from([203, 0, 113, 7])),
                path,
                user_agent: b"Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0",
                ..Visitor::default()
            },
        }
    }

    fn read(feed: &Feed, config: &Config, after: Option<i64>, app: &str) -> LiveTraffic {
        let found = feed.read(after, |name| app.is_empty() || name == app);
        found.describe(&Masker::new(&[]), &Rules::new(config))
    }

    #[test]
    fn keeps_nothing_while_it_is_off() {
        let (on, off) = (config("{enabled: true}"), config("{}"));
        let mut feed = Feed::default();
        feed.add(1000, &finished("shop", b"/", &[]));
        assert_eq!(read(&feed, &off, None, ""), LiveTraffic::default());
        feed.configure(&on);
        feed.add(1000, &finished("shop", b"/", &[]));
        assert_eq!(read(&feed, &on, None, "").requests.len(), 1);
        feed.configure(&off);
        let traffic = read(&feed, &off, None, "");
        assert!(!traffic.enabled && traffic.requests.is_empty() && traffic.total == 0);
    }

    #[test]
    fn a_flood_does_not_hide_attacks() {
        let config = config("{enabled: true}");
        let mut feed = Feed::default();
        feed.configure(&config);
        let rules = ["sqli-001".to_owned()];
        for _ in 0..10_000 {
            feed.add(1000, &finished("shop", b"/", &[]));
        }
        feed.add(1000, &finished("shop", b"/login", &rules));
        let ring = &feed.apps["shop"];
        assert_eq!((ring.total, ring.entries.len()), (10_001, 21));
        let traffic = read(&feed, &config, None, "");
        let counted = (traffic.total, traffic.flagged, traffic.blocked);
        assert_eq!(counted, (10_001, 1, 0));
        let last = traffic.requests.last().unwrap();
        assert!(last.attack && last.action == "flagged");
        assert_eq!(last.category.as_deref(), Some("sql_injection"));
        for second in 2..100 {
            for _ in 0..30 {
                feed.add(second * 1000, &finished("shop", b"/", &[]));
            }
        }
        assert_eq!(feed.apps["shop"].entries.len(), KEPT);
        assert_eq!(read(&feed, &config, None, "").requests.len(), ANSWER);
    }

    #[test]
    fn many_attacks_do_not_hide_ordinary_requests() {
        let config = config("{enabled: true}");
        let mut feed = Feed::default();
        feed.configure(&config);
        let rules = ["sqli-001".to_owned()];
        let mut after = None;
        // What is ordinary comes first in the second, and would be the first to be left out.
        for (ordinary, found, expected) in [(40, 60, (20, 30)), (40, 3, (20, 3)), (5, 60, (5, 45))]
        {
            let time = after.unwrap_or(0) / 1000 + 1000;
            for _ in 0..ordinary {
                feed.add(time, &finished("shop", b"/", &[]));
            }
            for _ in 0..found {
                feed.add(time, &finished("shop", b"/login", &rules));
            }
            let traffic = read(&feed, &config, after, "");
            let attacks = traffic.requests.iter().filter(|item| item.attack).count();
            assert_eq!((traffic.requests.len() - attacks, attacks), expected);
            assert!(traffic.requests.is_sorted_by_key(|item| item.number));
            assert!(
                read(&feed, &config, Some(traffic.next), "")
                    .requests
                    .is_empty()
            );
            after = Some(traffic.next);
        }
    }

    #[test]
    fn only_returns_what_is_new_and_allowed() {
        let config = config("{enabled: true}");
        let mut feed = Feed::default();
        feed.configure(&config);
        feed.add(1000, &finished("shop", b"/a", &[]));
        feed.add(1000, &finished("blog", b"/b", &[]));
        let first = read(&feed, &config, None, "shop");
        let paths = |traffic: &LiveTraffic| {
            let requests = traffic.requests.iter();
            requests.map(|item| item.path.clone()).collect::<Vec<_>>()
        };
        assert_eq!((paths(&first), first.total), (vec!["/a".to_owned()], 1));
        // The clock was set back.
        feed.add(500, &finished("shop", b"/c", &[]));
        let second = read(&feed, &config, Some(first.next), "shop");
        assert_eq!(paths(&second), ["/c"]);
        let nothing = read(&feed, &config, Some(second.next), "shop");
        assert!(nothing.requests.is_empty() && nothing.next == second.next);
    }

    #[test]
    fn paths_are_masked_and_cut() {
        let config = config("{enabled: true}");
        let mut feed = Feed::default();
        feed.configure(&config);
        let token = "/reset/3f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a";
        feed.add(1000, &finished("shop", token.as_bytes(), &[]));
        feed.add(1000, &finished("shop", &[b'/'; 5000], &[]));
        let found = read(&feed, &config, None, "").requests;
        assert!(!found[0].path.contains("3f9a8b7c"), "{}", found[0].path);
        assert_eq!(found[1].path.len(), SHOWN);
        assert_eq!(
            (&*found[0].browser, &*found[0].system),
            ("Firefox", "Linux")
        );
        assert_eq!(found[0].milliseconds, Some(12));
    }

    #[test]
    fn limits_are_not_attacks() {
        let rules = Rules::new(&config("{}"));
        for (id, kind, attack) in [
            ("sqli-001", "sql_injection", true),
            ("crs:942100", "rule_set", true),
            ("rate:all", "rate", false),
            ("access-country", "access", false),
            ("bot:replay", "bot", false),
            ("limit", "limit", false),
            ("openapi", "api", false),
        ] {
            assert_eq!(
                (rules.kind(id), is_attack(rules.kind(id))),
                (kind, attack),
                "{id}"
            );
        }
    }
}
