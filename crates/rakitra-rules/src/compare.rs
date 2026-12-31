// SPDX-License-Identifier: AGPL-3.0-only
//! Finds out where a configuration protects less than another one. Only people may decide that
//! (BR-01), so they have to be told.

use std::fmt::Debug;

use ipnet::IpNet;

use crate::config::{
    AccessDefault, AppConfig, Config, EndpointConfig, ModeName, OnEngineError, RemoteConfig,
    RuleAction, RuleConfig, VpnConfig,
};

/// Explains in the user's language how `new` is weaker than `old`. Empty when it is not.
pub fn loosened(old: &Config, new: &Config) -> Vec<String> {
    let mut found = Vec::new();
    for app in &new.apps {
        if let Some(before) = old.apps.iter().find(|item| item.name == app.name) {
            let mut changes = Vec::new();
            application(before, app, old, new, &mut changes);
            let name = &app.name;
            found.extend(
                changes
                    .iter()
                    .map(|change| format!("application {name}: {change}")),
            );
        }
    }
    for before in &old.rules {
        match new.rules.iter().find(|item| item.id == before.id) {
            Some(now) => rule(before, now, &mut found),
            // A rule for applications that are gone as well does not protect anything.
            None if !before.apps.is_empty()
                && !before
                    .apps
                    .iter()
                    .any(|name| new.apps.iter().any(|app| app.name == *name)) => {}
            None if before.mode != ModeName::Off && before.action != RuleAction::Allow => {
                found.push(format!("rule {} was removed", before.id));
            }
            None => {}
        }
    }
    for now in &new.rules {
        let known = old.rules.iter().any(|item| item.id == now.id);
        if !known && now.action == RuleAction::Allow && now.mode == ModeName::Block {
            found.push(format!("rule {} is new and lets requests through", now.id));
        }
    }
    crate::api::loosened(old, new, &mut found);
    for before in &old.plugins {
        let after = new.plugins.iter().find(|item| item.name == before.name);
        let weaker = after.is_none_or(|after| {
            after.mode < before.mode || after.score < before.score || after.action != before.action
        });
        if before.mode != ModeName::Off && weaker {
            found.push(format!("plugin {} was loosened", before.name));
        }
    }
    crate::advisor::loosened(old, new, &mut found);
    kept(old, new, &mut found);
    let unmasked = missing(&old.logging.mask, &new.logging.mask);
    if !unmasked.is_empty() {
        found.push(format!(
            "logging.mask has fewer entries: {}",
            unmasked.join(", ")
        ));
    }
    remote(
        old.admin.remote.as_ref(),
        new.admin.remote.as_ref(),
        &mut found,
    );
    vpn(old.admin.vpn.as_ref(), new.admin.vpn.as_ref(), &mut found);
    let open = |config: &Config| {
        let listen = config.metrics.as_ref().map(|metrics| metrics.listen);
        listen.filter(|address| !address.ip().is_loopback())
    };
    if let Some(address) = open(new).filter(|_| open(old).is_none()) {
        found.push(format!(
            "metrics are open to other computers at {address}, without TLS"
        ));
    }
    found
}

/// What is deleted earlier cannot be brought back.
fn kept(old: &Config, new: &Config, found: &mut Vec<String>) {
    let (old, new) = (&old.storage, &new.storage);
    let limits = [
        (
            "events are kept for",
            old.event_days,
            new.event_days,
            "days",
        ),
        (
            "recordings are kept for",
            old.recording.days,
            new.recording.days,
            "days",
        ),
        (
            "the audit log is kept for",
            old.audit_days,
            new.audit_days,
            "days",
        ),
        ("the database limit is", old.max_mb, new.max_mb, "MB"),
    ];
    for (what, before, now, unit) in limits {
        if now < before {
            found.push(format!(
                "{what} {now} {unit} instead of {before}, and anything over that is deleted"
            ));
        }
    }
}

const EVERYONE: &str = "admin.remote.allow is empty, so any address may connect";

/// More people can try to log in, and there is no TLS.
fn vpn(old: Option<&VpnConfig>, new: Option<&VpnConfig>, found: &mut Vec<String>) {
    let Some(new) = new else { return };
    let Some(old) = old.filter(|old| old.address == new.address) else {
        found.push(format!(
            "the panel is open to the VPN at {}, without TLS",
            new.address
        ));
        return;
    };
    let known = |network: &IpNet| old.allow.iter().any(|old| old.contains(network));
    let more = new.allow.iter().filter(|network| !known(network));
    let more: Vec<_> = more.map(ToString::to_string).collect();
    if !more.is_empty() {
        found.push(format!(
            "admin.vpn.allow has more entries: {}",
            more.join(", ")
        ));
    }
}

/// More people can try to log in.
fn remote(old: Option<&RemoteConfig>, new: Option<&RemoteConfig>, found: &mut Vec<String>) {
    let open = |remote: &&RemoteConfig| !remote.listen.ip().is_loopback();
    let Some(new) = new.filter(open) else { return };
    let Some(old) = old.filter(open) else {
        found.push(format!(
            "the panel is open to other computers at {}",
            new.listen
        ));
        if new.allow.is_empty() {
            found.push(EVERYONE.into());
        }
        return;
    };
    // Each of them can say that a visitor has an address that is allowed.
    let proxies = missing(
        &new.client_ip.trusted_proxies,
        &old.client_ip.trusted_proxies,
    );
    if !proxies.is_empty() {
        found.push(format!(
            "admin.remote.client_ip.trusted_proxies has more entries: {}",
            proxies.join(", ")
        ));
    }
    if old.allow.is_empty() {
        return;
    }
    if new.allow.is_empty() {
        found.push(EVERYONE.into());
    } else {
        let known = |network: &&IpNet| old.allow.iter().any(|old| old.contains(*network));
        let more: Vec<_> = new.allow.iter().filter(|network| !known(network)).collect();
        if !more.is_empty() {
            let more: Vec<_> = more.iter().map(ToString::to_string).collect();
            found.push(format!(
                "admin.remote.allow has more entries: {}",
                more.join(", ")
            ));
        }
    }
}

fn rule(old: &RuleConfig, new: &RuleConfig, found: &mut Vec<String>) {
    let id = &new.id;
    let allows = new.action == RuleAction::Allow;
    if new.mode != old.mode && (new.mode < old.mode) != allows {
        found.push(format!("rule {id}: mode {} becomes {}", old.mode, new.mode));
    }
    if new.action != old.action && new.action != RuleAction::Block {
        found.push(format!("rule {id}: action changed"));
    }
    if new.action == RuleAction::Score && new.score < old.score {
        found.push(format!(
            "rule {id}: score {} becomes {}",
            old.score, new.score
        ));
    }
    let narrower =
        !new.apps.is_empty() && (old.apps.is_empty() || !missing(&old.apps, &new.apps).is_empty());
    if narrower && !allows {
        found.push(format!("rule {id}: applies to fewer applications"));
    }
    // No date is later than every date.
    let end = |rule: &RuleConfig| (rule.expires.is_none(), rule.expires);
    if end(new) != end(old) && (end(new) < end(old)) != allows {
        found.push(match (new.expires, allows) {
            (Some(day), false) => format!("rule {id}: stops sooner, after {day}"),
            _ => format!("rule {id}: lets requests through for longer"),
        });
    }
    if differs(&old.when, &new.when)
        || old.detector != new.detector
        || differs(&old.upload, &new.upload)
    {
        found.push(format!(
            "rule {id}: its content changed, check what it covers"
        ));
    }
}

fn application(
    old: &AppConfig,
    new: &AppConfig,
    old_config: &Config,
    new_config: &Config,
    found: &mut Vec<String>,
) {
    if new.mode < old.mode {
        found.push(format!("mode {} becomes {}", old.mode, new.mode));
    }
    if new.threshold > old.threshold {
        found.push(format!(
            "threshold {} becomes {}",
            old.threshold, new.threshold
        ));
    }
    if new.on_engine_error == OnEngineError::Pass && old.on_engine_error == OnEngineError::Reject {
        found.push("on_engine_error becomes pass".into());
    }
    let (before, now) = (&old.limits, &new.limits);
    for (name, before, now) in [
        ("url_bytes", before.url_bytes, now.url_bytes),
        ("headers", before.headers, now.headers),
        ("header_bytes", before.header_bytes, now.header_bytes),
        ("parameters", before.parameters, now.parameters),
        ("depth", before.depth, now.depth),
        ("body_bytes", before.body_bytes, now.body_bytes),
        ("text_bytes", before.text_bytes, now.text_bytes),
    ] {
        if now > before {
            found.push(format!("limits.{name} {before} becomes {now}"));
        }
    }
    if now.response_bytes < before.response_bytes {
        found.push("limits.response_bytes is lower".into());
    }

    let (before, now) = (&old.access, &new.access);
    if before.default == AccessDefault::Deny && now.default == AccessDefault::Allow {
        found.push("access.default becomes allow".into());
    }
    let mut lists = vec![
        (
            "access.allow has more entries",
            missing(&now.allow, &before.allow),
        ),
        (
            "access.deny has fewer entries",
            missing(&before.deny, &now.deny),
        ),
        (
            "access.deny_countries has fewer entries",
            missing(&before.deny_countries, &now.deny_countries),
        ),
        (
            "access.deny_asns has fewer entries",
            missing(&before.deny_asns, &now.deny_asns),
        ),
        (
            "client_ip.trusted_proxies has more entries",
            missing(
                &new.client_ip.trusted_proxies,
                &old.client_ip.trusted_proxies,
            ),
        ),
    ];
    if now.only_countries.is_empty() {
        lists.push((
            "access.only_countries was removed",
            missing(&before.only_countries, &[]),
        ));
    } else if !before.only_countries.is_empty() {
        lists.push((
            "access.only_countries has more entries",
            missing(&now.only_countries, &before.only_countries),
        ));
    }
    for (text, changes) in lists {
        if !changes.is_empty() {
            found.push(format!("{text}: {}", changes.join(", ")));
        }
    }

    if old.upstream_tls.verify && !new.upstream_tls.verify {
        found.push("the upstream certificate is no longer checked".into());
    }
    match (&old.tls, &new.tls) {
        (Some(_), None) => found.push("TLS was turned off".into()),
        (Some(before), Some(now)) => {
            if now.min_version < before.min_version {
                found.push("tls.min_version was lowered".into());
            }
            if before.redirect && !now.redirect {
                found.push("HTTP is no longer redirected to HTTPS".into());
            }
        }
        _ => {}
    }

    for limit in old
        .rate_limits
        .iter()
        .filter(|limit| limit.mode == ModeName::Block)
    {
        let kept = new.rate_limits.iter().any(|item| {
            item.name == limit.name
                && item.mode == ModeName::Block
                && item.path == limit.path
                && item.methods == limit.methods
                && item.key == limit.key
                && item.action == limit.action
                && item.requests <= limit.requests
                && item.seconds >= limit.seconds
        });
        if !kept {
            found.push(format!("rate limit {} was loosened", limit.name));
        }
    }

    for login in old
        .login_protection
        .iter()
        .filter(|item| item.mode == ModeName::Block)
    {
        let kept = new.login_protection.iter().any(|item| {
            item.name == login.name
                && item.mode == ModeName::Block
                && item.path == login.path
                && item.methods == login.methods
                && login
                    .failure_status
                    .iter()
                    .all(|status| item.failure_status.contains(status))
                && item.username_field == login.username_field
                && item.attempts <= login.attempts
                && item.seconds >= login.seconds
                && item.lock_seconds >= login.lock_seconds
        });
        if !kept {
            found.push(format!("login protection {} was loosened", login.name));
        }
    }

    crate::bot::loosened(old, new, found);

    // The first endpoint that fits wins, so their order matters as well.
    if differs(&old.endpoints, &new.endpoints) {
        for endpoint in &new.endpoints {
            let known = old.endpoints.iter().any(|item| !differs(item, endpoint));
            if !known && weakens(endpoint, new, new_config) {
                found.push(format!("endpoint {} was loosened", endpoint.path));
            }
        }
        for endpoint in &old.endpoints {
            let kept = new.endpoints.iter().any(|item| !differs(item, endpoint));
            if !kept && strengthens(endpoint, old, old_config) {
                found.push(format!(
                    "endpoint {} is no longer as strict as before",
                    endpoint.path
                ));
            }
        }
    }
}

fn base(config: &Config, id: &str) -> ModeName {
    let rule = config.rules.iter().find(|rule| rule.id == id);
    rule.map_or(ModeName::Off, |rule| rule.mode)
}

fn weakens(endpoint: &EndpointConfig, app: &AppConfig, config: &Config) -> bool {
    endpoint.mode.is_some_and(|mode| mode < app.mode)
        || endpoint
            .rules
            .iter()
            .any(|(id, mode)| *mode < base(config, id))
}

fn strengthens(endpoint: &EndpointConfig, app: &AppConfig, config: &Config) -> bool {
    endpoint.mode.is_some_and(|mode| mode > app.mode)
        || endpoint
            .rules
            .iter()
            .any(|(id, mode)| *mode > base(config, id))
}

/// Items of `list` that are not in `other`.
fn missing<T: PartialEq + ToString>(list: &[T], other: &[T]) -> Vec<String> {
    list.iter()
        .filter(|item| !other.contains(item))
        .map(ToString::to_string)
        .collect()
}

fn differs(old: &impl Debug, new: &impl Debug) -> bool {
    format!("{old:?}") != format!("{new:?}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "version: 1
proxy: {listen: ['0.0.0.0:80']}
apps:
- name: a
  domains: [a.test]
  upstreams: ['127.0.0.1:1']
  mode: block
  threshold: 5
  access: {deny: [192.0.2.0/24]}
rules:
- {id: x, name: x, detector: xss, mode: block, score: 5}
- {id: ok, name: ok, action: allow, mode: detect, when: {field: path, equals: /ok}}
";

    fn compare(changes: &[(&str, &str)]) -> Vec<String> {
        let mut text = BASE.to_owned();
        for (from, to) in changes {
            assert!(text.contains(from), "{from}");
            text = text.replacen(from, to, 1);
        }
        loosened(
            &Config::parse(BASE).unwrap(),
            &Config::parse(&text).unwrap(),
        )
    }

    #[test]
    fn finds_what_protects_less() {
        for (from, to) in [
            ("  mode: block", "  mode: detect"),
            ("threshold: 5", "threshold: 6"),
            ("threshold: 5", "threshold: 5\n  on_engine_error: pass"),
            ("threshold: 5", "threshold: 5\n  limits: {depth: 64}"),
            ("deny: [192.0.2.0/24]", "deny: []"),
            ("access: {", "access: {allow: [10.0.0.1], "),
            ("detector: xss, mode: block", "detector: xss, mode: off"),
            ("score: 5}", "score: 4}"),
            ("score: 5}", "score: 5, expires: 2099-12-31}"),
            ("detector: xss", "detector: ssrf"),
            (
                "- {id: x, name: x, detector: xss, mode: block, score: 5}\n",
                "",
            ),
            ("action: allow, mode: detect", "action: allow, mode: block"),
            (
                "threshold: 5",
                "threshold: 5\n  endpoints: [{path: /b, rules: {x: detect}}]",
            ),
        ] {
            assert_eq!(compare(&[(from, to)]).len(), 1, "{from} -> {to}");
        }
    }

    #[test]
    fn tells_when_more_people_can_reach_the_panel() {
        let config = |remote: &str| {
            let admin = format!("version: 1\nadmin: {{{remote}}}");
            Config::parse(&BASE.replacen("version: 1", &admin, 1)).unwrap()
        };
        let remote = |listen: &str, allow: &str| {
            config(&format!(
                "remote: {{listen: '{listen}', names: [a.test], allow: [{allow}]}}"
            ))
        };
        let closed = config("");
        let local = remote("127.0.0.1:9443", "");
        let office = remote("0.0.0.0:9443", "203.0.113.0/24");
        let desk = remote("0.0.0.0:9443", "203.0.113.7/32");
        let other = remote("0.0.0.0:9443", "203.0.113.0/24, 198.51.100.1/32");
        let everyone = remote("0.0.0.0:9443", "");
        let proxied = config(
            "remote: {listen: '0.0.0.0:9443', names: [a.test], allow: [203.0.113.0/24], \
             client_ip: {trusted_proxies: [198.51.100.0/24]}}",
        );
        for (old, new) in [
            (&closed, &office),
            (&local, &office),
            (&desk, &office),
            (&office, &other),
            (&office, &everyone),
            (&office, &proxied),
        ] {
            assert_eq!(loosened(old, new).len(), 1);
            assert!(loosened(new, old).is_empty());
        }
        assert!(loosened(&closed, &local).is_empty());
        // Whoever opens it for everyone is told so.
        assert_eq!(loosened(&closed, &everyone).len(), 2);

        let vpn = |address: &str, allow: &str| {
            config(&format!("vpn: {{address: {address}, allow: [{allow}]}}"))
        };
        let laptop = vpn("10.8.0.1", "10.8.0.2/32");
        let network = vpn("10.8.0.1", "10.8.0.0/24");
        let moved = vpn("10.9.0.1", "10.8.0.2/32");
        for (old, new) in [(&closed, &laptop), (&laptop, &network), (&laptop, &moved)] {
            assert_eq!(loosened(old, new).len(), 1);
        }
        assert!(loosened(&network, &laptop).is_empty());
        assert!(loosened(&laptop, &closed).is_empty());
    }

    #[test]
    fn accepts_what_protects_more() {
        for (from, to) in [
            ("version: 1", "version: 1 "),
            ("threshold: 5", "threshold: 4"),
            ("threshold: 5", "threshold: 5\n  limits: {depth: 16}"),
            ("deny: [192.0.2.0/24]", "deny: [192.0.2.0/24, 10.0.0.1]"),
            ("score: 5}", "score: 9}"),
            ("score: 5}", "score: 5, note: CVE-2026-1}"),
            (
                "path, equals: /ok}}",
                "path, equals: /ok}, expires: 2099-12-31}",
            ),
            (
                "rules:\n",
                "rules:\n- {id: y, name: y, detector: ssrf, mode: block}\n",
            ),
        ] {
            assert_eq!(compare(&[(from, to)]), Vec::<String>::new(), "{to}");
        }
    }
}
