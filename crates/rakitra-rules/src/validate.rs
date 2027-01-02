// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashSet;
use std::net::IpAddr;

use ipnet::IpNet;

use crate::config::{
    AccessDefault, AcmeChallenge, AdminConfig, AppConfig, BackupSchedule, ClientIpConfig, Config,
    DetectorName, RemoteConfig, RuleAction, RuleConfig, TlsConfig, VpnConfig, is_internal,
};
use crate::custom::CustomRule;
use crate::standard::{ClusterConfig, ClusterRole};
use crate::upstream::{UpstreamAddress, is_domain};

pub(crate) fn problems(config: &Config) -> Vec<String> {
    let mut problems = Vec::new();
    general(config, &mut problems);

    let mut names = HashSet::new();
    let mut domains = HashSet::new();
    for app in &config.apps {
        if !names.insert(&app.name) {
            problems.push(format!("application \"{}\" is listed twice", app.name));
        }
        for domain in &app.domains {
            if !domains.insert(domain.to_ascii_lowercase()) {
                problems.push(format!("domain \"{domain}\" is used more than once"));
            }
        }
        let mut found = Vec::new();
        application(app, config, &mut found);
        let name = &app.name;
        problems.extend(
            found
                .iter()
                .map(|problem| format!("application \"{name}\": {problem}")),
        );
    }

    let mut ids = HashSet::new();
    for rule in &config.rules {
        let id = &rule.id;
        if !is_identifier(id) {
            problems.push(format!("rule id \"{id}\": use a-z, 0-9, and -"));
        }
        if !ids.insert(id) {
            problems.push(format!("rule \"{id}\" is listed twice"));
        }
        let mut found = Vec::new();
        self::rule(rule, &mut found);
        for app in rule.apps.iter().filter(|app| !names.contains(app)) {
            found.push(format!("application \"{app}\" does not exist"));
        }
        problems.extend(
            found
                .iter()
                .map(|problem| format!("rule \"{id}\": {problem}")),
        );
    }
    crate::api::validate(config, &mut problems);
    crate::standard::validate(config, &mut problems);
    let others = crate::api::other_rules(config);
    for app in &config.apps {
        for endpoint in &app.endpoints {
            for id in endpoint
                .rules
                .keys()
                .filter(|id| !ids.contains(id) && !others.contains(*id))
            {
                problems.push(format!(
                    "application \"{}\": endpoint {}: rule \"{id}\" does not exist",
                    app.name, endpoint.path
                ));
            }
        }
    }
    problems
}

fn rule(rule: &RuleConfig, problems: &mut Vec<String>) {
    if rule.score == 0 {
        problems.push("score must be at least 1".into());
    }
    match (&rule.detector, &rule.when) {
        (Some(_), Some(_)) => problems.push("set only one of detector or when".into()),
        (None, None) => problems.push("set detector or when".into()),
        (None, Some(condition)) => {
            if let Err(error) = CustomRule::compile(condition) {
                problems.push(error);
            }
        }
        (Some(_), None) => {}
    }
    if rule.detector.is_some() && rule.action == RuleAction::Allow {
        problems.push("action allow is only for rules with when".into());
    }
    if rule.name.trim().is_empty() {
        problems.push("name is empty".into());
    }
    if rule.upload.is_some() && rule.detector != Some(DetectorName::Upload) {
        problems.push("upload is only for the upload detector".into());
    }
}

/// What rate limits and login protection have in common.
fn scope(at: &str, name: &str, path: &str, methods: &[String], problems: &mut Vec<String>) {
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
    if name.is_empty() || name.len() > 63 || !name.bytes().all(plain) {
        problems.push(format!(
            "{at}: name uses lower-case letters, digits, and hyphens"
        ));
    }
    let fixed = path.strip_suffix('*').unwrap_or(path);
    if !path.starts_with('/') || fixed.contains(['*', '?', '%']) {
        problems.push(format!(
            "{at}: path starts with /, * is only allowed at the end"
        ));
    }
    let upper = |method: &String| {
        !method.is_empty() && method.bytes().all(|byte| byte.is_ascii_uppercase())
    };
    if !methods.iter().all(upper) {
        problems.push(format!("{at}: method must be upper case"));
    }
}

fn protection(app: &AppConfig, config: &Config, problems: &mut Vec<String>) {
    let limits = &app.limits;
    let sizes = [
        limits.url_bytes,
        limits.headers,
        limits.header_bytes,
        limits.parameters,
        limits.depth,
        limits.body_bytes,
        limits.text_bytes,
        limits.response_bytes,
    ];
    if sizes.contains(&0) || limits.inspection_ms == 0 {
        problems.push("limits must be at least 1".into());
    }
    // Documents are read recursively.
    if limits.depth > 128 {
        problems.push("limits.depth is at most 128".into());
    }
    let memory = usize::try_from(config.proxy.body_memory_mb).unwrap_or(usize::MAX);
    if limits.body_bytes > memory.saturating_mul(1024 * 1024) {
        problems.push("limits.body_bytes exceeds proxy.body_memory_mb".into());
    }

    let access = &app.access;
    if access.default == AccessDefault::Deny && access.allow.is_empty() {
        problems.push("access.default deny with an empty allow list blocks everyone".into());
    }
    let countries = || access.deny_countries.iter().chain(&access.only_countries);
    for country in countries() {
        if country.len() != 2 || !country.bytes().all(|byte| byte.is_ascii_uppercase()) {
            problems.push(format!(
                "country \"{country}\": write two upper-case letters, for example ID"
            ));
        }
    }
    if countries().next().is_some() && config.geoip.country.is_none() {
        problems.push("country rules need geoip.country".into());
    }
    if !access.deny_asns.is_empty() && config.geoip.asn.is_none() {
        problems.push("deny_asns needs geoip.asn".into());
    }

    let mut limits = HashSet::new();
    for limit in &app.rate_limits {
        let name = &limit.name;
        let at = format!("rate_limits \"{name}\"");
        if !limits.insert(name) {
            problems.push(format!("{at} is listed twice"));
        }
        scope(&at, name, &limit.path, &limit.methods, problems);
        let header = limit.key.strip_prefix("header:");
        if limit.key != "ip" && header.is_none_or(str::is_empty) {
            problems.push(format!("{at}: key is ip or header:name"));
        }
        if limit.requests == 0 || !(1..=86_400).contains(&limit.seconds) {
            problems.push(format!(
                "{at}: requests is at least 1, seconds is 1 to 86400"
            ));
        }
    }

    let mut logins = HashSet::new();
    for login in &app.login_protection {
        let name = &login.name;
        let at = format!("login_protection \"{name}\"");
        if !logins.insert(name) {
            problems.push(format!("{at} is listed twice"));
        }
        scope(&at, name, &login.path, &login.methods, problems);
        let statuses = &login.failure_status;
        if statuses.is_empty() || !statuses.iter().all(|status| (200..600).contains(status)) {
            problems.push(format!(
                "{at}: failure_status holds statuses from 200 to 599"
            ));
        }
        if login.username_field.as_ref().is_some_and(String::is_empty) {
            problems.push(format!("{at}: username_field must not be empty"));
        }
        let seconds = 1..=86_400;
        if !(1..=100).contains(&login.attempts)
            || !seconds.contains(&login.seconds)
            || !seconds.contains(&login.lock_seconds)
        {
            problems.push(format!(
                "{at}: attempts is 1 to 100, seconds and lock_seconds are 1 to 86400"
            ));
        }
    }

    crate::bot::validate(app, problems);

    for endpoint in &app.endpoints {
        let path = &endpoint.path;
        let fixed = path.strip_suffix('*').unwrap_or(path);
        if !path.starts_with('/') || fixed.contains(['*', '?', '%']) {
            problems.push(format!(
                "endpoint \"{path}\": start with /, * is only allowed at the end"
            ));
        }
        if endpoint.mode.is_none() && endpoint.rules.is_empty() {
            problems.push(format!("endpoint \"{path}\": set mode or rules"));
        }
        for method in &endpoint.methods {
            if method.is_empty() || !method.bytes().all(|byte| byte.is_ascii_uppercase()) {
                problems.push(format!(
                    "endpoint \"{path}\": method \"{method}\" must be upper case"
                ));
            }
        }
    }
}

fn general(config: &Config, problems: &mut Vec<String>) {
    if config.version != 1 {
        problems.push(format!(
            "version {} is not supported, use 1",
            config.version
        ));
    }
    let proxy = &config.proxy;
    if proxy.listen.is_empty() && proxy.listen_tls.is_empty() {
        problems.push("proxy.listen and proxy.listen_tls are empty".into());
    }
    if proxy.https_port == 0 {
        problems.push("proxy.https_port must not be 0".into());
    }
    if proxy.body_memory_mb == 0 {
        problems.push("proxy.body_memory_mb must be at least 1".into());
    }
    let storage = &config.storage;
    if storage.max_mb < 10 || storage.event_days == 0 || storage.recording.days == 0 {
        problems.push(
            "storage: max_mb is at least 10, event_days and recording.days at least 1".into(),
        );
    }
    if storage.audit_days < 30 {
        problems.push("storage.audit_days must be at least 30".into());
    }
    if storage.recording.sample_percent > 100 {
        problems.push("storage.recording.sample_percent is at most 100".into());
    }
    if storage.recording.body_bytes > 1024 * 1024 {
        problems.push("storage.recording.body_bytes is at most 1048576".into());
    }
    let backup = &config.backup;
    if backup.keep == 0 || backup.keep > 1000 {
        problems.push("backup.keep must be 1 to 1000".into());
    }
    if backup.schedule != BackupSchedule::Off && backup.passphrase_file.is_none() {
        problems.push("backup.schedule needs backup.passphrase_file".into());
    }
    if let Some(url) = &config.update.url {
        let local = ["http://127.0.0.1", "http://[::1]", "http://localhost"];
        let secure = url.starts_with("https://") || local.iter().any(|at| url.starts_with(at));
        if !secure || url.contains(['@', '?', '#']) {
            problems.push("update.url must be an https address without a username or query".into());
        }
    }
    let mut addresses = HashSet::new();
    let panel = config.admin.web_ui.then_some(&config.admin.listen);
    let remote = config.admin.remote.as_ref();
    let shared = config.shared_panel();
    for address in proxy
        .listen
        .iter()
        .chain(&proxy.listen_tls)
        .chain(panel)
        .chain(
            remote
                .filter(|_| shared.is_none())
                .map(|remote| &remote.listen),
        )
        .chain(config.metrics.as_ref().map(|metrics| &metrics.listen))
    {
        if !addresses.insert(address) {
            problems.push(format!("address {address} is used twice"));
        }
    }
    let admin = &config.admin;
    if admin.web_ui && !admin.listen.ip().is_loopback() {
        problems.push(format!(
            "admin.listen {} must be a loopback address (for example 127.0.0.1)",
            admin.listen
        ));
    }
    if let Some(vpn) = &admin.vpn {
        self::vpn(vpn, admin, problems);
    }
    if let Some(remote) = remote {
        if remote.names.is_empty() {
            problems.push(
                "admin.remote.names is empty, add the domain or IP used to open the panel".into(),
            );
        }
        for name in &remote.names {
            if !is_domain(name) && name.parse::<IpAddr>().is_err() {
                problems.push(format!(
                    "admin.remote.names: \"{name}\" must be a domain or IP, without a port"
                ));
            }
        }
        if remote.certificate.is_some() != remote.key.is_some() {
            problems.push("admin.remote: set both certificate and key, or neither".into());
        }
        client_ip(&remote.client_ip, "admin.remote: ", problems);
        if remote.acme {
            remote_acme(remote, config, problems);
        }
        if shared.is_some() {
            shared_names(remote, config, problems);
        }
    }
    config.integrations().problems(problems);
    config.dns.problems(problems);
    config.advisor.problems(problems);
    config.live_traffic.problems(problems);
    if let Some(acme) = &config.acme {
        if !acme.accept_terms {
            problems.push(
                "acme.accept_terms must be true: the certificate issuer requires you to accept \
                 its terms of service"
                    .into(),
            );
        }
        if !acme.directory.starts_with("https://") {
            problems.push("acme.directory must start with https://".into());
        }
        if acme.challenge == AcmeChallenge::Dns && config.dns.providers.is_empty() {
            problems.push("acme.challenge: dns needs a DNS provider, see dns.providers".into());
        }
    }
}

/// There is no TLS, so passwords must never cross the internet.
fn vpn(vpn: &VpnConfig, admin: &AdminConfig, problems: &mut Vec<String>) {
    if vpn.address.is_unspecified() || !is_internal(&vpn.address.into()) {
        problems.push(format!(
            "admin.vpn.address {} must be the private address of this server in the VPN, because \
             the panel has no TLS there. For a public address, use admin.remote",
            vpn.address
        ));
    }
    if vpn.address == admin.listen.ip() {
        problems.push("admin.vpn.address must differ from admin.listen".into());
    }
    if vpn.allow.is_empty() {
        problems.push("admin.vpn.allow is empty, add the devices or the network of the VPN".into());
    }
    for network in vpn.allow.iter().filter(|network| !is_internal(network)) {
        problems.push(format!(
            "admin.vpn.allow: {network} is not a private network, and the panel has no TLS there"
        ));
    }
}

/// The proxy tells the panel and the applications apart by the name alone.
fn shared_names(remote: &RemoteConfig, config: &Config, problems: &mut Vec<String>) {
    for name in &remote.names {
        if name.parse::<IpAddr>().is_ok() {
            problems.push(format!(
                "admin.remote.names: \"{name}\" must be a domain, because admin.remote.listen is \
                 also in proxy.listen_tls. For an IP, use another port"
            ));
        }
        let taken = |app: &&AppConfig| {
            let mut domains = app.domains.iter();
            domains.any(|domain| domain.eq_ignore_ascii_case(name))
        };
        if let Some(app) = config.apps.iter().find(taken) {
            problems.push(format!(
                "admin.remote.names: \"{name}\" is a domain of application \"{}\" already",
                app.name
            ));
        }
    }
}

fn remote_acme(remote: &RemoteConfig, config: &Config, problems: &mut Vec<String>) {
    if remote.certificate.is_some() {
        problems.push("admin.remote: set certificate and key, or acme: true, not both".into());
    }
    if config.acme.is_none() {
        problems.push("admin.remote.acme needs an acme section".into());
    }
    if !config.proves_with_http() && !config.proves_with_dns() {
        problems.push(
            "admin.remote.acme needs proxy.listen, because the issuer checks the domain over \
             HTTP on port 80, or a DNS provider"
                .into(),
        );
    }
    let controller = |cluster: &ClusterConfig| cluster.role == ClusterRole::Controller;
    if config.cluster.as_ref().is_some_and(controller) {
        problems.push(
            "admin.remote.acme does not work on a controller, because it serves no visitors. \
             Use certificate and key"
                .into(),
        );
    }
    for name in &remote.names {
        if name.parse::<IpAddr>().is_ok() || name.contains('*') {
            problems.push(format!(
                "admin.remote.acme: \"{name}\" must be a full domain, not an IP or a wildcard"
            ));
        }
    }
}

fn application(app: &AppConfig, config: &Config, problems: &mut Vec<String>) {
    if !is_identifier(&app.name) {
        problems.push("use a-z, 0-9, and - for the name".into());
    }
    if app.threshold == 0 {
        problems.push("threshold must be at least 1".into());
    }
    if app.domains.is_empty() {
        problems.push("domains is empty".into());
    }
    let valid = |domain: &&String| match domain.strip_prefix("*.") {
        Some(parent) => is_domain(parent) && parent.contains('.'),
        None => is_domain(domain),
    };
    for domain in app.domains.iter().filter(|domain| !valid(domain)) {
        problems.push(format!(
            "domain \"{domain}\" is not valid, write it without a port"
        ));
    }

    if app.upstreams.is_empty() {
        problems.push("upstreams is empty".into());
    } else if app.upstreams.iter().all(|upstream| upstream.backup) {
        problems.push("every upstream is a backup".into());
    }
    let tls = &app.upstream_tls;
    for upstream in &app.upstreams {
        let address = &upstream.address;
        match UpstreamAddress::parse(address) {
            None => problems.push(format!(
                "upstream \"{address}\" must look like host:port, http://host, or https://host"
            )),
            Some(parsed)
                if parsed.tls
                    && tls.verify
                    && tls.server_name.is_none()
                    && parsed.ip().is_some() =>
            {
                problems.push(format!(
                    "upstream \"{address}\" uses an IP, set upstream_tls.server_name to the name \
                     in its certificate"
                ));
            }
            Some(_) => {}
        }
        if !(1..=1000).contains(&upstream.weight) {
            problems.push(format!("upstream \"{address}\": weight must be 1 to 1000"));
        }
    }
    if tls
        .server_name
        .as_ref()
        .is_some_and(|name| !is_domain(name))
    {
        problems.push("upstream_tls.server_name is not valid".into());
    }
    if let Some(check) = &app.health_check {
        if !check.path.starts_with('/') || check.path.contains(|c: char| !c.is_ascii_graphic()) {
            problems.push("health_check.path must start with / and have no spaces".into());
        }
        if check.interval_seconds == 0 || check.timeout_seconds == 0 || check.failures == 0 {
            problems.push("health_check: interval, timeout, and failures are at least 1".into());
        }
    }
    if app.timeouts.connect_seconds == 0 || app.timeouts.read_seconds == 0 {
        problems.push("timeouts are at least 1 second".into());
    }

    client_ip(&app.client_ip, "", problems);
    protection(app, config, problems);
    problems.extend(app.block_page.problems());
    if let Some(tls) = &app.tls {
        certificate(tls, &app.domains, config, problems);
    }
}

/// `place` is what comes before the name of the setting in messages.
fn client_ip(sources: &ClientIpConfig, place: &str, problems: &mut Vec<String>) {
    let networks = sources.trusted_proxies.iter();
    for network in networks.filter(|network| is_too_wide(network)) {
        problems.push(format!(
            "{place}trusted_proxies {network} is too wide, anyone could fake the client IP"
        ));
    }
    if http::HeaderName::from_bytes(sources.header.as_bytes()).is_err() {
        problems.push(format!(
            "{place}client_ip.header is not a valid header name"
        ));
    }
}

fn certificate(tls: &TlsConfig, domains: &[String], config: &Config, problems: &mut Vec<String>) {
    match (&tls.certificate, &tls.key, tls.acme) {
        (Some(_), Some(_), false) => {}
        (None, None, true) => {
            if config.acme.is_none() {
                problems.push("tls.acme needs an acme section".into());
            }
            if !config.proves_with_http() && !config.proves_with_dns() {
                problems.push(
                    "tls.acme needs proxy.listen, because the issuer checks the domain over \
                     HTTP on port 80, or a DNS provider"
                        .into(),
                );
            }
            if domains.iter().any(|name| name.contains('*')) && !config.proves_with_dns() {
                problems.push(
                    "tls.acme for a domain with * needs a DNS provider, see dns.providers".into(),
                );
            }
        }
        _ => problems.push("tls: set certificate and key, or acme: true".into()),
    }
    if config.proxy.listen_tls.is_empty() {
        problems.push("tls needs proxy.listen_tls".into());
    }
}

/// Networks larger than any real group of proxies, such as `0.0.0.0/0` or its two halves.
fn is_too_wide(network: &IpNet) -> bool {
    match network {
        IpNet::V4(network) => network.prefix_len() < 8,
        IpNet::V6(network) => network.prefix_len() < 16,
    }
}

fn is_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
