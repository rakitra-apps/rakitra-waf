// SPDX-License-Identifier: AGPL-3.0-only
#![allow(clippy::unwrap_used, clippy::expect_used)]

use rakitra_engine::{Action, Mode, Request};
use rakitra_rules::{Config, ConfigError, OnEngineError, Snapshot};

const EXAMPLE: &str = include_str!("../../../examples/rakitra-waf.yaml");

fn problems(text: &str) -> Vec<String> {
    match Config::parse(text) {
        Err(ConfigError::Invalid(problems)) => problems,
        other => panic!("expected validation problems, got {other:?}"),
    }
}

#[test]
fn example_compiles_and_blocks() {
    let snapshot = Snapshot::compile(&Config::parse(EXAMPLE).unwrap()).unwrap();
    let app = &snapshot.apps[snapshot.find("SHOP.example.com").unwrap()];
    let request = Request {
        method: "GET",
        path: b"/../x",
        ..Request::default()
    };
    assert_eq!(app.policy.evaluate(&request).unwrap().action, Action::Block);
    assert!(snapshot.find("other.example.com").is_none());
}

#[test]
fn defaults_are_safe() {
    let config = Config::parse(
        "version: 1\nproxy: {listen: ['0.0.0.0:80']}\n\
         apps: [{name: a, domains: [a.test], upstreams: ['localhost:3000']}]",
    )
    .unwrap();
    assert!(config.admin.listen.ip().is_loopback());
    let app = &Snapshot::compile(&config).unwrap().apps[0];
    assert_eq!(app.policy.mode, Mode::Detect);
    assert_eq!(app.config.on_engine_error, OnEngineError::Reject);
    assert!(app.config.upstream_tls.verify);
    assert!(app.config.client_ip.trusted_proxies.is_empty());
}

#[test]
fn reports_every_problem() {
    let found = problems(
        "version: 2\nproxy: {listen: []}\nadmin: {listen: '0.0.0.0:9180'}\n\
         apps:\n\
         - {name: Shop, domains: ['a.test:80'], upstreams: ['ftp://x'], threshold: 0}\n\
         - {name: b, domains: [b.test], upstreams: ['x:1']}\n\
         - {name: b, domains: [B.test], upstreams: []}\n\
         rules: [{id: r, name: r, detector: path_traversal, score: 0}]",
    );
    assert_eq!(found.len(), 11, "{found:#?}");
}

#[test]
fn unknown_fields_are_rejected() {
    let error = Config::parse("version: 1\nproxy: {listen: ['0.0.0.0:80']}\nmod: block");
    assert!(matches!(error, Err(ConfigError::Syntax(_))));
}

fn app_problems(app: &str) -> Vec<String> {
    problems(&format!(
        "version: 1\nproxy: {{listen: ['0.0.0.0:80']}}\n\
         apps:\n- {{name: a, domains: [a.test], {app}}}"
    ))
}

#[test]
fn rejects_unsafe_or_incomplete_settings() {
    for (app, expected) in [
        (
            "upstreams: ['x:1'], client_ip: {trusted_proxies: ['0.0.0.0/0']}",
            "too wide",
        ),
        (
            "upstreams: ['x:1'], client_ip: {trusted_proxies: ['128.0.0.0/1']}",
            "too wide",
        ),
        (
            "upstreams: ['x:1'], client_ip: {trusted_proxies: ['::/0']}",
            "too wide",
        ),
        ("upstreams: [{address: 'x:1', backup: true}]", "backup"),
        ("upstreams: [{address: 'x:1', weight: 0}]", "weight"),
        ("upstreams: ['https://10.0.0.1']", "server_name"),
        ("upstreams: ['x:1'], tls: {acme: true}", "acme section"),
        (
            "upstreams: ['x:1'], tls: {certificate: a.pem}",
            "certificate and key",
        ),
        (
            "upstreams: ['x:1'], health_check: {path: x}",
            "health_check.path",
        ),
    ] {
        let found = app_problems(app);
        assert!(
            found.iter().any(|problem| problem.contains(expected)),
            "{app}: {found:?}"
        );
    }
}

#[test]
fn accepts_every_setting() {
    let config = Config::parse(
        "version: 1
proxy: {listen: ['0.0.0.0:80'], listen_tls: ['0.0.0.0:443']}
logging: {access: false, mask: [national_id]}
acme: {accept_terms: true, email: a@a.test}
apps:
- name: a
  domains: [a.test]
  upstreams: ['https://b.test', {address: '10.0.0.2:80', weight: 5, backup: true}]
  balance: least_connections
  upstream_http2: true
  upstream_tls: {verify: false}
  health_check: {path: /health, interval_seconds: 5}
  timeouts: {connect_seconds: 1}
  client_ip: {trusted_proxies: [10.0.0.0/8], header: CF-Connecting-IP}
  websocket: false
  tls: {acme: true, min_version: 1.3, hsts: true}
",
    )
    .unwrap();
    let app = &config.apps[0];
    assert_eq!((app.upstreams[0].weight, app.upstreams[1].weight), (1, 5));
    assert_eq!(app.health_check.as_ref().unwrap().failures, 3);
    assert!(app.tls.as_ref().unwrap().redirect);
}

fn evaluate(rules: &str, request: &Request<'_>) -> Vec<String> {
    let config = Config::parse(&format!(
        "version: 1\nproxy: {{listen: ['0.0.0.0:80']}}\n\
         apps: [{{name: a, domains: [a.test], upstreams: ['x:1'], mode: block}}]\n\
         rules:\n{rules}"
    ))
    .unwrap();
    let snapshot = Snapshot::compile(&config).unwrap();
    let verdict = snapshot.apps[0].policy.evaluate(request).unwrap();
    let mut found: Vec<_> = verdict
        .hits
        .iter()
        .map(|hit| format!("{} {}", hit.rule_id, hit.location))
        .collect();
    found.push(format!("{:?}", verdict.action));
    found
}

#[test]
fn custom_rules_compare_fields() {
    let headers = [
        ("Host", &b"a.test"[..]),
        ("X-Api", b"v1"),
        ("Cookie", b"plan=free"),
    ];
    let request = Request {
        method: "POST",
        path: b"/wp-admin/%61jax",
        query: Some(b"id=12&q=Halo%20Dunia"),
        headers: &headers,
        body: br#"{"user":{"role":"admin"},"n":5}"#,
        client: rakitra_engine::Client {
            ip: Some("10.1.2.3".parse().unwrap()),
            country: Some("ID"),
            asn: Some(64496),
        },
        ..Request::default()
    };
    for (condition, place) in [
        ("{field: path, equals: /wp-admin/ajax}", Some("path")),
        ("{field: path, starts_with: /wp-}", Some("path")),
        ("{field: path, ends_with: .php}", None),
        ("{field: method, in: [PUT, POST]}", Some("request")),
        ("{field: 'param:id', greater_than: 11}", Some("query:id")),
        ("{field: 'param:id', less_than: 12}", None),
        (
            "{field: args, contains: 'halo dunia', ignore_case: true}",
            Some("query:q"),
        ),
        ("{field: args, contains: 'halo dunia'}", None),
        (
            "{field: 'param:user.role', equals: admin}",
            Some("body:user.role"),
        ),
        (
            "{field: 'param:user.role', regex: '^adm'}",
            Some("body:user.role"),
        ),
        ("{field: 'header:x-api', equals: v1}", Some("header:x-api")),
        (
            "{field: 'header:host', equals: a.test}",
            Some("header:host"),
        ),
        (
            "{field: 'header:x-none', exists: false}",
            Some("header:x-none"),
        ),
        ("{field: 'header:x-none', exists: true}", None),
        ("{field: 'cookie:plan', equals: free}", Some("cookie:plan")),
        ("{field: 'param:csrf', exists: false}", Some("request")),
        ("{field: ip, in: [192.0.2.1, 10.0.0.0/8]}", Some("request")),
        ("{field: ip, equals: 10.1.2.4}", None),
        ("{field: country, equals: ID}", Some("request")),
        ("{field: asn, equals: '64496'}", Some("request")),
        (
            "{all: [{field: method, equals: POST}, {field: path, starts_with: /wp-}]}",
            Some("path"),
        ),
        (
            "{any: [{field: method, equals: GET}, {field: path, contains: ajax}]}",
            Some("path"),
        ),
        ("{not: {field: method, equals: POST}}", None),
        ("{not: {field: method, equals: GET}}", Some("request")),
    ] {
        let rule = format!("- {{id: r, name: r, mode: block, action: block, when: {condition}}}");
        let expected = match place {
            Some(place) => vec![format!("r {place}"), "Block".into()],
            None => vec!["Allow".to_owned()],
        };
        assert_eq!(evaluate(&rule, &request), expected, "{condition}");
    }
}

#[test]
fn rules_can_make_exceptions_or_belong_to_an_app() {
    let attack = Request {
        path: b"/../x",
        ..Request::default()
    };
    let traversal = "- {id: t, name: t, detector: path_traversal, mode: block}";
    let allow = "- {id: ok, name: ok, mode: block, action: allow, \
                 when: {field: path, exists: true}}";
    assert_eq!(evaluate(traversal, &attack), ["t path", "Block"]);
    assert_eq!(
        evaluate(&format!("{allow}\n{traversal}"), &attack),
        ["ok path", "Allow"]
    );
    let found = problems(
        "version: 1\nproxy: {listen: ['0.0.0.0:80']}\n\
         rules: [{id: t, name: t, detector: xss, apps: [other]}]",
    );
    assert!(found[0].contains("\"other\" does not exist"), "{found:?}");
}

#[test]
fn explains_broken_rules() {
    for (rule, expected) in [
        ("", "set detector or when"),
        (
            "detector: xss, when: {field: path, exists: true}",
            "only one of",
        ),
        ("detector: xss, action: allow", "action allow"),
        ("detector: xss, upload: {max_bytes: 1}", "upload is only"),
        ("when: {field: path}", "exactly one operator"),
        (
            "when: {field: path, equals: a, regex: b}",
            "exactly one operator",
        ),
        ("when: {field: pth, equals: a}", "unknown"),
        ("when: {field: 'header:', equals: a}", "unknown"),
        ("when: {field: path, regex: '('}", "invalid regex"),
        (
            "when: {field: path, regex: '(a{1000}){1000}'}",
            "invalid regex",
        ),
        ("when: {field: path, contains: ''}", "always match"),
        ("when: {field: ip, in: [x]}", "is not an IP"),
        ("when: {all: []}", "must not be empty"),
        ("when: {equals: a}", "exactly one of"),
        (
            "when: {all: [{field: path, equals: a}], equals: b}",
            "needs a field",
        ),
    ] {
        let found = problems(&format!(
            "version: 1\nproxy: {{listen: ['0.0.0.0:80']}}\n\
             rules: [{{id: r, name: r{}{rule}}}]",
            if rule.is_empty() { "" } else { ", " }
        ));
        assert!(
            found.iter().any(|item| item.contains(expected)),
            "{rule}: {found:?}"
        );
    }
}

#[test]
fn explains_broken_protection() {
    for (setting, expected) in [
        ("limits: {depth: 0}", "limits must be at least 1"),
        ("limits: {depth: 1000}", "at most 128"),
        ("limits: {body_bytes: 999999999}", "body_memory_mb"),
        ("access: {default: deny}", "blocks everyone"),
        ("access: {deny_countries: [ID]}", "geoip.country"),
        ("access: {only_countries: [indonesia]}", "two upper-case"),
        ("access: {deny_asns: [1]}", "geoip.asn"),
        ("endpoints: [{path: api, mode: 'off'}]", "start with /"),
        ("endpoints: [{path: '/a*b', mode: 'off'}]", "at the end"),
        ("endpoints: [{path: /a}]", "set mode or rules"),
        (
            "endpoints: [{path: /a, rules: {x: 'off'}}]",
            "\"x\" does not exist",
        ),
        (
            "endpoints: [{path: /a, mode: 'off', methods: [get]}]",
            "upper case",
        ),
    ] {
        let found = app_problems(&format!("upstreams: ['x:1'], {setting}"));
        assert!(
            found.iter().any(|item| item.contains(expected)),
            "{setting}: {found:?}"
        );
    }
}

#[test]
fn never_opens_the_panel_without_tls_to_the_internet() {
    let parse = |address: &str, allow: &str| {
        Config::parse(&format!(
            "version: 1\nproxy: {{listen: ['0.0.0.0:80']}}\nadmin: {{vpn: {{address: '{address}', allow: [{allow}]}}}}\n\
             apps: [{{name: shop, domains: [shop.test], upstreams: ['127.0.0.1:1']}}]"
        ))
    };
    for (address, allow) in [
        ("10.8.0.1", "10.8.0.2/32"),
        ("100.101.102.103", "100.64.0.0/10"),
        ("fd7a::1", "'fd7a::/48'"),
    ] {
        let config = parse(address, allow);
        assert!(config.is_ok(), "{address}: {config:?}");
    }
    for (address, allow, expected) in [
        ("0.0.0.0", "10.8.0.0/24", "private address"),
        ("::", "10.8.0.0/24", "private address"),
        ("203.0.113.5", "10.8.0.0/24", "private address"),
        ("127.0.0.1", "127.0.0.0/8", "must differ"),
        ("10.8.0.1", "", "allow is empty"),
        ("10.8.0.1", "203.0.113.7/32", "not a private network"),
        ("10.8.0.1", "0.0.0.0/0", "not a private network"),
        ("10.8.0.1", "10.0.0.0/7", "not a private network"),
    ] {
        let error = parse(address, allow).unwrap_err().to_string();
        assert!(error.contains(expected), "{address} {allow}: {error}");
    }
}

#[test]
fn explains_broken_remote_access() {
    for (remote, expected) in [
        ("listen: '0.0.0.0:9443', names: []", "names is empty"),
        (
            "listen: '0.0.0.0:9443', names: ['a:9443']",
            "without a port",
        ),
        (
            "listen: '0.0.0.0:9443', names: [a.test], key: /a",
            "certificate and key",
        ),
        ("listen: '0.0.0.0:80', names: [a.test]", "used twice"),
        (
            "listen: '0.0.0.0:443', names: [203.0.113.5]",
            "must be a domain",
        ),
        (
            "listen: '0.0.0.0:443', names: [SHOP.test]",
            "of application \"shop\"",
        ),
    ] {
        let yaml = format!(
            "version: 1\nproxy: {{listen: ['0.0.0.0:80'], listen_tls: ['0.0.0.0:443']}}\nadmin: \
             {{remote: {{{remote}}}}}\napps: [{{name: shop, domains: [shop.test], upstreams: \
             ['127.0.0.1:1']}}]"
        );
        let error = Config::parse(&yaml).unwrap_err().to_string();
        assert!(error.contains(expected), "{remote}: {error}");
    }
}

const DNS: &str = "dns: {providers: [{name: main, kind: cloudflare, token_file: /t}]}";

#[test]
fn checks_dns_settings() {
    for (dns, expected) in [
        ("{addresses: [10.0.0.1]}", "is not public"),
        ("{addresses: [0.0.0.0]}", "is not public"),
        (
            "{providers: [{name: 'a b', kind: cloudflare, token_file: /t}]}",
            "may only have",
        ),
        (
            "{providers: [{name: a, kind: cloudflare, token_file: /t}, \
             {name: a, kind: cloudflare, token_file: /t}]}",
            "used twice",
        ),
        // The token would be readable on the way.
        (
            "{providers: [{name: a, kind: cloudflare, token_file: /t, api: 'http://x.test'}]}",
            "https://",
        ),
    ] {
        let found = problems(&format!(
            "version: 1\nproxy: {{listen: ['0.0.0.0:80']}}\ndns: {dns}"
        ));
        assert_eq!(found.len(), 1, "{dns}: {found:?}");
        assert!(found[0].contains(expected), "{dns}: {found:?}");
    }
}

#[test]
fn a_wildcard_covers_one_label() {
    let text = "version: 1\nproxy: {listen: ['0.0.0.0:80']}\napps:\n\
                - {name: all, domains: ['*.a.test'], upstreams: ['x:1']}\n\
                - {name: one, domains: [one.a.test], upstreams: ['x:1']}";
    let snapshot = Snapshot::compile(&Config::parse(text).unwrap()).unwrap();
    let app = |host: &str| {
        snapshot
            .find(host)
            .map(|at| &*snapshot.apps[at].config.name)
    };
    assert_eq!(app("x.a.test"), Some("all"));
    assert_eq!(app("ONE.a.test"), Some("one"));
    assert_eq!(app("a.test"), None);
    assert_eq!(app("x.y.a.test"), None);
    for name in ["a.*.test", "*", "x*.a.test"] {
        let wrong = text.replace("*.a.test", name);
        assert!(Config::parse(&wrong).is_err(), "{name}");
    }
}

#[test]
fn some_certificates_need_a_dns_provider() {
    let config = |listen: &str, challenge: &str, domain: &str, dns: &str| {
        Config::parse(&format!(
            "version: 1\nproxy: {{{listen}, listen_tls: ['0.0.0.0:443']}}\n\
             acme: {{accept_terms: true, challenge: {challenge}}}\n{dns}\napps:\n\
             - {{name: a, domains: ['{domain}'], upstreams: ['x:1'], tls: {{acme: true}}}}"
        ))
    };
    let http = "listen: ['0.0.0.0:80']";
    assert!(config(http, "auto", "a.test", "").is_ok());
    assert!(config(http, "auto", "*.a.test", "").is_err());
    assert!(config(http, "auto", "*.a.test", DNS).is_ok());
    assert!(config(http, "http", "*.a.test", DNS).is_err());
    assert!(config(http, "dns", "a.test", "").is_err());
    assert!(config("listen: []", "auto", "a.test", "").is_err());
    assert!(config("listen: []", "auto", "a.test", DNS).is_ok());
}
