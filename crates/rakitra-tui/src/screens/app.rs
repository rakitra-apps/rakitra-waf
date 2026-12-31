// SPDX-License-Identifier: AGPL-3.0-only
//! T03: one application. The settings are a draft until they are saved.

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use crossterm::event::{KeyCode, KeyEvent};
use rakitra_client::{
    AcmeConsent, App, AppChange, AppDetail, AppOptions, AppSecrets, BlockPagePreview,
    CertificateUpload, ClientError, Done, Lock, Readiness, ReplayRequest, UpstreamAnswer,
    UpstreamTest,
};
use rakitra_rules::{AppConfig, app_text};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use serde_json::{Value, json};

use super::apps::{Check, mode_form, removal, state};
use super::links::{Links, forget, marked};
use super::replay::Run;
use super::rules::RuleView;
use super::wizard::answer_line;
use super::{read, tab_line};
use crate::form::{Form, FormWindow, split};
use crate::review::{Review, Step};
use crate::theme::{Theme, Tone, badge, rule_mode};
use crate::ui::{Cx, Keys, List, Reader, Screen, Slot, Text, clean, number, pair, rate, span};
use crate::words::{Setting, bytes, count, read_bytes, read_seconds, readiness, seconds};

const TABS: [&str; 9] = [
    "Overview",
    "Connection",
    "HTTPS",
    "Detection",
    "Limits and logins",
    "Bots",
    "API protection",
    "Sign-in gate",
    "Block page",
];
const SUMMARY: usize = 0;
const PROXY: usize = 1;
const TLS: usize = 2;
const DETECTION: usize = 3;
const LIMITS: usize = 4;
const BOT: usize = 5;
const API: usize = 6;
const ACCESS: usize = 7;
const BLOCK: usize = 8;

/// JSON values and what they are called.
type Options = &'static [(&'static str, &'static str)];

const YES_NO: Options = &[("false", "No"), ("true", "Yes")];

/// How a setting is changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Choice(Options),
    Number,
    /// Shown and typed as `10 minutes`.
    Seconds,
    /// Shown and typed as `64 KB`.
    Bytes,
    /// `null` when it is empty.
    Text,
    /// Separated by commas.
    Items,
    /// Several lines, in the editor.
    Page(&'static str),
}

/// What a row of a tab stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Setting(&'static str, Kind),
    Upstream(usize),
    Endpoint(usize),
    Rule(String),
    Logo,
    RateLimit(usize),
    Login(usize),
    /// Opens the list of who is locked out.
    Locks,
    /// A password or secret that goes with the draft. Which one.
    Secret(&'static str),
}

/// The settings as JSON, shared with the windows that change them.
type Draft = Rc<RefCell<Value>>;

pub struct AppView {
    name: String,
    detail: Slot<AppDetail>,
    apps: Slot<Vec<App>>,
    readiness: Slot<Vec<Readiness>>,
    options: Slot<AppOptions>,
    draft: Draft,
    /// What the draft started from, and its revision. The server refuses to save it once
    /// someone else changed the application.
    saved: Value,
    revision: String,
    /// Goes with the draft when it is saved.
    extras: Rc<RefCell<Extras>>,
    tab: usize,
    lists: [List; TABS.len()],
}

#[derive(Default, Clone, PartialEq, Eq)]
struct Extras {
    acme: Option<AcmeConsent>,
    certificate: Option<CertificateUpload>,
    /// In base64.
    logo: Option<String>,
    secrets: AppSecrets,
}

fn place<'a>(settings: &'a Value, path: &str) -> &'a Value {
    path.split('.').fold(settings, |value, key| &value[key])
}

fn put(settings: &mut Value, path: &str, new: Value) {
    let mut place = settings;
    for key in path.split('.') {
        if !place.is_object() {
            *place = json!({});
        }
        place = &mut place[key];
    }
    *place = new;
}

fn as_text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        Value::Array(items) => items.iter().map(as_text).collect::<Vec<_>>().join(", "),
        other => other.to_string(),
    }
}

fn length(settings: &Value, key: &str) -> usize {
    settings[key].as_array().map_or(0, Vec::len)
}

/// The settings of a tab, by their label. Those that only matter for the one above are indented.
fn settings_of(tab: usize, settings: &Value) -> Vec<(&'static str, Item)> {
    match tab {
        PROXY => proxy_settings(settings),
        TLS => tls_settings(settings),
        DETECTION => detection_settings(settings),
        LIMITS => {
            let mut rows = vec![("Locked out now", Item::Locks)];
            let limits = 0..length(settings, "rate_limits");
            rows.extend(limits.map(|index| ("Rate limit", Item::RateLimit(index))));
            let logins = 0..length(settings, "login_protection");
            rows.extend(logins.map(|index| ("Login protection", Item::Login(index))));
            rows
        }
        BOT => bot_settings(settings),
        API => api_settings(settings),
        ACCESS => gate_settings(settings),
        BLOCK => vec![
            set("Title", "block_page.title", Kind::Text),
            set("Message", "block_page.message", Kind::Text),
            set("Contact", "block_page.contact", Kind::Text),
            ("Logo", Item::Logo),
            set("HTTP status", "block_page.status", Kind::Number),
            set("Custom HTML", "block_page.html", Kind::Page(".html")),
            set("Custom JSON", "block_page.json", Kind::Page(".json")),
        ],
        _ => Vec::new(),
    }
}

const SECTION: Options = &[("null", "Off"), ("{}", "On")];
const MODES: Options = &[("detect", "Detect"), ("block", "Protect"), ("off", "Off")];
const ACTIONS: Options = &[("block", "Refuse"), ("challenge", "Check the browser")];

fn set(label: &'static str, path: &'static str, kind: Kind) -> (&'static str, Item) {
    (label, Item::Setting(path, kind))
}

fn proxy_settings(settings: &Value) -> Vec<(&'static str, Item)> {
    use Kind::{Choice, Items, Number, Seconds, Text};
    let mut rows = vec![set("Domains", "domains", Items)];
    let upstreams = 0..length(settings, "upstreams");
    rows.extend(upstreams.map(|index| ("Application address", Item::Upstream(index))));
    rows.extend([
        set(
            "How to divide the work",
            "balance",
            Choice(&[
                ("round_robin", "In turns"),
                ("least_connections", "Least busy"),
                ("ip_hash", "Same server"),
            ]),
        ),
        set(
            "Check servers regularly",
            "health_check",
            Choice(&[("null", "No"), ("{}", "Yes")]),
        ),
    ]);
    if !settings["health_check"].is_null() {
        rows.extend([
            set("  Page to visit", "health_check.path", Text),
            set("  Check every", "health_check.interval_seconds", Seconds),
            set(
                "  Wait for an answer",
                "health_check.timeout_seconds",
                Seconds,
            ),
            set(
                "  Failures before it is out",
                "health_check.failures",
                Number,
            ),
        ]);
    }
    rows.extend([
        set("Trusted proxies", "client_ip.trusted_proxies", Items),
        set("Header with the visitor's IP", "client_ip.header", Text),
        set("Allow WebSocket", "websocket", Choice(YES_NO)),
        set("Use HTTP/2", "upstream_http2", Choice(YES_NO)),
        set(
            "Longest wait to connect",
            "timeouts.connect_seconds",
            Seconds,
        ),
        set(
            "Longest silence in an answer",
            "timeouts.read_seconds",
            Seconds,
        ),
        set(
            "Verify its certificate",
            "upstream_tls.verify",
            Choice(YES_NO),
        ),
        set("Name in its certificate", "upstream_tls.server_name", Text),
        set("Certificate authority", "upstream_tls.ca", Text),
    ]);
    rows
}

fn tls_settings(settings: &Value) -> Vec<(&'static str, Item)> {
    use Kind::{Choice, Text};
    let mut rows = vec![set("HTTPS", "tls", Choice(SECTION))];
    if settings["tls"].is_null() {
        return rows;
    }
    rows.push(set(
        "Certificate",
        "tls.acme",
        Choice(&[
            ("false", "Your own files"),
            ("true", "Free and automatic (Let's Encrypt)"),
        ]),
    ));
    if settings["tls"]["acme"] != true {
        rows.push(set("  Certificate file", "tls.certificate", Text));
        rows.push(set("  Key file", "tls.key", Text));
    }
    rows.extend([
        set("Send visitors to HTTPS", "tls.redirect", Choice(YES_NO)),
        set("Browsers remember HTTPS", "tls.hsts", Choice(YES_NO)),
        set(
            "Oldest TLS version",
            "tls.min_version",
            Choice(&[("1.2", "TLS 1.2"), ("1.3", "TLS 1.3")]),
        ),
    ]);
    rows
}

fn detection_settings(settings: &Value) -> Vec<(&'static str, Item)> {
    use Kind::{Bytes, Choice, Number};
    let mut rows = vec![
        set("Protection", "mode", Choice(MODES)),
        set("Points needed to block", "threshold", Number),
        set(
            "When inspection fails",
            "on_engine_error",
            Choice(&[
                ("reject", "Refuse the request"),
                ("pass", "Let the request through"),
            ]),
        ),
    ];
    let endpoints = 0..length(settings, "endpoints");
    rows.extend(endpoints.map(|index| ("Exception for a page", Item::Endpoint(index))));
    rows.extend([
        set("Largest whole request", "limits.body_bytes", Bytes),
        set("Largest without files", "limits.text_bytes", Bytes),
        set("Largest web address (URL)", "limits.url_bytes", Bytes),
        set("Largest headers together", "limits.header_bytes", Bytes),
        set("Start of an answer", "limits.response_bytes", Bytes),
        set("Number of headers", "limits.headers", Number),
        set("Number of form fields", "limits.parameters", Number),
        set("Levels in JSON and XML", "limits.depth", Number),
        set("Inspection time (ms)", "limits.inspection_ms", Number),
    ]);
    rows
}

fn bot_settings(settings: &Value) -> Vec<(&'static str, Item)> {
    use Kind::{Choice, Items, Number, Seconds, Text};
    let mut rows = vec![set("Browser check", "challenge", Choice(SECTION))];
    if !settings["challenge"].is_null() {
        rows.extend([
            set("  Mode", "challenge.mode", Choice(MODES)),
            set(
                "  Who is checked",
                "challenge.when",
                Choice(&[
                    ("suspicious", "Only suspicious visitors"),
                    ("always", "Everyone"),
                ]),
            ),
            set(
                "  Difficulty",
                "challenge.difficulty",
                Choice(&[("low", "Low"), ("medium", "Medium"), ("high", "High")]),
            ),
            set("  Page", "challenge.path", Text),
            set("  Do not ask again for", "challenge.valid_seconds", Seconds),
            set(
                "  Use a CAPTCHA instead",
                "challenge.captcha",
                Choice(SECTION),
            ),
        ]);
        if !settings["challenge"]["captcha"].is_null() {
            rows.extend([
                set(
                    "    Company",
                    "challenge.captcha.provider",
                    Choice(&[
                        ("turnstile", "Turnstile"),
                        ("hcaptcha", "hCaptcha"),
                        ("recaptcha", "reCAPTCHA"),
                    ]),
                ),
                set("    Site key", "challenge.captcha.site_key", Text),
                ("    Secret key", Item::Secret("captcha")),
            ]);
        }
    }
    rows.push(set("Suspicious behavior", "behavior", Choice(SECTION)));
    if !settings["behavior"].is_null() {
        rows.extend([
            set("  Mode", "behavior.mode", Choice(MODES)),
            set("  Missing pages (404)", "behavior.not_found", Number),
            set("  Other errors", "behavior.errors", Number),
            set("  Within", "behavior.seconds", Seconds),
            set("  Stop the visitor for", "behavior.block_seconds", Seconds),
            set("  What happens", "behavior.action", Choice(ACTIONS)),
        ]);
    }
    rows.push(set("Waiting room", "waiting_room", Choice(SECTION)));
    if !settings["waiting_room"].is_null() {
        rows.extend([
            set("  Visitors at once", "waiting_room.max_visitors", Number),
            set(
                "  Give up a place after",
                "waiting_room.session_seconds",
                Seconds,
            ),
        ]);
    }
    rows.push(set("One-time requests", "anti_replay", Choice(SECTION)));
    if !settings["anti_replay"].is_null() {
        rows.extend([
            set("  Mode", "anti_replay.mode", Choice(MODES)),
            set("  Page", "anti_replay.path", Text),
            set("  Methods", "anti_replay.methods", Items),
            set("  Valid for", "anti_replay.valid_seconds", Seconds),
        ]);
    }
    rows.push(set("Changing pages", "dynamic", Choice(SECTION)));
    if !settings["dynamic"].is_null() {
        rows.extend([
            set("  Page", "dynamic.path", Text),
            set("  Change the HTML", "dynamic.html", Choice(YES_NO)),
            set("  Change the JavaScript", "dynamic.js", Choice(YES_NO)),
        ]);
    }
    rows
}

fn api_settings(settings: &Value) -> Vec<(&'static str, Item)> {
    use Kind::{Bytes, Choice, Number, Text};
    let api = &settings["api"];
    let mut rows = vec![set(
        "List of allowed addresses",
        "api.schema",
        Choice(SECTION),
    )];
    if !api["schema"].is_null() {
        rows.extend([
            set("  Mode", "api.schema.mode", Choice(MODES)),
            set("  Learn from traffic", "api.schema.learn", Choice(YES_NO)),
            set("  File with the list", "api.schema.file", Text),
        ]);
    }
    rows.push(set("GraphQL", "api.graphql", Choice(SECTION)));
    if !api["graphql"].is_null() {
        rows.extend([
            set("  Mode", "api.graphql.mode", Choice(MODES)),
            set("  Address of GraphQL", "api.graphql.path", Text),
            set("  Levels", "api.graphql.max_depth", Number),
            set("  Complexity", "api.graphql.max_complexity", Number),
            set("  Queries per request", "api.graphql.max_batch", Number),
            set(
                "  Allow introspection",
                "api.graphql.introspection",
                Choice(YES_NO),
            ),
        ]);
    }
    rows.push(set("gRPC", "api.grpc", Choice(SECTION)));
    if !api["grpc"].is_null() {
        rows.extend([
            set("  Mode", "api.grpc.mode", Choice(MODES)),
            set("  Descriptor file", "api.grpc.descriptor", Text),
        ]);
    }
    rows.push(set("WebSocket messages", "api.websocket", Choice(SECTION)));
    if !api["websocket"].is_null() {
        rows.push(set(
            "  Largest message",
            "api.websocket.max_message_bytes",
            Bytes,
        ));
    }
    rows
}

fn gate_settings(settings: &Value) -> Vec<(&'static str, Item)> {
    use Kind::{Choice, Items, Seconds, Text};
    let mut rows = vec![set("Sign-in gate", "gate", Choice(SECTION))];
    let gate = &settings["gate"];
    if !gate.is_null() {
        rows.push(set(
            "  How to sign in",
            "gate.kind",
            Choice(&[
                ("password", "Shared password"),
                ("oidc", "Company account (OIDC)"),
                ("ldap", "Company directory (LDAP)"),
            ]),
        ));
        match gate["kind"].as_str() {
            Some("oidc") => rows.extend([
                set("  Provider (issuer)", "gate.issuer", Text),
                set("  Client ID", "gate.client_id", Text),
                ("  Client secret", Item::Secret("gate")),
                set("  Who may enter: emails", "gate.emails", Items),
                set("  Who may enter: domains", "gate.email_domains", Items),
            ]),
            Some("ldap") => rows.extend([
                set("  Directory server", "gate.ldap_url", Text),
                set("  Name to sign in with", "gate.bind_dn", Text),
            ]),
            _ => rows.push(("  Password", Item::Secret("password"))),
        }
        rows.extend([
            set("  Page", "gate.path", Text),
            set("  Stay signed in for", "gate.session_seconds", Seconds),
        ]);
    }
    rows.extend([
        set(
            "Visitors not on a list",
            "access.default",
            Choice(&[("allow", "May enter"), ("deny", "Are refused")]),
        ),
        set("Always let in these IPs", "access.allow", Items),
        set("Block these IPs", "access.deny", Items),
        set("Block these countries", "access.deny_countries", Items),
        set("Only these countries", "access.only_countries", Items),
        set("Block these networks (ASN)", "access.deny_asns", Items),
    ]);
    rows
}

/// What a setting is for, in the words of the panel.
fn hint(item: &Item) -> &'static str {
    let path = match item {
        Item::Setting(path, _) => *path,
        Item::Upstream(_) => {
            return "Where good requests are sent. With more than one, the work is divided between \
                    them. Press t to test it.";
        }
        Item::Endpoint(_) => {
            return "Stricter or softer for a part of your application. The first one that fits a \
                    request counts.";
        }
        Item::Rule(_) => return "A rule that watches this application. Press Enter to open it.",
        Item::Logo => return "PNG, JPEG, WebP, or SVG, up to 32 KB.",
        Item::RateLimit(_) => {
            return "How many requests one visitor may send. Stops scrapers and floods that would \
                    slow your application down.";
        }
        Item::Login(_) => {
            return "Locks someone out for a while after too many wrong passwords, so passwords \
                    cannot be guessed.";
        }
        Item::Locks => {
            return "Visitors who failed to sign in too often. The lock ends by itself. Press n for \
                    a rate limit, or g to protect a login.";
        }
        Item::Secret(_) => return "Never shown again.",
    };
    match path {
        "domains" => "The names visitors use. Requests for any other name are refused.",
        "balance" => "Between several servers. \"Same server\" keeps each visitor on the same one.",
        "health_check" => {
            "Visits your application regularly. A server that stops responding gets no visitors \
             until it is back."
        }
        "health_check.path" => "A light page that always works, for example /health.",
        "health_check.failures" => "Failed checks in a row.",
        "client_ip.trusted_proxies" => {
            "The addresses of a CDN or proxy in front of this server. Without them, all visitors \
             seem to have the address of that proxy. Empty when visitors connect directly."
        }
        "client_ip.header" => {
            "Most proxies use x-forwarded-for. Cloudflare also sends cf-connecting-ip."
        }
        "websocket" => "For live updates, such as chat and notifications.",
        "upstream_http2" => "Needed for gRPC. Leave it off for ordinary websites.",
        "timeouts.connect_seconds" => "Before a server counts as not answering.",
        "timeouts.read_seconds" => "Make this longer for slow reports or exports.",
        "upstream_tls.verify" => {
            "For an application over https://. Without this, someone on the network between the \
             servers can pretend to be your application."
        }
        "upstream_tls.server_name" => "If it differs from the address.",
        "upstream_tls.ca" => "Your own one: the path of a PEM file on the server.",
        "tls" => {
            "Shows browsers that this really is your website, and encrypts what visitors send."
        }
        "tls.acme" => {
            "Let's Encrypt is free and renewed for you. Or press u to upload your own certificate."
        }
        "tls.certificate" | "tls.key" => {
            "A PEM file on the server that another program, such as certbot, keeps up to date."
        }
        "tls.redirect" => "Someone who opens http:// ends up at https://.",
        "tls.hsts" => {
            "HSTS. Turn this on when HTTPS has worked well for a while. Browsers refuse plain HTTP \
             for a year, and you cannot take that back quickly."
        }
        "tls.min_version" => "TLS 1.3 is stricter, but very old browsers cannot use it.",
        "mode" => {
            "Protect blocks attacks. Detect only records them. Off inspects nothing. Press m to \
             change it right away."
        }
        "threshold" => {
            "Every rule that matches adds points, usually 5. Lower is stricter and stops more real \
             visitors by mistake. 5 suits most applications."
        }
        "on_engine_error" => {
            "Letting it through is not recommended: an attack that makes the inspection fail would \
             get through too."
        }
        "limits.body_bytes" => "Files included. Raise it for large uploads.",
        "limits.text_bytes" => "Forms, JSON, and other text.",
        "limits.response_bytes" => "Only used by rules that inspect answers.",
        "limits.depth" => "How deep values may be nested.",
        path if path.starts_with("limits.") => {
            "What is larger cannot be inspected completely, so Protect refuses it. Raise it if real \
             visitors run into it."
        }
        "challenge" => {
            "The visitor's browser solves a short calculation before it may continue. People hardly \
             notice it. Programs without JavaScript do not get through."
        }
        "challenge.captcha" => {
            "From another company, with an account of your own. If it cannot be reached, the \
             calculation takes its place."
        }
        "challenge.captcha.site_key" => "Visitors can see this one.",
        "behavior" => {
            "Recognizes visitors who cause many errors, such as scanners that try hundreds of \
             addresses that do not exist."
        }
        "behavior.not_found" => "How many one address may ask for. 0 does not count them.",
        "behavior.errors" => "How many one address may cause. 0 does not count them.",
        "waiting_room" => {
            "Lets in a limited number of visitors at once and shows the others a queue. For sales \
             and other busy moments. Only works in Protect mode."
        }
        "waiting_room.session_seconds" => "Without any request from that visitor.",
        "anti_replay" => {
            "A request works only once, so someone who copies it cannot send it again. For payments \
             and similar forms. Start in Detect mode."
        }
        "anti_replay.path" => "For example /pay.",
        "dynamic" => {
            "Serves pages in a different form on every visit, which makes copying them harder. \
             Search engines cannot read them either."
        }
        "dynamic.js" => "Only for classic scripts. Module scripts stop working.",
        "api.schema" => {
            "For an application that is only an API: what is not on the list stands out. Easier \
             under Protection, API protection."
        }
        "api.schema.learn" => {
            "Remembers addresses and fields of requests that your application answered well."
        }
        "api.schema.file" => {
            "On the server. Filled in when you approve a list. It can also be your own OpenAPI \
             file. Without a file, nothing is compared."
        }
        "api.graphql" => {
            "Refuses queries that are so deep or large that they would overload your application."
        }
        "api.graphql.max_depth" => "How deep a query may be nested.",
        "api.graphql.max_complexity" => "How much a query may ask for in total.",
        "api.graphql.introspection" => {
            "Lets tools ask for a list of everything in your API. Attackers use that too, so turn \
             it off for a public website."
        }
        "api.grpc" => {
            "The contents of gRPC messages are always inspected. Turn this on to also check which \
             methods are called."
        }
        "api.grpc.descriptor" => {
            "A .protoset file on the server that describes your service. With it, methods that do \
             not exist are refused."
        }
        "api.websocket" => "Also inspects the messages after a WebSocket connection has been made.",
        "gate" => {
            "Puts a sign-in page in front of your application. Nobody reaches it without signing \
             in. For test sites, admin panels, and internal tools."
        }
        "gate.path" => "/* protects everything. /admin/* only that part.",
        "gate.emails" | "gate.email_domains" => {
            "Leave both lists empty to let in every account at the provider. With a public provider \
             such as Google, that is anyone."
        }
        "gate.bind_dn" => "The bind DN of the directory.",
        path if path.starts_with("access.") => {
            "Part of the settings of this application. Protection, IPs and countries does the same \
             with a reason and an end."
        }
        "block_page.title" | "block_page.message" => {
            "What a visitor sees when a request is refused. Sometimes that is a real visitor."
        }
        "block_page.contact" => {
            "An email address, a link, or other text. Visitors can send the block ID there, and you \
             look it up under Activity."
        }
        "block_page.status" => "403 is usual. 404 hides that the page exists.",
        "block_page.html" => "Replaces the whole page with your own. Press p to preview it.",
        "block_page.json" => "For apps and scripts that ask for JSON instead of a page.",
        path if path.ends_with(".mode") => {
            "Detect only records what it would have done, a good way to start. Protect acts on the \
             visitor, while the application itself is in Protect mode."
        }
        path if path.ends_with(".path") => {
            "/* means every page. /api/* means everything below /api."
        }
        _ => "",
    }
}

/// Reads what the person typed, in the notation of the settings.
fn parse(path: &str, kind: Kind, text: &str) -> Result<Value, String> {
    let whole = |text: &str| {
        text.replace(',', "")
            .parse::<u64>()
            .map(Value::from)
            .map_err(|_| format!("\"{text}\" is not a whole number"))
    };
    match kind {
        Kind::Number => whole(text),
        Kind::Seconds => read_seconds(text).map(Value::from),
        Kind::Bytes => read_bytes(text).map(Value::from),
        Kind::Items if path.ends_with("asns") => {
            let numbers = split(text);
            let numbers = numbers.iter().map(|item| {
                whole(item.trim_start_matches(|c: char| {
                    c.eq_ignore_ascii_case(&'a') || c.eq_ignore_ascii_case(&'s')
                }))
            });
            numbers.collect::<Result<Vec<_>, _>>().map(Value::from)
        }
        Kind::Items => Ok(split(text).into()),
        Kind::Text | Kind::Page(_) if text.trim().is_empty() => Ok(Value::Null),
        _ => Ok(text.into()),
    }
}

/// How a value is shown, and typed.
fn shown(kind: Kind, text: String) -> String {
    match (kind, text.parse()) {
        (Kind::Number, Ok(value)) => number(value),
        (Kind::Seconds, Ok(value)) => seconds(value),
        (Kind::Bytes, Ok(value)) => bytes(value),
        _ => text,
    }
}

fn rate_limit(form: &Form) -> Result<Value, String> {
    Ok(json!({
        "name": form.needs("Name")?,
        "path": form.needs("Page")?,
        "methods": form.list("Method"),
        "key": form.needs("Count per")?,
        "requests": parse("", Kind::Number, form.get("Maximum requests"))?,
        "seconds": parse("", Kind::Seconds, form.get("Within"))?,
        "mode": form.get("Mode"),
        "action": form.get("Over the limit"),
    }))
}

fn login(form: &Form) -> Result<Value, String> {
    let statuses = form.list("Status of a failure");
    let statuses = statuses
        .iter()
        .map(|status| parse("", Kind::Number, status))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({
        "name": form.needs("Name")?,
        "path": form.needs("Address of the form")?,
        "methods": form.list("Method"),
        "failure_status": statuses,
        "username_field": form.some("Field with the name"),
        "attempts": parse("", Kind::Number, form.get("Allowed failures"))?,
        "seconds": parse("", Kind::Seconds, form.get("Within"))?,
        "lock_seconds": parse("", Kind::Seconds, form.get("Lock out for"))?,
        "mode": form.get("Mode"),
    }))
}

/// The option after or before the present one.
fn turned(options: Options, now: &Value, forward: bool) -> Value {
    let text = match now {
        Value::Object(_) => "{}".into(),
        Value::Null => "null".into(),
        other => as_text(other),
    };
    let index = options.iter().position(|(value, _)| *value == text);
    let step = if forward { 1 } else { options.len() - 1 };
    let (value, _) = options[(index.unwrap_or(0) + step) % options.len()];
    match value {
        "null" => Value::Null,
        "{}" => json!({}),
        "true" => true.into(),
        "false" => false.into(),
        // Also for `1.2`, which is text in the settings.
        text => text.into(),
    }
}

fn domains(settings: &Value) -> Vec<String> {
    serde_json::from_value(settings["domains"].clone()).unwrap_or_default()
}

impl AppView {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            detail: Slot::default(),
            apps: Slot::default(),
            readiness: Slot::default(),
            options: Slot::default(),
            draft: Rc::default(),
            saved: Value::Null,
            revision: String::new(),
            extras: Rc::default(),
            tab: SUMMARY,
            lists: Default::default(),
        }
    }

    /// Opens where a built-in check is set up.
    pub fn at(name: &str, setting: Setting) -> Self {
        let tab = match setting {
            Setting::Limits => LIMITS,
            Setting::Bots => BOT,
            Setting::Sizes => DETECTION,
            Setting::Access => ACCESS,
        };
        Self {
            tab,
            ..Self::new(name)
        }
    }

    /// Opens all settings about APIs.
    pub fn api(name: &str) -> Self {
        Self {
            tab: API,
            ..Self::new(name)
        }
    }

    fn app(&self) -> Option<&App> {
        let mut apps = self.apps.value.iter().flatten();
        apps.find(|app| app.name == self.name)
    }

    fn is_changed(&self) -> bool {
        *self.draft.borrow() != self.saved || *self.extras.borrow() != Extras::default()
    }

    fn items(&self) -> Vec<(&'static str, Item)> {
        let mut items = settings_of(self.tab, &self.draft.borrow());
        if self.tab == DETECTION {
            let rules = self.detail.value.iter().flat_map(|detail| &detail.rules);
            items.extend(rules.map(|rule| ("Rule", Item::Rule(rule.id.clone()))));
        }
        items
    }

    fn selected(&self) -> Option<Item> {
        let items = self.items();
        self.lists[self.tab]
            .of(&items)
            .map(|(_, item)| item.clone())
    }

    /// Opens a window for the value, or the editor when it has several lines.
    fn change(&self, label: &'static str, path: &'static str, kind: Kind, cx: &mut Cx) {
        let draft = Rc::clone(&self.draft);
        let now = as_text(place(&draft.borrow(), path));
        if let Kind::Page(suffix) = kind {
            cx.edit(suffix, now, move |text, _| {
                put(&mut draft.borrow_mut(), path, parse(path, kind, text)?);
                Ok(())
            });
            return;
        }
        let now = shown(kind, now);
        let hint = match kind {
            Kind::Items => "Separate with commas. Empty it to remove all.",
            Kind::Text => "Leave empty to use the default.",
            Kind::Seconds => "For example 90 seconds, 10 minutes, or 2 hours.",
            Kind::Bytes => "For example 64 KB or 10 MB.",
            _ => "",
        };
        let label = label.trim_start();
        let about = self::hint(&Item::Setting(path, kind));
        let form = Form::default().text(label, hint, &now);
        cx.push(
            FormWindow::new(label, form, move |form, cx| {
                let new = parse(path, kind, form.get(label))?;
                put(&mut draft.borrow_mut(), path, new);
                cx.close();
                Ok(())
            })
            .about(about),
        );
    }

    fn upstream_form(&self, index: Option<usize>, cx: &mut Cx) {
        let draft = Rc::clone(&self.draft);
        let now = index.map(|index| draft.borrow()["upstreams"][index].clone());
        let now = now.unwrap_or_else(|| json!({ "weight": 1, "backup": false }));
        let form = Form::default()
            .text(
                "Address",
                "host:port, http://host, or https://host",
                &as_text(&now["address"]),
            )
            .text(
                "Weight",
                "Share of traffic compared with the others.",
                &as_text(&now["weight"]),
            )
            .yes_no(
                "Only as a spare",
                "Gets visitors only when the others are down.",
                now["backup"] == true,
            );
        cx.push(FormWindow::new(
            "Application address",
            form,
            move |form, cx| {
                let new = json!({
                    "address": form.needs("Address")?,
                    "weight": parse("", Kind::Number, form.get("Weight"))?,
                    "backup": form.is("Only as a spare"),
                });
                set_item(&draft, "upstreams", index, new);
                cx.close();
                Ok(())
            },
        ));
    }

    fn endpoint_form(&self, index: Option<usize>, cx: &mut Cx) {
        let draft = Rc::clone(&self.draft);
        let now = index.map(|index| draft.borrow()["endpoints"][index].clone());
        let now = now.unwrap_or_else(|| json!({ "mode": "detect", "rules": {} }));
        let rules = now["rules"].clone();
        let modes = [
            ("", "Same as the application"),
            ("detect", "Detect: only record"),
            ("block", "Protect: block"),
            ("off", "Off: do not inspect"),
        ];
        let text = rules.as_object().into_iter().flatten();
        let text: Vec<_> = text
            .map(|(id, mode)| format!("{id}={}", as_text(mode)))
            .collect();
        let form = Form::default()
            .text(
                "Page",
                "Starts with /. End with * for everything below it, e.g. /admin/*.",
                &as_text(&now["path"]),
            )
            .text(
                "Method",
                "E.g. POST. Empty means all.",
                &as_text(&now["methods"]),
            )
            .choice("Mode", "", modes, &as_text(&now["mode"]))
            .text(
                "Other for some rules",
                "E.g. sqli-001=block, xss-002=off. Optional.",
                &text.join(", "),
            );
        cx.push(FormWindow::new(
            "Exception for a page",
            form,
            move |form, cx| {
                let mut rules = json!({});
                for item in form.list("Other for some rules") {
                    let (id, mode) = item
                        .split_once('=')
                        .ok_or_else(|| format!("\"{item}\": write it as rule=mode"))?;
                    rules[id] = mode.into();
                }
                let new = json!({
                    "path": form.needs("Page")?,
                    "methods": form.list("Method"),
                    "mode": form.some("Mode"),
                    "rules": rules,
                });
                set_item(&draft, "endpoints", index, new);
                cx.close();
                Ok(())
            },
        ));
    }

    fn rate_form(&self, index: Option<usize>, cx: &mut Cx) {
        let draft = Rc::clone(&self.draft);
        let now = index.map(|index| draft.borrow()["rate_limits"][index].clone());
        let now = now.unwrap_or_else(|| {
            json!({ "path": "/*", "methods": [], "key": "ip", "requests": 300,
                "seconds": 60, "mode": "detect", "action": "block" })
        });
        let form = Form::default()
            .text(
                "Name",
                "Lowercase letters, numbers, and hyphens.",
                &as_text(&now["name"]),
            )
            .text(
                "Page",
                "/* means every page. /api/* means everything below /api.",
                &as_text(&now["path"]),
            )
            .text(
                "Method",
                "E.g. POST. Empty means all.",
                &as_text(&now["methods"]),
            )
            .text(
                "Maximum requests",
                "Of one visitor, within the time below.",
                &as_text(&now["requests"]),
            )
            .text(
                "Within",
                "For example 60 seconds or 10 minutes.",
                &shown(Kind::Seconds, as_text(&now["seconds"])),
            )
            .text(
                "Count per",
                "ip counts each visitor address. header:x-api-key counts each value of that header; visitors choose those themselves, so also add a limit per ip.",
                &as_text(&now["key"]),
            )
            .choice("Mode", "", MODES.iter().copied(), &as_text(&now["mode"]))
            .choice(
                "Over the limit",
                "",
                ACTIONS.iter().copied(),
                &as_text(&now["action"]),
            );
        cx.push(FormWindow::new("Rate limit", form, move |form, cx| {
            set_item(&draft, "rate_limits", index, rate_limit(form)?);
            cx.close();
            Ok(())
        }));
    }

    fn login_form(&self, index: Option<usize>, cx: &mut Cx) {
        let draft = Rc::clone(&self.draft);
        let now = index.map(|index| draft.borrow()["login_protection"][index].clone());
        let now = now.unwrap_or_else(|| {
            json!({ "name": "login", "path": "/login", "methods": ["POST"],
                "failure_status": [401, 403], "attempts": 5, "seconds": 600,
                "lock_seconds": 900, "mode": "detect" })
        });
        let form = Form::default()
            .text(
                "Name",
                "Lowercase letters, numbers, and hyphens.",
                &as_text(&now["name"]),
            )
            .text(
                "Address of the form",
                "Where it is sent to. WordPress uses /wp-login.php, many others /login.",
                &as_text(&now["path"]),
            )
            .text("Method", "", &as_text(&now["methods"]))
            .text(
                "Status of a failure",
                "What your application answers to a wrong password, usually 401 or 403. If it answers 200, use a rate limit instead.",
                &as_text(&now["failure_status"]),
            )
            .text(
                "Field with the name",
                "E.g. email. Then failures count per address and account. Empty: per address only.",
                &as_text(&now["username_field"]),
            )
            .text("Allowed failures", "", &as_text(&now["attempts"]))
            .text(
                "Within",
                "For example 10 minutes.",
                &shown(Kind::Seconds, as_text(&now["seconds"])),
            )
            .text(
                "Lock out for",
                "For example 15 minutes.",
                &shown(Kind::Seconds, as_text(&now["lock_seconds"])),
            )
            .choice("Mode", "", MODES.iter().copied(), &as_text(&now["mode"]));
        cx.push(FormWindow::new(
            "Login protection",
            form,
            move |form, cx| {
                set_item(&draft, "login_protection", index, login(form)?);
                cx.close();
                Ok(())
            },
        ));
    }

    fn secret_form(&self, which: &'static str, cx: &mut Cx) {
        let extras = Rc::clone(&self.extras);
        let hint = "Never shown again. Takes effect after you save.";
        let form = Form::default().secret("New value", hint);
        cx.push(FormWindow::new("Secret", form, move |form, cx| {
            let value = Some(form.needs("New value")?);
            let secrets = &mut extras.borrow_mut().secrets;
            match which {
                "password" => secrets.gate_password = value,
                "gate" => secrets.gate_secret = value,
                _ => secrets.captcha_secret = value,
            }
            cx.close();
            Ok(())
        }));
    }

    fn upload_certificate(&self, cx: &mut Cx) {
        let (draft, extras) = (Rc::clone(&self.draft), Rc::clone(&self.extras));
        let form = Form::default()
            .text(
                "Certificate file",
                "PEM, with its intermediates. The contents are copied to the server.",
                "",
            )
            .text("Key file", "PEM. Never shown again.", "");
        cx.push(FormWindow::new(
            "Upload certificate",
            form,
            move |form, cx| {
                extras.borrow_mut().certificate = Some(CertificateUpload {
                    certificate: read(&form.needs("Certificate file")?)?,
                    key: read(&form.needs("Key file")?)?,
                });
                if draft.borrow()["tls"].is_null() {
                    draft.borrow_mut()["tls"] = json!({});
                }
                cx.close();
                Ok(())
            },
        ));
    }

    fn logo_form(&self, cx: &mut Cx) {
        let (draft, extras) = (Rc::clone(&self.draft), Rc::clone(&self.extras));
        let hint = "PNG, JPEG, WebP, or SVG, up to 32 KB. Leave empty to remove.";
        let form = Form::default().text("File logo", hint, "");
        cx.push(FormWindow::new("Logo", form, move |form, cx| {
            let image = match form.some("File logo") {
                Some(path) => {
                    let image = std::fs::read(&path)
                        .map_err(|error| format!("cannot read {path}: {error}"))?;
                    Some(BASE64_STANDARD.encode(image))
                }
                None => {
                    put(&mut draft.borrow_mut(), "block_page.logo", Value::Null);
                    None
                }
            };
            extras.borrow_mut().logo = image;
            cx.close();
            Ok(())
        }));
    }

    /// A terminal cannot show a web page, so the page of the draft is written to a file.
    fn preview_page(&self, cx: &mut Cx) {
        let settings = serde_json::from_value::<AppConfig>(self.draft.borrow().clone());
        let preview = match settings {
            Ok(settings) => BlockPagePreview {
                settings: settings.block_page,
                logo: self.extras.borrow().logo.clone(),
            },
            Err(error) => {
                cx.say(Tone::Bad, format!("✕ settings are incomplete: {error}"));
                return;
            }
        };
        let form = Form::default().text(
            "File",
            "A new HTML file on this server. Open it in a browser.",
            "rakitra-waf-block.html",
        );
        cx.push(FormWindow::new(
            "Block page preview",
            form,
            move |form, cx| {
                let path = form.needs("File")?;
                let preview = preview.clone();
                let about = format!("This draft's block page is written to {path}.");
                cx.push(Review::act("Preview", "", about, async move |client| {
                    let page = client.preview_block_page(&preview).await?;
                    crate::create(Path::new(&path), page.as_bytes()).map_err(|error| {
                        ClientError::Write(std::io::Error::other(format!("{error:#}")))
                    })?;
                    Ok(Done {
                        message: format!("✓ Written to {path}"),
                    })
                }));
                Ok(())
            },
        ));
    }

    /// A new application with the settings of this one, as the panel does it.
    fn duplicate(&self, cx: &mut Cx) {
        let base = self.saved.clone();
        let upstreams: Vec<_> = base["upstreams"]
            .as_array()
            .map(|list| list.iter().map(|item| as_text(&item["address"])).collect())
            .unwrap_or_default();
        let form = Form::default()
            .text(
                "Name",
                "Lowercase letters, numbers, and hyphens. Cannot be changed later.",
                "",
            )
            .text("Domain", "Separate with commas.", "")
            .text(
                "Upstream",
                "host:port. Separate with commas.",
                &upstreams.join(", "),
            );
        let title = format!("Duplicate {}", self.name);
        let about = format!(
            "Other settings are copied. Rules that apply only to {} are not.",
            self.name
        );
        let window = FormWindow::new(title, form, move |form, cx| {
            let name = form.needs("Name")?;
            form.needs("Domain")?;
            form.needs("Upstream")?;
            let mut settings = base.clone();
            settings["name"] = name.clone().into();
            settings["domains"] = form.list("Domain").into();
            let known = base["upstreams"].as_array().cloned().unwrap_or_default();
            settings["upstreams"] = form
                .list("Upstream")
                .into_iter()
                .map(|address| {
                    let same = known.iter().find(|item| item["address"] == *address);
                    same.cloned()
                        .unwrap_or_else(|| json!({ "address": address }))
                })
                .collect();
            if settings["mode"] != "block" {
                settings["mode"] = "detect".into();
            }
            let change = AppChange {
                settings,
                ..AppChange::default()
            };
            let title = format!("Add application {name}");
            cx.push(Review::new(title, name, async move |client, step: Step| {
                let change = AppChange {
                    dry_run: step.dry_run,
                    accept_loosening: step.accept_loosening,
                    ..change.clone()
                };
                client.add_app(&change).await
            }));
            Ok(())
        });
        cx.push(window.about(about));
    }

    fn edit_yaml(&self, cx: &mut Cx) -> Result<(), String> {
        let settings: AppConfig = serde_json::from_value(self.draft.borrow().clone())
            .map_err(|error| format!("settings are incomplete: {error}"))?;
        let text = app_text(&settings).map_err(|error| error.to_string())?;
        let draft = Rc::clone(&self.draft);
        cx.edit(".yaml", text, move |text, cx| {
            let new = AppConfig::parse(text).map_err(|error| match error.line {
                Some(line) => format!("line {line}: {error}"),
                None => error.to_string(),
            })?;
            *draft.borrow_mut() = serde_json::to_value(new).map_err(|error| error.to_string())?;
            cx.say(Tone::Note, "Not saved yet. Press s to review and apply.");
            Ok(())
        });
        Ok(())
    }

    fn save(&self, cx: &mut Cx) {
        let extras = self.extras.borrow().clone();
        // Certificates of a server without an agreement need one first.
        let agreed = self
            .options
            .value
            .as_ref()
            .is_none_or(|options| options.acme);
        if self.draft.borrow()["tls"]["acme"] == true && !agreed && extras.acme.is_none() {
            let extras = Rc::clone(&self.extras);
            let form = Form::default()
                .text("Email", "Where Let's Encrypt sends warnings. Optional.", "")
                .yes_no("Accept terms", "https://letsencrypt.org/repository/", false);
            cx.push(FormWindow::new("Let's Encrypt", form, move |form, cx| {
                if !form.is("Accept terms") {
                    return Err("automatic certificates need this consent".into());
                }
                extras.borrow_mut().acme = Some(AcmeConsent {
                    email: form.get("Email").into(),
                    accept_terms: true,
                });
                cx.close();
                cx.say(Tone::Note, "Press s again to review the changes.");
                Ok(())
            }));
            return;
        }
        let change = AppChange {
            settings: self.draft.borrow().clone(),
            revision: Some(self.revision.clone()),
            acme: extras.acme,
            certificate: extras.certificate,
            logo: extras.logo,
            secrets: extras.secrets,
            ..AppChange::default()
        };
        let name = self.name.clone();
        let (draft, extras) = (Rc::clone(&self.draft), Rc::clone(&self.extras));
        let saved = self.saved.clone();
        let title = format!("Save {name}");
        let (before, after) = (domains(&saved), domains(&change.settings));
        let only = |some: &[String], other: &[String]| -> Vec<String> {
            let some = some.iter().filter(|name| !other.contains(name));
            some.cloned().collect()
        };
        let (come, gone) = (only(&after, &before), only(&before, &after));
        let old = Rc::new(RefCell::new(Vec::new()));
        let records = Rc::clone(&old);
        let review = Review::new(title, name.clone(), async move |client, step: Step| {
            if step.dry_run {
                *records.borrow_mut() = marked(&client, &gone).await;
            }
            let change = AppChange {
                dry_run: step.dry_run,
                accept_loosening: step.accept_loosening,
                ..change.clone()
            };
            client.set_app(&name, &change).await
        });
        cx.push(review.then(move |cx| {
            // Unchanged, so that it is replaced by what the server has now.
            *draft.borrow_mut() = saved;
            *extras.borrow_mut() = Extras::default();
            if !come.is_empty() {
                cx.push(Links::look(come));
            }
            let old = old.take();
            if !old.is_empty() {
                cx.push(forget(old));
            }
        }));
    }

    fn preview(&self, cx: &mut Cx) {
        let request = ReplayRequest {
            app: Some(self.name.clone()),
            settings: Some(self.draft.borrow().clone()),
            since_hours: Some(24 * 7),
            ..ReplayRequest::default()
        };
        cx.push(Run::new(
            format!("If this was saved: {}", self.name),
            request,
            None,
        ));
    }

    fn remove_selected(&self, item: &Item) -> bool {
        let (key, index) = match item {
            Item::Upstream(index) => ("upstreams", *index),
            Item::Endpoint(index) => ("endpoints", *index),
            Item::RateLimit(index) => ("rate_limits", *index),
            Item::Login(index) => ("login_protection", *index),
            _ => return false,
        };
        if let Some(list) = self.draft.borrow_mut()[key].as_array_mut()
            && index < list.len()
        {
            list.remove(index);
        }
        true
    }

    fn act(&mut self, code: KeyCode, cx: &mut Cx) -> bool {
        let item = self.selected();
        let label = {
            let items = self.items();
            self.lists[self.tab]
                .of(&items)
                .map_or("", |(label, _)| label)
        };
        match (code, item) {
            (
                KeyCode::Right | KeyCode::Left | KeyCode::Enter,
                Some(Item::Setting(path, Kind::Choice(options))),
            ) => {
                let mut draft = self.draft.borrow_mut();
                let new = turned(options, place(&draft, path), code != KeyCode::Left);
                put(&mut draft, path, new);
                // Fills in the rest of a group that was just added.
                if let Ok(full) = serde_json::from_value::<AppConfig>(draft.clone())
                    && let Ok(full) = serde_json::to_value(full)
                {
                    *draft = full;
                }
            }
            (KeyCode::Enter, Some(Item::Setting(path, kind))) => self.change(label, path, kind, cx),
            (KeyCode::Enter, Some(Item::Upstream(index))) => self.upstream_form(Some(index), cx),
            (KeyCode::Enter, Some(Item::Endpoint(index))) => self.endpoint_form(Some(index), cx),
            (KeyCode::Enter, Some(Item::Rule(id))) => cx.push(RuleView::new(&id)),
            (KeyCode::Enter, Some(Item::Logo)) => self.logo_form(cx),
            (KeyCode::Enter, Some(Item::RateLimit(index))) => self.rate_form(Some(index), cx),
            (KeyCode::Enter, Some(Item::Login(index))) => self.login_form(Some(index), cx),
            (KeyCode::Enter, Some(Item::Locks)) => cx.push(Locks::new(&self.name)),
            (KeyCode::Enter, Some(Item::Secret(which))) => self.secret_form(which, cx),
            (KeyCode::Char('t'), Some(Item::Upstream(index))) => {
                let settings = self.draft.borrow().clone();
                let address = as_text(&settings["upstreams"][index]["address"]);
                cx.push(UpstreamCheck {
                    request: UpstreamTest { settings, address },
                    answer: Slot::default(),
                });
            }
            (KeyCode::Char('n'), _) => match self.tab {
                SUMMARY => cx.push(Links::look(domains(&self.saved))),
                PROXY => self.upstream_form(None, cx),
                DETECTION => self.endpoint_form(None, cx),
                LIMITS => self.rate_form(None, cx),
                _ => return false,
            },
            (KeyCode::Char('g'), _) if self.tab == LIMITS => self.login_form(None, cx),
            (KeyCode::Char('d'), Some(item)) => return self.remove_selected(&item),
            (KeyCode::Char('d'), None) if self.tab == SUMMARY => {
                cx.push(removal(self.name.clone(), true));
            }
            (KeyCode::Char('m'), _) => {
                let mode = as_text(&self.saved["mode"]);
                cx.push(mode_form(self.name.clone(), &mode));
            }
            (KeyCode::Char('t'), _) => cx.push(Check::new(self.name.clone())),
            (KeyCode::Char('c'), _) if self.tab == SUMMARY => self.duplicate(cx),
            (KeyCode::Char('p'), _) if self.tab == BLOCK => self.preview_page(cx),
            (KeyCode::Char('u'), _) if self.tab == TLS => self.upload_certificate(cx),
            (KeyCode::Char('e'), _) => {
                if let Err(problem) = self.edit_yaml(cx) {
                    cx.say(Tone::Bad, format!("✕ {problem}"));
                }
            }
            (KeyCode::Char('v'), _) => self.preview(cx),
            (KeyCode::Char('s'), _) if self.is_changed() => self.save(cx),
            (KeyCode::Char('s'), _) => cx.say(Tone::Muted, "Nothing was changed."),
            (KeyCode::Esc, _) if self.is_changed() => {
                let draft = Rc::clone(&self.draft);
                let (saved, extras) = (self.saved.clone(), Rc::clone(&self.extras));
                let form = Form::default().yes_no("Discard changes", "", false);
                cx.push(FormWindow::new("Unsaved changes", form, move |form, cx| {
                    cx.close();
                    if form.is("Discard changes") {
                        *draft.borrow_mut() = saved.clone();
                        *extras.borrow_mut() = Extras::default();
                        cx.close();
                    }
                    Ok(())
                }));
            }
            _ => return false,
        }
        true
    }

    fn cells(&self, theme: Theme, label: &'static str, item: &Item) -> Vec<Span<'static>> {
        let draft = self.draft.borrow();
        let value = match item {
            Item::Setting(path, Kind::Choice(options)) => {
                let now = place(&draft, path);
                let text = match now {
                    Value::Null => "null".into(),
                    Value::Object(_) => "{}".into(),
                    other => as_text(other),
                };
                let name = options.iter().find(|(value, _)| *value == text);
                let name = name.map_or(&*text, |(_, name)| name);
                span(format!("< {name} >"))
            }
            Item::Setting(path, Kind::Page(_)) => match place(&draft, path).as_str() {
                Some(text) => span(format!(
                    "{}, Enter to edit",
                    count(text.lines().count() as u64, "line", "lines")
                )),
                None => theme.span("default", Tone::Muted),
            },
            Item::Setting(path, kind) => match as_text(place(&draft, path)) {
                text if text.is_empty() => theme.span("-", Tone::Muted),
                text => span(shown(*kind, text)),
            },
            Item::Upstream(index) => {
                let upstream = &draft["upstreams"][*index];
                let address = as_text(&upstream["address"]);
                let backup = if upstream["backup"] == true {
                    ", only as a spare"
                } else {
                    ""
                };
                let healthy = self.app().and_then(|app| {
                    let known = app.upstreams.iter().find(|item| item.address == address);
                    known.map(|item| item.healthy)
                });
                let (symbol, tone) = match healthy {
                    Some(true) => ("● Answers", Tone::Good),
                    Some(false) => ("✕ Does not answer", Tone::Bad),
                    None => ("? Not used yet", Tone::Muted),
                };
                let weight = as_text(&upstream["weight"]);
                theme.span(
                    format!("{address}  {symbol}, weight {weight}{backup}"),
                    tone,
                )
            }
            Item::Endpoint(index) => {
                let endpoint = &draft["endpoints"][*index];
                let mode = match endpoint["mode"].as_str() {
                    Some(mode) => badge(mode).0,
                    None => "same as the application",
                };
                let methods = match as_text(&endpoint["methods"]) {
                    text if text.is_empty() => "all methods".into(),
                    text => text,
                };
                let rules = endpoint["rules"].as_object().map_or(0, |rules| rules.len());
                let rules = match rules {
                    0 => String::new(),
                    custom => format!(", other for {}", count(custom as u64, "rule", "rules")),
                };
                span(format!(
                    "{}  {methods}  {mode}{rules}",
                    as_text(&endpoint["path"])
                ))
            }
            Item::Rule(id) => {
                let rules = self.detail.value.iter().flat_map(|detail| &detail.rules);
                let mut rules = rules.filter(|rule| rule.id == *id);
                rules.next().map_or(span(""), |rule| {
                    let (mode, tone) = rule_mode(&rule.mode);
                    let ready = self
                        .ready(id)
                        .filter(|ready| ready.state == "ready")
                        .map(|_| ", ✓ safe to block");
                    let text = format!("{mode}{}  {}", ready.unwrap_or_default(), rule.name);
                    theme.span(text, tone)
                })
            }
            Item::Logo if self.extras.borrow().logo.is_some() => span("new image, not saved yet"),
            Item::Logo => match as_text(place(&draft, "block_page.logo")) {
                text if text.is_empty() => theme.span("-", Tone::Muted),
                text => span(text),
            },
            Item::RateLimit(index) => {
                let limit = &draft["rate_limits"][*index];
                let text = |key: &str| as_text(&limit[key]);
                span(format!(
                    "{} on {} within {} per {}, {}",
                    count(
                        limit["requests"].as_u64().unwrap_or(0),
                        "request",
                        "requests"
                    ),
                    text("path"),
                    shown(Kind::Seconds, text("seconds")),
                    text("key"),
                    badge(&text("mode")).0,
                ))
            }
            Item::Login(index) => {
                let login = &draft["login_protection"][*index];
                let text = |key: &str| as_text(&login[key]);
                span(format!(
                    "{}: {} within {}, then locked for {}, {}",
                    text("path"),
                    count(
                        login["attempts"].as_u64().unwrap_or(0),
                        "failure",
                        "failures"
                    ),
                    shown(Kind::Seconds, text("seconds")),
                    shown(Kind::Seconds, text("lock_seconds")),
                    badge(&text("mode")).0,
                ))
            }
            Item::Locks => span("Press Enter to see them and unlock"),
            Item::Secret(which) => {
                let extras = self.extras.borrow();
                let new = match *which {
                    "password" => &extras.secrets.gate_password,
                    "gate" => &extras.secrets.gate_secret,
                    _ => &extras.secrets.captcha_secret,
                };
                if new.is_some() {
                    span("New one, not saved yet")
                } else {
                    theme.span("Press Enter to change it", Tone::Muted)
                }
            }
        };
        vec![theme.span(label, Tone::Muted), value]
    }

    fn ready(&self, rule: &str) -> Option<&Readiness> {
        let mut list = self.readiness.value.iter().flatten();
        list.find(|item| item.app == self.name && item.rule == rule)
    }

    fn summary(&self, theme: Theme) -> Vec<Line<'static>> {
        let Some(app) = self.app() else {
            return self.apps.missing(theme).into_iter().collect();
        };
        let mut lines = vec![
            pair(theme, "Protection", theme.badge(state(app))),
            pair(theme, "Domains", app.domains.join(", ")),
        ];
        if let Some(until) = app.paused_until {
            let text = format!("turns back on {}", rakitra_client::text::date(until));
            lines.push(pair(theme, "Paused", theme.span(text, Tone::Attention)));
        }
        for upstream in &app.upstreams {
            let (state, tone) = if upstream.healthy {
                ("● Answers", Tone::Good)
            } else {
                ("✕ Does not answer", Tone::Bad)
            };
            let text = format!(
                "{}  {state}, busy with {}",
                upstream.address,
                count(upstream.active as u64, "request", "requests")
            );
            lines.push(pair(theme, "Application", theme.span(text, tone)));
        }
        let certificate = match &app.certificate {
            None => theme.span(
                "⚠ No HTTPS, the connection is not encrypted",
                Tone::Attention,
            ),
            Some(found) => match (&found.error, found.days_left) {
                (Some(error), _) => theme.span(format!("✕ {error}"), Tone::Bad),
                (None, Some(days)) if days < 14 => {
                    theme.span(format!("⚠ ends in {days} days"), Tone::Attention)
                }
                (None, Some(days)) => theme.span(format!("✓ valid for {days} days"), Tone::Good),
                (None, None) => theme.span("◐ none yet", Tone::Attention),
            },
        };
        lines.push(pair(theme, "HTTPS", certificate));
        lines.push(pair(theme, "Requests/s", rate(app.requests_per_second)));
        lines.push(pair(
            theme,
            "Blocked",
            format!("{} in 24 hours", number(app.blocked)),
        ));
        let ready = self.readiness.value.iter().flatten();
        let ready: Vec<_> = ready.filter(|item| item.app == self.name).collect();
        if !ready.is_empty() {
            lines.push(Line::default());
            lines.push(theme.span("Can these start to block?", Tone::Muted).into());
        }
        for item in ready {
            let (state, tone) = readiness(&item.state);
            let text = format!("  {}", clean(&item.name));
            lines.push(vec![theme.span(state, tone), span(text)].into());
        }
        lines
    }
}

fn set_item(draft: &Draft, key: &str, index: Option<usize>, new: Value) {
    let mut draft = draft.borrow_mut();
    if !draft[key].is_array() {
        draft[key] = json!([]);
    }
    if let Some(list) = draft[key].as_array_mut() {
        match index.and_then(|index| list.get_mut(index)) {
            Some(place) => *place = new,
            None => list.push(new),
        }
    }
}

impl Screen for AppView {
    fn title(&self) -> String {
        let mark = if self.is_changed() {
            " (not saved yet)"
        } else {
            ""
        };
        format!("{}{mark}", self.name)
    }

    fn keys(&self) -> Keys {
        let mut keys = match self.tab {
            SUMMARY => vec![
                ("m", "protection"),
                ("t", "is it working?"),
                ("n", "DNS"),
                ("e", "edit as text"),
                ("c", "duplicate"),
                ("d", "delete"),
            ],
            _ => vec![("←→", "change"), ("Enter", "edit")],
        };
        match self.tab {
            PROXY => keys.extend([("n", "add address"), ("t", "test"), ("d", "remove")]),
            DETECTION => keys.extend([("n", "exception for a page"), ("d", "remove")]),
            LIMITS => keys.extend([
                ("n", "rate limit"),
                ("g", "login protection"),
                ("d", "remove"),
            ]),
            TLS => keys.push(("u", "upload certificate")),
            BLOCK => keys.push(("p", "preview")),
            _ => {}
        }
        if self.tab != SUMMARY {
            keys.extend([
                ("v", "who would be blocked"),
                ("s", "save"),
                ("e", "edit as text"),
            ]);
        }
        if self.is_changed() {
            keys.retain(|(key, _)| *key != "s");
            keys.insert(0, ("s", "save"));
        }
        keys.push(("Tab", "switch tab"));
        keys
    }

    fn typing(&self) -> bool {
        self.lists[self.tab].typing()
    }

    fn load(&mut self, cx: &mut Cx) {
        let name = self.name.clone();
        self.detail
            .load(cx, async move |client| client.app(&name).await);
        self.apps.load(cx, async |client| client.apps().await);
        self.readiness
            .load(cx, async |client| client.readiness().await);
        self.options
            .load(cx, async |client| client.app_options().await);
    }

    fn tick(&mut self, cx: &mut Cx) {
        if !self.apps.is_running() {
            self.apps.load(cx, async |client| client.apps().await);
        }
    }

    fn poll(&mut self, cx: &mut Cx) {
        self.apps.poll();
        self.readiness.poll();
        self.options.poll();
        if self.detail.poll()
            && let Some(detail) = &self.detail.value
        {
            let settings = serde_json::to_value(&detail.settings).unwrap_or_default();
            if !self.is_changed() {
                *self.draft.borrow_mut() = settings.clone();
                self.saved = settings;
                self.revision.clone_from(&detail.revision);
            } else if detail.revision != self.revision {
                let text =
                    "⚠ Changed somewhere else. Discard this draft with Esc, then open it again.";
                cx.say(Tone::Attention, text);
            }
        }
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        if self.typing() {
            return self.lists[self.tab].key(key);
        }
        match key.code {
            KeyCode::Tab => self.tab = (self.tab + 1) % TABS.len(),
            KeyCode::BackTab => self.tab = (self.tab + TABS.len() - 1) % TABS.len(),
            // Before there are settings, there is nothing to do but to leave.
            _ if self.detail.value.is_none() => return false,
            code => return self.act(code, cx) || self.lists[self.tab].key(key),
        }
        true
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        let [tabs, _, content] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Fill(1),
        ])
        .areas(area);
        frame.render_widget(tab_line(theme, &TABS, self.tab, tabs.width), tabs);
        if let Some(line) = self.detail.missing(theme) {
            frame.render_widget(line, content);
            return;
        }
        match self.tab {
            SUMMARY => {
                for (line, row) in crate::ui::wrap(&self.summary(theme), content.width)
                    .iter()
                    .zip(content.rows())
                {
                    frame.render_widget(line, row);
                }
            }
            _ => {
                let items = self.items();
                let rows = items
                    .iter()
                    .map(|(label, item)| self.cells(theme, label, item));
                let rows = rows.collect();
                let columns = [("", Constraint::Length(30)), ("", Constraint::Fill(1))];
                let [table, below] =
                    Layout::vertical([Constraint::Fill(1), Constraint::Length(3)]).areas(content);
                self.lists[self.tab].draw(frame, table, theme, &columns, rows, "");
                if let Some(item) = self.selected() {
                    let line = theme.span(hint(&item), Tone::Muted);
                    Text::new(vec![Line::default(), line.into()]).draw(frame, below, theme);
                }
            }
        }
    }
}

/// Who is locked out after failed logins.
struct Locks {
    app: String,
    locks: Slot<Vec<Lock>>,
    list: List,
}

impl Locks {
    fn new(app: &str) -> Self {
        Self {
            app: app.into(),
            locks: Slot::default(),
            list: List::default(),
        }
    }
}

impl Screen for Locks {
    fn title(&self) -> String {
        format!("Locked out of {}", self.app)
    }

    fn keys(&self) -> Keys {
        vec![("b", "unlock"), ("Esc", "close")]
    }

    fn load(&mut self, cx: &mut Cx) {
        let app = self.app.clone();
        self.locks
            .load(cx, async move |client| client.locks(&app).await);
    }

    fn poll(&mut self, _cx: &mut Cx) {
        self.locks.poll();
    }

    fn typing(&self) -> bool {
        self.list.typing()
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        if self.list.key(key) {
            return true;
        }
        if key.code != KeyCode::Char('b') {
            return false;
        }
        let locks = self.locks.value.as_deref().unwrap_or_default();
        let Some(lock) = self.list.of(locks) else {
            return false;
        };
        let (app, id) = (self.app.clone(), lock.id.clone());
        let title = format!("Unlock {}", lock.address);
        let about = "This address can try to sign in again.";
        let review = Review::act(title, app.clone(), about, async move |client| {
            client.unlock(&app, &id).await
        });
        cx.push(review);
        true
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        if let Some(line) = self.locks.missing(theme) {
            frame.render_widget(line, area);
            return;
        }
        let rows = self.locks.value.iter().flatten().map(|lock| {
            vec![
                span(clean(&lock.rule)),
                span(clean(&lock.address)),
                span(clean(&lock.account)),
                span(seconds(lock.seconds_left)),
            ]
        });
        let columns = [
            ("RULE", Constraint::Fill(1)),
            ("ADDRESS", Constraint::Fill(2)),
            ("ACCOUNT", Constraint::Length(8)),
            ("TIME LEFT", Constraint::Length(14)),
        ];
        let rows = rows.collect();
        self.list
            .draw(frame, area, theme, &columns, rows, "Nobody is locked out.");
    }
}

/// Whether one upstream answers with the settings of the draft.
struct UpstreamCheck {
    request: UpstreamTest,
    answer: Slot<UpstreamAnswer>,
}

impl Screen for UpstreamCheck {
    fn title(&self) -> String {
        "Test connection".into()
    }

    fn keys(&self) -> Keys {
        vec![("Esc", "close")]
    }

    fn overlay(&self) -> bool {
        true
    }

    fn load(&mut self, cx: &mut Cx) {
        let request = self.request.clone();
        self.answer
            .load(cx, async move |client| client.test_upstream(&request).await);
    }

    fn poll(&mut self, _cx: &mut Cx) {
        self.answer.poll();
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        if key.code == KeyCode::Enter {
            cx.close();
        }
        key.code == KeyCode::Enter
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        let line = match &self.answer.value {
            Some(answer) => answer_line(theme, &self.request.address, answer),
            None => self.answer.missing(theme).unwrap_or_default(),
        };
        Reader::new(self.title(), vec![line])
            .window()
            .draw(frame, area, theme);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_setting_exists() {
        let app = AppConfig::parse(
            "{name: a, domains: [a.test], upstreams: ['127.0.0.1:1'], health_check: {}, tls: {}, \
             challenge: {captcha: {}}, behavior: {}, waiting_room: {}, anti_replay: {}, gate: {}, \
             dynamic: {}, \
             api: {graphql: {}, grpc: {descriptor: d}, websocket: {}, \
             schema: {file: f}}}",
        );
        let settings = serde_json::to_value(app.unwrap()).unwrap();
        for tab in 0..TABS.len() {
            for (label, item) in settings_of(tab, &settings) {
                // Longer ones would be cut off.
                assert!(label.chars().count() <= 30, "{label}");
                let Item::Setting(path, kind) = item else {
                    continue;
                };
                let (parent, key) = path.rsplit_once('.').unwrap_or(("", path));
                let parent = if parent.is_empty() {
                    &settings
                } else {
                    place(&settings, parent)
                };
                assert!(parent.get(key).is_some(), "{label}: {path}");
                // Every choice is a value that the settings accept.
                if let Kind::Choice(options) = kind {
                    let mut changed = settings.clone();
                    for _ in options {
                        let new = turned(options, place(&changed, path), true);
                        put(&mut changed, path, new);
                        let read = serde_json::from_value::<AppConfig>(changed.clone());
                        assert!(read.is_ok(), "{path}: {read:?}");
                    }
                }
            }
        }
    }

    fn view() -> AppView {
        let app = AppConfig::parse("{name: a, domains: [a.test], upstreams: ['127.0.0.1:1']}");
        let settings = app.unwrap();
        let mut view = AppView::new("a");
        *view.draft.borrow_mut() = serde_json::to_value(&settings).unwrap();
        view.saved = view.draft.borrow().clone();
        view.detail.value = Some(AppDetail {
            settings,
            revision: String::new(),
            rules: Vec::new(),
        });
        view
    }

    #[test]
    fn every_tab_can_be_opened() {
        let backend = ratatui::backend::TestBackend::new(78, 18);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        let mut view = view();
        let mut cx = Cx::nowhere();
        for name in TABS {
            let draw = |frame: &mut Frame| {
                view.draw(frame, frame.area(), Theme::without_colors());
            };
            terminal.draw(draw).unwrap();
            let text = terminal.backend().to_string();
            assert!(text.contains(&format!("[{name}]")), "{text}");
            view.key(KeyCode::Tab.into(), &mut cx);
        }
        assert_eq!(view.tab, SUMMARY);
    }

    #[test]
    fn limits_can_be_added() {
        let (view, mut cx) = (view(), Cx::nowhere());
        view.rate_form(None, &mut cx);
        cx.type_in(&[KeyCode::Char('x'), KeyCode::Enter]);
        view.login_form(None, &mut cx);
        cx.type_in(&[KeyCode::Enter]);
        view.login_form(Some(0), &mut cx);
        cx.type_in(&[KeyCode::Enter]);
        let draft = view.draft.borrow();
        assert_eq!(draft["rate_limits"][0]["seconds"], 60);
        assert_eq!(draft["login_protection"].as_array().unwrap().len(), 1);
        assert_eq!(draft["login_protection"][0]["lock_seconds"], 900);
        assert!(serde_json::from_value::<AppConfig>(draft.clone()).is_ok());
    }

    #[test]
    fn reads_what_was_typed() {
        assert_eq!(parse("threshold", Kind::Number, "7"), Ok(json!(7)));
        assert!(parse("threshold", Kind::Number, "seven").is_err());
        assert_eq!(
            parse("domains", Kind::Items, "a.id, b.id"),
            Ok(json!(["a.id", "b.id"]))
        );
        assert_eq!(
            parse("access.deny_asns", Kind::Items, "AS64500 1"),
            Ok(json!([64500, 1]))
        );
        assert_eq!(parse("block_page.title", Kind::Text, ""), Ok(Value::Null));
        assert_eq!(parse("x", Kind::Seconds, "10 minutes"), Ok(json!(600)));
        assert_eq!(parse("x", Kind::Bytes, "64 KB"), Ok(json!(65_536)));
        // Large numbers can be changed the way they are shown.
        assert_eq!(parse("x", Kind::Number, "1,000"), Ok(json!(1000)));
    }
}
