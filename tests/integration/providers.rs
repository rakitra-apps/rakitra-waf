// SPDX-License-Identifier: AGPL-3.0-only
//! The same work at every DNS provider, against a pretend one on this computer. Each checks who
//! asks in the way of its own, and keeps records in the format of its own.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};

use openssl::hash::{MessageDigest, hash};
use openssl::pkey::PKey;
use openssl::sign::Signer;
use serde_json::{Value, json};

use crate::harness::Waf;

const HERE: &str = "203.0.113.7";
/// In every secret, so that it is easy to find where it should not be.
const SECRET: &str = "very-secret";

struct Request {
    method: String,
    path: String,
    query: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", |value| value)
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_default()
    }

    fn asked(&self, name: &str) -> Option<String> {
        let mut pairs = self
            .query
            .split('&')
            .filter_map(|pair| pair.split_once('='));
        let found = pairs.find(|(key, _)| *key == name);
        found.map(|(_, value)| unescaped(value))
    }

    /// The parts of the path, without those of `base`.
    fn after(&self, base: &str) -> Vec<String> {
        let rest = self.path.strip_prefix(base).unwrap_or("?");
        let parts = rest.split('/').filter(|part| !part.is_empty());
        parts.map(unescaped).collect()
    }
}

fn unescaped(text: &str) -> String {
    let (mut out, bytes) = (Vec::new(), text.as_bytes());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            out.push(u8::from_str_radix(&text[at + 1..at + 3], 16).unwrap());
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

type Reply = (u16, String);

fn fine(answer: &Value) -> Reply {
    (200, answer.to_string())
}

/// The records of a provider as it keeps them.
#[derive(Default)]
struct Store {
    items: Vec<Value>,
    made: u64,
    /// Changes that OVHcloud did not put into use yet.
    waiting: usize,
}

impl Store {
    fn add(&mut self, mut item: Value) -> u64 {
        self.made += 1;
        item["id"] = self.made.into();
        self.items.push(item);
        self.made
    }

    fn at(&mut self, id: &Value) -> Option<usize> {
        let text = |id: &Value| id.to_string().trim_matches('"').to_owned();
        self.items
            .iter()
            .position(|one| text(&one["id"]) == text(id))
    }

    fn remove(&mut self, id: &Value) -> bool {
        let at = self.at(id);
        at.map(|at| self.items.remove(at)).is_some()
    }

    fn change(&mut self, id: &Value, new: &Value) -> bool {
        let Some(at) = self.at(id) else { return false };
        for (key, value) in new.as_object().unwrap() {
            self.items[at][key] = value.clone();
        }
        true
    }
}

type Answer = fn(&mut Store, &Request) -> Reply;

struct Fake {
    kind: &'static str,
    /// The lines of the file for the command.
    credentials: &'static [(&'static str, &'static str)],
    answer: Answer,
}

const FAKES: [Fake; 10] = [
    Fake {
        kind: "route53",
        credentials: &[
            ("access_key_id", "AKIDEXAMPLE"),
            ("secret_access_key", "very-secret/aws+key"),
        ],
        answer: route53,
    },
    Fake {
        kind: "porkbun",
        credentials: &[
            ("api_key", "pk1_very-secret"),
            ("secret_api_key", "sk1_very-secret"),
        ],
        answer: porkbun,
    },
    Fake {
        kind: "infomaniak",
        credentials: &[("token", "very-secret-infomaniak")],
        answer: infomaniak,
    },
    Fake {
        kind: "ovhcloud",
        credentials: &[
            ("region", "eu"),
            ("application_key", "ovh-application"),
            ("application_secret", "very-secret-ovh"),
            ("consumer_key", "very-secret-consumer"),
        ],
        answer: ovhcloud,
    },
    Fake {
        kind: "digitalocean",
        credentials: &[("token", "very-secret-digitalocean")],
        answer: digitalocean,
    },
    Fake {
        kind: "azure",
        credentials: &[
            ("subscription_id", "11111111-aaaa"),
            ("tenant_id", "22222222-bbbb"),
            ("client_id", "33333333-cccc"),
            ("client_secret", "very-secret~azure&1"),
        ],
        answer: azure,
    },
    Fake {
        kind: "alibaba",
        credentials: &[
            ("access_key_id", "LTAIexample"),
            ("access_key_secret", "very-secret-alibaba"),
        ],
        answer: alibaba,
    },
    Fake {
        kind: "tencent",
        credentials: &[
            ("secret_id", "AKIDexample"),
            ("secret_key", "very-secret-tencent"),
        ],
        answer: tencent,
    },
    Fake {
        kind: "spaceship",
        credentials: &[
            ("api_key", "spaceship-key"),
            ("api_secret", "very-secret-spaceship"),
        ],
        answer: spaceship,
    },
    Fake {
        kind: "hetzner",
        credentials: &[("token", "very-secret-hetzner")],
        answer: hetzner,
    },
];

fn credential(kind: &str, name: &str) -> &'static str {
    let fake = FAKES.iter().find(|fake| fake.kind == kind).unwrap();
    let found = fake.credentials.iter().find(|(one, _)| *one == name);
    found.unwrap().1
}

// How each one knows who asks. Written after the documentation, apart from the code under test.

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn sha256(bytes: &[u8]) -> String {
    hex(&hash(MessageDigest::sha256(), bytes).unwrap())
}

fn hmac(key: &[u8], text: &str) -> Vec<u8> {
    let key = PKey::hmac(key).unwrap();
    let mut signer = Signer::new(MessageDigest::sha256(), &key).unwrap();
    signer.sign_oneshot_to_vec(text.as_bytes()).unwrap()
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let rest = text.split_once(start).map_or("", |(_, rest)| rest);
    rest.split_once(end).map_or(rest, |(found, _)| found)
}

/// The request as AWS, Tencent and Alibaba sign it, with the headers that it says were signed.
fn canonical(request: &Request, body: &str) -> String {
    let names = between(request.header("authorization"), "SignedHeaders=", ",").trim();
    let headers = names
        .split(';')
        .map(|name| format!("{name}:{}\n", request.header(name)));
    let mut query: Vec<_> = request.query.split('&').collect();
    query.sort_unstable();
    format!(
        "{}\n{}\n{}\n{}\n{names}\n{body}",
        request.method,
        request.path,
        query.join("&"),
        headers.collect::<String>()
    )
}

fn signed(request: &Request, wanted: &str) -> bool {
    let authorization = request.header("authorization");
    authorization.contains("host") && between(authorization, "Signature=", ",") == wanted
}

fn bearer(request: &Request, kind: &str) -> bool {
    request.header("authorization") == format!("Bearer {}", credential(kind, "token"))
}

fn route53(store: &mut Store, request: &Request) -> Reply {
    let id = credential("route53", "access_key_id");
    let day = &request.header("x-amz-date")[..8];
    let scope = format!("{day}/us-east-1/route53/aws4_request");
    let whole = sha256(canonical(request, &sha256(&request.body)).as_bytes());
    let text = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{whole}",
        request.header("x-amz-date")
    );
    let mut key = format!("AWS4{}", credential("route53", "secret_access_key")).into_bytes();
    for part in [day, "us-east-1", "route53", "aws4_request"] {
        key = hmac(&key, part);
    }
    let known = request
        .header("authorization")
        .contains(&format!("{id}/{scope}"));
    if !known || !signed(request, &hex(&hmac(&key, &text))) {
        let error = "<?xml version=\"1.0\"?>\n<ErrorResponse><Error><Type>Sender</Type>\
                     <Code>SignatureDoesNotMatch</Code><Message>Wrong signature.</Message></Error>\
                     </ErrorResponse>";
        return (403, error.into());
    }
    let parts = request.after("/2013-04-01/hostedzone");
    let parts: Vec<_> = parts.iter().map(String::as_str).collect();
    match (request.method.as_str(), parts.as_slice()) {
        ("GET", []) => (
            200,
            "<?xml version=\"1.0\"?>\n<ListHostedZonesResponse xmlns=\"x\"><HostedZones>\
             <HostedZone><Id>/hostedzone/Z1</Id><Name>route53.test.</Name><Config><PrivateZone>\
             false</PrivateZone></Config></HostedZone></HostedZones><IsTruncated>false\
             </IsTruncated></ListHostedZonesResponse>"
                .into(),
        ),
        ("GET", ["Z1"]) => (
            200,
            "<GetHostedZoneResponse><DelegationSet><NameServers><NameServer>ns-1.awsdns-1.com\
             </NameServer></NameServers></DelegationSet></GetHostedZoneResponse>"
                .into(),
        ),
        ("GET", ["Z1", "rrset"]) => {
            let sets = store.items.iter().map(|one| one["xml"].as_str().unwrap());
            let sets = sets.map(|xml| xml.replace('*', "\\052"));
            (
                200,
                format!(
                    "<ListResourceRecordSetsResponse><ResourceRecordSets>{}</ResourceRecordSets>\
                     <IsTruncated>false</IsTruncated></ListResourceRecordSetsResponse>",
                    sets.collect::<String>()
                ),
            )
        }
        ("POST", ["Z1", "rrset"]) => {
            let body = String::from_utf8(request.body.clone()).unwrap();
            for change in body.split("<Change>").skip(1) {
                let set = between(change, "<ResourceRecordSet>", "</ResourceRecordSet>");
                let key = format!(
                    "{} {}",
                    between(set, "<Type>", "<"),
                    between(set, "<Name>", "<")
                );
                let xml = format!("<ResourceRecordSet>{set}</ResourceRecordSet>");
                let at = store.items.iter().position(|one| one["key"] == key);
                match (between(change, "<Action>", "<"), at) {
                    ("CREATE", None) | ("UPSERT", _) => {
                        at.map(|at| store.items.remove(at));
                        store.add(json!({ "key": key, "xml": xml }));
                    }
                    // It has to be written exactly as it is.
                    ("DELETE", Some(at)) if store.items[at]["xml"] == xml => {
                        store.items.remove(at);
                    }
                    (action, _) => {
                        return (400, format!("<E><Message>{action} {key}</Message></E>"));
                    }
                }
            }
            (
                200,
                "<R><ChangeInfo><Id>/change/C1</Id></ChangeInfo></R>".into(),
            )
        }
        _ => (404, "<E><Message>Not there</Message></E>".into()),
    }
}

fn porkbun(store: &mut Store, request: &Request) -> Reply {
    let known = request.header("x-api-key") == credential("porkbun", "api_key")
        && request.header("x-secret-api-key") == credential("porkbun", "secret_api_key");
    if !known {
        let answer = json!({ "status": "ERROR", "message": "Invalid API key. (002)" });
        return (403, answer.to_string());
    }
    let mut item = request.json();
    let ready = |item: &mut Value| {
        let name = item["name"].as_str().unwrap_or_default();
        let dot = if name.is_empty() { "" } else { "." };
        item["name"] = format!("{name}{dot}porkbun.test").into();
        item["ttl"] = item["ttl"].to_string().trim_matches('"').into();
        assert!(
            !item["content"].as_str().unwrap().starts_with('"'),
            "{item}"
        );
    };
    let parts = request.after("/");
    let parts: Vec<_> = parts.iter().map(String::as_str).collect();
    assert_eq!(request.method, "POST");
    let done = match parts.as_slice() {
        ["domain", "listAll"] => {
            let domain = |name: &str, access: u8| json!({ "domain": name, "status": "ACTIVE", "notLocal": 0, "apiAccess": access });
            let domains = [domain("porkbun.test", 1), domain("closed.test", 0)];
            return fine(&json!({ "status": "SUCCESS", "domains": domains }));
        }
        ["dns", "retrieve", "porkbun.test"] => {
            let mut records = store.items.clone();
            for one in &mut records {
                one["id"] = one["id"].to_string().into();
            }
            return fine(&json!({ "status": "SUCCESS", "records": records }));
        }
        ["dns", "create", "porkbun.test"] => {
            ready(&mut item);
            let id = store.add(item);
            return fine(&json!({ "status": "SUCCESS", "id": id }));
        }
        ["dns", "edit", "porkbun.test", id] => {
            ready(&mut item);
            store.change(&json!(id), &item)
        }
        ["dns", "delete", "porkbun.test", id] => store.remove(&json!(id)),
        _ => false,
    };
    match done {
        true => fine(&json!({ "status": "SUCCESS" })),
        false => (
            400,
            json!({ "status": "ERROR", "message": "Invalid record ID." }).to_string(),
        ),
    }
}

fn infomaniak(store: &mut Store, request: &Request) -> Reply {
    let failed = |status, text: &str| {
        let error = json!({ "code": "not_authorized", "description": text });
        (
            status,
            json!({ "result": "error", "error": error }).to_string(),
        )
    };
    if !bearer(request, "infomaniak") {
        return failed(401, "Authorization required");
    }
    let good = |data: Value| fine(&json!({ "result": "success", "data": data, "pages": 1 }));
    let parts = request.after("/2/");
    let parts: Vec<_> = parts.iter().map(String::as_str).collect();
    let body = request.json();
    match (request.method.as_str(), parts.as_slice()) {
        ("GET", ["domains", "domains"]) => good(json!([{ "id": 1, "name": "infomaniak.test" }])),
        ("GET", ["domains", "domains", "infomaniak.test", "dnssec", "check"]) => {
            good(json!({ "has_dnssec": store.waiting > 0 }))
        }
        ("POST", ["domains", "domains", "infomaniak.test", "dnssec", action]) => {
            store.waiting = usize::from(*action == "enable");
            good(json!(true))
        }
        ("GET", ["zones", "infomaniak.test"]) => {
            good(json!({ "fqdn": "infomaniak.test", "nameservers": ["nsany1.infomaniak.com"] }))
        }
        ("GET", ["zones", "infomaniak.test", "records"]) => good(store.items.clone().into()),
        ("POST", ["zones", "infomaniak.test", "records"]) => {
            let mut item = body;
            if item["source"].is_null() {
                item["source"] = ".".into();
            }
            let id = store.add(item.clone());
            item["id"] = id.into();
            good(item)
        }
        ("PUT", ["zones", "infomaniak.test", "records", id]) => {
            let mut fields: Vec<_> = body.as_object().unwrap().keys().collect();
            fields.sort();
            assert_eq!(fields, ["target", "ttl"]);
            assert!(store.change(&json!(id), &body));
            good(json!(true))
        }
        ("DELETE", ["zones", "infomaniak.test", "records", id]) if store.remove(&json!(id)) => {
            good(json!(true))
        }
        _ => failed(404, "Not found"),
    }
}

fn ovhcloud(store: &mut Store, request: &Request) -> Reply {
    // Its clock is another one.
    const TIME: i64 = 1_900_000_000;
    if request.path == "/auth/time" {
        return (200, TIME.to_string());
    }
    let mark = if request.query.is_empty() { "" } else { "?" };
    let address = format!(
        "http://{}{}{mark}{}",
        request.header("host"),
        request.path,
        request.query
    );
    let stamp = request.header("x-ovh-timestamp");
    let text = [
        credential("ovhcloud", "application_secret"),
        credential("ovhcloud", "consumer_key"),
        &request.method,
        &address,
        &String::from_utf8_lossy(&request.body),
        stamp,
    ]
    .join("+");
    let signature = hex(&hash(MessageDigest::sha1(), text.as_bytes()).unwrap());
    let known = request.header("x-ovh-application") == credential("ovhcloud", "application_key")
        && request.header("x-ovh-consumer") == credential("ovhcloud", "consumer_key")
        && (0..600).contains(&(stamp.parse::<i64>().unwrap_or_default() - TIME))
        && request.header("x-ovh-signature") == format!("$1${signature}");
    if !known {
        let error = json!({ "class": "Client::Forbidden", "message": "Invalid signature" });
        return (403, error.to_string());
    }
    let parts = request.after("/domain/zone");
    let parts: Vec<_> = parts.iter().map(String::as_str).collect();
    let mut body = request.json();
    if !matches!(request.method.as_str(), "GET") {
        store.waiting += 1;
    }
    match (request.method.as_str(), parts.as_slice()) {
        ("GET", []) => fine(&json!(["ovhcloud.test"])),
        ("GET", ["ovhcloud.test"]) => {
            fine(&json!({ "name": "ovhcloud.test", "nameServers": ["dns1.ovh.net"] }))
        }
        ("GET", ["ovhcloud.test", "record"]) => {
            let name = request.asked("subDomain");
            let found = store.items.iter();
            let found =
                found.filter(|one| name.as_ref().is_none_or(|name| one["subDomain"] == **name));
            fine(&found.map(|one| one["id"].clone()).collect())
        }
        ("GET", ["ovhcloud.test", "record", id]) => {
            let at = store.at(&json!(id)).unwrap();
            fine(&store.items[at])
        }
        ("POST", ["ovhcloud.test", "record"]) => {
            // Like the real one does at times.
            body["zone"] = "ovhcloud.test".into();
            let odd = body["fieldType"] == "TXT";
            let id = store.add(body.clone());
            body["id"] = if odd { 0 } else { id }.into();
            fine(&body)
        }
        ("PUT", ["ovhcloud.test", "record", id]) if store.change(&json!(id), &body) => {
            fine(&Value::Null)
        }
        ("DELETE", ["ovhcloud.test", "record", id]) if store.remove(&json!(id)) => {
            fine(&Value::Null)
        }
        ("POST", ["ovhcloud.test", "refresh"]) => {
            store.waiting = 0;
            fine(&Value::Null)
        }
        _ => (
            404,
            json!({ "message": "Got an invalid (or empty) URL" }).to_string(),
        ),
    }
}

fn digitalocean(store: &mut Store, request: &Request) -> Reply {
    if !bearer(request, "digitalocean") {
        let error = json!({ "id": "Unauthorized", "message": "Unable to authenticate you" });
        return (401, error.to_string());
    }
    let parts = request.after("/v2/domains");
    let parts: Vec<_> = parts.iter().map(String::as_str).collect();
    // It wants names with a dot at the end, and shows them without.
    let kept = |mut body: Value| {
        let host = matches!(
            body["type"].as_str(),
            Some("CNAME" | "MX" | "NS" | "SRV" | "CAA")
        );
        let data = body["data"].as_str().unwrap().to_owned();
        assert!(!host || data.ends_with('.'), "{body}");
        body["data"] = data.trim_end_matches('.').into();
        body
    };
    match (request.method.as_str(), parts.as_slice()) {
        ("GET", []) => fine(&json!({ "links": {},
            "domains": [{ "name": "digitalocean.test", "ttl": 1800 }] })),
        ("GET", [_, "records"]) => {
            let name = request.asked("name");
            let whole = |one: &Value| match one["name"].as_str() {
                Some("@") => "digitalocean.test".to_owned(),
                name => format!("{}.digitalocean.test", name.unwrap()),
            };
            let found = store.items.iter();
            let found = found.filter(|one| name.as_ref().is_none_or(|name| whole(one) == *name));
            let found: Vec<_> = found.cloned().collect();
            fine(&json!({ "domain_records": found, "links": {} }))
        }
        ("POST", [_, "records"]) => {
            let mut item = kept(request.json());
            item["id"] = store.add(item.clone()).into();
            (201, json!({ "domain_record": item }).to_string())
        }
        ("PUT", [_, "records", id]) if store.change(&json!(id), &kept(request.json())) => {
            fine(&json!({}))
        }
        ("DELETE", [_, "records", id]) if store.remove(&json!(id)) => (204, String::new()),
        _ => (
            404,
            json!({ "id": "not_found", "message": "Not found." }).to_string(),
        ),
    }
}

fn azure(store: &mut Store, request: &Request) -> Reply {
    const ZONE: &str = "/subscriptions/11111111-aaaa/resourceGroups/web/providers/\
                        Microsoft.Network/dnszones/azure.test";
    if request.path == "/22222222-bbbb/oauth2/v2.0/token" {
        let body = String::from_utf8(request.body.clone()).unwrap();
        let asked = |name: &str| unescaped(between(&format!("&{body}"), &format!("&{name}="), "&"));
        let known = asked("client_id") == credential("azure", "client_id")
            && asked("client_secret") == credential("azure", "client_secret")
            && asked("scope") == "https://management.azure.com/.default"
            && asked("grant_type") == "client_credentials";
        return match known {
            true => fine(&json!({ "access_token": "azure-access", "expires_in": 3599 })),
            false => {
                let text = "AADSTS7000215: Invalid client secret provided.\r\nTrace ID: 1";
                (401, json!({ "error_description": text }).to_string())
            }
        };
    }
    if request.header("authorization") != "Bearer azure-access" {
        return (
            401,
            json!({ "error": { "message": "No token" } }).to_string(),
        );
    }
    assert_eq!(request.asked("api-version").as_deref(), Some("2018-05-01"));
    if request.path == "/subscriptions/11111111-aaaa/providers/Microsoft.Network/dnszones" {
        let servers = ["ns1-01.azure-dns.com."];
        let zone = json!({ "id": ZONE, "name": "azure.test",
            "properties": { "zoneType": "Public", "nameServers": servers } });
        return fine(&json!({ "value": [zone] }));
    }
    let parts = request.after(ZONE);
    let parts: Vec<_> = parts.iter().map(String::as_str).collect();
    if let ("GET", ["recordsets"]) = (request.method.as_str(), parts.as_slice()) {
        return fine(&json!({ "value": store.items }));
    }
    let [kind, name] = parts.as_slice() else {
        return (
            404,
            json!({ "error": { "message": "Not there" } }).to_string(),
        );
    };
    let kind = format!("Microsoft.Network/dnszones/{kind}");
    let at = store
        .items
        .iter()
        .position(|one| one["type"] == kind && one["name"] == *name);
    let agreed = match at {
        Some(at) => store.items[at]["etag"] == request.header("if-match"),
        None => request.header("if-none-match") == "*",
    };
    if !agreed {
        return (
            412,
            json!({ "error": { "message": "It was changed" } }).to_string(),
        );
    }
    at.map(|at| store.items.remove(at));
    if request.method == "PUT" {
        let etag = format!("tag-{}", store.made);
        let mut item = request.json();
        (item["type"], item["name"], item["etag"]) = (kind.into(), (*name).into(), etag.into());
        store.add(item);
    }
    fine(&json!({}))
}

fn alibaba(store: &mut Store, request: &Request) -> Reply {
    let whole = canonical(request, &sha256(&request.body));
    let text = format!("ACS3-HMAC-SHA256\n{}", sha256(whole.as_bytes()));
    let key = credential("alibaba", "access_key_secret");
    let known = request
        .header("authorization")
        .contains(credential("alibaba", "access_key_id"))
        && request.header("x-acs-content-sha256") == sha256(&request.body)
        && request.header("x-acs-version") == "2015-01-09";
    if !known || !signed(request, &hex(&hmac(key.as_bytes(), &text))) {
        let error = json!({ "Code": "SignatureDoesNotMatch", "Message": "Wrong signature." });
        return (400, error.to_string());
    }
    let asked = |name: &str| request.asked(name).unwrap_or_default();
    let item = || {
        let mut item = json!({ "Line": "default", "Status": "ENABLE", "Locked": false });
        for name in ["RR", "Type", "Value"] {
            item[name] = asked(name).into();
        }
        for name in ["TTL", "Priority"] {
            item[name] = asked(name).parse::<u32>().ok().into();
        }
        item
    };
    let id = json!(asked("RecordId"));
    let done = match request.header("x-acs-action") {
        "DescribeDomains" => {
            let zone = json!({ "DomainName": "alibaba.test", "PunyCode": "alibaba.test",
                "DnsServers": { "DnsServer": ["ns1.alidns.com"] } });
            return fine(&json!({ "Domains": { "Domain": [zone] } }));
        }
        "DescribeDomainRecords" => {
            let word = asked("RRKeyWord");
            let mut found = store.items.clone();
            found.retain(|one| one["RR"].as_str().unwrap().contains(&word));
            for one in &mut found {
                one["RecordId"] = one["id"].to_string().into();
            }
            return fine(&json!({ "DomainRecords": { "Record": found } }));
        }
        "AddDomainRecord" => {
            let id = store.add(item()).to_string();
            return fine(&json!({ "RecordId": id }));
        }
        "UpdateDomainRecord" => store.change(&id, &item()),
        "UpdateDomainRecordRemark" => store.change(&id, &json!({ "Remark": asked("Remark") })),
        "DeleteDomainRecord" => store.remove(&id),
        _ => false,
    };
    match done {
        true => fine(&json!({ "RecordId": id })),
        false => (
            400,
            json!({ "Code": "InvalidRecord", "Message": "No." }).to_string(),
        ),
    }
}

fn tencent(store: &mut Store, request: &Request) -> Reply {
    let refused = |code: &str| {
        fine(&json!({ "Response": { "Error": { "Code": code, "Message": "Refused." } } }))
    };
    let stamp = request.header("x-tc-timestamp");
    let authorization = request.header("authorization");
    let id = credential("tencent", "secret_id");
    let scope = between(authorization, &format!("Credential={id}/"), ",");
    let day = scope.split('/').next().unwrap();
    let whole = sha256(canonical(request, &sha256(&request.body)).as_bytes());
    let text = format!("TC3-HMAC-SHA256\n{stamp}\n{scope}\n{whole}");
    let mut key = format!("TC3{}", credential("tencent", "secret_key")).into_bytes();
    for part in [day, "dnspod", "tc3_request"] {
        key = hmac(&key, part);
    }
    if !signed(request, &hex(&hmac(&key, &text))) {
        return refused("AuthFailure.SignatureFailure");
    }
    assert_eq!(request.header("x-tc-version"), "2021-03-23");
    let body = request.json();
    let answer = |answer: Value| fine(&json!({ "Response": answer }));
    let item = |mut item: Value| {
        item["Type"] = item["RecordType"].take();
        item["Name"] = item["SubDomain"].take();
        item["LineId"] = item["RecordLineId"].take();
        item["Status"] = "ENABLE".into();
        item
    };
    let done = match request.header("x-tc-action") {
        "DescribeDomainList" => {
            let zone = json!({ "DomainId": 1, "Name": "tencent.test", "Punycode": "",
                "DNSStatus": "", "EffectiveDNS": ["f1g1ns1.dnspod.net"] });
            return answer(json!({ "DomainList": [zone] }));
        }
        "DescribeRecordList" => {
            let mut found = store.items.clone();
            found.retain(|one| body["SubDomain"].is_null() || one["Name"] == body["SubDomain"]);
            for one in &mut found {
                one["RecordId"] = one["id"].clone();
            }
            return answer(json!({ "RecordList": found }));
        }
        "CreateRecord" => {
            let id = store.add(item(body));
            return answer(json!({ "RecordId": id }));
        }
        "ModifyRecord" => store.change(&body["RecordId"].clone(), &item(body)),
        "DeleteRecord" => store.remove(&body["RecordId"]),
        _ => false,
    };
    match done {
        true => answer(json!({})),
        false => refused("InvalidParameter.RecordIdInvalid"),
    }
}

fn spaceship(store: &mut Store, request: &Request) -> Reply {
    let known = request.header("x-api-key") == credential("spaceship", "api_key")
        && request.header("x-api-secret") == credential("spaceship", "api_secret");
    if !known {
        return (401, json!({ "detail": "Unauthorized" }).to_string());
    }
    // Records have no id. The same value again only changes the TTL.
    let same = |one: &Value, other: &Value| {
        let plain = |one: &Value| {
            let mut one = one.clone();
            let fields = one.as_object_mut().unwrap();
            fields.retain(|name, _| !matches!(name.as_str(), "id" | "ttl" | "group"));
            one
        };
        plain(one) == plain(other)
    };
    let body = request.json();
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/v1/domains") => {
            let zone = json!({ "name": "spaceship.test", "nameservers": { "provider": "basic" } });
            fine(&json!({ "items": [zone], "total": 1 }))
        }
        ("GET", "/v1/dns/records/spaceship.test") => {
            let mut items = store.items.clone();
            for one in &mut items {
                one.as_object_mut().unwrap().remove("id");
                one["group"] = json!({ "type": "custom" });
            }
            fine(&json!({ "items": items, "total": items.len() }))
        }
        ("PUT", "/v1/dns/records/spaceship.test") => {
            for new in body["items"].as_array().unwrap() {
                match store.items.iter().position(|one| same(one, new)) {
                    Some(at) => store.items[at]["ttl"] = new["ttl"].clone(),
                    None => {
                        store.add(new.clone());
                    }
                }
            }
            (204, String::new())
        }
        ("DELETE", "/v1/dns/records/spaceship.test") => {
            for old in body.as_array().unwrap() {
                let Some(at) = store.items.iter().position(|one| same(one, old)) else {
                    return (422, json!({ "detail": "No such record" }).to_string());
                };
                store.items.remove(at);
            }
            (204, String::new())
        }
        _ => (404, json!({ "detail": "Not found" }).to_string()),
    }
}

fn hetzner(store: &mut Store, request: &Request) -> Reply {
    let failed = |status, code: &str| {
        let error = json!({ "code": code, "message": "Refused" });
        (status, json!({ "error": error }).to_string())
    };
    if !bearer(request, "hetzner") {
        return failed(401, "unauthorized");
    }
    let parts = request.after("/zones");
    let parts: Vec<_> = parts.iter().map(String::as_str).collect();
    let mut body = request.json();
    let find = |store: &Store, name: &str, kind: &str| {
        let mut items = store.items.iter();
        items.position(|one| one["name"] == name && one["type"] == kind)
    };
    match (request.method.as_str(), parts.as_slice()) {
        ("GET", []) => {
            let servers = json!({ "assigned": ["hydrogen.ns.hetzner.com."],
                "delegation_status": "valid" });
            let zone = json!({ "id": 42, "name": "hetzner.test", "mode": "primary", "ttl": 3600,
                "authoritative_nameservers": servers });
            fine(&json!({ "zones": [zone], "meta": { "pagination": { "next_page": null } } }))
        }
        ("GET", ["42", "rrsets"]) => {
            let name = request.asked("name");
            let mut sets = store.items.clone();
            sets.retain(|one| name.as_ref().is_none_or(|name| one["name"] == **name));
            fine(&json!({ "rrsets": sets, "meta": { "pagination": { "next_page": null } } }))
        }
        ("POST", ["42", "rrsets"]) => {
            let (name, kind) = (
                body["name"].as_str().unwrap(),
                body["type"].as_str().unwrap(),
            );
            if find(store, name, kind).is_some() {
                return failed(409, "uniqueness_error");
            }
            body["protection"] = json!({ "change": false });
            store.add(body);
            (201, "{}".into())
        }
        (method, ["42", "rrsets", name, kind, rest @ ..]) => {
            let Some(at) = find(store, name, kind) else {
                return failed(404, "not_found");
            };
            match (method, rest) {
                ("DELETE", []) => {
                    store.items.remove(at);
                }
                ("POST", ["actions", "set_records"]) => {
                    store.items[at]["records"] = body["records"].take();
                }
                ("POST", ["actions", "change_ttl"]) => {
                    store.items[at]["ttl"] = body["ttl"].take();
                }
                _ => return failed(404, "not_found"),
            }
            (201, "{}".into())
        }
        _ => failed(404, "not_found"),
    }
}

fn read(stream: &mut BufReader<TcpStream>) -> Option<Request> {
    let mut line = String::new();
    stream
        .read_line(&mut line)
        .ok()
        .filter(|length| *length > 0)?;
    let mut words = line.split(' ');
    let (method, target) = (words.next()?.to_owned(), words.next()?.to_owned());
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).ok()? == 0 || line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':')?;
        headers.insert(name.to_lowercase(), value.trim().to_owned());
    }
    let length = headers.get("content-length");
    let mut body = vec![0; length.map_or(0, |length| length.parse().unwrap())];
    stream.read_exact(&mut body).ok()?;
    Some(Request {
        method,
        path: path.into(),
        query: query.into(),
        headers,
        body,
    })
}

struct Provider {
    kind: &'static str,
    zone: String,
    address: SocketAddr,
    store: Arc<Mutex<Store>>,
}

impl Provider {
    fn start(fake: &Fake) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let store = Arc::new(Mutex::new(Store::default()));
        let (shared, answer) = (store.clone(), fake.answer);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let shared = shared.clone();
                std::thread::spawn(move || {
                    let mut stream = BufReader::new(stream.unwrap());
                    let Some(request) = read(&mut stream) else {
                        return;
                    };
                    let (status, body) = answer(&mut shared.lock().unwrap(), &request);
                    let _ = write!(
                        stream.get_mut(),
                        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });
        Self {
            kind: fake.kind,
            zone: format!("{}.test", fake.kind),
            address,
            store,
        }
    }

    fn items(&self) -> Vec<Value> {
        self.store.lock().unwrap().items.clone()
    }

    /// All records as this provider keeps them, in one text.
    fn text(&self) -> String {
        Value::from(self.items()).to_string()
    }
}

/// The file for the command, in the directory of the server.
fn file(directory: &Path, name: &str, fake: &Fake, change: impl Fn(&str) -> String) -> String {
    let text = match fake.credentials {
        [(_, only)] => change(only),
        all => {
            let lines = all
                .iter()
                .map(|(name, value)| format!("{name}={}\n", change(value)));
            lines.collect()
        }
    };
    let path = directory.join(name);
    std::fs::write(&path, text).unwrap();
    path.to_str().unwrap().into()
}

fn section(directory: &Path, all: &[Provider]) -> String {
    let providers = all.iter().zip(&FAKES).map(|(provider, fake)| {
        // What the server itself writes for more than one value.
        let path = directory.join(format!("{}-credentials", fake.kind));
        let text = match fake.credentials {
            [(_, only)] => (*only).to_owned(),
            all => json!(all.iter().copied().collect::<BTreeMap<_, _>>()).to_string(),
        };
        std::fs::write(&path, text).unwrap();
        format!(
            "{{name: {0}, kind: {0}, token_file: '{1}', api: 'http://{2}'}}",
            fake.kind,
            path.display(),
            provider.address
        )
    });
    let providers: Vec<_> = providers.collect();
    format!(
        "dns: {{addresses: [{HERE}], providers: [{}]}}",
        providers.join(", ")
    )
}

fn start() -> (Waf, Vec<Provider>) {
    let all: Vec<_> = FAKES.iter().map(Provider::start).collect();
    let waf = Waf::launch(|setup| {
        format!(
            "{}\napps: [{{name: main, domains: [main.test], upstreams: ['{}']}}]",
            section(&setup.directory, &all),
            setup.upstream
        )
    });
    (waf, all)
}

const AGREED: [&str; 2] = ["--yes", "--accept-warnings"];

fn records(waf: &Waf, zone: &str) -> Vec<Value> {
    let found = waf.ask(&["dns", "records", zone]);
    found.as_array().unwrap().clone()
}

fn find<'a>(records: &'a [Value], kind: &str, name: &str) -> &'a Value {
    let mut found = records
        .iter()
        .filter(|one| one["kind"] == kind && one["name"] == name);
    found
        .next()
        .unwrap_or_else(|| panic!("no {kind} {name} in {records:?}"))
}

#[test]
fn every_provider_keeps_the_same_records() {
    let (mut waf, all) = start();
    let zones = waf.ask(&["dns", "zones"]);
    assert_eq!(zones["problems"], json!([]));
    assert_eq!(
        zones["zones"].as_array().unwrap().len(),
        all.len(),
        "{zones}"
    );
    for provider in &all {
        let (kind, zone) = (provider.kind, provider.zone.as_str());
        let add = |arguments: &[&str]| {
            waf.ask(
                &[
                    &["dns", "add", zone],
                    arguments,
                    &["--ttl", "3600"],
                    &AGREED,
                ]
                .concat(),
            );
        };
        waf.ask(&["dns", "provider", "test", kind]);
        add(&["A", "www", "192.0.2.1"]);
        add(&["A", "www", "192.0.2.2"]);
        add(&["CNAME", "blog", "www.example.com"]);
        add(&["MX", "@", "mail.example.com", "--priority", "10"]);
        add(&["TXT", "_dmarc", "v=DMARC1; p=none"]);
        let service = [
            "priority=1",
            "weight=2",
            "port=5060",
            "target=sip.example.com",
        ];
        let service: Vec<_> = service.iter().flat_map(|part| ["--data", part]).collect();
        add(&[&["SRV", "_sip._tcp"][..], &service].concat());
        let authority = ["flags=0", "tag=issue", "value=letsencrypt.org"];
        let authority: Vec<_> = authority.iter().flat_map(|part| ["--data", part]).collect();
        add(&[&["CAA", "@"][..], &authority].concat());

        // Whatever the format there is, here all look the same.
        let found = records(&waf, zone);
        assert_eq!(found.len(), 7, "{kind}: {}", provider.text());
        let named = |name: &str| format!("{name}.{zone}");
        assert_eq!(
            find(&found, "CNAME", &named("blog"))["content"],
            "www.example.com",
            "{kind}"
        );
        let mail = find(&found, "MX", zone);
        assert_eq!(
            (&mail["content"], &mail["priority"]),
            (&json!("mail.example.com"), &json!(10))
        );
        let text = find(&found, "TXT", &named("_dmarc"));
        assert_eq!(text["content"], "\"v=DMARC1; p=none\"", "{kind}");
        let service = &find(&found, "SRV", &named("_sip._tcp"))["data"];
        assert_eq!(
            (&service["port"], &service["target"]),
            (&json!(5060), &json!("sip.example.com"))
        );
        let authority = &find(&found, "CAA", zone)["data"];
        assert_eq!(
            (&authority["tag"], &authority["value"]),
            (&json!("issue"), &json!("letsencrypt.org"))
        );
        assert!(
            found
                .iter()
                .all(|one| one["ttl"] == 3600 && one["locked"].is_null()),
            "{kind}"
        );

        let mut addresses = found.iter().filter(|one| one["kind"] == "A");
        let (first, second) = (addresses.next().unwrap(), addresses.next().unwrap());
        let id = |one: &Value| one["id"].as_str().unwrap().to_owned();
        let change = ["dns", "set", zone, &id(first), "--value", "192.0.2.9"];
        waf.ask(&[&change[..], &AGREED].concat());
        let remove = ["dns", "remove", zone, &id(second)];
        waf.ask(&[&remove[..], &AGREED].concat());
        let left = records(&waf, zone);
        let left: Vec<_> = left.iter().filter(|one| one["kind"] == "A").collect();
        assert_eq!(left.len(), 1, "{kind}: {left:?}");
        assert_eq!(left[0]["content"], "192.0.2.9", "{kind}");

        // A file with one that is there already.
        let export = waf.path(&format!("{kind}.txt"));
        waf.ask(&["dns", "export", zone, "-o", export.to_str().unwrap()]);
        let mut text = std::fs::read_to_string(&export).unwrap();
        assert!(
            text.contains("192.0.2.9") && text.contains("letsencrypt.org"),
            "{text}"
        );
        let _ = write!(text, "\nnew.{zone}. 3600 IN A 192.0.2.5\n");
        std::fs::write(&export, text).unwrap();
        let import = ["dns", "import", zone, export.to_str().unwrap()];
        waf.ask(&[&import[..], &AGREED].concat());
        assert_eq!(records(&waf, zone).len(), 7, "{kind}: {}", provider.text());
    }
    assert_eq!(
        all[3].store.lock().unwrap().waiting,
        0,
        "OVHcloud was not refreshed"
    );
    formats(&all);
    assert!(!waf.stop().contains(SECRET));
}

/// Some values exactly as the documentation of the provider has them.
fn formats(all: &[Provider]) {
    let item = |kind: &str, part: &str| {
        let provider = all.iter().find(|one| one.kind == kind).unwrap();
        let mut items = provider.items().into_iter();
        items
            .find(|one| one.to_string().contains(part))
            .unwrap_or_else(|| panic!("{kind} has no {part}: {}", provider.text()))
    };
    let set = item("route53", "<Type>SRV")["xml"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        set.contains("<Value>1 2 5060 sip.example.com.</Value>"),
        "{set}"
    );
    let mail = item("porkbun", "mail.example");
    assert_eq!(
        (&mail["prio"], &mail["content"]),
        (&json!("10"), &json!("mail.example.com"))
    );
    assert_eq!(
        item("infomaniak", "\"MX\"")["target"],
        "10 mail.example.com."
    );
    assert_eq!(item("infomaniak", "\"SRV\"")["source"], "_sip._tcp");
    assert_eq!(item("ovhcloud", "\"MX\"")["target"], "10 mail.example.com.");
    let caa = item("digitalocean", "\"CAA\"");
    assert_eq!((&caa["name"], &caa["flags"]), (&json!("@"), &json!(0)));
    let mail = &item("azure", "MXRecords")["properties"]["MXRecords"][0];
    assert_eq!(mail["preference"], 10);
    let mail = item("alibaba", "\"MX\"");
    assert_eq!((&mail["RR"], &mail["Priority"]), (&json!("@"), &json!(10)));
    let mail = item("tencent", "\"MX\",");
    assert_eq!((&mail["MX"], &mail["Name"]), (&json!(10), &json!("@")));
    let service = item("spaceship", "_sip");
    assert_eq!(
        (&service["service"], &service["protocol"]),
        (&json!("_sip"), &json!("_tcp"))
    );
    assert_eq!(service["name"], "@");
    let text = &item("hetzner", "_dmarc")["records"][0]["value"];
    assert_eq!(*text, "\"v=DMARC1; p=none\"");
}

#[test]
fn every_provider_leads_domains_here() {
    let (waf, all) = start();
    for provider in &all {
        let (kind, zone) = (provider.kind, provider.zone.as_str());
        let name = format!("shop.{zone}");
        let links = waf.ask(&["dns", "link", &name, "--yes"]);
        assert_eq!(links["domains"][0]["state"], "done", "{links}");
        // Only Cloudflare has a proxy.
        assert_eq!(links["proxy"], Value::Null, "{links}");
        assert!(provider.text().contains(HERE), "{}", provider.text());

        let comments = ["porkbun", "azure", "alibaba", "tencent", "hetzner"].contains(&kind);
        assert_eq!(
            provider.text().contains("Made by Rakitra WAF"),
            comments,
            "{kind}"
        );
        let gone = waf.ask(&["dns", "unlink", &name, "--yes"]);
        // Without a comment nobody knows who made it.
        assert_eq!(provider.items().is_empty(), comments, "{kind}: {gone}");
    }
}

#[test]
fn every_provider_is_connected_with_its_own_credentials() {
    let (waf, all) = start();
    let kinds = waf.ask(&["dns", "provider", "kinds"]);
    assert_eq!(kinds.as_array().unwrap().len(), all.len() + 1);
    let directory = waf.config().parent().unwrap().to_owned();
    for fake in &FAKES {
        let set = |file: &str| {
            let start = [
                "dns",
                "provider",
                "set",
                fake.kind,
                "--credentials-file",
                file,
            ];
            let done = waf.cli(&[&start[..], &["--yes"]].concat());
            let said = [done.stdout, done.stderr].concat();
            (done.status.success(), String::from_utf8(said).unwrap())
        };
        let wrong = |value: &str| value.replace(SECRET, "other-secret");
        let (worked, said) = set(&file(&directory, "wrong", fake, wrong));
        assert!(!worked, "{}: {said}", fake.kind);
        let kind = kinds
            .as_array()
            .unwrap()
            .iter()
            .find(|one| one["kind"] == fake.kind);
        let title = kind.unwrap()["title"].as_str().unwrap();
        assert!(
            !title.is_empty() && !said.contains("other-secret"),
            "{said}"
        );
        let (worked, said) = set(&file(&directory, "right", fake, str::to_owned));
        assert!(worked, "{}: {said}", fake.kind);
        assert!(said.contains(&format!("{}.test", fake.kind)), "{said}");
        assert!(!said.contains(SECRET), "{said}");
    }
    let config = std::fs::read_to_string(waf.config()).unwrap();
    assert!(!config.contains(SECRET), "{config}");
    let secure = waf.ask(&["dns", "dnssec", "infomaniak.test", "on", "--yes"]);
    assert_eq!(secure["applied"], true, "{secure}");
    let refused = waf.cli(&["dns", "dnssec", "porkbun.test", "on", "--yes"]);
    assert!(!refused.status.success());
}
