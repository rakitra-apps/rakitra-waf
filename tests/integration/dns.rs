// SPDX-License-Identifier: AGPL-3.0-only
//! DNS records at a provider, against a pretend Cloudflare on this computer.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use crate::harness::{Waf, exchange};

pub const TOKEN: &str = "a-very-secret-cloudflare-token";
const HERE: &str = "203.0.113.7";
const ELSEWHERE: &str = "198.51.100.9";

#[derive(Default)]
struct State {
    records: Vec<Value>,
    made: usize,
    networks: Vec<&'static str>,
    secure: bool,
    /// Refuses requests with this in their first line, with a status and headers.
    trouble: Option<(&'static str, &'static str)>,
    /// Every TXT record that was ever made, as name and value.
    proofs: Vec<(String, String)>,
    /// Where the pretend DNS server of Pebble is told about TXT records.
    dns: Option<SocketAddr>,
}

/// Has the domains `shop.test` and `vpn.test`.
pub struct Cloudflare {
    pub address: SocketAddr,
    state: Arc<Mutex<State>>,
}

impl Cloudflare {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(State {
            networks: vec!["192.0.2.0/24", "2001:db8:1::/48"],
            ..State::default()
        }));
        let shared = state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let shared = shared.clone();
                std::thread::spawn(move || serve(stream.unwrap(), &shared));
            }
        });
        Self { address, state }
    }

    /// The section of the configuration. The token has to be in that directory.
    pub fn config(&self, directory: &Path) -> String {
        let token = directory.join("cloudflare-token");
        std::fs::write(&token, TOKEN).unwrap();
        format!(
            "dns: {{addresses: [{HERE}], providers: [{{name: main, kind: cloudflare, \
             token_file: '{}', api: 'http://{}'}}]}}",
            token.display(),
            self.address
        )
    }

    /// TXT records also go to the management address of `pebble-challtestsrv`.
    pub fn tell(&self, dns: SocketAddr) {
        self.state.lock().unwrap().dns = Some(dns);
    }

    pub fn proofs(&self) -> Vec<(String, String)> {
        self.state.lock().unwrap().proofs.clone()
    }

    pub fn has_txt(&self) -> bool {
        self.records().iter().any(|record| record["type"] == "TXT")
    }

    fn records(&self) -> Vec<Value> {
        self.state.lock().unwrap().records.clone()
    }

    /// Type, value and whether it is proxied, of all records with this name.
    fn named(&self, name: &str) -> Vec<(String, String, bool)> {
        let records = self.records().into_iter();
        let records = records.filter(|record| record["name"] == name);
        records
            .map(|record| {
                let text = |key: &str| record[key].as_str().unwrap_or_default().to_owned();
                (text("type"), text("content"), record["proxied"] == true)
            })
            .collect()
    }

    fn put(&self, record: Value) -> String {
        self.state.lock().unwrap().add(&record)
    }

    fn trouble(&self, trouble: Option<(&'static str, &'static str)>) {
        self.state.lock().unwrap().trouble = trouble;
    }
}

impl State {
    fn add(&mut self, new: &Value) -> String {
        self.made += 1;
        let id = format!("record{}", self.made);
        let mut record = json!({
            "ttl": 1, "proxied": false, "comment": null, "tags": [], "settings": {},
            "modified_on": "2027-01-01T00:00:00Z",
        });
        for (key, value) in new.as_object().unwrap() {
            record[key] = value.clone();
        }
        record["id"] = id.clone().into();
        if record["type"] == "TXT" {
            let text = |key: &str| record[key].as_str().unwrap().trim_matches('"').to_owned();
            self.proofs.push((text("name"), text("content")));
        }
        self.records.push(record);
        id
    }

    /// Everything or nothing, like the real one.
    fn batch(&mut self, body: &Value) -> bool {
        let list = |name: &str| body[name].as_array().cloned().unwrap_or_default();
        let position =
            |records: &[Value], id: &Value| records.iter().position(|record| record["id"] == *id);
        let known = |one: &Value| position(&self.records, &one["id"]).is_some();
        if !list("deletes").iter().chain(&list("patches")).all(known) {
            return false;
        }
        let gone: Vec<_> = list("deletes")
            .iter()
            .map(|one| one["id"].clone())
            .collect();
        self.records.retain(|record| !gone.contains(&record["id"]));
        for patch in list("patches") {
            let at = position(&self.records, &patch["id"]).unwrap();
            for (key, value) in patch.as_object().unwrap() {
                self.records[at][key] = value.clone();
            }
        }
        for new in list("posts") {
            self.add(&new);
        }
        self.publish();
        true
    }

    fn publish(&self) {
        let Some(dns) = self.dns else { return };
        let tell = |path: &str, body: Value| {
            let body = body.to_string();
            let request = format!(
                "POST {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let answer = exchange(TcpStream::connect(dns).unwrap(), request.as_bytes());
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        };
        let mut names: Vec<_> = self.proofs.iter().map(|(name, _)| name).collect();
        names.dedup();
        for name in names {
            tell("/clear-txt", json!({ "host": format!("{name}.") }));
        }
        for record in self.records.iter().filter(|one| one["type"] == "TXT") {
            let host = format!("{}.", record["name"].as_str().unwrap());
            let value = record["content"].as_str().unwrap().trim_matches('"');
            tell("/set-txt", json!({ "host": host, "value": value }));
        }
    }

    fn answer(&mut self, line: &str, body: &[u8]) -> (&'static str, String) {
        let fine = |result: Value| {
            let count = result.as_array().map_or(1, Vec::len);
            let info = json!({ "total_pages": 1, "total_count": count });
            let answer = json!({ "success": true, "result": result, "result_info": info });
            ("200 OK", answer.to_string())
        };
        let mut words = line.split(' ');
        let (method, target) = (words.next().unwrap(), words.next().unwrap());
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let asked = |name: &str| {
            let mut pairs = query.split('&').filter_map(|pair| pair.split_once('='));
            let found = pairs.find(|(key, _)| *key == name);
            found.map(|(_, value)| value.replace("%2A", "*"))
        };
        let zone = |name: &str| {
            json!({ "id": format!("id-{name}"), "name": name, "status": "active",
                "paused": false, "name_servers": ["a.ns.test", "b.ns.test"] })
        };
        let parsed: Value = serde_json::from_slice(body).unwrap_or_default();
        let parts: Vec<_> = path.trim_matches('/').split('/').collect();
        match (method, parts.as_slice()) {
            ("GET", ["zones"]) => {
                let names = ["shop.test", "vpn.test"].into_iter();
                let wanted = asked("name");
                let names = names.filter(|name| wanted.as_ref().is_none_or(|one| one == name));
                fine(names.map(zone).collect())
            }
            ("GET", ["ips"]) => {
                let (six, four): (Vec<&str>, Vec<&str>) = self
                    .networks
                    .iter()
                    .copied()
                    .partition(|network| network.contains(':'));
                fine(json!({ "ipv4_cidrs": four, "ipv6_cidrs": six }))
            }
            ("GET", ["zones", id, "dns_records"]) => {
                let zone = id.trim_start_matches("id-");
                let (name, kind) = (asked("name"), asked("type"));
                let search = asked("search").unwrap_or_default();
                let matching = self.records.iter().filter(|record| {
                    record["name"].as_str().unwrap().ends_with(zone)
                        && name.as_ref().is_none_or(|name| record["name"] == **name)
                        && kind.as_ref().is_none_or(|kind| record["type"] == **kind)
                        && record.to_string().contains(&search)
                });
                fine(matching.cloned().collect())
            }
            ("GET", ["zones", _, "dns_records", "export"]) => {
                ("200 OK", "shop.test. 1 IN A 203.0.113.7\n".into())
            }
            ("POST", ["zones", _, "dns_records", "import"]) => {
                let text = String::from_utf8_lossy(body);
                assert!(text.contains("name=\"file\"") && text.contains("new.shop.test."));
                fine(json!({ "recs_added": 1, "total_records_parsed": 1 }))
            }
            ("POST", ["zones", _, "dns_records", "batch"]) if self.batch(&parsed) => {
                fine(json!({}))
            }
            ("GET", ["zones", _, "dns_records", id]) => {
                match self.records.iter().find(|record| record["id"] == **id) {
                    Some(record) => fine(record.clone()),
                    None => refused("404 Not Found", "Record does not exist."),
                }
            }
            (_, ["zones", _, "dnssec"]) => {
                if method == "PATCH" {
                    self.secure = parsed["status"] == "active";
                }
                let status = if self.secure { "pending" } else { "disabled" };
                fine(json!({ "status": status, "ds": "shop.test. 3600 IN DS 1 13 2 ABC" }))
            }
            ("GET", ["zones", _, "dns_settings"]) => fine(json!({ "flatten_all_cnames": false })),
            _ => refused("400 Bad Request", "Not possible."),
        }
    }
}

fn refused(status: &'static str, message: &str) -> (&'static str, String) {
    // Repeats the token, which has to stay secret all the same.
    let errors = json!([{ "code": 1, "message": format!("{message} {TOKEN}") }]);
    let answer = json!({ "success": false, "errors": errors, "result": null });
    (status, answer.to_string())
}

fn serve(stream: TcpStream, state: &Mutex<State>) {
    let mut stream = BufReader::new(stream);
    let (mut first, mut length, mut allowed) = (String::new(), 0, false);
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        let lower = line.to_lowercase();
        if let Some(value) = lower.strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
        allowed |= lower.trim() == format!("authorization: bearer {TOKEN}");
        if first.is_empty() {
            first = line;
        }
    }
    if first.is_empty() {
        return;
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    let mut state = state.lock().unwrap();
    let trouble = state.trouble.filter(|(part, _)| first.contains(part));
    let (status, body) = match trouble {
        Some((_, status)) => refused(status, "Trouble."),
        None if !allowed && !first.starts_with("GET /ips") => {
            refused("403 Forbidden", "Invalid access token")
        }
        None => state.answer(&first, &body),
    };
    let _ = write!(
        stream.get_mut(),
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

fn start(provider: &Cloudflare) -> Waf {
    Waf::launch(|setup| {
        format!(
            "{}\napps: [{{name: main, domains: [main.shop.test], upstreams: ['{}']}}]",
            provider.config(&setup.directory),
            setup.upstream
        )
    })
}

fn a(name: &str, content: &str) -> Value {
    json!({ "type": "A", "name": name, "content": content })
}

/// Runs a command that has to fail, and returns what it says.
fn fails(waf: &Waf, arguments: &[&str]) -> String {
    let output = waf.cli(arguments);
    assert!(!output.status.success(), "{arguments:?}: {output:?}");
    let said = [output.stdout, output.stderr].concat();
    let said = String::from_utf8(said).unwrap();
    assert!(!said.contains(TOKEN), "{said}");
    said
}

fn state(links: &Value, domain: &str) -> String {
    let all = links["domains"].as_array().unwrap();
    let link = all.iter().find(|link| link["domain"] == domain);
    link.unwrap()["state"].as_str().unwrap().into()
}

#[test]
fn records_are_managed() {
    let provider = Cloudflare::start();
    let mut waf = start(&provider);
    let zones = waf.ask(&["dns", "zones"]);
    assert_eq!(zones["zones"][0]["name"], "shop.test", "{zones}");

    let add = ["dns", "add", "shop.test", "A", "blog", "192.0.2.1"];
    let preview = waf.ask(&[&add[..], &["--dry-run"]].concat());
    assert_eq!(preview["applied"], false);
    assert!(provider.records().is_empty());
    waf.ask(&[&add[..], &["--proxied", "--comment", "mine", "--yes"]].concat());
    let made = provider.named("blog.shop.test");
    assert_eq!(made, [("A".into(), "192.0.2.1".into(), true)]);
    let service = ["dns", "add", "shop.test", "SRV", "_sip._tcp", "--yes"];
    let data = ["priority=1", "weight=2", "port=5060", "target=sip.test"];
    let data: Vec<_> = data.iter().flat_map(|part| ["--data", part]).collect();
    waf.ask(&[&service[..], &data].concat());
    assert_eq!(provider.records()[1]["data"]["port"], 5060);

    let found = waf.ask(&["dns", "records", "shop.test", "--type", "a"]);
    assert_eq!(found.as_array().unwrap().len(), 1, "{found}");
    let id = found[0]["id"].as_str().unwrap();
    waf.ask(&[
        "dns",
        "set",
        "shop.test",
        id,
        "--value",
        "192.0.2.2",
        "--yes",
    ]);
    assert_eq!(provider.records()[0]["comment"], "mine");
    // Everyone would see the address of the server.
    let off = ["dns", "proxy", "shop.test", "off", id, "--yes"];
    assert!(fails(&waf, &off).contains("--accept-warnings"));
    waf.ask(&[&off[..], &["--accept-warnings"]].concat());
    let changed = provider.named("blog.shop.test");
    assert_eq!(changed, [("A".into(), "192.0.2.2".into(), false)]);

    let wrong = ["dns", "add", "shop.test", "A", "x", "name.test", "--yes"];
    assert!(fails(&waf, &wrong).contains("IPv4"));
    waf.ask(&["dns", "remove", "shop.test", id, "--yes"]);
    assert_eq!(provider.records().len(), 1);

    let file = waf.path("zone.txt");
    std::fs::write(&file, "new.shop.test. 1 IN A 192.0.2.3\n").unwrap();
    let file = file.to_str().unwrap();
    let import = ["dns", "import", "shop.test", file, "--yes"];
    waf.ask(&[&import[..], &["--accept-warnings"]].concat());
    let out = waf.path("export.txt");
    waf.ask(&["dns", "export", "shop.test", "-o", out.to_str().unwrap()]);
    assert!(std::fs::read_to_string(out).unwrap().contains("IN A"));
    let on = waf.ask(&["dns", "dnssec", "shop.test", "on", "--yes"]);
    assert!(on["note"].as_str().unwrap().contains("IN DS"), "{on}");
    let off = ["dns", "dnssec", "shop.test", "off", "--yes"];
    assert!(fails(&waf, &off).contains("DS record"));

    let audit = waf.ask(&["audit"]).to_string();
    assert!(audit.contains("192.0.2.2"), "{audit}");
    assert!(!audit.contains(TOKEN));
    assert!(!waf.stop().contains(TOKEN));
}

#[test]
fn a_provider_is_connected() {
    let provider = Cloudflare::start();
    let waf = start(&provider);
    let status = waf.ask(&["dns", "status"]);
    assert_eq!(status["addresses"], json!([HERE]));
    assert!(!status.to_string().contains(TOKEN));

    let file = waf.path("new-token");
    let set = |token: &str| {
        std::fs::write(&file, token).unwrap();
        let file = file.to_str().unwrap();
        let arguments = ["dns", "provider", "set", "main", "--token-file", file];
        waf.cli(&[&arguments[..], &["--yes"]].concat())
    };
    let before = std::fs::read_to_string(waf.config()).unwrap();
    let refused = set("another-token");
    assert!(!refused.status.success());
    let said = String::from_utf8(refused.stderr).unwrap();
    assert!(said.contains("Zone Read"), "{said}");
    assert_eq!(std::fs::read_to_string(waf.config()).unwrap(), before);

    let accepted = set(TOKEN);
    assert!(accepted.status.success(), "{accepted:?}");
    let text = std::fs::read_to_string(waf.config()).unwrap();
    assert!(text != before && !text.contains(TOKEN), "{text}");
    waf.ask(&["dns", "provider", "test", "main"]);

    provider.trouble(Some(("GET /zones", "429 Too Many\r\nRetry-After: 42")));
    assert!(fails(&waf, &["dns", "provider", "test", "main"]).contains("42 seconds"));
    provider.trouble(Some(("GET /zones", "503 Unavailable")));
    assert!(fails(&waf, &["dns", "records", "shop.test"]).contains("503"));
    provider.trouble(None);

    waf.ask(&["dns", "provider", "remove", "main", "--yes"]);
    assert_eq!(waf.ask(&["dns", "status"])["providers"], json!([]));
}

#[test]
fn domains_are_led_here() {
    let provider = Cloudflare::start();
    let waf = start(&provider);
    provider.put(a("here.shop.test", HERE));
    provider.put(json!({
        "type": "CNAME", "name": "also.shop.test", "content": "here.shop.test"
    }));
    provider.put(a("old.shop.test", ELSEWHERE));
    // Part of the visitors would go there.
    provider.put(a("half.shop.test", HERE));
    provider.put(json!({
        "type": "AAAA", "name": "half.shop.test", "content": "2001:db8:9::1"
    }));
    provider.put(json!({ "type": "TXT", "name": "old.shop.test", "content": "\"keep\"" }));

    let names = ["new", "here", "also", "old", "half"].map(|name| format!("{name}.shop.test"));
    let mut link = vec!["dns", "link"];
    link.extend(names.iter().map(String::as_str));
    let found = waf.ask(&[&link[..], &["--dry-run"]].concat());
    let states = names.each_ref().map(|name| state(&found, name));
    assert_eq!(states, ["add", "here", "here", "elsewhere", "elsewhere"]);
    assert_eq!(found["proxy"]["header"], "cf-connecting-ip");
    assert_eq!(provider.records().len(), 6);

    let done = waf.ask(&[&link[..], &["--yes"]].concat());
    assert_eq!(state(&done, "new.shop.test"), "done");
    assert_eq!(state(&done, "old.shop.test"), "elsewhere");
    let new = provider.named("new.shop.test");
    assert_eq!(new, [("A".into(), HERE.into(), true)]);
    assert_eq!(provider.named("old.shop.test")[0].1, ELSEWHERE);

    let done = waf.ask(&[&link[..], &["--replace", "--proxied=false", "--yes"]].concat());
    assert_eq!(state(&done, "old.shop.test"), "done", "{done}");
    let old = provider.named("old.shop.test");
    assert_eq!(old.len(), 2, "{old:?}");
    assert!(old.contains(&("TXT".into(), "\"keep\"".into(), false)));
    assert!(old.contains(&("A".into(), HERE.into(), false)));
    assert_eq!(provider.named("half.shop.test").len(), 1);

    // Those that someone else made stay.
    let unlink = ["dns", "unlink", "new.shop.test", "here.shop.test", "--yes"];
    waf.ask(&unlink);
    assert!(provider.named("new.shop.test").is_empty());
    assert_eq!(provider.named("here.shop.test").len(), 1);
}

#[test]
fn applications_bring_and_take_their_records() {
    let provider = Cloudflare::start();
    let waf = start(&provider);
    let upstream = waf.upstream_address().to_string();
    let add = |name: &str| {
        let domain = format!("{name}.shop.test");
        let start = ["app", "add", name, "--domain", &domain, "--upstream"];
        waf.cli(&[&start[..], &[&upstream, "--dns", "--yes"]].concat())
    };
    let added = add("blog");
    assert!(added.status.success(), "{added:?}");
    assert_eq!(provider.named("blog.shop.test").len(), 1);
    // Otherwise all visitors seem to have the same address.
    let config = std::fs::read_to_string(waf.config()).unwrap();
    assert!(config.contains("cf-connecting-ip") && config.contains("192.0.2.0/24"));

    // The application stays when the provider has a problem.
    provider.trouble(Some(("/batch", "500 Broken")));
    let added = add("news");
    assert!(!added.status.success());
    let said = String::from_utf8(added.stderr).unwrap();
    assert!(said.contains("dns link news.shop.test"), "{said}");
    assert!(
        waf.get("news.shop.test", "/", "")
            .starts_with("HTTP/1.1 200")
    );
    provider.trouble(None);
    waf.ask(&["dns", "link", "news.shop.test", "--yes"]);
    assert_eq!(provider.named("news.shop.test").len(), 1);

    // In use, so it stays.
    waf.cli(&["dns", "unlink", "news.shop.test", "--yes"]);
    assert_eq!(provider.named("news.shop.test").len(), 1);
    let removed = waf.cli(&["app", "remove", "news", "--dns", "--yes"]);
    assert!(removed.status.success(), "{removed:?}");
    assert!(provider.named("news.shop.test").is_empty());
    assert_eq!(provider.named("blog.shop.test").len(), 1);

    // Cloudflare gets another network.
    provider
        .state
        .lock()
        .unwrap()
        .networks
        .push("198.18.0.0/16");
    waf.ask(&["dns", "trust", "--yes", "--accept-loosening"]);
    let config = std::fs::read_to_string(waf.config()).unwrap();
    assert!(config.contains("198.18.0.0/16"), "{config}");
}
