// SPDX-License-Identifier: AGPL-3.0-only
//! The panel, CLI and TUI from another computer, always over TLS (SC-03, BRD 6.7).

use std::net::SocketAddr;
use std::process::{Command, Output};

use openssl::ssl::SslVersion;
use rakitra_rules::{Config, RemoteConfig, edit_remote};

use crate::accounts::{PASSWORD, enroll};
use crate::certificates::{Authority, Client};
use crate::harness::{BINARY, TRAVERSAL_RULE, Waf, eventually, exchange, free_addresses};
use crate::tui::Tty;

/// Another computer, whose programs only know the address of the server.
struct Visitor<'a> {
    waf: &'a Waf,
    url: String,
}

impl Visitor<'_> {
    /// `environment` has pairs such as `NAME=value`.
    fn run(&self, environment: &[&str], arguments: &[&str]) -> Output {
        let mut command = Command::new(BINARY);
        command
            .env("XDG_CONFIG_HOME", self.waf.path("home"))
            .env("RAKITRA_WAF_SERVER", &self.url)
            .args(arguments);
        for pair in environment {
            let (name, value) = pair.split_once('=').unwrap();
            command.env(name, value);
        }
        command.output().unwrap()
    }

    #[track_caller]
    fn refused(&self, environment: &[&str], arguments: &[&str], reason: &str) {
        let output = self.run(environment, arguments);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{output:?}");
        assert!(error.contains(reason), "no \"{reason}\" in {error}");
    }

    fn terminal(&self, command: &str) -> Tty {
        let home = self.waf.path("home");
        let home = home.display();
        Tty::run(
            80,
            &format!("XDG_CONFIG_HOME='{home}' {BINARY} {command} {}", self.url),
        )
    }
}

/// Listens on `address`, with more settings of `admin.remote`.
fn launch(address: SocketAddr, settings: impl FnOnce(&std::path::Path) -> String) -> Waf {
    let waf = Waf::launch_with(
        |setup| {
            let settings = settings(&setup.directory);
            format!(", remote: {{listen: '{address}', names: [localhost], {settings}}}")
        },
        |setup| {
            format!(
                "apps: [{{name: shop, domains: [shop.test], upstreams: ['{}'], mode: block}}]\n\
                 {TRAVERSAL_RULE}",
                setup.upstream
            )
        },
    );
    let open = || std::net::TcpStream::connect(address).is_ok();
    assert!(eventually(open), "{}", waf.logs());
    assert!(eventually(|| waf.cli(&["user", "list"]).status.success()));
    waf
}

/// What `doctor` on the server says about the certificate.
fn fingerprint(waf: &Waf) -> String {
    let findings = waf.ask(&["doctor"]);
    let findings = findings.as_array().unwrap();
    let remote = findings
        .iter()
        .find(|finding| finding["title"] == "Remote access");
    let evidence = remote.unwrap()["evidence"].as_str().unwrap();
    evidence.rsplit(' ').next().unwrap().to_owned()
}

#[test]
fn programs_need_the_right_certificate_and_a_token() {
    let [address] = free_addresses();
    let waf = launch(address, |_| String::new());
    let url = format!("https://localhost:{}", address.port());
    let visitor = Visitor { waf: &waf, url };
    let list = ["app", "list", "--json"];
    assert!(waf.logs().contains(&fingerprint(&waf)), "{}", waf.logs());
    let trust = format!("RAKITRA_WAF_FINGERPRINT={}", fingerprint(&waf));
    let wrong = format!("RAKITRA_WAF_FINGERPRINT={}", "ab".repeat(32));
    let created = waf.ask(&[
        "token",
        "add",
        "ci",
        "--scope",
        "apps:read",
        "--expires",
        "30d",
    ]);
    let token = format!("RAKITRA_WAF_TOKEN={}", created["token"].as_str().unwrap());

    visitor.refused(&[&token], &list, "not trusted");
    visitor.refused(
        &[&token, &wrong],
        &list,
        "differs from the saved fingerprint",
    );
    visitor.refused(&[&trust], &list, "sign in first. Run `rakitra-waf login");
    visitor.refused(&[&trust, "RAKITRA_WAF_TOKEN=rkt_x"], &list, "is not valid");
    visitor.refused(&["RAKITRA_WAF_SERVER=http://localhost"], &list, "https://");

    let output = visitor.run(&[&trust, &token], &list);
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("shop"));
    // The token has no more rights than on the server, and the log knows where it came from.
    let mode = ["app", "mode", "shop", "detect", "--yes"];
    visitor.refused(&[&trust, &token], &mode, "lacks the");
    let denied = &waf.ask(&["audit"])[0];
    assert_eq!(denied["actor"], "token ci", "{denied}");
    assert_eq!(denied["interface"], "cli");
    assert_eq!(denied["address"], "127.0.0.1");
    // A flag means this computer, whatever the environment says.
    let socket = waf.socket();
    let local = visitor.run(&[], &["app", "list", "--socket", socket.to_str().unwrap()]);
    assert!(local.status.success(), "{local:?}");
}

#[test]
fn a_person_logs_in_with_a_code() {
    let [address] = free_addresses();
    let waf = launch(address, |_| String::new());
    let url = format!("https://localhost:{}", address.port());
    let visitor = Visitor { waf: &waf, url };
    let (_, account) = enroll(&waf);
    let code = |index: usize| account["recovery_codes"][index].as_str().unwrap();

    let mut tty = visitor.terminal("login");
    tty.sees(&fingerprint(&waf)[..40]).sees("Type yes");
    tty.press("yes\r", "Email:");
    tty.press("ana@shop.test\r", "Password:");
    tty.press("completely wrong\r", "Refused:");
    tty.press("ana@shop.test\r", "");
    assert!(eventually(|| tty.text().matches("Password:").count() == 2));
    tty.press(&format!("{PASSWORD}\r"), "6-digit code");
    tty.press(&format!("{}\r", code(0)), "Signed in to https://localhost");
    assert!(!tty.text().contains(PASSWORD));

    // The certificate and the session were remembered.
    let change = [
        "app",
        "mode",
        "shop",
        "detect",
        "--yes",
        "--accept-loosening",
    ];
    let output = visitor.run(&[], &change);
    assert!(output.status.success(), "{output:?}");
    let changed = &waf.ask(&["audit"])[0];
    assert_eq!(changed["actor"], "ana@shop.test", "{changed}");
    assert_eq!(changed["interface"], "cli");
    let tty = visitor.terminal("tui --server");
    tty.sees("● Online").sees("ana@shop.test (admin)");
    drop(tty);

    let output = visitor.run(&[], &["logout", &visitor.url]);
    assert!(output.status.success(), "{output:?}");
    visitor.refused(&[], &["app", "list"], "sign in first");

    // The TUI asks by itself.
    let mut tty = visitor.terminal("tui --server");
    tty.sees("MFA code");
    tty.press("\r", "Email is required");
    tty.press(
        &format!("ana@shop.test\t{PASSWORD}\t{}\r", code(0)),
        "wrong or already used code",
    );
    assert!(!tty.text().contains(PASSWORD));
    tty.press(&format!("\u{15}{}\r", code(1)), "ana@shop.test (admin)");
    tty.press("2", "shop.test");
    // And again when the session is ended on the server.
    waf.ask(&["user", "reset", "ana@shop.test"]);
    tty.sees("MFA code");
}

#[test]
fn browsers_get_the_panel_only_over_tls_and_by_its_name() {
    let authority = Authority::new();
    let [address] = free_addresses();
    let waf = launch(address, |directory| {
        let (certificate, key) = authority.issue(directory, "panel", &["localhost"]);
        format!(
            "certificate: '{}', key: '{}', allow: [127.0.0.0/8]",
            certificate.display(),
            key.display()
        )
    });
    let ask = |host: &str, path: &str| {
        let stream = authority
            .connect(address, "localhost", Client::default())
            .unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        exchange(stream, request.as_bytes())
    };
    let host = format!("localhost:{}", address.port());
    assert!(ask(&host, "/api/v1/health").starts_with("HTTP/1.1 200"));
    assert!(ask(&host, "/api/v1/apps").starts_with("HTTP/1.1 401"));
    assert!(ask("evil.test", "/api/v1/health").starts_with("HTTP/1.1 421"));
    assert!(ask("127.0.0.1", "/api/v1/health").starts_with("HTTP/1.1 421"));

    let old = Client {
        max_version: Some(SslVersion::TLS1_1),
        ..Client::default()
    };
    assert!(authority.connect(address, "localhost", old).is_err());
    let plain = std::net::TcpStream::connect(address).unwrap();
    let plain = exchange(plain, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(!plain.contains("HTTP/1.1 200"), "{plain}");

    // An authority that this computer trusts is enough, without a fingerprint.
    let url = format!("https://{host}");
    let visitor = Visitor { waf: &waf, url };
    let trust = authority.write(&waf.path(""));
    let trust = format!("SSL_CERT_FILE={}", trust.display());
    let output = visitor.run(&[&trust], &["status"]);
    assert!(output.status.success(), "{output:?}");
    visitor.refused(&[], &["status"], "not trusted");
    // Not for another name.
    let other = format!("RAKITRA_WAF_SERVER=https://127.0.0.1:{}", address.port());
    visitor.refused(&[&trust, &other], &["status"], "not trusted");
}

#[test]
fn other_addresses_do_not_get_an_answer() {
    let [address] = free_addresses();
    let mut waf = launch(address, |_| "allow: [203.0.113.0/24]".into());
    let stream = std::net::TcpStream::connect(address).unwrap();
    assert_eq!(exchange(stream, b"hello"), "");
    // Waiting connections do not keep the server from stopping.
    let idle = std::net::TcpStream::connect(address).unwrap();
    waf.stop();
    drop(idle);
}

#[test]
fn one_command_opens_and_closes_the_panel() {
    let [address] = free_addresses();
    let waf = Waf::launch(|setup| {
        format!(
            "apps: [{{name: shop, domains: [shop.test], upstreams: ['{}'], mode: block}}]\n\
             {TRAVERSAL_RULE}",
            setup.upstream
        )
    });
    assert!(eventually(|| waf
        .cli(&["panel", "status"])
        .status
        .success()));
    let listen = address.to_string();
    let open = |more: &[&str]| {
        let mut arguments = vec!["panel", "open", "waf.shop.test", "--listen", &listen];
        arguments.extend(more);
        waf.cli(&arguments)
    };
    let refused = open(&["--yes"]);
    let error = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(error.contains("accept the terms"), "{error}");

    let agreed = ["--accept-terms", "--allow", "127.0.0.1", "--yes"];
    let done = open(&agreed);
    assert!(done.status.success(), "{done:?}");
    let yaml = std::fs::read_to_string(waf.config()).unwrap();
    assert!(yaml.contains("waf.shop.test"), "{yaml}");
    let status = waf.ask(&["panel", "status"]);
    let url = format!("https://waf.shop.test:{}", address.port());
    assert_eq!(status["urls"][0], url, "{status}");
    assert_eq!(status["allow"][0], "127.0.0.1/32");
    assert_eq!(status["acme"], true);

    assert!(waf.cli(&["panel", "close", "--yes"]).status.success());
    let status = String::from_utf8(waf.cli(&["panel", "status"]).stdout).unwrap();
    assert!(status.starts_with("Closed"), "{status}");
}

/// The answer to a request for the panel at the address of the proxy.
fn ask_proxy(
    waf: &Waf,
    authority: &Authority,
    options: Client,
    server: &str,
    host: &str,
) -> String {
    let stream = match authority.connect(waf.tls, server, options) {
        Ok(stream) => stream,
        Err(error) => return error,
    };
    let request = format!(
        "GET /api/v1/health HTTP/1.1\r\nHost: {host}\r\nX-Rakitra-Waf-Client: 203.0.113.9\r\n\
         Connection: close\r\n\r\n"
    );
    exchange(stream, request.as_bytes())
}

#[test]
fn the_panel_shares_the_address_of_the_proxy() {
    let authority = Authority::new();
    let waf = Waf::launch(|setup| {
        let (shop, shop_key) = authority.issue(&setup.directory, "shop", &["shop.test"]);
        format!(
            "apps: [{{name: shop, domains: [shop.test], upstreams: ['{}'], mode: block, \
             tls: {{certificate: '{}', key: '{}'}}}}]\n{TRAVERSAL_RULE}",
            setup.upstream,
            shop.display(),
            shop_key.display()
        )
    });
    let ask =
        |server: &str, host: &str| ask_proxy(&waf, &authority, Client::default(), server, host);
    let host = format!("localhost:{}", waf.tls.port());
    assert!(!ask("localhost", &host).starts_with("HTTP"));

    // Without an address, and without a restart. The server makes a certificate first.
    let open = |allow: &str| {
        let arguments = ["panel", "open", "localhost", "--own-certificate", "--yes"];
        let more = ["--accept-loosening", "--allow", allow];
        let done = waf.cli(&[&arguments[..], &more[..]].concat());
        assert!(done.status.success(), "{done:?}");
        let said = String::from_utf8_lossy(&done.stdout).into_owned()
            + &String::from_utf8_lossy(&done.stderr);
        assert!(!said.contains("restart"), "{said}");
    };
    open("127.0.0.1");
    assert!(eventually(
        || waf.ask(&["panel", "status"])["error"].is_null()
    ));
    let status = waf.ask(&["panel", "status"]);
    assert_eq!(status["listen"], waf.tls.to_string(), "{status}");
    assert_eq!(status["urls"][0], format!("https://{host}"));
    assert_eq!(status["own_certificate"], true);
    let trusted = || {
        let status = waf.ask(&["panel", "status"]);
        format!(
            "RAKITRA_WAF_FINGERPRINT={}",
            status["fingerprint"].as_str().unwrap()
        )
    };
    let trust = trusted();
    let visitor = Visitor {
        waf: &waf,
        url: format!("https://{host}"),
    };
    assert!(
        eventually(|| visitor.run(&[&trust], &["status"]).status.success()),
        "{:?}\n{}",
        visitor.run(&[&trust], &["status"]),
        waf.logs()
    );

    // A certificate of a known authority, which the server picks up.
    let (chain, key) = authority.issue(&waf.path(""), "panel", &["localhost"]);
    let yaml = std::fs::read_to_string(waf.config()).unwrap();
    let remote = Config::parse(&yaml).unwrap().admin.remote.unwrap();
    let new = edit_remote(
        &yaml,
        Some(&RemoteConfig {
            certificate: Some(chain),
            key: Some(key),
            ..remote
        }),
    );
    std::fs::write(waf.config(), new.unwrap()).unwrap();
    assert!(waf.cli(&["reload"]).status.success());
    let works = || ask("localhost", &host).starts_with("HTTP/1.1 200");
    assert!(
        eventually(works),
        "{}\n{}",
        ask("localhost", &host),
        waf.logs()
    );

    // A connection for one name is no use for another, and the application stays as it was.
    assert!(ask("localhost", "shop.test").starts_with("HTTP/1.1 421"));
    assert!(ask("shop.test", &host).starts_with("HTTP/1.1 421"));
    assert!(!ask("shop.test", "shop.test").starts_with("HTTP/1.1 421"));
    // Without TLS there is only the way to the same page with it.
    let plain = std::net::TcpStream::connect(waf.proxy).unwrap();
    let request = b"GET /login HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let answer = exchange(plain, request);
    assert!(answer.starts_with("HTTP/1.1 307"), "{answer}");
    assert!(
        answer.contains(&format!("https://{host}/login")),
        "{answer}"
    );

    // The audit log has the address of the visitor, not one that the visitor made up.
    let token = waf.ask(&[
        "token",
        "add",
        "ci",
        "--scope",
        "apps:read",
        "--expires",
        "30d",
    ]);
    let token = format!("RAKITRA_WAF_TOKEN={}", token["token"].as_str().unwrap());
    let trust = trusted();
    let mode = ["app", "mode", "shop", "detect", "--yes"];
    visitor.refused(&[&trust, &token], &mode, "lacks the");
    assert_eq!(waf.ask(&["audit"])[0]["address"], "127.0.0.1");

    // Others are told which address was not let in, at once.
    open("203.0.113.0/24");
    let refused = || {
        let answer = ask("localhost", &host);
        answer.starts_with("HTTP/1.1 403") && answer.contains("Your address 127.0.0.1")
    };
    assert!(eventually(refused), "{}", ask("localhost", &host));
    assert!(waf.cli(&["panel", "close", "--yes"]).status.success());
    assert!(!ask("localhost", &host).starts_with("HTTP"));
}
