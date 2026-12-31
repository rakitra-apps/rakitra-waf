// SPDX-License-Identifier: AGPL-3.0-only
//! Runs against Pebble, the test server of Let's Encrypt:
//!
//! ```sh
//! go install github.com/letsencrypt/pebble/v2/cmd/pebble@v2.10.3
//! go install github.com/letsencrypt/pebble/v2/cmd/pebble-challtestsrv@v2.10.3
//! RAKITRA_WAF_TEST_PEBBLE=$(go env GOPATH)/bin cargo test -p rakitra-waf -- --ignored
//! ```

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use openssl::x509::X509;

use crate::certificates::Authority;
use crate::dns::Cloudflare;
use crate::harness::{Setup, Waf, connect, eventually, exchange, free_addresses};

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn served_certificate(waf: &Waf) -> Option<X509> {
    certificate_at(waf.tls, "shop.test")
}

/// Whether an authority made it, and not the server itself.
fn is_issued(certificate: &X509) -> bool {
    certificate.issued(certificate) != openssl::x509::X509VerifyResult::OK
}

fn certificate_at(address: SocketAddr, name: &str) -> Option<X509> {
    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    // Pebble makes up a new root each time. The names are checked below instead.
    connector.set_verify(SslVerifyMode::NONE);
    let stream = connector.build().connect(name, connect(address)).ok()?;
    stream.ssl().peer_certificate()
}

/// Addresses of the test server and of its DNS server.
struct Pebble {
    directory: SocketAddr,
    dns: SocketAddr,
    /// Where the DNS server is told about records.
    records: SocketAddr,
}

impl Pebble {
    fn new() -> Self {
        let [directory, dns, records] = free_addresses();
        Self {
            directory,
            dns,
            records,
        }
    }

    /// Starts both, and returns the authority to trust.
    fn run(&self, setup: &Setup, processes: &mut Vec<Process>) -> PathBuf {
        let tools = PathBuf::from(std::env::var_os("RAKITRA_WAF_TEST_PEBBLE").unwrap());
        let [management] = free_addresses();
        let authority = Authority::new();
        let ca = authority.write(&setup.directory);
        let (certificate, key) = authority.issue(&setup.directory, "pebble", &["localhost"]);
        let config = serde_json::json!({ "pebble": {
            "listenAddress": self.directory.to_string(),
            "managementListenAddress": management.to_string(),
            "certificate": certificate,
            "privateKey": key,
            "httpPort": setup.proxy.port(),
            "tlsPort": 1,
            "profiles": { "default": { "description": "", "validityPeriod": 7_776_000 } },
        }});
        let path = setup.directory.join("pebble.json");
        std::fs::write(&path, config.to_string()).unwrap();
        let dns = self.dns.to_string();
        let mut dns_server = Command::new(tools.join("pebble-challtestsrv"));
        dns_server.args(["-defaultIPv4", "127.0.0.1", "-defaultIPv6", ""]);
        for unused in ["-http01", "-https01", "-tlsalpn01", "-doh"] {
            dns_server.args([unused, ""]);
        }
        dns_server.args(["-management", &self.records.to_string()]);
        dns_server.args(["-dnsserver", &dns]);
        let mut pebble = Command::new(tools.join("pebble"));
        pebble.arg("-config").arg(&path).args(["-dnsserver", &dns]);
        pebble.env("PEBBLE_VA_NOSLEEP", "1");
        for command in [&mut dns_server, &mut pebble] {
            let child = command.stdout(Stdio::null()).stderr(Stdio::null()).spawn();
            processes.push(Process(child.unwrap()));
        }
        let open = |address| std::net::TcpStream::connect(address).is_ok();
        assert!(eventually(|| open(self.directory) && open(self.records)));
        ca
    }
}

#[test]
#[ignore = "needs Pebble, see the top of this file"]
fn obtains_and_keeps_a_certificate() {
    let pebble = Pebble::new();
    let mut processes = Vec::new();
    let [panel] = free_addresses();
    let remote = format!(", remote: {{listen: '{panel}', names: [waf.test], acme: true}}");
    let waf = Waf::launch_with(
        |_| remote,
        |setup| {
            let ca = pebble.run(setup, &mut processes);
            format!(
                "acme: {{accept_terms: true, directory: 'https://localhost:{}/dir', ca: '{}', \
             storage: '{}'}}\n\
             storage: {{path: '{}'}}\n\
             apps: [{{name: shop, domains: [shop.test, www.shop.test], upstreams: ['{}'], \
             tls: {{acme: true}}}}]",
                pebble.directory.port(),
                ca.display(),
                setup.directory.join("acme").display(),
                setup.directory.join("data/waf.db").display(),
                setup.upstream
            )
        },
    );

    // Until there is a certificate, the site stays reachable over HTTP, and over HTTPS for a CDN.
    assert!(waf.get("shop.test", "/", "").starts_with("HTTP/1.1 200"));

    let list = || String::from_utf8(waf.cli(&["app", "list"]).stdout).unwrap();
    assert!(
        eventually(|| served_certificate(&waf).as_ref().is_some_and(is_issued)),
        "{}\n{}",
        list(),
        waf.logs()
    );
    let certificate = served_certificate(&waf).unwrap();
    let names = certificate.subject_alt_names().unwrap();
    let names: Vec<_> = names.iter().filter_map(|name| name.dnsname()).collect();
    assert_eq!(names, ["shop.test", "www.shop.test"]);
    assert!(
        list().contains("valid for 89 days") || list().contains("valid for 90 days"),
        "{}",
        list()
    );
    assert!(waf.get("shop.test", "/", "").starts_with("HTTP/1.1 308"));

    let stored = waf.config().with_file_name("acme");
    assert_eq!(
        std::fs::metadata(&stored).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let file = std::fs::metadata(stored.join("shop.pem")).unwrap();
    assert_eq!(file.permissions().mode() & 0o777, 0o600);

    // The panel starts with its own certificate, and takes the issued one within a minute.
    let issued = || is_issued(&certificate_at(panel, "waf.test").unwrap());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    while !issued() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    let status = String::from_utf8(waf.cli(&["panel", "status"]).stdout).unwrap();
    assert!(issued(), "{status}\n{}", waf.logs());
    assert!(status.contains("from Let's Encrypt"), "{status}");

    // The stored certificate is used again instead of ordering a new one.
    assert!(waf.cli(&["reload"]).status.success());
    std::thread::sleep(std::time::Duration::from_secs(3));
    let after = served_certificate(&waf).unwrap();
    assert_eq!(after.to_der().unwrap(), certificate.to_der().unwrap());

    let request = b"GET /.well-known/acme-challenge/../../x HTTP/1.1\r\nHost: shop.test\r\n\r\n";
    assert!(exchange(connect(waf.proxy), request).starts_with("HTTP/1.1 308"));
}

#[test]
#[ignore = "needs Pebble, see the top of this file"]
fn proves_domains_with_dns() {
    let pebble = Pebble::new();
    let mut processes = Vec::new();
    let provider = Cloudflare::start();
    provider.tell(pebble.records);
    let waf = Waf::launch(|setup| {
        let ca = pebble.run(setup, &mut processes);
        format!(
            "{}
acme: {{accept_terms: true, directory: 'https://localhost:{}/dir', ca: '{}', storage: '{}'}}
storage: {{path: '{}'}}
apps:
- {{name: shop, domains: [shop.test, '*.shop.test'], upstreams: ['{upstream}'], tls: {{acme: true}}}}
- {{name: exact, domains: [exact.shop.test], upstreams: ['{upstream}']}}",
            provider.config(&setup.directory),
            pebble.directory.port(),
            ca.display(),
            setup.directory.join("acme").display(),
            setup.directory.join("data/waf.db").display(),
            upstream = setup.upstream,
        )
    });
    // The records get some time to spread.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    let issued = || certificate_at(waf.tls, "any.shop.test").filter(is_issued);
    while issued().is_none() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    let certificate = issued().unwrap_or_else(|| panic!("{}", waf.logs()));
    let names = certificate.subject_alt_names().unwrap();
    let mut names: Vec<_> = names.iter().filter_map(|name| name.dnsname()).collect();
    names.sort_unstable();
    assert_eq!(names, ["*.shop.test", "shop.test"]);

    let proofs = provider.proofs();
    assert_eq!(proofs.len(), 2, "{proofs:?}");
    let name = "_acme-challenge.shop.test";
    assert!(proofs.iter().all(|(proof, _)| proof == name), "{proofs:?}");
    assert!(!provider.has_txt(), "a proof was left behind");
}

#[test]
#[ignore = "needs Pebble, see the top of this file"]
fn leaves_no_proof_after_a_failure() {
    let pebble = Pebble::new();
    let mut processes = Vec::new();
    // Its records never reach the DNS server.
    let provider = Cloudflare::start();
    let mut waf = Waf::launch(|setup| {
        let ca = pebble.run(setup, &mut processes);
        format!(
            "{}
acme: {{accept_terms: true, challenge: dns, directory: 'https://localhost:{}/dir', ca: '{}', storage: '{}'}}
storage: {{path: '{}'}}
apps: [{{name: shop, domains: [shop.test], upstreams: ['{}'], tls: {{acme: true}}}}]",
            provider.config(&setup.directory),
            pebble.directory.port(),
            ca.display(),
            setup.directory.join("acme").display(),
            setup.directory.join("data/waf.db").display(),
            setup.upstream,
        )
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    let failed = || waf.logs().contains("with DNS records");
    while !failed() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    assert!(failed(), "{}", waf.logs());
    assert_eq!(provider.proofs().len(), 1);
    assert!(!provider.has_txt(), "a proof was left behind");
    assert!(!waf.stop().contains(crate::dns::TOKEN));
}
