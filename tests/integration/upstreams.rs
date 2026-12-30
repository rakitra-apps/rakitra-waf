// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{Read, Write};

use crate::harness::{Upstream, Waf, connect, eventually, free_addresses};

#[test]
fn an_unreachable_upstream_is_skipped() {
    let [closed] = free_addresses();
    let waf = Waf::launch(|setup| {
        let upstream = setup.upstream;
        format!("apps: [{{name: a, domains: [a.test], upstreams: ['{closed}', '{upstream}']}}]")
    });
    for _ in 0..6 {
        assert!(waf.get("a.test", "/", "").starts_with("HTTP/1.1 200"));
    }
}

#[test]
fn health_checks_switch_to_the_backup() {
    let backup = Upstream::start("backup");
    let [closed] = free_addresses();
    let waf = Waf::launch(|_| {
        format!(
            "apps: [{{name: a, domains: [a.test], \
             upstreams: ['{closed}', {{address: '{}', backup: true}}], \
             health_check: {{path: /health, interval_seconds: 1, timeout_seconds: 1, failures: 2}}}}]",
            backup.address
        )
    });
    let list = || String::from_utf8(waf.cli(&["app", "list"]).stdout).unwrap();
    assert!(
        eventually(|| list().contains(&format!("{closed}  ✕ failing"))),
        "{}",
        list()
    );
    assert!(
        list().contains(&format!("{}  ✓ healthy  backup", backup.address)),
        "{}",
        list()
    );
    assert!(waf.get("a.test", "/", "").contains("upstream=backup"));
    assert!(
        backup
            .received()
            .iter()
            .any(|request| request.starts_with("GET /health"))
    );

    // The upstream comes back on the same address.
    let listener = std::net::TcpListener::bind(closed).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0; 4096]);
            let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
        }
    });
    assert!(
        eventually(|| list().contains(&format!("{closed}  ✓ healthy"))),
        "{}",
        list()
    );
    assert!(waf.get("a.test", "/", "").starts_with("HTTP/1.1 204"));
}

#[test]
fn only_trusted_proxies_can_name_the_client() {
    let waf = Waf::launch(|setup| {
        let upstream = setup.upstream;
        format!(
            "apps:\n\
             - {{name: a, domains: [a.test], upstreams: ['{upstream}'], \
             client_ip: {{trusted_proxies: [127.0.0.0/8]}}}}\n\
             - {{name: b, domains: [b.test], upstreams: ['{upstream}']}}"
        )
    });
    let headers = "X-Forwarded-For: 6.6.6.6, 203.0.113.9\r\nX-Forwarded-Proto: https\r\n\
                   X_Real_IP: 6.6.6.6\r\nCF-Connecting-IP: 6.6.6.6\r\n";
    let trusted = waf.get("a.test", "/", headers).to_lowercase();
    assert!(
        trusted.contains("x-forwarded-for: 203.0.113.9\r\n"),
        "{trusted}"
    );
    assert!(
        trusted.contains("x-forwarded-proto: https\r\n"),
        "{trusted}"
    );
    let untrusted = waf.get("b.test", "/", headers).to_lowercase();
    assert!(
        untrusted.contains("x-forwarded-for: 127.0.0.1\r\n"),
        "{untrusted}"
    );
    assert!(
        untrusted.contains("x-forwarded-proto: http\r\n"),
        "{untrusted}"
    );
    // What docs/configuration/visitor-information.md promises about the other headers.
    let others = "User-Agent: Browser/1\r\nForwarded: for=6.6.6.6\r\nX-Forwarded-Host: evil.test\r\n\
                  X-Forwarded-Port: 6666\r\nCookie: rakitra_x=1; cart=7\r\n";
    let passed_on = waf.get("b.test", "/", others).to_lowercase();
    for expected in [
        "\nhost: b.test\r\n",
        "x-forwarded-host: b.test\r\n",
        "user-agent: browser/1\r\n",
        "cookie: cart=7\r\n",
    ] {
        assert!(passed_on.contains(expected), "{expected}: {passed_on}");
    }
    for removed in ["evil.test", "6666", "rakitra_x", "x-real-ip"] {
        assert!(!passed_on.contains(removed), "{removed}: {passed_on}");
    }
    assert!(!(trusted + &untrusted + &passed_on).contains("6.6.6.6"));
}

const UPGRADE: &str = "GET /ws HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade\r\n\
                       Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                       Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";

fn websocket(allowed: bool) -> Waf {
    Waf::launch(|setup| {
        let upstream = setup.upstream;
        format!(
            "apps: [{{name: a, domains: [a.test], upstreams: ['{upstream}'], websocket: {allowed}}}]"
        )
    })
}

#[test]
fn websocket_connections_pass_through() {
    let waf = websocket(true);
    let mut stream = connect(waf.proxy);
    stream.write_all(UPGRADE.as_bytes()).unwrap();
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 101"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    for message in [&b"\x81\x04ping"[..], b"\x81\x04pong"] {
        stream.write_all(message).unwrap();
        let mut answer = [0; 6];
        stream.read_exact(&mut answer).unwrap();
        assert_eq!(answer, message);
    }
}

#[test]
fn other_upgrades_do_not_become_tunnels() {
    let waf = websocket(false);
    let response = crate::harness::exchange(connect(waf.proxy), UPGRADE.as_bytes());
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");

    let headers = "Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\
                   Connection: Upgrade, HTTP2-Settings\r\n";
    let response = waf.get("a.test", "/", headers).to_lowercase();
    assert!(response.starts_with("http/1.1 200"), "{response}");
    assert!(
        !response.contains("h2c") && !response.contains("http2-settings"),
        "{response}"
    );
}
