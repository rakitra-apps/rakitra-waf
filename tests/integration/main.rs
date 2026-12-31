// SPDX-License-Identifier: AGPL-3.0-only
//! Runs the real binary against a local upstream.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod access;
mod accounts;
mod acme;
mod advisor;
mod apps;
mod backup;
mod bot;
mod certificates;
mod cluster;
mod data;
mod dns;
mod harness;
mod incidents;
mod inspection;
mod integrations;
mod protocols;
mod providers;
mod reload;
mod remote;
mod rules;
mod safety;
mod scale;
mod smuggling;
mod statistics;
mod streams;
mod tls;
mod tui;
mod update;
mod upstreams;
mod visitors;

use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

use harness::{BINARY, Waf};

#[test]
fn forwards_ordinary_requests() {
    let waf = Waf::start("block");
    let response = waf.get(
        "shop.test",
        "/products?id=7",
        "X-Forwarded-For: 6.6.6.6\r\n",
    );
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    // The upstream echoes the request it received.
    assert!(
        response.contains("GET /products?id=7 HTTP/1.1"),
        "{response}"
    );
    assert!(
        !response.contains("6.6.6.6"),
        "spoofed client address was forwarded: {response}"
    );
    assert!(
        response
            .to_lowercase()
            .contains("x-forwarded-for: 127.0.0.1"),
        "{response}"
    );
}

#[test]
fn blocks_traversal_with_a_reportable_id() {
    let waf = Waf::start("block");
    for target in [
        "/a/%2e%2e/%2e%2e/etc/passwd",
        "/download?file=../../etc/passwd",
    ] {
        let response = waf.get("shop.test", target, "");
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert!(
            response.contains("Block ID</dt><dd><code>RKT-"),
            "{response}"
        );
        assert!(
            !response.contains("traversal"),
            "rule details leaked: {response}"
        );
    }
    let json = waf.get("shop.test", "/../x", "Accept: application/json\r\n");
    assert!(
        json.contains(r#"{"error":"request_rejected","id":"RKT-"#),
        "{json}"
    );
    assert_eq!(waf.upstream_requests(), 0);
}

#[test]
fn detect_mode_records_without_blocking() {
    let mut waf = Waf::start("detect");
    let response = waf.get("shop.test", "/download?file=../../etc/passwd", "");
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let logs = waf.stop();
    assert!(logs.contains(r#""action":"flagged""#), "{logs}");
    assert!(logs.contains("traversal-001 query:file"), "{logs}");
}

#[test]
fn rejects_unknown_and_ambiguous_hosts() {
    let waf = Waf::start("block");
    assert!(waf.get("other.test", "/", "").starts_with("HTTP/1.1 421"));
    assert!(
        waf.get("shop.test", "/", "Host: other.test\r\n")
            .starts_with("HTTP/1.1 400")
    );
    assert_eq!(waf.upstream_requests(), 0);
}

#[test]
fn logs_do_not_contain_secrets() {
    let mut waf = Waf::start("block");
    let headers = "Cookie: session=SECRET1\r\nAuthorization: Bearer SECRET2\r\n";
    let blocked = waf.get("shop.test", "/a/../b?token=SECRET3&f=..%2Fbiasa", headers);
    assert!(blocked.starts_with("HTTP/1.1 403"), "{blocked}");
    // An unreachable upstream makes Pingora write its own error log.
    let failed = waf.get("down.test", "/login?password=SECRET5", headers);
    assert!(failed.starts_with("HTTP/1.1 502"), "{failed}");
    let logs = waf.stop();
    assert!(
        logs.contains("/login"),
        "expected a log line about the failed upstream: {logs}"
    );
    assert!(!logs.contains("SECRET"), "{logs}");
    assert!(logs.contains("token=***&f=..%2Fbiasa"), "{logs}");
}

#[test]
fn status_uses_the_private_socket() {
    let waf = Waf::start("block");
    let mode = std::fs::metadata(waf.socket())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    let output = Command::new(BINARY)
        .args(["status", "--json", "--socket"])
        .arg(waf.socket())
        .output();
    let output = output.unwrap();
    assert!(output.status.success());
    let health: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(health["status"], "ok");
    assert_eq!(health["apps"], 2);
}

#[test]
fn the_panel_can_be_turned_off() {
    let mut waf = Waf::start("block");
    assert!(std::net::TcpStream::connect(waf.panel).is_ok());
    waf.edit_config("admin: {", "admin: {web_ui: false, ");
    waf.restart();
    assert!(std::net::TcpStream::connect(waf.panel).is_err());
    // Everything else goes on, and the command line still works.
    assert!(waf.get("shop.test", "/", "").starts_with("HTTP/1.1 200"));
    assert!(waf.cli(&["app", "list"]).status.success());
}

#[test]
fn panel_only_answers_local_names() {
    let waf = Waf::start("block");
    let local = waf.panel_get("localhost", "/api/v1/health");
    assert!(local.starts_with("HTTP/1.1 200"), "{local}");
    assert!(local.contains("content-security-policy"), "{local}");
    let rebinding = waf.panel_get("evil.example", "/api/v1/health");
    assert!(rebinding.starts_with("HTTP/1.1 421"), "{rebinding}");
    assert!(
        waf.panel_get("localhost", "/api/v1/nope")
            .starts_with("HTTP/1.1 404")
    );
}

#[test]
fn names_the_port_that_is_in_use() {
    let waf = Waf::start("block");
    let output = Command::new(BINARY)
        .args(["run", "--config"])
        .arg(waf.config())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains(&format!("port {}", waf.proxy_port())),
        "{error}"
    );
}

#[test]
fn config_check_reports_problems() {
    let directory = harness::temporary_directory();
    let path = directory.join("broken.yaml");
    std::fs::write(&path, "version: 1\nproxy: {listen: []}\n").unwrap();
    let output = Command::new(BINARY)
        .args(["config", "check", "--json", "--config"])
        .arg(&path)
        .output();
    let output = output.unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["valid"], false);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn a_failed_connection_says_why_once() {
    let output = Command::new(BINARY)
        .args(["status", "--socket", "/does/not/exist"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let message = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        message.matches("No such file or directory").count(),
        1,
        "{message}"
    );
}

/// As with `rakitra-waf completions bash | head`.
#[test]
fn nobody_has_to_read_all_of_the_completions() {
    let mut process = Command::new(BINARY)
        .args(["completions", "bash"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(process.stdout.take());
    let output = process.wait_with_output().unwrap();
    let message = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{message}");
}
