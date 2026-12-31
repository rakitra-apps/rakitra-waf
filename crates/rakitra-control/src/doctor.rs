// SPDX-License-Identifier: AGPL-3.0-only
//! Looks for ways around the protection (EZ-01). Every finding says what was seen, and what it
//! does not prove. Nothing is changed.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use rakitra_client::{App, Finding};
use rakitra_rules::{AppConfig, Config, ModeName, OnEngineError, UpstreamAddress};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::manager::date;
use crate::store::{DAY, Store, now};

const WAIT: Duration = Duration::from_secs(2);
/// Recorded requests that are looked at.
const SAMPLE: u32 = 1000;

pub(crate) async fn examine(
    config: &Config,
    path: &Path,
    apps: &[App],
    store: Option<&Store>,
    dropped: u64,
    vpn_error: Option<String>,
    more: Vec<Finding>,
) -> Vec<Finding> {
    let mut findings = more;
    let own = own_addresses();
    for app in &config.apps {
        let status = apps.iter().find(|item| item.name == app.name);
        let (origin, network) = tokio::join!(origin(app, &own), client_address(app, store));
        let list = [
            origin,
            network,
            tls(app, status),
            protection(app),
            detectors(config, app),
        ];
        findings.extend(list.into_iter().flatten().map(|finding| Finding {
            app: Some(app.name.clone()),
            ..finding
        }));
    }
    findings.extend(storage(config, store, dropped).await);
    findings.extend(files(config, path));
    findings.extend(remote(config));
    findings.extend(vpn(config, vpn_error));
    let order = |finding: &Finding| match finding.level.as_str() {
        "critical" => 0,
        "medium" => 1,
        "info" => 2,
        _ => 3,
    };
    findings.sort_by_key(order);
    findings
}

pub(crate) fn problem(
    level: &str,
    title: &str,
    evidence: String,
    impact: &str,
    fix: &str,
) -> Finding {
    Finding {
        level: level.into(),
        app: None,
        title: title.into(),
        evidence,
        impact: impact.into(),
        fix: fix.into(),
    }
}

fn fine(title: &str, evidence: impl Into<String>) -> Finding {
    problem("ok", title, evidence.into(), "", "")
}

/// Whether the application can be reached without passing Rakitra WAF.
async fn origin(app: &AppConfig, own: &[IpAddr]) -> Vec<Finding> {
    const IMPACT: &str = "An attacker who knows this address can bypass all protection.";
    let mut findings = Vec::new();
    let mut public = HashSet::new();
    for upstream in &app.upstreams {
        let Some(address) = UpstreamAddress::parse(&upstream.address) else {
            continue;
        };
        for ip in resolve(&address.host, address.port).await {
            if is_public(ip) {
                public.insert(ip);
                if opens(ip, address.port).await {
                    findings.push(problem(
                        "critical",
                        "The upstream uses a public address",
                        format!(
                            "{ip}:{} accepts connections from this server. From here there is no way to \
                             tell whether the firewall refuses other addresses.",
                            address.port
                        ),
                        IMPACT,
                        "Restrict that port in the firewall to the Rakitra WAF server's IP, or use a \
                         private network. Test with curl from an outside computer.",
                    ));
                }
            } else if ip.is_loopback() {
                for own in own {
                    if opens(*own, address.port).await {
                        let level = if is_public(*own) {
                            "critical"
                        } else {
                            "medium"
                        };
                        findings.push(problem(
                            level,
                            "The upstream is also open to the network",
                            format!(
                                "{} accepts connections",
                                SocketAddr::new(*own, address.port)
                            ),
                            IMPACT,
                            "Make the application listen on 127.0.0.1 only, or close \
                             port in the firewall.",
                        ));
                    }
                }
            }
        }
    }
    for domain in app.domains.iter().filter(|_| !public.is_empty()) {
        let direct = resolve(domain, 443).await;
        if direct.iter().any(|ip| public.contains(ip)) {
            findings.push(problem(
                "critical",
                "The domain points straight at the upstream",
                format!("DNS for {domain} contains the upstream address"),
                "Visitors of this domain do not pass through Rakitra WAF.",
                "Point DNS to the Rakitra WAF server's address.",
            ));
        }
    }
    if findings.is_empty() {
        findings.push(fine(
            "Upstream is not exposed",
            "No upstream on a public address accepts connections",
        ));
    }
    findings
}

/// Whether visitors can choose the address that rules and logs see.
async fn client_address(app: &AppConfig, store: Option<&Store>) -> Vec<Finding> {
    let sources = &app.client_ip;
    let header = sources.header.to_ascii_lowercase();
    let wide: Vec<_> = sources
        .trusted_proxies
        .iter()
        .filter(|network| {
            let length = network.prefix_len();
            // Cloudflare has networks of /13 and /29.
            length < if network.addr().is_ipv4() { 13 } else { 29 }
        })
        .map(ToString::to_string)
        .collect();
    if !wide.is_empty() {
        return vec![problem(
            "medium",
            "Client IP headers can be forged",
            format!("trusted_proxies {} is very wide", wide.join(", ")),
            "Anyone on that network can claim to be another IP and get past the IP lists.",
            "List only the addresses of the CDN or proxy actually in front of Rakitra WAF.",
        )];
    }
    if !sources.trusted_proxies.is_empty() {
        return vec![fine(
            "Client IP",
            format!("The {header} header is only accepted from trusted_proxies"),
        )];
    }
    // Without trusted proxies the header is ignored. That is safe, but wrong behind a CDN.
    let recordings = match store {
        Some(store) => {
            let since = now() - DAY;
            store
                .recordings(std::slice::from_ref(&app.name), since, i64::MAX, SAMPLE)
                .await
                .unwrap_or_default()
        }
        None => Vec::new(),
    };
    let forwarded = recordings
        .iter()
        .filter(|item| {
            let mut headers = item.request.headers.iter();
            headers.any(|(name, _)| name.eq_ignore_ascii_case(&header))
        })
        .count();
    let clients: HashSet<_> = recordings.iter().map(|item| &item.client).collect();
    if recordings.len() >= 50 && forwarded * 10 >= recordings.len() * 9 && clients.len() <= 5 {
        return vec![problem(
            "medium",
            "There seems to be a proxy that is not trusted yet",
            format!(
                "{forwarded} of {} requests carry {header}, and they all come from {} addresses",
                recordings.len(),
                clients.len()
            ),
            "All visitors look like a single IP. IP and country lists are useless.",
            "Put the address of the CDN or proxy in client_ip.trusted_proxies.",
        )];
    }
    vec![fine(
        "Client IP",
        "Forwarding headers from clients are ignored, so they cannot be forged",
    )]
}

fn tls(app: &AppConfig, status: Option<&App>) -> Vec<Finding> {
    let mut findings = Vec::new();
    match &app.tls {
        None => findings.push(problem(
            "medium",
            "No HTTPS",
            "This application has no tls section".into(),
            "Passwords and cookies can be read on the network, unless a proxy in front \
             handles HTTPS.",
            "Add tls with acme: true, or your own certificate.",
        )),
        Some(tls) => {
            if !tls.redirect {
                findings.push(problem(
                    "medium",
                    "HTTP is not redirected to HTTPS",
                    "tls.redirect: false".into(),
                    "Visitors who open http:// keep using an unencrypted connection.",
                    "Remove tls.redirect: false.",
                ));
            }
            if !tls.hsts {
                findings.push(problem(
                    "info",
                    "HSTS is not enabled",
                    "tls.hsts: false".into(),
                    "The first visit over http:// can still be intercepted.",
                    "Enable tls.hsts once HTTPS has proven stable.",
                ));
            }
            let certificate = status.and_then(|status| status.certificate.as_ref());
            let days = certificate.and_then(|certificate| certificate.days_left);
            match days {
                Some(days) if days < 0 => findings.push(expired("critical", "has expired")),
                Some(days) if days < 14 => {
                    findings.push(expired("medium", &format!("expires in {days} days")));
                }
                None => findings.push(expired("critical", "does not exist yet")),
                Some(_) => {}
            }
        }
    }
    let secure = app
        .upstreams
        .iter()
        .filter_map(|upstream| UpstreamAddress::parse(&upstream.address))
        .any(|address| address.tls);
    if secure && !app.upstream_tls.verify {
        findings.push(problem(
            "medium",
            "The upstream certificate is not verified",
            "upstream_tls.verify: false".into(),
            "Another server on the network can impersonate the application.",
            "Set upstream_tls.ca to the certificate's issuer, then remove verify: false.",
        ));
    }
    if findings.is_empty() {
        findings.push(fine(
            "TLS",
            "TLS 1.2 or later, redirect to HTTPS, HSTS enabled",
        ));
    }
    findings
}

fn expired(level: &str, evidence: &str) -> Finding {
    problem(
        level,
        "Certificate",
        format!("Certificate {evidence}"),
        "Browsers refuse to open a site when its certificate has ended or is missing.",
        "See `rakitra-waf app list` for the ACME error, or install a new certificate.",
    )
}

fn protection(app: &AppConfig) -> Vec<Finding> {
    let mut findings = Vec::new();
    match app.mode {
        ModeName::Off => findings.push(problem(
            "critical",
            "Protection is off",
            "mode: off".into(),
            "Requests are not inspected at all.",
            "Change the mode to detect or block.",
        )),
        ModeName::Detect => findings.push(problem(
            "info",
            "Attacks are only recorded",
            "mode: detect".into(),
            "Attacks still reach the application.",
            "See `rakitra-waf readiness`, then change the mode to block.",
        )),
        ModeName::Block => findings.push(fine("Mode", "Attacks are blocked")),
    }
    if app.on_engine_error == OnEngineError::Pass {
        findings.push(problem(
            "medium",
            "Requests pass when inspection fails",
            "on_engine_error: pass".into(),
            "An attacker can make inspection fail on purpose, for example with a heavy body.",
            "Remove on_engine_error: pass.",
        ));
    }
    findings
}

/// Block mode does nothing when no detector looks for attacks.
fn detectors(config: &Config, app: &AppConfig) -> Vec<Finding> {
    if app.mode == ModeName::Off || config.detects_attacks(Some(&app.name)) {
        return Vec::new();
    }
    vec![problem(
        "critical",
        "No attack detectors are active",
        "rules holds no detector for this application".into(),
        "Attacks such as SQL injection and XSS are not recognized, even in block mode.",
        "Copy the rules list from /usr/share/doc/rakitra-waf/example.yaml, then apply it.",
    )]
}

/// Who can reach the login page.
fn vpn(config: &Config, error: Option<String>) -> Vec<Finding> {
    let Some(vpn) = &config.admin.vpn else {
        return Vec::new();
    };
    if own_addresses().contains(&vpn.address) {
        return vec![problem(
            "critical",
            "The panel is open without TLS outside of the VPN",
            format!("{} leads to the internet", vpn.address),
            "Passwords can be read on the way.",
            "Set admin.vpn.address to the address of this server in the VPN, or remove admin.vpn.",
        )];
    }
    if let Some(error) = error {
        return vec![problem(
            "medium",
            "The panel cannot be opened in the VPN",
            format!("{}: {error}", vpn.address),
            "Only the other ways to the panel work.",
            "Turn on the VPN on this server, or correct admin.vpn.address. It is tried again every few \
             seconds.",
        )];
    }
    vec![fine(
        "Panel in the VPN",
        format!(
            "{}, for {} addresses or networks",
            vpn.address,
            vpn.allow.len()
        ),
    )]
}

fn remote(config: &Config) -> Vec<Finding> {
    const TITLE: &str = "Remote access";
    let Some(remote) = &config.admin.remote else {
        return vec![fine(
            TITLE,
            "Closed. The panel can only be opened on this server",
        )];
    };
    let mut findings = Vec::new();
    let listen = remote.listen;
    match crate::remote::inspect(config, remote) {
        Ok((info, own)) => {
            let kind = match (own, remote.acme) {
                (true, _) => "self-signed",
                (false, true) => "from Let's Encrypt",
                (false, false) => "from a file",
            };
            findings.push(fine(
                TITLE,
                format!(
                    "{listen}, certificate {kind}, SHA-256 fingerprint {}",
                    info.fingerprint
                ),
            ));
            if own && remote.acme {
                findings.push(problem(
                    "medium",
                    "The panel has no certificate from Let's Encrypt yet",
                    format!("Waiting for {}", remote.names.join(", ")),
                    "Browsers show a warning until it is there.",
                    "Point the domain to this server, directly or through a CDN, and open port 80. \
                     The log says why the last attempt failed. After a failure, the next attempt is at \
                     least 5 minutes later, or after a restart.",
                ));
            }
            if !own && info.days_left < 14 {
                findings.push(problem(
                    if info.days_left < 0 {
                        "critical"
                    } else {
                        "medium"
                    },
                    "The remote access certificate is about to expire",
                    format!("Days left: {}", info.days_left),
                    "Browsers and the CLI will refuse to connect.",
                    if remote.acme {
                        "Point the domain to this server and open port 80 to the internet. The \
                         log says why it was not renewed."
                    } else {
                        "Update the file in admin.remote.certificate. The new file is picked up \
                         within a minute."
                    },
                ));
            }
            if !info.uncovered.is_empty() {
                findings.push(problem(
                    "medium",
                    "The remote access certificate does not match",
                    format!("It is not valid for {}", info.uncovered.join(", ")),
                    "Browsers and the CLI will refuse to connect through that name.",
                    "Use a certificate that covers every name in admin.remote.names.",
                ));
            }
        }
        Err(error) => findings.push(problem(
            "medium",
            "The remote access certificate cannot be used",
            error,
            "Remote access is still using the old certificate, and will not be able to start after \
             the service stops.",
            "Fix the certificate and key files in admin.remote. New files are picked up within a \
             minute. If remote access has never started, restart the service.",
        )),
    }
    if remote.allow.is_empty() && !listen.ip().is_loopback() {
        findings.push(problem(
            "medium",
            "The panel sign-in page is open to every address",
            format!("{listen} without admin.remote.allow"),
            "Anyone who can reach this port can try to sign in, and can delay your account by \
             entering wrong passwords on purpose.",
            "Set admin.remote.allow to your office or VPN IPs, or restrict the port in the firewall.",
        ));
    }
    findings
}

async fn storage(config: &Config, store: Option<&Store>, dropped: u64) -> Vec<Finding> {
    let path = config.storage.path.display();
    let Some(store) = store else {
        return vec![problem(
            "medium",
            "Storage is not available",
            format!("{path} cannot be opened, check the log"),
            "Events, exceptions, replay, and history do not work. The proxy keeps inspecting \
             request.",
            "Make sure the service user can write to the folder, then restart.",
        )];
    };
    let mut findings = Vec::new();
    match store.usage().await {
        Ok(usage) => findings.push(fine(
            "Storage",
            format!(
                "{} MB of {} MB, events: {}, recordings: {}",
                usage.bytes / 1024 / 1024,
                config.storage.max_mb,
                usage.events,
                usage.requests
            ),
        )),
        Err(error) => findings.push(problem(
            "medium",
            "Storage has problems",
            error.to_string(),
            "Events may be lost.",
            "Check disk space and the log.",
        )),
    }
    if dropped > 0 {
        findings.push(problem(
            "medium",
            "Some events were not stored",
            format!("{dropped} events or recordings were dropped since the service started"),
            "The history is incomplete. Requests are still inspected.",
            "Check disk speed, or lower storage.recording.sample_percent.",
        ));
    }
    let ending = store.exceptions().await.unwrap_or_default();
    for item in ending
        .iter()
        .filter(|item| item.is_active() && item.expires < now() + 3 * DAY)
    {
        findings.push(problem(
            "info",
            "Exceptions expiring soon",
            format!(
                "Exception {} ({}) until {}",
                item.id,
                item.reason,
                date(item.expires)
            ),
            "The excepted requests will be inspected again.",
            "Fix the cause, or extend it with `rakitra-waf exception extend`.",
        ));
    }
    findings
}

fn files(config: &Config, path: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mode = |path: &Path| std::fs::metadata(path).map(|file| file.permissions().mode());
    if mode(path).is_ok_and(|mode| mode & 0o022 != 0) {
        findings.push(problem(
            "medium",
            "Other users can change the configuration file",
            format!("{} is writable by the group or by everyone", path.display()),
            "Other users on this server can turn the protection off.",
            "Run chmod 640 on that file.",
        ));
    }
    if let Some(key) = config
        .admin
        .remote
        .as_ref()
        .and_then(|remote| remote.key.as_ref())
        && mode(key).is_ok_and(|mode| mode & 0o004 != 0)
    {
        findings.push(problem(
            "critical",
            "Every user can read the panel's private key",
            key.display().to_string(),
            "Anyone on this server can impersonate the panel.",
            "Run chmod 600 on that file.",
        ));
    }
    let keys = config.apps.iter().filter_map(|app| {
        let key = app.tls.as_ref()?.key.as_ref()?;
        Some((app, key))
    });
    for (app, key) in keys {
        if mode(key).is_ok_and(|mode| mode & 0o004 != 0) {
            findings.push(Finding {
                app: Some(app.name.clone()),
                ..problem(
                    "critical",
                    "Every user can read a private key",
                    key.display().to_string(),
                    "Anyone on this server can impersonate your site.",
                    "Run chmod 600 on that file.",
                )
            });
        }
    }
    findings
}

pub(crate) async fn resolve(host: &str, port: u16) -> Vec<IpAddr> {
    // Any name will do for a domain such as `*.example.com`.
    let host = host.replacen('*', "rakitra-waf", 1);
    let found = timeout(WAIT, tokio::net::lookup_host((host.as_str(), port))).await;
    let Ok(Ok(found)) = found else {
        return Vec::new();
    };
    let ips: HashSet<_> = found.map(|address| address.ip().to_canonical()).collect();
    ips.into_iter().collect()
}

async fn opens(ip: IpAddr, port: u16) -> bool {
    matches!(
        timeout(WAIT, TcpStream::connect((ip, port))).await,
        Ok(Ok(_))
    )
}

/// Addresses other computers use for this one. Connecting a UDP socket sends nothing, it only
/// makes the system choose an address. The targets are reserved for documentation.
pub(crate) fn own_addresses() -> Vec<IpAddr> {
    [("0.0.0.0:0", "192.0.2.1:9"), ("[::]:0", "[2001:db8::1]:9")]
        .into_iter()
        .filter_map(|(from, to)| {
            let socket = UdpSocket::bind(from).ok()?;
            socket.connect(to).ok()?;
            let ip = socket.local_addr().ok()?.ip();
            (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
        })
        .collect()
}

pub(crate) fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_documentation()
                || ip.is_broadcast()
                || (a == 100 && (64..128).contains(&b)))
        }
        IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            // Global unicast without the range for documentation.
            first & 0xe000 == 0x2000 && !(first == 0x2001 && ip.segments()[1] == 0x0db8)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_public_addresses() {
        for ip in ["8.8.8.8", "2606:4700::1"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "10.0.0.1",
            "127.0.0.1",
            "100.64.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn finds_weak_settings() {
        let config = Config::parse(
            "version: 1\nproxy: {listen: ['0.0.0.0:80']}\n\
             apps: [{name: a, domains: [a.test], upstreams: ['https://a.internal'], mode: off, \
             on_engine_error: pass, upstream_tls: {verify: false}}]",
        )
        .unwrap();
        let app = &config.apps[0];
        let found: Vec<_> = protection(app).into_iter().chain(tls(app, None)).collect();
        let levels: Vec<_> = found.iter().map(|finding| finding.level.as_str()).collect();
        assert_eq!(levels, ["critical", "medium", "medium", "medium"]);
        assert!(found.iter().all(|finding| !finding.fix.is_empty()));
    }
}
