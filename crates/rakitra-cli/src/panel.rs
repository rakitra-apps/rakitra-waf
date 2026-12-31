// SPDX-License-Identifier: AGPL-3.0-only
//! `panel`: opens the web panel for other computers.

use std::net::IpAddr;
use std::path::PathBuf;

use anyhow::Result;
use clap::Subcommand;
use rakitra_client::text::{moment, one_line};
use rakitra_client::{
    AcmeConsent, CertificateUpload, PanelCertificate, RemoteAccess, RemoteChange, VpnAccess,
    VpnChange,
};

use crate::apps::networks;
use crate::integrations::Agreed;
use crate::manage::{change, read};
use crate::{Server, ask, print};

#[derive(Debug, Subcommand)]
pub enum PanelCommand {
    /// Show how the panel can be opened from other computers
    Status {
        #[command(flatten)]
        server: Server,
    },
    /// Open the panel on a domain, with a free certificate from Let's Encrypt
    Open {
        /// Domains that point to this server, e.g. waf.example.com
        #[arg(required = true)]
        names: Vec<String>,
        /// IP or network that may connect, e.g. 203.0.113.0/24. If empty, keeps the current ones
        #[arg(long)]
        allow: Vec<String>,
        /// Let every address connect
        #[arg(long, conflicts_with = "allow")]
        allow_everyone: bool,
        /// IPs or networks of the CDN or proxy in front, separated by spaces, commas, or lines. If
        /// empty, keeps the current ones
        #[arg(long, value_name = "LIST")]
        trusted_proxy: Vec<String>,
        /// Header in which it sends the address of the visitor, e.g. cf-connecting-ip
        #[arg(long, value_name = "HEADER")]
        client_ip_header: Option<String>,
        /// No CDN or proxy is in front any more
        #[arg(long, conflicts_with_all = ["trusted_proxy", "client_ip_header"])]
        direct: bool,
        /// IP and port. If empty, keeps the current one, or uses the HTTPS address of the proxy
        #[arg(long)]
        listen: Option<String>,
        /// Use Let's Encrypt from now on. Without any choice, the present certificate stays
        #[arg(long)]
        acme: bool,
        /// Accept the Let's Encrypt terms of service, and use it. Needed once per server
        #[arg(long)]
        accept_terms: bool,
        /// Email for Let's Encrypt
        #[arg(long, requires = "accept_terms", default_value = "")]
        email: String,
        /// Do not use Let's Encrypt. Browsers warn, unless the configuration names a certificate
        #[arg(long, conflicts_with_all = ["accept_terms", "acme"])]
        own_certificate: bool,
        /// PEM file with your own certificate and its intermediates, copied to the server
        #[arg(long, value_name = "FILE", requires = "key",
            conflicts_with_all = ["accept_terms", "acme", "own_certificate"])]
        certificate: Option<PathBuf>,
        /// PEM file with its private key
        #[arg(long, value_name = "FILE", requires = "certificate")]
        key: Option<PathBuf>,
        #[command(flatten)]
        agreed: Agreed,
    },
    /// Close the panel for other computers
    Close {
        #[command(flatten)]
        agreed: Agreed,
    },
    /// Open the panel by IP inside of a VPN, without a domain or a certificate
    Vpn {
        #[command(subcommand)]
        command: VpnCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum VpnCommand {
    /// Show the panel in the VPN, and the private addresses of the server
    Status {
        #[command(flatten)]
        server: Server,
    },
    /// Open the panel at the address of the server in the VPN
    Open {
        /// Address of this server in the VPN, e.g. 10.8.0.1
        address: String,
        /// Device or network of the VPN that may connect, e.g. 10.8.0.2 or 10.8.0.0/24. If empty,
        /// keeps the current ones
        #[arg(long)]
        allow: Vec<String>,
        #[command(flatten)]
        agreed: Agreed,
    },
    /// Close the panel in the VPN
    Close {
        #[command(flatten)]
        agreed: Agreed,
    },
}

pub fn panel(command: &PanelCommand) -> Result<bool> {
    let (request, agreed) = match command {
        PanelCommand::Status { server } => {
            let found = ask(server, async |client| client.remote_access().await)?;
            // Servers before version 1.3 do not know it.
            let vpn = ask(server, async |client| client.vpn_access().await).ok();
            let vpn = vpn.filter(|vpn| vpn.open.is_some());
            print(server, &found, |out| {
                match (&found, &vpn) {
                    (Some(remote), _) => describe(out, remote)?,
                    (None, Some(_)) => writeln!(out, "Closed, except in the VPN.")?,
                    (None, None) => writeln!(
                        out,
                        "Closed. The panel can only be opened on the server itself."
                    )?,
                }
                vpn.iter().try_for_each(|vpn| describe_vpn(out, vpn))
            })?;
            return Ok(true);
        }
        PanelCommand::Vpn { command } => return vpn(command),
        PanelCommand::Open {
            names,
            allow,
            allow_everyone,
            trusted_proxy,
            client_ip_header,
            direct,
            listen,
            acme,
            accept_terms,
            email,
            own_certificate,
            certificate,
            key,
            agreed,
        } => {
            let old = ask(&agreed.server, async |client| client.remote_access().await)?;
            // Nobody gives out certificates for an address that easily.
            let usual = !names.iter().all(|name| name.parse::<IpAddr>().is_ok());
            let kept = old.as_ref().map_or(usual, |old| old.acme);
            let upload = match (certificate, key) {
                (Some(certificate), Some(key)) => Some(CertificateUpload {
                    certificate: read(certificate)?,
                    key: read(key)?,
                }),
                _ => None,
            };
            let source = match (&upload, *own_certificate, *acme || *accept_terms) {
                (Some(_), ..) => Some(PanelCertificate::Upload),
                // Keeps a file that is in the configuration.
                (None, true, _) => None,
                (None, false, true) => Some(PanelCertificate::Acme),
                (None, false, false) => Some(PanelCertificate::Keep),
            };
            let (old_listen, old_allow) = match old {
                Some(old) => (Some(old.listen), old.allow),
                None => (None, Vec::new()),
            };
            let request = RemoteChange {
                enabled: true,
                listen: listen.clone().or(old_listen).unwrap_or_default(),
                names: names.clone(),
                allow: match (allow_everyone, allow.is_empty()) {
                    (true, _) => Vec::new(),
                    (false, true) => old_allow,
                    (false, false) => allow.clone(),
                },
                trusted_proxies: match direct {
                    true => Some(Vec::new()),
                    false => networks(trusted_proxy)?,
                },
                client_ip_header: match direct {
                    true => Some(String::new()),
                    false => client_ip_header.clone(),
                },
                // For servers that do not know the source yet.
                acme: match source {
                    Some(PanelCertificate::Keep) => kept,
                    source => source == Some(PanelCertificate::Acme),
                },
                source,
                upload,
                certificate: None,
                key: None,
                consent: accept_terms.then(|| AcmeConsent {
                    email: email.clone(),
                    accept_terms: true,
                }),
                dry_run: true,
                accept_loosening: false,
            };
            (request, agreed)
        }
        PanelCommand::Close { agreed } => {
            let request = RemoteChange {
                dry_run: true,
                ..RemoteChange::default()
            };
            (request, agreed)
        }
    };
    let changed = change(
        &agreed.server,
        &agreed.consent,
        &agreed.loosening,
        async |client, step| {
            let request = RemoteChange {
                dry_run: step.dry_run,
                accept_loosening: step.accept_loosening,
                ..request.clone()
            };
            client.set_remote_access(&request).await
        },
    )?;
    let names: Vec<_> = request.names.iter().map(String::as_str).collect();
    let domains = names.iter().any(|name| name.parse::<IpAddr>().is_err());
    if changed && domains && !agreed.consent.dry_run {
        eprintln!(
            "DNS records: rakitra-waf dns link {} (add --vpn for a panel in the VPN)",
            names.join(" ")
        );
    }
    Ok(changed)
}

fn describe(out: &mut dyn std::io::Write, remote: &RemoteAccess) -> std::io::Result<()> {
    for url in &remote.urls {
        writeln!(out, "Address      {}", one_line(url))?;
    }
    writeln!(out, "Listens on   {}", remote.listen)?;
    let allowed = match remote.allow.as_slice() {
        [] => "! everyone on the internet can try to sign in".into(),
        some => some.join(", "),
    };
    writeln!(out, "Allowed      {allowed}")?;
    if !remote.trusted_proxies.is_empty() {
        writeln!(out, "Behind       {}", remote.trusted_proxies.join(", "))?;
        writeln!(out, "Visitor in   {}", one_line(&remote.client_ip_header))?;
    }
    let certificate = match (&remote.error, remote.own_certificate, remote.acme) {
        (Some(error), ..) => format!("✕ {}", one_line(error)),
        (None, true, true) => "waiting for Let's Encrypt, until then made by the server".into(),
        (None, true, false) => "made by the server, browsers warn about it".into(),
        (None, false, true) => "✓ from Let's Encrypt".into(),
        (None, false, false) => "✓ from a file".into(),
    };
    writeln!(out, "Certificate  {certificate}")?;
    if let Some(error) = &remote.acme_error {
        writeln!(out, "             ✕ {}", one_line(error))?;
    }
    if let Some(retry) = remote.acme_retry {
        writeln!(out, "Next try     {}", moment(retry))?;
    }
    if let Some(days) = remote.days_left {
        writeln!(out, "Days left    {days}")?;
    }
    if let Some(fingerprint) = &remote.fingerprint {
        writeln!(out, "Fingerprint  {fingerprint}")?;
    }
    Ok(())
}

fn vpn(command: &VpnCommand) -> Result<bool> {
    let (request, agreed) = match command {
        VpnCommand::Status { server } => {
            let found = ask(server, async |client| client.vpn_access().await)?;
            print(server, &found, |out| {
                if found.open.is_none() {
                    writeln!(out, "Closed in the VPN.")?;
                }
                describe_vpn(out, &found)?;
                for one in &found.interfaces {
                    let kind = if one.outgoing {
                        "  (leads to the internet, not a VPN)"
                    } else {
                        ""
                    };
                    let (name, address) = (one_line(&one.name), &one.address);
                    writeln!(out, "Interface    {name}  {address}  {}{kind}", one.network)?;
                }
                Ok(())
            })?;
            return Ok(true);
        }
        VpnCommand::Open {
            address,
            allow,
            agreed,
        } => {
            let allow = if allow.is_empty() {
                let old = ask(&agreed.server, async |client| client.vpn_access().await)?;
                old.open.map(|old| old.allow).unwrap_or_default()
            } else {
                allow.clone()
            };
            let request = VpnChange {
                enabled: true,
                address: address.clone(),
                allow,
                ..VpnChange::default()
            };
            (request, agreed)
        }
        VpnCommand::Close { agreed } => (VpnChange::default(), agreed),
    };
    change(
        &agreed.server,
        &agreed.consent,
        &agreed.loosening,
        async |client, step| {
            let request = VpnChange {
                dry_run: step.dry_run,
                accept_loosening: step.accept_loosening,
                ..request.clone()
            };
            client.set_vpn_access(&request).await
        },
    )
}

fn describe_vpn(out: &mut dyn std::io::Write, vpn: &VpnAccess) -> std::io::Result<()> {
    let Some(open) = &vpn.open else {
        return Ok(());
    };
    writeln!(out, "In the VPN   {}", one_line(&open.url))?;
    writeln!(out, "Allowed      {}", open.allow.join(", "))?;
    if let Some(error) = &open.error {
        let error = one_line(error);
        writeln!(
            out,
            "             ✕ waiting for the address, is the VPN on? {error}"
        )?;
    }
    Ok(())
}
