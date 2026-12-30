// SPDX-License-Identifier: AGPL-3.0-only
//! `panel`: opens the web panel for other computers.

use std::net::IpAddr;

use anyhow::Result;
use clap::Subcommand;
use rakitra_client::text::one_line;
use rakitra_client::{AcmeConsent, RemoteAccess, RemoteChange};

use crate::integrations::Agreed;
use crate::manage::change;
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
        /// IP and port. If empty, keeps the current one, or uses the HTTPS address of the proxy
        #[arg(long)]
        listen: Option<String>,
        /// Accept the Let's Encrypt terms of service. Needed once per server
        #[arg(long)]
        accept_terms: bool,
        /// Email for Let's Encrypt
        #[arg(long, requires = "accept_terms", default_value = "")]
        email: String,
        /// Do not use Let's Encrypt. Browsers warn, unless the configuration names a certificate
        #[arg(long, conflicts_with = "accept_terms")]
        own_certificate: bool,
        #[command(flatten)]
        agreed: Agreed,
    },
    /// Close the panel for other computers
    Close {
        #[command(flatten)]
        agreed: Agreed,
    },
}

pub fn panel(command: &PanelCommand) -> Result<bool> {
    let (request, agreed) = match command {
        PanelCommand::Status { server } => {
            let found = ask(server, async |client| client.remote_access().await)?;
            print(server, &found, |out| match &found {
                None => writeln!(
                    out,
                    "Closed. The panel can only be opened on the server itself."
                ),
                Some(remote) => describe(out, remote),
            })?;
            return Ok(true);
        }
        PanelCommand::Open {
            names,
            allow,
            allow_everyone,
            listen,
            accept_terms,
            email,
            own_certificate,
            agreed,
        } => {
            let old = ask(&agreed.server, async |client| client.remote_access().await)?;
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
                // Nobody gives out certificates for an address that easily.
                acme: !own_certificate && !names.iter().all(|name| name.parse::<IpAddr>().is_ok()),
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
                enabled: false,
                listen: String::new(),
                names: Vec::new(),
                allow: Vec::new(),
                acme: false,
                consent: None,
                dry_run: true,
                accept_loosening: false,
            };
            (request, agreed)
        }
    };
    change(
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
    )
}

fn describe(out: &mut dyn std::io::Write, remote: &RemoteAccess) -> std::io::Result<()> {
    for url in &remote.urls {
        writeln!(out, "Address      {}", one_line(url))?;
    }
    writeln!(out, "Listens on   {}", remote.listen)?;
    let allowed = match remote.allow.as_slice() {
        [] => "everyone".into(),
        some => some.join(", "),
    };
    writeln!(out, "Allowed      {allowed}")?;
    let certificate = match (&remote.error, remote.own_certificate, remote.acme) {
        (Some(error), ..) => format!("✕ {}", one_line(error)),
        (None, true, true) => "waiting for Let's Encrypt, until then made by the server".into(),
        (None, true, false) => "made by the server, browsers warn about it".into(),
        (None, false, true) => "✓ from Let's Encrypt".into(),
        (None, false, false) => "✓ from a file".into(),
    };
    writeln!(out, "Certificate  {certificate}")?;
    if let Some(days) = remote.days_left {
        writeln!(out, "Days left    {days}")?;
    }
    if let Some(fingerprint) = &remote.fingerprint {
        writeln!(out, "Fingerprint  {fingerprint}")?;
    }
    Ok(())
}
