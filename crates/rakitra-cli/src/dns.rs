// SPDX-License-Identifier: AGPL-3.0-only
//! `dns`: domains and records at a DNS provider.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::PathBuf;

use anyhow::{Result, anyhow, bail};
use clap::{ArgAction, Args, Subcommand};
use rakitra_client::text::one_line;
use rakitra_client::{
    Client, ClientError, DnsChange, DnsImport, DnsLinkRequest, DnsLinks, DnsNetworksChange,
    DnsPlan, DnsProviderChange, DnsProviderKind, DnsQuery, DnsRecord, DnsReplacement,
    DnsSettingsChange, DnsTest, DnsUnlinkRequest, DnsZoneChange,
};

use crate::integrations::{Agreed, secret};
use crate::manage::{Consent, change, confirm, localize, output_file, read, saved};
use crate::{Server, ask, print};

#[derive(Debug, Subcommand)]
pub enum DnsCommand {
    /// Show the providers, and the public addresses of this server
    Status {
        #[command(flatten)]
        server: Server,
    },
    /// Connect a DNS provider, or remove it
    Provider {
        #[command(subcommand)]
        command: ProviderCommand,
    },
    /// Set the public addresses of this server, that new records lead to
    Address {
        /// IPv4 or IPv6. If empty, shows the ones that the internet sees
        addresses: Vec<String>,
        #[command(flatten)]
        agreed: Agreed,
    },
    /// Make domains lead to this server
    Link {
        /// For example shop.example.com
        #[arg(required = true)]
        domains: Vec<String>,
        /// To the address of the panel in the VPN. Never through the proxy of the provider
        #[arg(long, conflicts_with = "proxied")]
        vpn: bool,
        #[command(flatten)]
        proxied: Proxied,
        /// Also replace records that lead somewhere else
        #[arg(long)]
        replace: bool,
        #[command(flatten)]
        consent: Consent,
        #[command(flatten)]
        server: Server,
    },
    /// Remove records that Rakitra WAF made, for domains that nothing here uses any more
    Unlink {
        #[arg(required = true)]
        domains: Vec<String>,
        #[command(flatten)]
        agreed: AgreedDns,
    },
    /// Trust the present addresses of Cloudflare, to know the addresses of real visitors
    Trust {
        /// Applications. If empty, all that trust some of the addresses already
        apps: Vec<String>,
        /// The panel, when it is behind Cloudflare
        #[arg(long)]
        panel: bool,
        #[command(flatten)]
        agreed: Agreed,
    },
    /// List the domains at the providers
    Zones {
        #[command(flatten)]
        server: Server,
    },
    /// List the records of a domain
    Records {
        /// For example example.com
        zone: String,
        /// Part of the name, value, or comment
        #[arg(long)]
        search: Option<String>,
        /// For example A or TXT
        #[arg(long = "type")]
        kind: Option<String>,
        /// Only those that do or do not go through the proxy of the provider
        #[arg(long, value_name = "true|false")]
        proxied: Option<bool>,
        #[command(flatten)]
        server: Server,
    },
    /// Add a record
    Add {
        zone: String,
        /// For example A, CNAME, TXT, or MX
        #[arg(value_name = "TYPE")]
        kind: String,
        /// For example shop, or @ for the domain itself
        name: String,
        /// Not for types that need --data
        #[arg(allow_hyphen_values = true)]
        value: Option<String>,
        #[command(flatten)]
        details: Details,
        #[command(flatten)]
        agreed: AgreedDns,
    },
    /// Change a record. Anything not given stays as it is
    Set {
        zone: String,
        /// ID from `dns records`
        id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, allow_hyphen_values = true)]
        value: Option<String>,
        #[command(flatten)]
        details: Details,
        #[command(flatten)]
        agreed: AgreedDns,
    },
    /// Turn the proxy of the provider on or off for some records
    Proxy {
        zone: String,
        #[arg(value_name = "on|off", value_parser = switch, action = ArgAction::Set)]
        on: bool,
        /// IDs from `dns records`
        #[arg(required = true)]
        ids: Vec<String>,
        #[command(flatten)]
        agreed: AgreedDns,
    },
    /// Remove records
    Remove {
        zone: String,
        /// IDs from `dns records`
        #[arg(required = true)]
        ids: Vec<String>,
        #[command(flatten)]
        agreed: AgreedDns,
    },
    /// Add the records of a zone file (BIND)
    Import {
        zone: String,
        file: PathBuf,
        /// Send visitors through the proxy of the provider where possible
        #[arg(long)]
        proxied: bool,
        #[command(flatten)]
        agreed: AgreedDns,
    },
    /// Save all records as a zone file (BIND)
    Export {
        zone: String,
        /// A new file, or - for stdout
        #[arg(long, short)]
        output: PathBuf,
        #[command(flatten)]
        server: Server,
    },
    /// Show DNSSEC, or turn it on or off
    Dnssec {
        zone: String,
        #[arg(value_name = "on|off", value_parser = switch, action = ArgAction::Set)]
        on: Option<bool>,
        #[command(flatten)]
        agreed: AgreedDns,
    },
    /// Answer every CNAME with an IP. Only on paid plans
    Flatten {
        zone: String,
        #[arg(value_name = "on|off", value_parser = switch, action = ArgAction::Set)]
        on: bool,
        #[command(flatten)]
        agreed: AgreedDns,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProviderCommand {
    /// List the providers that can be connected, and what each one needs
    Kinds {
        /// Only this one, for example route53, and how to get its credentials
        kind: Option<String>,
        #[command(flatten)]
        server: Server,
    },
    /// Connect a provider, or give it other credentials
    Set {
        /// A name of your choice
        #[arg(default_value = "cloudflare")]
        name: String,
        /// One of `dns provider kinds`. Not needed when the name is one of them
        #[arg(long)]
        kind: Option<String>,
        /// File with the credentials, or - to read them from stdin. One token alone, or a line
        /// like access_key_id=… for each value
        #[arg(long, alias = "token-file", value_name = "FILE")]
        credentials_file: PathBuf,
        #[command(flatten)]
        agreed: Agreed,
    },
    /// Check whether the credentials work
    Test {
        #[arg(default_value = "cloudflare")]
        name: String,
        #[command(flatten)]
        server: Server,
    },
    /// Forget a provider. Its records stay as they are
    Remove {
        name: String,
        #[command(flatten)]
        agreed: Agreed,
    },
}

#[derive(Debug, Args)]
pub struct Details {
    /// Part of the value, e.g. port=443. For SRV, CAA, HTTPS, and others. May be repeated
    #[arg(long, value_name = "NAME=VALUE")]
    data: Vec<String>,
    /// For MX and URI
    #[arg(long)]
    priority: Option<u16>,
    /// Seconds, or 1 for the usual one of the provider
    #[arg(long)]
    ttl: Option<u32>,
    /// Send visitors through the proxy of the provider
    #[arg(long, value_name = "true|false", num_args = 0..=1, default_missing_value = "true",
        require_equals = true, action = ArgAction::Set)]
    proxied: Option<bool>,
    #[arg(long)]
    comment: Option<String>,
    /// For example team:web. May be repeated. Only on paid plans
    #[arg(long)]
    tag: Vec<String>,
    /// Answer a CNAME with an IP. Only on paid plans
    #[arg(long, value_name = "true|false", num_args = 0..=1, default_missing_value = "true",
        require_equals = true, action = ArgAction::Set)]
    flatten: Option<bool>,
    /// The proxy only answers with this kind of address: 4, 6, or both
    #[arg(long, value_name = "4|6|both", value_parser = ["4", "6", "both"])]
    ip: Option<String>,
}

#[derive(Debug, Args)]
pub struct Proxied {
    /// Whether visitors go through the proxy of the provider. If absent, its usual choice
    #[arg(long, value_name = "true|false", num_args = 0..=1, default_missing_value = "true",
        require_equals = true, action = ArgAction::Set)]
    pub(crate) proxied: Option<bool>,
}

#[derive(Debug, Args)]
pub struct AgreedDns {
    #[command(flatten)]
    consent: Consent,
    /// With --yes: also accept the warnings
    #[arg(long, requires = "yes")]
    accept_warnings: bool,
    #[command(flatten)]
    server: Server,
}

fn switch(text: &str) -> Result<bool, String> {
    match text {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err("use on or off".into()),
    }
}

impl Details {
    fn apply(&self, record: &mut DnsRecord) -> Result<()> {
        if !self.data.is_empty() {
            let mut data = record.data.take().unwrap_or_default();
            for part in &self.data {
                // One at a time, because a value may have a semicolon.
                let (name, value) = part
                    .split_once('=')
                    .ok_or_else(|| anyhow!("--data \"{part}\" must be NAME=VALUE"))?;
                data.insert(name.trim().into(), value.trim().into());
            }
            record.data = Some(data);
        }
        record.priority = self.priority.or(record.priority);
        record.ttl = self.ttl.unwrap_or(record.ttl);
        record.proxied = self.proxied.unwrap_or(record.proxied);
        record.flatten = self.flatten.unwrap_or(record.flatten);
        if let Some(comment) = &self.comment {
            record.comment.clone_from(comment);
        }
        if !self.tag.is_empty() {
            record.tags.clone_from(&self.tag);
        }
        if let Some(ip) = &self.ip {
            record.ipv4_only = ip == "4";
            record.ipv6_only = ip == "6";
        }
        Ok(())
    }
}

/// All records of a domain that match.
async fn all(
    client: &Client<'_>,
    zone: &str,
    query: &DnsQuery,
) -> Result<Vec<DnsRecord>, ClientError> {
    let mut records = Vec::new();
    for page in 1.. {
        let query = DnsQuery {
            page: Some(page),
            ..query.clone()
        };
        let found = client.dns_records(zone, &query).await?;
        records.extend(found.records);
        if page >= found.pages {
            break;
        }
    }
    Ok(records)
}

fn find(server: &Server, zone: &str, ids: &[String]) -> Result<Vec<DnsRecord>> {
    let query = DnsQuery::default();
    let mut records = ask(server, async |client| all(&client, zone, &query).await)?;
    records.retain(|record| record.id.as_ref().is_some_and(|id| ids.contains(id)));
    if records.len() < ids.len() {
        bail!("some of these records do not exist. See `rakitra-waf dns records {zone}`");
    }
    Ok(records)
}

/// Shows what happens at the provider, asks, and does it.
fn apply(
    agreed: &AgreedDns,
    send: impl AsyncFn(Client<'_>, bool, bool) -> Result<DnsPlan, ClientError>,
) -> Result<bool> {
    let AgreedDns {
        consent, server, ..
    } = agreed;
    let plan = ask(server, async |client| send(client, true, false).await)?;
    if consent.dry_run || plan.changes.is_empty() {
        print(server, &plan, |out| describe(out, &plan))?;
        return Ok(true);
    }
    if consent.yes && !agreed.accept_warnings && !plan.warnings.is_empty() {
        bail!(
            "this change has warnings:\n- {}\nAdd --accept-warnings if you accept them",
            plan.warnings.join("\n- ")
        );
    }
    if !consent.yes && !confirm("Apply this change?", |out| describe(out, &plan))? {
        return Ok(false);
    }
    let accept = !plan.warnings.is_empty();
    let plan = ask(server, async |client| send(client, false, accept).await)?;
    print(server, &plan, |out| {
        let note = plan
            .note
            .as_deref()
            .unwrap_or("The provider has the change.");
        writeln!(out, "✓ {}", one_line(note))
    })?;
    Ok(true)
}

fn describe(out: &mut dyn Write, plan: &DnsPlan) -> io::Result<()> {
    write!(out, "{}", plan.text())?;
    for warning in &plan.warnings {
        writeln!(out, "! {}", localize(&one_line(warning)))?;
    }
    if let Some(note) = &plan.note {
        writeln!(out, "{}", one_line(note))?;
    }
    Ok(())
}

fn change_records(agreed: &AgreedDns, zone: &str, change: DnsChange) -> Result<bool> {
    apply(agreed, async |client, dry_run, accept_warnings| {
        let change = DnsChange {
            dry_run,
            accept_warnings,
            ..change.clone()
        };
        client.change_dns(zone, &change).await
    })
}

fn change_zone(agreed: &AgreedDns, zone: &str, change: DnsZoneChange) -> Result<bool> {
    apply(agreed, async |client, dry_run, accept_warnings| {
        let change = DnsZoneChange {
            dry_run,
            accept_warnings,
            ..change.clone()
        };
        client.change_zone(zone, &change).await
    })
}

fn settings(agreed: &Agreed, new: DnsSettingsChange) -> Result<bool> {
    change(
        &agreed.server,
        &agreed.consent,
        &agreed.loosening,
        async |client, step| {
            let new = DnsSettingsChange {
                dry_run: step.dry_run,
                accept_loosening: step.accept_loosening,
                ..new.clone()
            };
            client.set_dns(&new).await
        },
    )
}

/// Tells what became of the records. Returns whether nothing failed.
pub(crate) fn linked(server: &Server, request: &DnsLinkRequest) -> Result<bool> {
    let again = format!("rakitra-waf dns link {}", request.domains.join(" "));
    let done = ask(server, async |client| client.link_dns(request).await);
    let done = done.map_err(|error| anyhow!("{error}\nTry the records again: {again}"))?;
    print(server, &done, |out| preview(out, &done))?;
    if done.has("failed") {
        writeln!(io::stderr(), "Try the records again: {again}")?;
    }
    Ok(!done.has("failed"))
}

pub(crate) fn preview(out: &mut dyn Write, links: &DnsLinks) -> io::Result<()> {
    let text = links.text();
    let mut lines = text.lines();
    lines.try_for_each(|line| writeln!(out, "{}", localize(&one_line(line))))
}

/// Removes the records of an application that is gone. The person agreed already.
pub(crate) fn forget(server: &Server, domains: Vec<String>, dry_run: bool) -> Result<()> {
    let request = DnsUnlinkRequest { domains, dry_run };
    let done = ask(server, async |client| client.unlink_dns(&request).await);
    let done = done.map_err(|error| {
        let domains = request.domains.join(" ");
        anyhow!("{error}\nTry the records again: rakitra-waf dns unlink {domains}")
    })?;
    print(server, &done, |out| match done.changes.as_slice() {
        [] => writeln!(out, "No DNS records to remove."),
        _ => write!(out, "DNS records:\n{}", done.text()),
    })
}

/// Removes the records of domains that are not used any more.
pub(crate) fn unlink(agreed: &AgreedDns, domains: &[String]) -> Result<bool> {
    apply(agreed, async |client, dry_run, _| {
        let domains = domains.to_vec();
        let request = DnsUnlinkRequest { domains, dry_run };
        let mut plan = client.unlink_dns(&request).await?;
        if plan.changes.is_empty() {
            plan.note = Some("Rakitra WAF made no records for them.".into());
        }
        Ok(plan)
    })
}

pub fn execute(command: &DnsCommand) -> Result<bool> {
    match command {
        DnsCommand::Status { server } => {
            let found = ask(server, async |client| client.dns().await)?;
            // Cloudflare may not answer, and that is no problem here.
            let cloudflare = found.providers.iter().any(|one| one.kind == "cloudflare");
            let networks = match cloudflare {
                false => None,
                true => ask(server, async |client| client.dns_networks().await).ok(),
            };
            let mut answer = serde_json::to_value(&found)?;
            answer["networks"] = serde_json::to_value(&networks)?;
            print(server, &answer, |out| {
                if found.providers.is_empty() {
                    writeln!(out, "No DNS provider is connected.")?;
                }
                for one in &found.providers {
                    let state = match &one.error {
                        Some(error) => format!("✕ {}", one_line(error)),
                        None => "✓ connected".into(),
                    };
                    writeln!(out, "Provider   {} ({})  {state}", one.name, one.kind)?;
                }
                let addresses = match found.addresses.as_slice() {
                    [] => "not set".into(),
                    some => some.join(", "),
                };
                writeln!(out, "Addresses  {addresses}")?;
                let old = networks.iter().flat_map(|one| &one.apps);
                let mut old: Vec<_> = old.cloned().collect();
                old.extend(
                    networks
                        .iter()
                        .any(|one| one.panel)
                        .then(|| "the panel".into()),
                );
                if !old.is_empty() {
                    let old = old.join(", ");
                    writeln!(
                        out,
                        "! New addresses of Cloudflare are not trusted by: {old}"
                    )?;
                    writeln!(out, "  To trust them: rakitra-waf dns trust")?;
                }
                Ok(())
            })?;
            Ok(true)
        }
        DnsCommand::Provider { command } => provider(command),
        DnsCommand::Address { addresses, agreed } if addresses.is_empty() => {
            let found = ask(&agreed.server, async |client| client.dns_addresses().await)?;
            print(&agreed.server, &found, |out| match found.found.as_slice() {
                [] => writeln!(
                    out,
                    "Cloudflare did not answer, so the addresses are unknown."
                ),
                some => writeln!(
                    out,
                    "The internet sees {}. To use it: rakitra-waf dns address {}",
                    some.join(" and "),
                    some.join(" ")
                ),
            })?;
            Ok(true)
        }
        DnsCommand::Address { addresses, agreed } => settings(
            agreed,
            DnsSettingsChange {
                addresses: Some(addresses.clone()),
                ..DnsSettingsChange::default()
            },
        ),
        DnsCommand::Link {
            domains,
            vpn,
            proxied,
            replace,
            consent,
            server,
        } => {
            let mut request = DnsLinkRequest {
                domains: domains.clone(),
                proxied: proxied.proxied,
                vpn: *vpn,
                replace: Vec::new(),
            };
            let found = ask(server, async |client| client.check_dns(&request).await)?;
            if *replace {
                request.replace = found.others();
            }
            if consent.dry_run || !(found.has("add") || !request.replace.is_empty()) {
                print(server, &found, |out| preview(out, &found))?;
                if found.has("elsewhere") && !replace {
                    writeln!(
                        io::stderr(),
                        "Add --replace to change what leads elsewhere."
                    )?;
                }
                return Ok(!found.has("failed"));
            }
            if !consent.yes && !confirm("Make these records?", |out| preview(out, &found))? {
                return Ok(false);
            }
            linked(server, &request)
        }
        DnsCommand::Trust {
            apps,
            panel,
            agreed,
        } => change(
            &agreed.server,
            &agreed.consent,
            &agreed.loosening,
            async |client, step| {
                let request = DnsNetworksChange {
                    apps: apps.clone(),
                    panel: *panel,
                    dry_run: step.dry_run,
                    accept_loosening: step.accept_loosening,
                };
                client.trust_dns(&request).await
            },
        ),
        DnsCommand::Unlink { domains, agreed } => unlink(agreed, domains),
        DnsCommand::Zones { server } => {
            let found = ask(server, async |client| client.dns_zones().await)?;
            print(server, &found, |out| {
                if found.zones.is_empty() && found.problems.is_empty() {
                    writeln!(out, "No domains.")?;
                }
                for zone in &found.zones {
                    let paused = if zone.paused { ", proxy paused" } else { "" };
                    let (name, state) = (&zone.name, &zone.status);
                    writeln!(out, "{name}  {state}{paused}  {}", zone.provider)?;
                }
                let mut problems = found.problems.iter();
                problems.try_for_each(|problem| writeln!(out, "✕ {}", one_line(problem)))
            })?;
            Ok(found.problems.is_empty())
        }
        DnsCommand::Records {
            zone,
            search,
            kind,
            proxied,
            server,
        } => {
            let query = DnsQuery {
                search: search.clone(),
                kind: kind.clone(),
                proxied: *proxied,
                page: None,
            };
            let records = ask(server, async |client| all(&client, zone, &query).await)?;
            print(server, &records, |out| {
                if records.is_empty() {
                    writeln!(out, "No records.")?;
                }
                for one in &records {
                    let id = one.id.as_deref().unwrap_or("-");
                    let text = one_line(&one.text());
                    writeln!(out, "{id}  {:<6} {}  {text}", one.kind, one_line(&one.name))?;
                }
                Ok(())
            })?;
            Ok(true)
        }
        DnsCommand::Add {
            zone,
            kind,
            name,
            value,
            details,
            agreed,
        } => {
            let mut record = DnsRecord {
                kind: kind.clone(),
                name: name.clone(),
                content: value.clone().unwrap_or_default(),
                ttl: 1,
                ..DnsRecord::default()
            };
            details.apply(&mut record)?;
            let change = DnsChange {
                add: vec![record],
                ..DnsChange::default()
            };
            change_records(agreed, zone, change)
        }
        DnsCommand::Set {
            zone,
            id,
            name,
            value,
            details,
            agreed,
        } => {
            let found = find(&agreed.server, zone, std::slice::from_ref(id))?;
            let mut change = DnsChange::default();
            for before in found {
                let mut after = before.clone();
                if let Some(name) = name {
                    after.name.clone_from(name);
                }
                if let Some(value) = value {
                    after.content.clone_from(value);
                }
                details.apply(&mut after)?;
                change.change.push(DnsReplacement { before, after });
            }
            change_records(agreed, zone, change)
        }
        DnsCommand::Proxy {
            zone,
            on,
            ids,
            agreed,
        } => {
            let found = find(&agreed.server, zone, ids)?;
            let switched = found.into_iter().map(|before| DnsReplacement {
                after: DnsRecord {
                    proxied: *on,
                    ..before.clone()
                },
                before,
            });
            let change = DnsChange {
                change: switched.collect(),
                ..DnsChange::default()
            };
            change_records(agreed, zone, change)
        }
        DnsCommand::Remove { zone, ids, agreed } => {
            let change = DnsChange {
                remove: find(&agreed.server, zone, ids)?,
                ..DnsChange::default()
            };
            change_records(agreed, zone, change)
        }
        DnsCommand::Import {
            zone,
            file,
            proxied,
            agreed,
        } => {
            let file = read(file)?;
            apply(agreed, async |client, dry_run, accept_warnings| {
                let import = DnsImport {
                    file: file.clone(),
                    proxied: *proxied,
                    dry_run,
                    accept_warnings,
                };
                client.import_dns(zone, &import).await
            })
        }
        DnsCommand::Export {
            zone,
            output,
            server,
        } => {
            let file = ask(server, async |client| client.export_dns(zone).await)?;
            let mut out = output_file(output)?;
            let written = out.write_all(file.as_bytes()).and_then(|()| out.flush());
            let written = written.map(|()| file.lines().count() as u64);
            saved(server, output, written.map_err(Into::into), "Lines")?;
            Ok(true)
        }
        DnsCommand::Dnssec {
            zone,
            on: None,
            agreed,
        } => {
            let server = &agreed.server;
            let found = ask(server, async |client| client.dns_zone(zone).await)?;
            print(server, &found, |out| {
                if found.dnssec.is_none() && found.problems.is_empty() {
                    writeln!(out, "DNSSEC cannot be changed here for this provider.")?;
                }
                if let Some(dnssec) = &found.dnssec {
                    writeln!(out, "DNSSEC     {}", one_line(&dnssec.status))?;
                    if let Some(ds) = &dnssec.ds {
                        writeln!(out, "DS record  {}", one_line(ds))?;
                    }
                }
                let mut problems = found.problems.iter();
                problems.try_for_each(|problem| writeln!(out, "✕ {}", one_line(problem)))
            })?;
            Ok(true)
        }
        DnsCommand::Dnssec { zone, on, agreed } => {
            let change = DnsZoneChange {
                dnssec: *on,
                ..DnsZoneChange::default()
            };
            change_zone(agreed, zone, change)
        }
        DnsCommand::Flatten { zone, on, agreed } => {
            let change = DnsZoneChange {
                flatten_all: Some(*on),
                ..DnsZoneChange::default()
            };
            change_zone(agreed, zone, change)
        }
    }
}

/// Reads one value alone, or `name=value` lines. An error never shows a value.
fn credentials(kind: &DnsProviderKind, text: &str) -> Result<BTreeMap<String, String>> {
    let names: Vec<_> = kind.credentials.iter().map(|one| &*one.name).collect();
    let mut lines = text.lines().map(str::trim);
    if let [only] = names.as_slice() {
        let value = text.trim();
        let value = value.strip_prefix(&format!("{only}=")).unwrap_or(value);
        return Ok([((*only).to_owned(), value.to_owned())].into());
    }
    let mut found = BTreeMap::new();
    lines.try_for_each(|line| {
        if line.is_empty() || line.starts_with('#') {
            return Ok(());
        }
        let pair = line.split_once('=');
        let pair = pair.map(|(name, value)| (name.trim(), value.trim()));
        let (name, value) = pair
            .filter(|(name, _)| names.contains(name))
            .ok_or_else(|| {
                let names = names.join("=…, ");
                anyhow!("{} needs one line for each of: {names}=…", kind.title)
            })?;
        found.insert(name.to_owned(), value.to_owned());
        Ok::<_, anyhow::Error>(())
    })?;
    Ok(found)
}

fn provider(command: &ProviderCommand) -> Result<bool> {
    match command {
        ProviderCommand::Kinds { kind, server } => {
            let mut found = ask(server, async |client| client.dns().await)?.kinds;
            if let Some(kind) = kind {
                found.retain(|one| one.kind == *kind);
                if found.is_empty() {
                    bail!(
                        "\"{kind}\" is not a known provider. See `rakitra-waf dns provider kinds`"
                    );
                }
            }
            print(server, &found, |out| {
                for one in &found {
                    writeln!(out, "{}  {}", one.kind, one.title)?;
                    if kind.is_some() {
                        for (index, step) in one.steps.iter().enumerate() {
                            writeln!(out, "  {}. {step}", index + 1)?;
                        }
                        writeln!(out, "  {}", one.link)?;
                    }
                    for value in &one.credentials {
                        let choices: Vec<_> = value.choices.iter().map(|one| &*one.value).collect();
                        let choices = match choices.as_slice() {
                            [] => String::new(),
                            some => format!(": {}", some.join(", ")),
                        };
                        writeln!(out, "    {}  {}{choices}", value.name, value.label)?;
                    }
                }
                Ok(())
            })?;
            Ok(true)
        }
        ProviderCommand::Set {
            name,
            kind,
            credentials_file,
            agreed,
        } => {
            let text = secret(credentials_file)?;
            let setup = ask(&agreed.server, async |client| client.dns().await)?;
            let present = setup.providers.iter().find(|one| one.name == *name);
            let present = present.map(|one| &one.kind);
            let wanted = kind.as_ref().or(present).unwrap_or(name);
            let Some(known) = setup.kind(wanted) else {
                let kinds: Vec<_> = setup.kinds.iter().map(|one| &*one.kind).collect();
                bail!(
                    "\"{wanted}\" is not a known provider. Add --kind with one of: {}",
                    kinds.join(", ")
                );
            };
            let credentials = credentials(known, &text)?;
            // Before anything is saved. The API of a provider that exists may be elsewhere.
            let test = DnsTest {
                provider: Some(name.clone()),
                kind: Some(known.kind.clone()),
                credentials: Some(credentials.clone()),
            };
            let done = ask(&agreed.server, async |client| client.test_dns(&test).await)?;
            writeln!(io::stderr(), "✓ {}", one_line(&done.message))?;
            let change = DnsSettingsChange {
                provider: Some(DnsProviderChange {
                    name: name.clone(),
                    kind: known.kind.clone(),
                    credentials: Some(credentials),
                }),
                ..DnsSettingsChange::default()
            };
            settings(agreed, change)
        }
        ProviderCommand::Test { name, server } => {
            let test = DnsTest {
                provider: Some(name.clone()),
                ..DnsTest::default()
            };
            let done = ask(server, async |client| client.test_dns(&test).await)?;
            print(server, &done, |out| {
                writeln!(out, "✓ {}", one_line(&done.message))
            })?;
            Ok(true)
        }
        ProviderCommand::Remove { name, agreed } => {
            let change = DnsSettingsChange {
                remove: Some(name.clone()),
                ..DnsSettingsChange::default()
            };
            settings(agreed, change)
        }
    }
}

#[cfg(test)]
mod tests {
    use rakitra_client::{DnsCredential, DnsTtl};

    use super::*;

    fn kind(names: &[&str]) -> DnsProviderKind {
        let credential = |name: &&str| DnsCredential {
            name: (*name).into(),
            label: String::new(),
            secret: true,
            choices: Vec::new(),
        };
        DnsProviderKind {
            kind: "x".into(),
            title: "X".into(),
            credentials: names.iter().map(credential).collect(),
            steps: Vec::new(),
            link: String::new(),
            types: Vec::new(),
            name_label: String::new(),
            value_label: String::new(),
            comment_label: None,
            ttl: DnsTtl {
                min: 1,
                max: 1,
                usual: 1,
                automatic: true,
            },
            proxy: false,
            tags: false,
            flatten: false,
            dnssec: false,
            sets: false,
        }
    }

    #[test]
    fn reads_credentials() {
        let one = kind(&["token"]);
        assert_eq!(credentials(&one, "a=b\n").unwrap()["token"], "a=b");
        assert_eq!(credentials(&one, "token=ab\n").unwrap()["token"], "ab");
        let two = kind(&["id", "secret"]);
        let found = credentials(&two, "# mine\nid = 1\n\nsecret=a=b\n").unwrap();
        assert_eq!((&*found["id"], &*found["secret"]), ("1", "a=b"));
        let error = credentials(&two, "hidden").unwrap_err().to_string();
        assert!(error.contains("id=…, secret=…") && !error.contains("hidden"));
    }
}
