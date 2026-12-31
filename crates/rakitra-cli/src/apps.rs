// SPDX-License-Identifier: AGPL-3.0-only
//! `app`: shows and changes applications.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use clap::builder::{PossibleValuesParser, TypedValueParser};
use clap::{Args, Subcommand, ValueEnum};
use rakitra_client::{
    AcmeConsent, App, AppChange, AppRemoval, AppSecrets, CertificateUpload, DnsLinkRequest,
    ModeChange, RequestCheck, UpstreamTest,
};
use rakitra_rules::{Profile, TECHNOLOGIES};
use serde_json::{Map, Value, json};

use rakitra_client::text::localize;

use crate::dns::Proxied;
use crate::manage::{Consent, Loosening, change, date, hours, one_line};
use crate::{Server, ask, print};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Mode {
    /// Block attacks
    Block,
    /// Record only
    Detect,
    /// No protection, temporarily
    Off,
}

fn profile() -> impl TypedValueParser<Value = Profile> {
    PossibleValuesParser::new(Profile::ALL.map(Profile::id)).map(|id| {
        let mut all = Profile::ALL.into_iter();
        all.find(|profile| profile.id() == id)
            .unwrap_or(Profile::General)
    })
}

/// Where the certificate comes from.
#[derive(Debug, Args)]
pub struct Tls {
    /// Automatic certificate from Let's Encrypt
    #[arg(long, conflicts_with = "certificate")]
    acme: bool,
    /// Accept the Let's Encrypt terms of service. Needed once per server
    #[arg(long, requires = "acme")]
    accept_terms: bool,
    /// Email for Let's Encrypt
    #[arg(long, requires = "accept_terms", default_value = "")]
    email: String,
    /// PEM file with the certificate and its intermediates, copied to the server
    #[arg(long, requires = "key")]
    certificate: Option<PathBuf>,
    /// PEM file with its private key
    #[arg(long, requires = "certificate")]
    key: Option<PathBuf>,
}

impl Tls {
    fn consent(&self) -> Option<AcmeConsent> {
        self.accept_terms.then(|| AcmeConsent {
            email: self.email.clone(),
            accept_terms: true,
        })
    }

    fn upload(&self) -> Result<Option<CertificateUpload>> {
        let (Some(certificate), Some(key)) = (&self.certificate, &self.key) else {
            return Ok(None);
        };
        Ok(Some(CertificateUpload {
            certificate: read(certificate)?,
            key: read(key)?,
        }))
    }

    /// Changes the settings where that is all there is to do.
    fn choose(&self, settings: &mut Value) {
        if !self.acme {
            return;
        }
        let tls = &mut settings["tls"];
        if tls.is_null() {
            *tls = json!({});
        }
        tls["acme"] = true.into();
        tls["certificate"] = Value::Null;
        tls["key"] = Value::Null;
    }
}

/// Lists as providers publish them, with an entry per line. Absent when there is no list, and an
/// error when there is nothing in it, for example because a download failed.
pub(crate) fn networks(lists: &[String]) -> Result<Option<Vec<String>>> {
    let mut all = Vec::new();
    for list in lists {
        let before = all.len();
        let entries = list.split(|c: char| c == ',' || c.is_whitespace());
        all.extend(entries.filter(|entry| !entry.is_empty()).map(str::to_owned));
        if all.len() == before {
            bail!("--trusted-proxy is empty. Did the download of the list fail?");
        }
    }
    Ok((!all.is_empty()).then_some(all))
}

/// Secrets are read from files, so that they stay out of the history of the shell.
#[derive(Debug, Args)]
pub struct Secrets {
    /// File containing the shared password for the access gate
    #[arg(long, value_name = "FILE")]
    gate_password_file: Option<PathBuf>,
    /// File that holds the OIDC client secret
    #[arg(long, value_name = "FILE")]
    gate_secret_file: Option<PathBuf>,
    /// File containing the CAPTCHA provider's secret key
    #[arg(long, value_name = "FILE")]
    captcha_secret_file: Option<PathBuf>,
}

impl Secrets {
    fn read(&self) -> Result<AppSecrets> {
        let line = |path: &Option<PathBuf>| {
            let text = path.as_deref().map(read).transpose()?;
            anyhow::Ok(text.map(|text| text.trim_end_matches(['\r', '\n']).to_owned()))
        };
        Ok(AppSecrets {
            gate_password: line(&self.gate_password_file)?,
            gate_secret: line(&self.gate_secret_file)?,
            captcha_secret: line(&self.captcha_secret_file)?,
        })
    }
}

/// Files for the block page. Its other settings are `block_page.title=...` and so on.
#[derive(Debug, Args)]
pub struct BlockPage {
    /// Your own block page. Must contain {{id}}, and may contain {{title}}, {{message}}, {{logo}},
    /// {{contact}}
    #[arg(long, value_name = "FILE")]
    block_html: Option<PathBuf>,
    /// Block response for clients that ask for JSON. Must contain {{id}}
    #[arg(long, value_name = "FILE")]
    block_json: Option<PathBuf>,
    /// PNG, JPEG, WebP, or SVG for the block page, up to 32 KB
    #[arg(long, value_name = "FILE")]
    logo: Option<PathBuf>,
}

impl BlockPage {
    fn choose(&self, settings: &mut Value) -> Result<()> {
        for (key, path) in [("html", &self.block_html), ("json", &self.block_json)] {
            if let Some(path) = path {
                settings["block_page"][key] = read(path)?.into();
            }
        }
        Ok(())
    }

    fn upload(&self) -> Result<Option<String>> {
        let Some(path) = &self.logo else {
            return Ok(None);
        };
        let image =
            std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
        Ok(Some(BASE64_STANDARD.encode(image)))
    }
}

fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))
}

#[derive(Debug, Subcommand)]
pub enum AppCommand {
    /// Show applications with the state of their upstreams and certificates
    List {
        #[command(flatten)]
        server: Server,
    },
    /// Show all settings of one application, using the names `app set` accepts
    Show {
        name: String,
        #[command(flatten)]
        server: Server,
    },
    /// Add an application, starting in detect mode
    Add {
        name: String,
        /// May be repeated
        #[arg(long, required = true)]
        domain: Vec<String>,
        /// host:port, http://host, or https://host. May be repeated
        #[arg(long, required = true)]
        upstream: Vec<String>,
        /// Add rules for what it is built with, starting in detect mode. Not listed? Use general:
        /// every application gets the same core protection
        #[arg(long, value_parser = profile())]
        profile: Option<Profile>,
        #[command(flatten)]
        tls: Tls,
        #[command(flatten)]
        secrets: Secrets,
        /// IPs or networks of the CDN or proxy in front, separated by spaces, commas, or lines
        #[arg(long, value_name = "LIST")]
        trusted_proxy: Vec<String>,
        /// Other settings, as in `app set`
        #[arg(value_parser = assignment)]
        settings: Vec<Assignment>,
        /// Also make the DNS records at your provider, see `rakitra-waf dns`
        #[arg(long)]
        dns: bool,
        #[command(flatten)]
        proxied: Proxied,
        /// With --dns: also replace records that lead somewhere else
        #[arg(long, requires = "dns")]
        replace_dns: bool,
        #[arg(long, default_value = "")]
        note: String,
        #[command(flatten)]
        consent: Consent,
        #[command(flatten)]
        server: Server,
    },
    /// Change settings, e.g. threshold=7 limits.depth=16 domains='["a.example.com"]'
    Set {
        name: String,
        #[arg(
            value_parser = assignment,
            required_unless_present_any = [
                "acme", "certificate", "trusted_proxy", "block_html", "block_json", "logo",
                "gate_password_file", "gate_secret_file", "captcha_secret_file"
            ]
        )]
        settings: Vec<Assignment>,
        #[command(flatten)]
        tls: Tls,
        #[command(flatten)]
        secrets: Secrets,
        /// IPs or networks of the CDN or proxy in front, separated by spaces, commas, or lines
        #[arg(long, value_name = "LIST")]
        trusted_proxy: Vec<String>,
        #[command(flatten)]
        page: BlockPage,
        /// Note for the history
        #[arg(long, default_value = "")]
        note: String,
        #[command(flatten)]
        loosening: Loosening,
        #[command(flatten)]
        consent: Consent,
        #[command(flatten)]
        server: Server,
    },
    /// Change the mode. Off needs --reason and --for, then the previous mode returns by itself
    Mode {
        name: String,
        mode: Mode,
        #[arg(long, required_if_eq("mode", "off"), default_value = "")]
        reason: String,
        /// How long protection stays off, e.g. 2h
        #[arg(long = "for", required_if_eq("mode", "off"), value_parser = hours)]
        duration: Option<u32>,
        #[command(flatten)]
        loosening: Loosening,
        #[command(flatten)]
        consent: Consent,
        #[command(flatten)]
        server: Server,
    },
    /// Test the connection to an upstream, before or after using it
    Probe {
        /// host:port, http://host, or https://host
        upstream: String,
        /// Use this application's connection settings
        #[arg(long)]
        app: Option<String>,
        #[command(flatten)]
        server: Server,
    },
    /// Who is locked out right now after repeated failed logins
    Locks {
        name: String,
        #[command(flatten)]
        server: Server,
    },
    /// Release one lock. Its number comes from `app locks`
    Unlock {
        name: String,
        id: String,
        #[command(flatten)]
        server: Server,
    },
    /// Check DNS, then open the application through the proxy, once with a harmless
    /// sample attack
    Check {
        name: String,
        #[command(flatten)]
        server: Server,
    },
    /// Delete an application and its own rules. Its visitors are refused from then on
    Remove {
        name: String,
        /// Also remove the DNS records that Rakitra WAF made for it
        #[arg(long)]
        dns: bool,
        #[command(flatten)]
        consent: Consent,
        #[command(flatten)]
        server: Server,
    },
}

/// `limits.depth=16`
#[derive(Debug, Clone)]
pub struct Assignment {
    path: Vec<String>,
    value: String,
}

pub(crate) fn assignment(text: &str) -> Result<Assignment, String> {
    let (path, value) = text
        .split_once('=')
        .filter(|(path, _)| !path.split('.').any(str::is_empty))
        .ok_or("write name=value, e.g. threshold=7")?;
    Ok(Assignment {
        path: path.split('.').map(Into::into).collect(),
        value: value.into(),
    })
}

pub fn execute(command: &AppCommand) -> Result<bool> {
    match command {
        AppCommand::List { server } => list(server)?,
        AppCommand::Show { name, server } => {
            let detail = ask(server, async |client| client.app(name).await)?;
            let settings = serde_json::to_value(&detail.settings)?;
            print(server, &detail, |out| show(out, "", &settings))?;
        }
        AppCommand::Locks { name, server } => {
            let locks = ask(server, async |client| client.locks(name).await)?;
            print(server, &locks, |out| {
                if locks.is_empty() {
                    writeln!(out, "Nothing is locked out.")?;
                }
                for lock in &locks {
                    writeln!(
                        out,
                        "{}  {}  {}  account {}  {} s left",
                        lock.id, lock.rule, lock.address, lock.account, lock.seconds_left
                    )?;
                }
                Ok(())
            })?;
        }
        AppCommand::Unlock { name, id, server } => {
            let done = ask(server, async |client| client.unlock(name, id).await)?;
            print(server, &done, |out| {
                Ok(writeln!(out, "{}", localize(&done.message))?)
            })?;
        }
        AppCommand::Add {
            name,
            domain,
            upstream,
            profile,
            tls,
            secrets,
            trusted_proxy,
            settings,
            dns,
            proxied,
            replace_dns,
            note,
            consent,
            server,
        } => {
            let secrets = secrets.read()?;
            let upstreams: Vec<_> = upstream
                .iter()
                .map(|address| json!({ "address": address }))
                .collect();
            let mut new = json!({ "name": name, "domains": domain, "upstreams": upstreams });
            tls.choose(&mut new);
            if let Some(proxies) = networks(trusted_proxy)? {
                new["client_ip"]["trusted_proxies"] = proxies.into();
            }
            let mut link = DnsLinkRequest {
                domains: domain.clone(),
                proxied: proxied.proxied,
                ..DnsLinkRequest::default()
            };
            if *dns {
                let found = ask(server, async |client| client.check_dns(&link).await)?;
                if *replace_dns {
                    link.replace = found.others();
                }
                if let Some(proxy) = found.trusted(proxied.proxied != Some(false)) {
                    proxy.trust(&mut new);
                }
                let mut err = io::stderr().lock();
                writeln!(err, "DNS, after the application is added:")?;
                crate::dns::preview(&mut err, &found)?;
                writeln!(err)?;
            }
            assign(&mut new, settings)?;
            let upload = tls.upload()?;
            let added = change(server, consent, &Loosening::none(), async |client, step| {
                let request = AppChange {
                    settings: new.clone(),
                    revision: None,
                    note: note.clone(),
                    profile: *profile,
                    acme: tls.consent(),
                    certificate: upload.clone(),
                    logo: None,
                    secrets: secrets.clone(),
                    dry_run: step.dry_run,
                    accept_loosening: step.accept_loosening,
                };
                client.add_app(&request).await
            })?;
            if added && *dns && !consent.dry_run {
                return crate::dns::linked(server, &link);
            }
            return Ok(added);
        }
        AppCommand::Set {
            name,
            settings,
            tls,
            secrets,
            trusted_proxy,
            page,
            note,
            loosening,
            consent,
            server,
        } => {
            let secrets = secrets.read()?;
            let detail = ask(server, async |client| client.app(name).await)?;
            let mut new = serde_json::to_value(&detail.settings)?;
            tls.choose(&mut new);
            if let Some(proxies) = networks(trusted_proxy)? {
                new["client_ip"]["trusted_proxies"] = proxies.into();
            }
            page.choose(&mut new)?;
            assign(&mut new, settings)?;
            let logo = page.upload()?;
            let upload = tls.upload()?;
            let names = |settings: &Value| -> Vec<String> {
                serde_json::from_value(settings["domains"].clone()).unwrap_or_default()
            };
            let (old, new_names) = (names(&serde_json::to_value(&detail.settings)?), names(&new));
            let changed = change(server, consent, loosening, async |client, step| {
                let request = AppChange {
                    settings: new.clone(),
                    revision: Some(detail.revision.clone()),
                    note: note.clone(),
                    profile: None,
                    acme: tls.consent(),
                    certificate: upload.clone(),
                    logo: logo.clone(),
                    secrets: secrets.clone(),
                    dry_run: step.dry_run,
                    accept_loosening: step.accept_loosening,
                };
                client.set_app(name, &request).await
            })?;
            if changed && !consent.dry_run {
                let only = |some: &[String], other: &[String]| {
                    let some = some.iter().filter(|name| !other.contains(name));
                    some.map(String::as_str).collect::<Vec<_>>().join(" ")
                };
                let (come, gone) = (only(&new_names, &old), only(&old, &new_names));
                if !come.is_empty() {
                    writeln!(io::stderr(), "DNS records: rakitra-waf dns link {come}")?;
                }
                if !gone.is_empty() {
                    writeln!(
                        io::stderr(),
                        "Old DNS records: rakitra-waf dns unlink {gone}"
                    )?;
                }
            }
            return Ok(changed);
        }
        AppCommand::Mode {
            name,
            mode,
            reason,
            duration,
            loosening,
            consent,
            server,
        } => {
            let mode = match mode {
                Mode::Block => "block",
                Mode::Detect => "detect",
                Mode::Off => "off",
            };
            return change(server, consent, loosening, async |client, step| {
                let request = ModeChange {
                    mode: mode.into(),
                    reason: reason.clone(),
                    hours: *duration,
                    dry_run: step.dry_run,
                    accept_loosening: step.accept_loosening,
                };
                client.set_mode(name, &request).await
            });
        }
        AppCommand::Probe {
            upstream,
            app,
            server,
        } => {
            let settings = match app {
                Some(name) => {
                    let detail = ask(server, async |client| client.app(name).await)?;
                    serde_json::to_value(&detail.settings)?
                }
                None => json!({ "name": "test", "domains": [], "upstreams": [upstream] }),
            };
            let request = UpstreamTest {
                settings,
                address: upstream.clone(),
            };
            let answer = ask(server, async |client| client.test_upstream(&request).await)?;
            print(server, &answer, |out| {
                if let (Some(status), Some(time)) = (answer.status, answer.milliseconds) {
                    writeln!(out, "Answered in {time} ms with HTTP {status}")?;
                }
                match &answer.problem {
                    Some(problem) => writeln!(out, "✕ {problem}"),
                    None => writeln!(out, "✓ Connected"),
                }?;
                let mut known = TECHNOLOGIES.iter();
                let guess = answer.technology.as_ref();
                match guess.and_then(|id| known.find(|item| item.id == id)) {
                    Some(found) => writeln!(
                        out,
                        "? Looks like {}. For its extra rules: --profile {}",
                        found.title,
                        found.profile.id()
                    ),
                    None => Ok(()),
                }
            })?;
            return Ok(answer.problem.is_none());
        }
        AppCommand::Check { name, server } => {
            let check = ask(server, async |client| client.check_app(name).await)?;
            print(server, &check, |out| {
                for item in &check.domains {
                    let (domain, found) = (&item.domain, item.addresses.join(", "));
                    if item.addresses.is_empty() {
                        writeln!(out, "✕ DNS {domain}: not found")?;
                    } else if item.here {
                        writeln!(out, "✓ DNS {domain}: {found}, this server")?;
                    } else {
                        writeln!(
                            out,
                            "? DNS {domain}: {found}. Make sure this is this server's public address, or a \
                             CDN in front of it"
                        )?;
                    }
                }
                describe_check(out, "Visit", &check.visit)?;
                describe_check(out, "Attack", &check.attack)
            })?;
            return Ok(check.visit.passed && check.attack.passed);
        }
        AppCommand::Remove {
            name,
            dns,
            consent,
            server,
        } => {
            let domains = if *dns {
                ask(server, async |client| client.app(name).await)?
                    .settings
                    .domains
            } else {
                Vec::new()
            };
            let removed = change(server, consent, &Loosening::none(), async |client, step| {
                let request = AppRemoval {
                    dry_run: step.dry_run,
                    accept_loosening: step.accept_loosening,
                };
                client.remove_app(name, &request).await
            })?;
            if removed && *dns {
                crate::dns::forget(server, domains, consent.dry_run)?;
            }
            return Ok(removed);
        }
    }
    Ok(true)
}

pub(crate) fn assign(settings: &mut Value, assignments: &[Assignment]) -> Result<()> {
    for Assignment { path, value } in assignments {
        let name = path.join(".");
        let mut place = &mut *settings;
        for part in path {
            // For example `tls`, before the application has it.
            if place.is_null() {
                *place = Map::new().into();
            }
            let group = place
                .as_object_mut()
                .with_context(|| format!("{name}: the part before .{part} is not a group"))?;
            place = group.entry(part).or_insert(Value::Null);
        }
        // Text does not need quotes, also when it looks like a number: `tls.min_version=1.3`.
        *place = match serde_json::from_str(value) {
            Ok(new @ (Value::Null | Value::Object(_) | Value::Array(_))) => new,
            Ok(new) if !place.is_string() && name != "tls.min_version" => new,
            Ok(Value::String(text)) => text.into(),
            _ if value.starts_with(['[', '{']) => bail!("{name}: invalid JSON"),
            _ => value.as_str().into(),
        };
    }
    Ok(())
}

/// One line per setting, as `app set` accepts it.
pub(crate) fn show(out: &mut dyn Write, prefix: &str, value: &Value) -> io::Result<()> {
    match value.as_object() {
        Some(group) if !group.is_empty() => group.iter().try_for_each(|(key, value)| {
            let name = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{prefix}.{key}")
            };
            show(out, &name, value)
        }),
        _ => {
            let text = match value {
                Value::String(text) => one_line(text),
                other => other.to_string(),
            };
            writeln!(out, "{prefix}={text}")
        }
    }
}

fn describe_check(out: &mut dyn Write, what: &str, check: &RequestCheck) -> io::Result<()> {
    let symbol = if check.passed { "✓" } else { "✕" };
    let time = check.milliseconds.map(|time| format!(" ({time} ms)"));
    let event = check.event.as_ref().map(|code| format!(" [{code}]"));
    let (time, event) = (time.unwrap_or_default(), event.unwrap_or_default());
    writeln!(out, "{symbol} {what}: {}{time}{event}", check.message)
}

fn list(server: &Server) -> Result<()> {
    let apps = ask(server, async |client| client.apps().await)?;
    print(server, &apps, |out| {
        if apps.is_empty() {
            writeln!(
                out,
                "No applications yet. Add one with `rakitra-waf app add`."
            )?;
        }
        apps.iter().try_for_each(|app| describe(out, app))
    })
}

fn describe(out: &mut dyn Write, app: &App) -> io::Result<()> {
    let mode = match app.mode.as_str() {
        "block" => "● Protect",
        "detect" => "◐ Detect",
        _ => "○ Off",
    };
    writeln!(out, "{}  {mode}  {}", app.name, app.domains.join(", "))?;
    writeln!(
        out,
        "  traffic      {:.1} requests/s  {} blocked in 24 hours",
        app.requests_per_second, app.blocked
    )?;
    if let Some(time) = app.paused_until {
        writeln!(out, "  turns on     {}", date(time))?;
    }
    for upstream in &app.upstreams {
        let health = if upstream.healthy {
            "✓ healthy"
        } else {
            "✕ failing"
        };
        let backup = if upstream.backup { "  backup" } else { "" };
        writeln!(out, "  upstream     {}  {health}{backup}", upstream.address)?;
    }
    if let Some(certificate) = &app.certificate {
        match certificate.days_left {
            Some(days) if days < 0 => writeln!(out, "  certificate  ✕ expired")?,
            Some(days) => writeln!(out, "  certificate  valid for {days} days")?,
            None => writeln!(out, "  certificate  ✕ none yet")?,
        }
        if let Some(error) = &certificate.error {
            writeln!(out, "  ACME         ✕ {error}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sets_values_at_a_path() {
        let mut settings = json!({ "balance": "round_robin", "limits": { "depth": 32 }, "tls": null,
            "domains": ["a"] });
        let changes = [
            "balance=ip_hash",
            "limits.depth=16",
            "tls.acme=true",
            "tls.min_version=1.3",
            "domains=[\"b\"]",
        ]
        .map(|text| assignment(text).unwrap());
        assign(&mut settings, &changes).unwrap();
        let expected = json!({ "balance": "ip_hash", "limits": { "depth": 16 },
            "tls": { "acme": true, "min_version": "1.3" }, "domains": ["b"] });
        assert_eq!(settings, expected);

        assert!(assignment("threshold").is_err() && assignment("a..b=1").is_err());
        for wrong in ["balance.x=1", "domains=[b]"] {
            assert!(assign(&mut settings, &[assignment(wrong).unwrap()]).is_err());
        }
    }
}
