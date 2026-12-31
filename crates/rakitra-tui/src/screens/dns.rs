// SPDX-License-Identifier: AGPL-3.0-only
//! Domains and records at a DNS provider.

use std::path::Path;

use crossterm::event::{KeyCode, KeyEvent};
use rakitra_client::{
    Client, ClientError, DnsChange, DnsImport, DnsNetworks, DnsNetworksChange, DnsOverview,
    DnsProviderChange, DnsProviderKind, DnsQuery, DnsRecord, DnsRecords, DnsReplacement,
    DnsSettingsChange, DnsTest, DnsType, DnsZoneChange, DnsZoneDetail, DnsZones, Done, data_text,
    parse_data,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};

use super::read;
use crate::form::{Form, FormWindow};
use crate::review::{Outcome, Review, Step};
use crate::theme::{Theme, Tone};
use crate::ui::{Cx, Keys, List, Screen, Slot, Text, above, clean, pair, span};

/// What only Cloudflare knows. It may not answer, and that is no problem here.
#[derive(Default)]
struct Seen {
    networks: Option<DnsNetworks>,
    /// The addresses that the internet sees, when none are set yet.
    addresses: Vec<String>,
}

#[derive(Default)]
pub struct Dns {
    setup: Slot<DnsOverview>,
    zones: Slot<DnsZones>,
    seen: Slot<Seen>,
    list: List,
}

fn settings(title: &'static str, object: &str, change: DnsSettingsChange) -> Review {
    Review::new(title, object, async move |client, step: Step| {
        let change = DnsSettingsChange {
            dry_run: step.dry_run,
            accept_loosening: step.accept_loosening,
            ..change.clone()
        };
        client.set_dns(&change).await
    })
}

/// Every provider wants something else, so that comes first.
fn kinds_form(setup: &DnsOverview) -> FormWindow {
    let names = setup.kinds.iter().map(|one| (&*one.kind, &*one.title));
    let form = Form::default().choice("Provider", "Where your domains are managed.", names, "");
    let setup = setup.clone();
    FormWindow::new("Connect a DNS provider", form, move |form, cx| {
        let kind = setup.kind(form.get("Provider"));
        let kind = kind.ok_or("choose a provider")?;
        let present = setup.providers.iter().find(|one| one.kind == kind.kind);
        let name = present.map_or(&kind.kind, |one| &one.name);
        cx.push(provider_form(kind, name));
        Ok(())
    })
}

fn provider_form(kind: &DnsProviderKind, name: &str) -> FormWindow {
    let mut form = Form::default().text(
        "Name here",
        "Yours to choose. The same name again replaces the credentials.",
        name,
    );
    for value in &kind.credentials {
        let label = value.label.clone();
        form = if !value.choices.is_empty() {
            let choices = value.choices.iter().map(|one| (&*one.value, &*one.label));
            form.choice(label, "", choices, "")
        } else if value.secret {
            form.secret(label, "Never shown again.")
        } else {
            form.text(label, "", "")
        };
    }
    let steps = kind.steps.iter().enumerate();
    let steps = steps.map(|(index, step)| format!("{}. {step}", index + 1));
    let steps: Vec<_> = steps.chain([kind.link.clone()]).collect();
    let title = format!("Connect {}", kind.title);
    let kind = kind.clone();
    FormWindow::new(title, form, move |form, cx| {
        let name = form.needs("Name here")?;
        let values = kind.credentials.iter().map(|value| {
            let given = form.needs(&value.label)?;
            Ok::<_, String>((value.name.clone(), given))
        });
        let change = DnsSettingsChange {
            provider: Some(DnsProviderChange {
                name: name.clone(),
                kind: kind.kind.clone(),
                credentials: Some(values.collect::<Result<_, _>>()?),
            }),
            ..DnsSettingsChange::default()
        };
        cx.push(settings("Connect a DNS provider", &name, change));
        Ok(())
    })
    .about(steps.join("\n"))
}

impl Screen for Dns {
    fn title(&self) -> String {
        "DNS Provider".into()
    }

    fn about(&self) -> &'static str {
        "See and change where your domains lead. A change goes to your DNS provider as soon as you confirm it."
    }

    fn keys(&self) -> Keys {
        vec![
            ("Enter", "records"),
            ("s", "DNSSEC"),
            ("n", "connect provider"),
            ("t", "test"),
            ("x", "forget provider"),
            ("a", "server addresses"),
            ("c", "trust Cloudflare"),
        ]
    }

    fn load(&mut self, cx: &mut Cx) {
        self.setup.load(cx, async |client| client.dns().await);
        self.zones.load(cx, async |client| client.dns_zones().await);
        self.seen.load(cx, async |client| {
            let setup = client.dns().await?;
            // Nobody is asked before an admin chose them.
            if setup.providers.is_empty() {
                return Ok(Seen::default());
            }
            let cloudflare = setup.providers.iter().any(|one| one.kind == "cloudflare");
            let addresses = match setup.addresses.is_empty() {
                true => client.dns_addresses().await.map(|seen| seen.found),
                false => Ok(Vec::new()),
            };
            Ok(Seen {
                networks: match cloudflare {
                    true => client.dns_networks().await.ok(),
                    false => None,
                },
                addresses: addresses.unwrap_or_default(),
            })
        });
    }

    fn poll(&mut self, _cx: &mut Cx) {
        self.setup.poll();
        self.zones.poll();
        self.seen.poll();
    }

    fn typing(&self) -> bool {
        self.list.typing()
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        if self.list.key(key) {
            return true;
        }
        let Some(setup) = &self.setup.value else {
            return false;
        };
        let names = || setup.providers.iter().map(|one| (&*one.name, &*one.name));
        match key.code {
            KeyCode::Char('n') => cx.push(kinds_form(setup)),
            KeyCode::Char('t' | 'x') if setup.providers.is_empty() => {
                cx.say(Tone::Muted, "No provider is connected. Press n.");
            }
            KeyCode::Char('t') => {
                let form = Form::default().choice("Provider", "", names(), "");
                cx.push(FormWindow::new("Test the connection", form, |form, cx| {
                    let test = DnsTest {
                        provider: form.some("Provider"),
                        ..DnsTest::default()
                    };
                    let about = "Reads the domains and some records. Changes nothing.";
                    cx.push(Review::act(
                        "Test the connection",
                        "",
                        about,
                        async move |client| client.test_dns(&test).await,
                    ));
                    Ok(())
                }));
            }
            KeyCode::Char('x') => {
                let form = Form::default().choice(
                    "Provider",
                    "Its records stay as they are. Only the credentials are forgotten here.",
                    names(),
                    "",
                );
                cx.push(FormWindow::new("Forget a provider", form, |form, cx| {
                    let name = form.needs("Provider")?;
                    let change = DnsSettingsChange {
                        remove: Some(name.clone()),
                        ..DnsSettingsChange::default()
                    };
                    cx.push(settings("Forget a provider", &name, change));
                    Ok(())
                }));
            }
            KeyCode::Char('c') => {
                let title = "Trust the present addresses of Cloudflare";
                let send = async |client: Client<'_>, step: Step| {
                    let change = DnsNetworksChange {
                        dry_run: step.dry_run,
                        accept_loosening: step.accept_loosening,
                        ..DnsNetworksChange::default()
                    };
                    client.trust_dns(&change).await
                };
                cx.push(Review::new(title, "cloudflare", send));
            }
            KeyCode::Char('a') => {
                let seen = self.seen.value.as_ref();
                let addresses = match (setup.addresses.as_slice(), seen) {
                    ([], Some(seen)) => &seen.addresses,
                    _ => &setup.addresses,
                };
                let form = Form::default().text(
                    "Public IPs",
                    "New records lead here. Compare them with those at your hosting provider.",
                    &addresses.join(", "),
                );
                cx.push(FormWindow::new("Server addresses", form, |form, cx| {
                    let change = DnsSettingsChange {
                        addresses: Some(form.list("Public IPs")),
                        ..DnsSettingsChange::default()
                    };
                    cx.push(settings("Server addresses", "addresses", change));
                    Ok(())
                }));
            }
            code => {
                let zones = self.zones.value.as_ref().map(|found| &*found.zones);
                let Some(zone) = self.list.of(zones.unwrap_or_default()) else {
                    return false;
                };
                match code {
                    KeyCode::Enter => match setup.kind(&zone.kind) {
                        Some(kind) => cx.push(Records::new(&zone.name, kind)),
                        None => return false,
                    },
                    KeyCode::Char('s') => cx.push(Zone::new(&zone.name)),
                    _ => return false,
                }
            }
        }
        true
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        let Some(setup) = &self.setup.value else {
            let line = self.setup.missing(theme).unwrap_or_default();
            frame.render_widget(line, area);
            return;
        };
        let mut lines = Vec::new();
        for one in &setup.providers {
            let state = one.error.as_deref().unwrap_or("connected");
            lines.push(pair(
                theme,
                "Provider",
                clean(&match setup.kind(&one.kind) {
                    Some(kind) => format!("{} ({}), {state}", one.name, kind.title),
                    None => format!("{}, {state}", one.name),
                }),
            ));
        }
        let addresses = match setup.addresses.as_slice() {
            [] => "not set, press a".into(),
            some => some.join(", "),
        };
        lines.push(pair(theme, "This server", addresses));
        let seen = self.seen.value.as_ref();
        if let Some(old) = seen.and_then(|seen| seen.networks.as_ref()) {
            let mut names = old.apps.clone();
            names.extend(old.panel.then(|| "this panel".into()));
            if !names.is_empty() {
                let text = format!(
                    "New addresses of Cloudflare are not trusted by {}. Press c.",
                    names.join(", ")
                );
                lines.push(theme.span(clean(&text), Tone::Attention).into());
            }
        }
        let found = self.zones.value.as_ref();
        for problem in found.into_iter().flat_map(|found| &found.problems) {
            lines.push(theme.span(clean(problem), Tone::Bad).into());
        }
        let area = above(frame, area, theme, lines);
        let Some(found) = found else {
            let line = self.zones.missing(theme).unwrap_or_default();
            frame.render_widget(line, area);
            return;
        };
        let columns = [
            ("DOMAIN", Constraint::Fill(2)),
            ("STATE", Constraint::Fill(1)),
            ("PROVIDER", Constraint::Fill(1)),
        ];
        let rows = found.zones.iter().map(|zone| {
            let (text, tone) = match (zone.status.as_str(), zone.paused) {
                ("active", false) => ("✓ active".into(), Tone::Good),
                ("active", true) => ("proxy paused".into(), Tone::Attention),
                ("unknown", _) => ("not known".into(), Tone::Muted),
                (other, _) => (clean(other), Tone::Attention),
            };
            vec![
                span(clean(&zone.name)),
                theme.span(text, tone),
                span(zone.provider.clone()),
            ]
        });
        let empty = if setup.providers.is_empty() {
            "No DNS provider is connected. Press n to connect one."
        } else {
            "The credentials do not reach any domain."
        };
        self.list
            .draw(frame, area, theme, &columns, rows.collect(), empty);
    }
}

fn change(zone: &str, change: DnsChange) -> Review {
    let domain = zone.to_owned();
    let send = async move |client: rakitra_client::Client<'_>, step: Step| {
        let change = DnsChange {
            dry_run: step.dry_run,
            accept_warnings: step.accept_loosening,
            ..change.clone()
        };
        client.change_dns(&domain, &change).await
    };
    Review::new("Change DNS records", zone, send).consent()
}

/// The fields differ from kind to kind, so that comes first.
fn kind_form(zone: &str, provider: &DnsProviderKind) -> FormWindow {
    let names = provider.types.iter().map(|one| (&*one.name, &*one.name));
    let form = Form::default().choice(
        "Type",
        "A for an IPv4 address, CNAME for another name.",
        names,
        "A",
    );
    let (zone, provider) = (zone.to_owned(), provider.clone());
    FormWindow::new("Add a record", form, move |form, cx| {
        let kind = provider.types.iter();
        let kind = kind.clone().find(|one| one.name == form.get("Type"));
        let kind = kind.ok_or("choose a type")?;
        cx.push(record_form(&zone, &provider, kind, None));
        Ok(())
    })
}

fn record_form(
    zone: &str,
    provider: &DnsProviderKind,
    kind: &DnsType,
    old: Option<&DnsRecord>,
) -> FormWindow {
    let new = DnsRecord {
        kind: kind.name.clone(),
        ttl: provider.ttl.usual,
        ..DnsRecord::default()
    };
    let present = old.unwrap_or(&new);
    let value = match &present.data {
        Some(data) if !kind.fields.is_empty() => data_text(data),
        _ if kind.fields.is_empty() => present.content.clone(),
        _ => {
            let empty = kind.fields.iter().map(|field| format!("{}=", field.name));
            empty.collect::<Vec<_>>().join("; ")
        }
    };
    let hint = if kind.fields.is_empty() {
        "For example 203.0.113.7 for A, or server.example.com for CNAME."
    } else {
        "Fill in every part after its =, with a semicolon between them."
    };
    // The words of the provider, so that everything is where people know it.
    let mut form = Form::default()
        .text(
            provider.name_label.clone(),
            "For example shop, or @ for the domain itself.",
            &present.name,
        )
        .text(provider.value_label.clone(), hint, &value);
    if kind.priority {
        let priority = present.priority.unwrap_or(10).to_string();
        form = form.text("Priority", "The lowest number comes first.", &priority);
    }
    if kind.proxiable {
        form = form.yes_no(
            "Through the proxy",
            "Visitors go through the provider, which hides the address of the server.",
            present.proxied,
        );
    }
    let limits = &provider.ttl;
    let mut hint = format!("{} to {} seconds", limits.min, limits.max);
    if limits.automatic {
        hint += ", or 1 for automatic";
    }
    if provider.sets {
        hint += ". It counts for all records of this name and type";
    }
    form = form.text("TTL", hint + ".", &present.ttl.to_string());
    if let Some(label) = &provider.comment_label {
        form = form.text(
            label.clone(),
            "Only for you and your team.",
            &present.comment,
        );
    }
    if provider.tags {
        form = form.text(
            "Tags",
            "For example team:web. Only on paid plans.",
            &present.tags.join(", "),
        );
    }
    let title = format!("{} record", kind.name);
    let (zone, kind, old) = (zone.to_owned(), kind.clone(), old.cloned());
    let provider = provider.clone();
    FormWindow::new(title, form, move |form, cx| {
        let mut after = old.clone().unwrap_or_else(|| new.clone());
        after.name = form.needs(&provider.name_label)?;
        let value = form.needs(&provider.value_label)?;
        if kind.fields.is_empty() {
            after.content = value;
        } else {
            after.data = Some(parse_data(&value)?);
        }
        if kind.priority {
            let priority = form.get("Priority").parse();
            after.priority = Some(priority.map_err(|_| "Priority must be 0 to 65535")?);
        }
        if kind.proxiable {
            after.proxied = form.is("Through the proxy");
        }
        let ttl = form.get("TTL").parse();
        after.ttl = ttl.map_err(|_| "TTL must be a number of seconds")?;
        if let Some(label) = &provider.comment_label {
            after.comment = form.get(label).into();
        }
        if provider.tags {
            after.tags = form.list("Tags");
        }
        let mut wanted = DnsChange::default();
        match old.clone() {
            Some(before) => wanted.change.push(DnsReplacement { before, after }),
            None => wanted.add.push(after),
        }
        cx.push(change(&zone, wanted));
        Ok(())
    })
}

struct Records {
    zone: String,
    provider: DnsProviderKind,
    page: u32,
    found: Slot<DnsRecords>,
    list: List,
}

impl Records {
    fn new(zone: &str, provider: &DnsProviderKind) -> Self {
        Self {
            zone: zone.into(),
            provider: provider.clone(),
            page: 1,
            found: Slot::default(),
            list: List::default(),
        }
    }

    fn import(&self, cx: &mut Cx) {
        let zone = self.zone.clone();
        let proxy = self.provider.proxy;
        let mut form = Form::default().text(
            "File",
            "A zone file in the BIND format, on this computer.",
            "",
        );
        if proxy {
            form = form.yes_no("Through the proxy", "Where that is possible.", false);
        }
        cx.push(FormWindow::new("Import records", form, move |form, cx| {
            let import = DnsImport {
                file: read(&form.needs("File")?)?,
                proxied: proxy && form.is("Through the proxy"),
                ..DnsImport::default()
            };
            let domain = zone.clone();
            let send = async move |client: rakitra_client::Client<'_>, step: Step| {
                let import = DnsImport {
                    dry_run: step.dry_run,
                    accept_warnings: step.accept_loosening,
                    ..import.clone()
                };
                client.import_dns(&domain, &import).await
            };
            cx.push(Review::new("Import records", &*zone, send).consent());
            Ok(())
        }));
    }

    fn export(&self, cx: &mut Cx) {
        let zone = self.zone.clone();
        let name = format!("{zone}.txt");
        let form = Form::default().text("File", "A new file on this computer.", &name);
        cx.push(FormWindow::new("Export records", form, move |form, cx| {
            let (path, zone) = (form.needs("File")?, zone.clone());
            let about = format!("All records of {zone} go to {path}, in the BIND format.");
            cx.push(Review::act(
                "Export records",
                "",
                about,
                async move |client| {
                    let file = client.export_dns(&zone).await?;
                    crate::create(Path::new(&path), file.as_bytes()).map_err(|error| {
                        ClientError::Write(std::io::Error::other(format!("{error:#}")))
                    })?;
                    Ok(Done {
                        message: format!("Written to {path}"),
                    })
                },
            ));
            Ok(())
        }));
    }
}

impl Screen for Records {
    fn title(&self) -> String {
        format!("DNS records of {}", self.zone)
    }

    fn keys(&self) -> Keys {
        let mut keys = vec![("n", "add"), ("e", "change")];
        if self.provider.proxy {
            keys.push(("p", "proxy on/off"));
        }
        keys.extend([
            ("d", "remove"),
            ("i", "import"),
            ("w", "export"),
            ("[ ]", "page"),
            ("/", "search"),
        ]);
        keys
    }

    fn load(&mut self, cx: &mut Cx) {
        let zone = self.zone.clone();
        let query = DnsQuery {
            page: Some(self.page),
            ..DnsQuery::default()
        };
        self.found.load(cx, async move |client| {
            client.dns_records(&zone, &query).await
        });
    }

    fn poll(&mut self, _cx: &mut Cx) {
        self.found.poll();
    }

    fn typing(&self) -> bool {
        self.list.typing()
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        if self.list.key(key) {
            return true;
        }
        let Some(found) = &self.found.value else {
            return false;
        };
        let pages = found.pages.max(1);
        match key.code {
            KeyCode::Char('n') => cx.push(kind_form(&self.zone, &self.provider)),
            KeyCode::Char('i') => self.import(cx),
            KeyCode::Char('w') => self.export(cx),
            KeyCode::Char(']') if self.page < pages => {
                self.page += 1;
                self.load(cx);
            }
            KeyCode::Char('[') if self.page > 1 => {
                self.page -= 1;
                self.load(cx);
            }
            code => {
                let Some(record) = self.list.of(&found.records) else {
                    return false;
                };
                let mut types = self.provider.types.iter();
                let kind = types.find(|one| one.name == record.kind);
                match (code, kind) {
                    (KeyCode::Char('e' | 'p' | 'd') | KeyCode::Enter, _)
                        if record.locked.is_some() =>
                    {
                        let why = record.locked.as_deref().unwrap_or_default();
                        cx.say(Tone::Muted, clean(why));
                    }
                    (KeyCode::Char('e') | KeyCode::Enter, Some(kind)) => {
                        cx.push(record_form(&self.zone, &self.provider, kind, Some(record)));
                    }
                    (KeyCode::Char('p'), Some(kind)) if kind.proxiable => {
                        let mut wanted = DnsChange::default();
                        wanted.change.push(DnsReplacement {
                            before: record.clone(),
                            after: DnsRecord {
                                proxied: !record.proxied,
                                ..record.clone()
                            },
                        });
                        cx.push(change(&self.zone, wanted));
                    }
                    (KeyCode::Char('d'), _) => {
                        let wanted = DnsChange {
                            remove: vec![record.clone()],
                            ..DnsChange::default()
                        };
                        cx.push(change(&self.zone, wanted));
                    }
                    (KeyCode::Char('e' | 'p') | KeyCode::Enter, _) => {
                        cx.say(Tone::Muted, "This type cannot be changed that way.");
                    }
                    _ => return false,
                }
            }
        }
        true
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        let Some(found) = &self.found.value else {
            let line = self.found.missing(theme).unwrap_or_default();
            frame.render_widget(line, area);
            return;
        };
        let [table, below] =
            Layout::vertical([Constraint::Fill(1), Constraint::Length(2)]).areas(area);
        let columns = [
            ("TYPE", Constraint::Length(10)),
            ("NAME", Constraint::Fill(2)),
            ("VALUE", Constraint::Fill(3)),
            (
                "PROXY",
                Constraint::Length(if self.provider.proxy { 8 } else { 0 }),
            ),
        ];
        let rows = found.records.iter().map(|one| {
            let proxy = match one.proxied {
                _ if !self.provider.proxy => span(""),
                true => theme.span("on", Tone::Attention),
                false => theme.span("off", Tone::Muted),
            };
            vec![
                span(clean(&one.kind)),
                span(clean(&one.name)),
                span(clean(&one.text())),
                proxy,
            ]
        });
        self.list
            .draw(frame, table, theme, &columns, rows.collect(), "No records.");
        let text = format!(
            "{} records, page {} of {}. Search only looks at this page.",
            found.total,
            found.page,
            found.pages.max(1)
        );
        Text::new(vec![theme.span(text, Tone::Muted).into()]).draw(frame, below, theme);
    }
}

/// DNSSEC and CNAME flattening.
struct Zone {
    name: String,
    found: Slot<DnsZoneDetail>,
}

impl Zone {
    fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            found: Slot::default(),
        }
    }

    fn change(&self, wanted: DnsZoneChange) -> Review {
        let zone = self.name.clone();
        let send = async move |client: rakitra_client::Client<'_>, step: Step| {
            let change = DnsZoneChange {
                dry_run: step.dry_run,
                accept_warnings: step.accept_loosening,
                ..wanted.clone()
            };
            client.change_zone(&zone, &change).await
        };
        Review::new("Change the domain", &*self.name, send).consent()
    }
}

fn is_on(status: &str) -> bool {
    matches!(status, "active" | "pending")
}

impl Screen for Zone {
    fn title(&self) -> String {
        format!("DNSSEC of {}", self.name)
    }

    fn keys(&self) -> Keys {
        vec![("d", "DNSSEC on/off"), ("f", "CNAME flattening on/off")]
    }

    fn load(&mut self, cx: &mut Cx) {
        let zone = self.name.clone();
        self.found
            .load(cx, async move |client| client.dns_zone(&zone).await);
    }

    fn poll(&mut self, _cx: &mut Cx) {
        self.found.poll();
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        let Some(found) = &self.found.value else {
            return false;
        };
        match (key.code, &found.dnssec, found.flatten_all) {
            (KeyCode::Char('d'), Some(dnssec), _) => cx.push(self.change(DnsZoneChange {
                dnssec: Some(!is_on(&dnssec.status)),
                ..DnsZoneChange::default()
            })),
            (KeyCode::Char('f'), _, Some(on)) => cx.push(self.change(DnsZoneChange {
                flatten_all: Some(!on),
                ..DnsZoneChange::default()
            })),
            _ => return false,
        }
        true
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        let Some(found) = &self.found.value else {
            let line = self.found.missing(theme).unwrap_or_default();
            frame.render_widget(line, area);
            return;
        };
        let mut lines = vec![pair(
            theme,
            "Name servers",
            clean(&found.zone.name_servers.join(", ")),
        )];
        if found.dnssec.is_none() && found.problems.is_empty() {
            let text = "DNSSEC cannot be changed here for this provider.";
            lines.push(theme.span(text, Tone::Muted).into());
        }
        if let Some(dnssec) = &found.dnssec {
            lines.push(pair(theme, "DNSSEC", clean(&dnssec.status)));
            if let Some(ds) = &dnssec.ds {
                lines.push(pair(theme, "DS record", clean(ds)));
                let text = "Add it at the company where you bought the domain.";
                lines.push(theme.span(text, Tone::Muted).into());
            }
        }
        if let Some(on) = found.flatten_all {
            let text = if on { "on" } else { "off" };
            lines.push(pair(theme, "Flattening", text));
        }
        for problem in &found.problems {
            lines.push(theme.span(clean(problem), Tone::Attention).into());
        }
        Text::new(lines).draw(frame, area, theme);
    }
}

impl From<rakitra_client::DnsPlan> for Outcome {
    fn from(plan: rakitra_client::DnsPlan) -> Self {
        Self {
            text: plan.text(),
            unchanged: plan.changes.is_empty(),
            loosened: plan.warnings,
            message: (plan.note).unwrap_or_else(|| "The provider has the change.".into()),
            ..Self::default()
        }
    }
}
