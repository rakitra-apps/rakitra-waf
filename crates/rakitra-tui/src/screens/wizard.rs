// SPDX-License-Identifier: AGPL-3.0-only
//! Adds an application in the same five steps as the panel (EZ-08).

use crossterm::event::{KeyCode, KeyEvent};
use rakitra_client::{
    AcmeConsent, AppChange, AppOptions, CertificateUpload, DnsLinkRequest, DnsLinks,
    UpstreamAnswer, UpstreamTest,
};
use rakitra_rules::{Profile, TECHNOLOGIES};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::Line;
use serde_json::{Value, json};

use super::app::AppView;
use super::apps::Check;
use super::links::Links;
use super::read;
use crate::form::{Answer, FORM_KEYS, Form};
use crate::review::{Review, Step, colored};
use crate::theme::{Theme, Tone};
use crate::ui::{Cx, Keys, Reader, Screen, Slot, Text, clean, span, wrap};

const STEPS: [&str; 5] = ["Address", "Built with", "HTTPS", "Protection", "Go live"];
/// The question of each step, and why it is asked.
const QUESTIONS: [(&str, &str); 4] = [
    (
        "Where is your application?",
        "Rakitra WAF stands between your visitors and your application. It needs to know both \
         sides.",
    ),
    (
        "What is it built with? (optional)",
        "Rakitra WAF protects every website and API, in any language or framework. If you tell \
         what yours is built with, it also watches the files and pages that attackers look for \
         there.",
    ),
    (
        "How should the connection be secured?",
        "HTTPS needs a certificate. Rakitra WAF can get one for you and renew it.",
    ),
    (
        "What should happen to attacks?",
        "You can change this at any moment, and it takes effect right away.",
    ),
];

const MAKE: &str = "Make DNS records";
const REPLACE: &str = "Replace other records";
const PROXIED: &str = "Through the provider's proxy";

pub struct Wizard {
    options: Slot<AppOptions>,
    /// Of the first four steps. The last one is a window after the application was added.
    forms: Vec<Form>,
    step: usize,
    upstreams: Slot<Vec<(String, UpstreamAnswer)>>,
    /// Where the domains lead now.
    links: Slot<DnsLinks>,
    error: String,
}

impl Default for Wizard {
    fn default() -> Self {
        let address = Form::default()
            .text(
                "Domain",
                "What visitors type in their browser, e.g. shop.example.com. Separate several with commas.",
                "",
            )
            .text(
                "Application address",
                "Where it runs now: host:port, http://host, or https://host. Separate several with commas.",
                "",
            )
            .text(
                "Name in these screens",
                "Only you see it. Lowercase letters, numbers, and hyphens. It cannot be changed later.",
                "",
            )
            .yes_no(
                "Use HTTP/2",
                "To talk to the application. Needed for gRPC. Leave it off for ordinary websites.",
                false,
            )
            .text(
                "CDN or proxy",
                "IP addresses or ranges of a proxy in front of this server. Empty if visitors come directly, or if your DNS provider is connected here: its proxy is added for you.",
                "",
            );
        Self {
            options: Slot::default(),
            forms: vec![address],
            step: 0,
            upstreams: Slot::default(),
            links: Slot::default(),
            error: String::new(),
        }
    }
}

impl Wizard {
    fn form(&self, step: usize) -> Form {
        let options = self.options.value.as_ref();
        match step {
            1 => {
                let profiles = options
                    .map(|options| &*options.profiles)
                    .unwrap_or_default();
                let profiles = profiles.iter().map(|profile| {
                    let id = serde_json::to_value(profile.id).unwrap_or_default();
                    (
                        id.as_str().unwrap_or_default().to_owned(),
                        profile.title.clone(),
                    )
                });
                Form::default().choice(
                    "Built with",
                    "Not listed? Choose General site. Every application is protected.",
                    profiles.collect::<Vec<_>>(),
                    "general",
                )
            }
            2 => {
                let mut sources = vec![("none", "No HTTPS")];
                if options.is_some_and(|options| options.https) {
                    if options.is_some_and(|options| options.http) {
                        sources.push(("acme", "Free and automatic (Let's Encrypt)"));
                    }
                    sources.push(("file", "I already have a certificate"));
                }
                Form::default()
                    .choice(
                        "Certificate",
                        "Without HTTPS only for tests, or when a CDN takes care of it. More choices appear when the configuration file has `proxy.listen_tls`.",
                        sources,
                        "none",
                    )
                    .text(
                        "Email",
                        "Optional. Let's Encrypt uses it to warn you about problems.",
                        "",
                    )
                    .yes_no(
                        "Accept terms",
                        "The terms of Let's Encrypt: https://letsencrypt.org/repository/",
                        options.is_some_and(|options| options.acme),
                    )
                    .text(
                        "Certificate file",
                        "Only for your own certificate. PEM on this computer, with its intermediates.",
                        "",
                    )
                    .text(
                        "Key file",
                        "Only for your own certificate. Never shown again.",
                        "",
                    )
            }
            _ => self.dns_fields(Form::default().choice(
                "Attacks",
                "Block: requests with a clear attack never reach your application. Record: nothing is blocked, but you see what would have been. Good for a busy site.",
                [
                    ("block", "Block attacks now"),
                    ("detect", "Only record at first"),
                ],
                "block",
            )),
        }
    }

    /// Only the choices that matter for these domains.
    fn dns_fields(&self, mut form: Form) -> Form {
        let Some(links) = &self.links.value else {
            return form;
        };
        let new = |state: &str| links.domains.iter().any(|link| link.state == state);
        if new("add") {
            form = form.yes_no(
                MAKE,
                "Your DNS provider gets the records that are missing, after the application is added.",
                true,
            );
        }
        if new("elsewhere") {
            form = form.yes_no(
                REPLACE,
                "Some domains lead somewhere else now, see below. With Yes, visitors come here.",
                false,
            );
        }
        if let Some(usual) = links.proxy_choice() {
            form = form.yes_no(
                PROXIED,
                "Hides the address of this server. Its networks are trusted automatically.",
                usual,
            );
        }
        form
    }

    /// What to do with DNS, and whether that is anything at all.
    fn link(&self) -> (DnsLinkRequest, bool) {
        let mut request = DnsLinkRequest {
            domains: self.forms[0].list("Domain"),
            ..DnsLinkRequest::default()
        };
        let (Some(links), Some(form)) = (&self.links.value, self.forms.get(3)) else {
            return (request, false);
        };
        let make = links.has("add") && form.is(MAKE);
        let replace = links.has("elsewhere") && form.is(REPLACE);
        if links.proxy_choice().is_some() {
            request.proxied = Some(form.is(PROXIED));
        }
        if replace {
            request.replace = links.others();
        }
        if !make {
            // Only those that are replaced.
            let others = links
                .domains
                .iter()
                .filter(|link| link.state == "elsewhere");
            let others = others.map(|link| link.domain.clone());
            if replace {
                request.domains = others.collect();
            }
        }
        (request, make || replace)
    }

    fn check(&self) -> Result<(), String> {
        let form = &self.forms[self.step];
        match self.step {
            0 => {
                for label in ["Domain", "Application address", "Name in these screens"] {
                    form.needs(label)?;
                }
            }
            2 => match form.get("Certificate") {
                "acme" if !form.is("Accept terms") => {
                    return Err("Let's Encrypt needs you to accept its terms".into());
                }
                "file" => {
                    form.needs("Certificate file")?;
                    form.needs("Key file")?;
                }
                _ => {}
            },
            _ => {}
        }
        Ok(())
    }

    fn settings(&self) -> Value {
        let address = &self.forms[0];
        let mut settings = json!({
            "name": address.get("Name in these screens"),
            "domains": address.list("Domain"),
            "upstreams": address.list("Application address"),
            "upstream_http2": address.is("Use HTTP/2"),
            "client_ip": { "trusted_proxies": address.list("CDN or proxy") },
        });
        if self
            .forms
            .get(2)
            .is_some_and(|form| form.get("Certificate") == "acme")
        {
            settings["tls"] = json!({ "acme": true });
        }
        if let Some(form) = self.forms.get(3) {
            settings["mode"] = form.get("Attacks").into();
        }
        if let Some(links) = &self.links.value {
            let (request, acts) = self.link();
            let proxied = acts && request.proxied == Some(true);
            if let Some(proxy) = links.trusted(proxied) {
                proxy.trust(&mut settings);
            }
        }
        settings
    }

    fn review(&self) -> Result<Review, String> {
        let tls = &self.forms[2];
        let certificate = match tls.get("Certificate") {
            "file" => Some(CertificateUpload {
                certificate: read(tls.get("Certificate file"))?,
                key: read(tls.get("Key file"))?,
            }),
            _ => None,
        };
        let new_consent = self
            .options
            .value
            .as_ref()
            .is_some_and(|options| !options.acme);
        let acme = (tls.get("Certificate") == "acme" && new_consent).then(|| AcmeConsent {
            email: tls.get("Email").into(),
            accept_terms: true,
        });
        let profile = Value::from(self.forms[1].get("Built with"));
        let change = AppChange {
            settings: self.settings(),
            profile: serde_json::from_value::<Profile>(profile).ok(),
            acme,
            certificate,
            ..AppChange::default()
        };
        let name = self.forms[0].get("Name in these screens").to_owned();
        let domains = self.forms[0].list("Domain").join(", ");
        let (request, acts) = self.link();
        let known = self.links.value.is_some();
        let title = format!("Add application {name}");
        Ok(
            Review::new(title, name.clone(), async move |client, step: Step| {
                let change = AppChange {
                    dry_run: step.dry_run,
                    accept_loosening: step.accept_loosening,
                    ..change.clone()
                };
                client.add_app(&change).await
            })
            .then(move |cx| {
                // The wizard makes way for the application.
                cx.close();
                cx.push(AppView::new(&name));
                cx.push(Check::new(name));
                if acts {
                    cx.push(Links::make(request));
                    return;
                }
                if known {
                    cx.push(Links::look(request.domains));
                    return;
                }
                let lines = vec![
                    Line::from(format!(
                        "Do this where you manage your DNS, usually at the company where you bought \
                         the domain. Point {} to the public address of this server: an A record, \
                         and AAAA for IPv6.",
                        clean(&domains)
                    )),
                    Line::default(),
                    "Until then, visitors still go straight to your application. An automatic \
                     certificate is requested as soon as the domain points here."
                        .into(),
                ];
                cx.push(Reader::new("Point your domain to this server", lines).window());
            }),
        )
    }

    fn next(&mut self, cx: &mut Cx) -> Result<(), String> {
        self.check()?;
        if self.options.value.is_none() {
            return Err("the choices are not loaded yet, try again".into());
        }
        if self.step == 0 {
            self.test(cx);
        }
        if self.step == 2 && self.links.is_running() {
            return Err("still looking up the domains, try again in a moment".into());
        }
        if self.step == 3 {
            cx.push(self.review()?);
            return Ok(());
        }
        self.step += 1;
        if self.forms.len() == self.step {
            self.forms.push(self.form(self.step));
        }
        Ok(())
    }

    /// The result is shown during the next steps. It is a hint, not a condition.
    fn test(&mut self, cx: &Cx) {
        let settings = self.settings();
        let addresses = self.forms[0].list("Application address");
        let request = DnsLinkRequest {
            domains: self.forms[0].list("Domain"),
            ..DnsLinkRequest::default()
        };
        // The questions of the last step depend on the domains.
        self.forms.truncate(3);
        self.links = Slot::default();
        self.links
            .load(cx, async move |client| client.check_dns(&request).await);
        self.upstreams.value = None;
        self.upstreams.load(cx, async move |client| {
            let mut answers = Vec::new();
            for address in addresses {
                let request = UpstreamTest {
                    settings: settings.clone(),
                    address: address.clone(),
                };
                answers.push((address, client.test_upstream(&request).await?));
            }
            Ok(answers)
        });
    }
}

pub fn answer_line(theme: Theme, address: &str, answer: &UpstreamAnswer) -> Line<'static> {
    let time = match (answer.status, answer.milliseconds) {
        (Some(status), Some(time)) => format!(" (HTTP {status}, {time} ms)"),
        _ => String::new(),
    };
    let (symbol, tone, text) = match &answer.problem {
        Some(problem) => ("✕", Tone::Attention, problem.clone()),
        None => ("✓", Tone::Good, "connected".into()),
    };
    let guess = answer
        .technology
        .iter()
        .filter_map(|id| TECHNOLOGIES.iter().find(|item| item.id == id))
        .map(|item| format!(". Looks like {}", item.title));
    let guess: String = guess.collect();
    let text = format!(" {}: {}{time}{guess}", clean(address), clean(&text));
    vec![theme.span(symbol, tone), span(text)].into()
}

impl Screen for Wizard {
    fn title(&self) -> String {
        "Add application".into()
    }

    fn keys(&self) -> Keys {
        let mut keys = FORM_KEYS.to_vec();
        keys.push((
            "Esc",
            if self.step == 0 {
                "cancel"
            } else {
                "previous step"
            },
        ));
        keys
    }

    fn typing(&self) -> bool {
        true
    }

    fn load(&mut self, cx: &mut Cx) {
        self.options
            .load(cx, async |client| client.app_options().await);
    }

    fn poll(&mut self, _cx: &mut Cx) {
        self.options.poll();
        self.upstreams.poll();
        self.links.poll();
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        if key.code == KeyCode::Esc && self.step > 0 {
            self.step -= 1;
            self.error.clear();
            return true;
        }
        match self.forms[self.step].key(key) {
            Answer::Submit => self.error = self.next(cx).err().unwrap_or_default(),
            Answer::Cancel => cx.close(),
            Answer::None => {}
        }
        true
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        let (question, why) = QUESTIONS[self.step];
        let [steps, _, top, form, below] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(4),
            Constraint::Length(9),
            Constraint::Fill(1),
        ])
        .areas(area);
        let names = STEPS.iter().enumerate().map(|(index, name)| {
            let mark = if index < self.step {
                "✓".into()
            } else {
                (index + 1).to_string()
            };
            let text = format!("{mark} {name}   ");
            if index == self.step {
                ratatui::text::Span::styled(text, theme.heading())
            } else {
                theme.span(text, Tone::Muted)
            }
        });
        frame.render_widget(Line::from(names.collect::<Vec<_>>()), steps);
        let question = ratatui::text::Span::styled(question, theme.heading());
        let why = theme.span(why, Tone::Muted);
        Text::new(vec![question.into(), why.into()]).draw(frame, top, theme);
        self.forms[self.step].draw(frame, form, theme);
        let mut lines = Vec::new();
        if !self.error.is_empty() {
            let text = format!("✕ {}", clean(&self.error));
            lines.push(Line::from(theme.span(text, Tone::Bad)));
        }
        if let Some(error) = &self.options.error {
            let text = format!("✕ {}", clean(error));
            lines.push(theme.span(text, Tone::Bad).into());
        }
        if self.step > 0 {
            lines.push(
                theme
                    .span("Does your application answer?", Tone::Muted)
                    .into(),
            );
            match &self.upstreams.value {
                Some(answers) => lines.extend(
                    answers
                        .iter()
                        .map(|(address, answer)| answer_line(theme, address, answer)),
                ),
                None => lines.extend(self.upstreams.missing(theme)),
            }
        }
        if self.step == 3
            && let Some(links) = &self.links.value
        {
            lines.push(Line::default());
            lines.push(theme.span("Where the domains lead", Tone::Muted).into());
            lines.extend(colored(&links.text(), theme));
        }
        if self.step == 1
            && let Some(options) = &self.options.value
        {
            let chosen = self.forms[1].get("Built with");
            let profile = options
                .profiles
                .iter()
                .find(|profile| serde_json::to_value(profile.id).is_ok_and(|id| id == chosen));
            let rules = profile.iter().flat_map(|profile| &profile.rules);
            let rules: Vec<_> = rules.map(|rule| clean(rule).to_string()).collect();
            if !rules.is_empty() {
                lines.push(Line::default());
                lines.push(theme.span("Also watched for:", Tone::Muted).into());
                lines.push(Line::from(rules.join(", ")));
            }
        }
        for (line, row) in wrap(&lines, below.width).iter().zip(below.rows()) {
            frame.render_widget(line, row);
        }
    }
}
