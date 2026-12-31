// SPDX-License-Identifier: AGPL-3.0-only
//! Makes domains lead to this server. Used after an application or the panel got a domain.

use crossterm::event::{KeyCode, KeyEvent};
use rakitra_client::{Client, DnsLinkRequest, DnsLinks, DnsUnlinkRequest};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::Line;

use crate::review::{Review, Step, colored};
use crate::theme::{Theme, Tone};
use crate::ui::{Cx, Keys, Screen, Slot, Text, clean, window, wrap};

pub struct Links {
    request: DnsLinkRequest,
    /// Makes the records, instead of only looking.
    act: bool,
    /// Also those that lead elsewhere.
    replace: bool,
    /// Whether it is about the panel, which may be in a VPN.
    panel: bool,
    found: Slot<DnsLinks>,
    text: Text,
}

impl Links {
    /// Shows where they lead, and offers to change it.
    pub fn look(domains: Vec<String>) -> Self {
        Self {
            request: DnsLinkRequest {
                domains,
                ..DnsLinkRequest::default()
            },
            act: false,
            replace: false,
            panel: false,
            found: Slot::default(),
            text: Text::default(),
        }
    }

    pub fn panel(domains: Vec<String>) -> Self {
        Self {
            panel: true,
            ..Self::look(domains)
        }
    }

    /// Makes them at once, because the person agreed before.
    pub fn make(request: DnsLinkRequest) -> Self {
        Self {
            act: true,
            request,
            ..Self::look(Vec::new())
        }
    }

    fn start(&mut self, cx: &Cx) {
        let (request, act) = (self.request.clone(), self.act);
        self.found.load(cx, async move |client: Client<'_>| {
            if act {
                client.link_dns(&request).await
            } else {
                client.check_dns(&request).await
            }
        });
    }

    fn proxied(&self) -> bool {
        let links = self.found.value.iter().flat_map(|found| &found.domains);
        let mut new = links.filter(|link| matches!(&*link.state, "add" | "elsewhere"));
        self.request
            .proxied
            .unwrap_or_else(|| new.any(|link| link.proxied))
    }

    /// Whether the provider has a proxy at all.
    fn proxiable(&self) -> bool {
        let found = self.found.value.as_ref();
        found.is_some_and(|found| found.proxy_choice().is_some())
    }

    /// Whether Enter does something.
    fn ready(&self) -> bool {
        let found = self.found.value.as_ref();
        !self.act
            && !self.found.is_running()
            && found.is_some_and(|found| found.has("add") || self.replace && found.has("elsewhere"))
    }
}

/// Those with records that Rakitra WAF made. Without a provider or the right to look, there are
/// none to offer.
pub async fn marked(client: &Client<'_>, domains: &[String]) -> Vec<String> {
    let request = DnsUnlinkRequest {
        domains: domains.to_vec(),
        dry_run: true,
    };
    if domains.is_empty() {
        return Vec::new();
    }
    // Records that may be from here only get a note. Nothing would happen to them.
    let found = client.unlink_dns(&request).await.unwrap_or_default();
    let mut names: Vec<_> = found.changes.into_iter().map(|one| one.name).collect();
    names.dedup();
    names
}

/// Offers to remove the records of domains that are not used any more.
pub fn forget(domains: Vec<String>) -> Review {
    let title = "Remove the old DNS records";
    let object = domains.join(", ");
    Review::new(title, object, async move |client, step: Step| {
        let request = DnsUnlinkRequest {
            domains: domains.clone(),
            dry_run: step.dry_run,
        };
        client.unlink_dns(&request).await
    })
}

impl Screen for Links {
    fn title(&self) -> String {
        "DNS records".into()
    }

    fn keys(&self) -> Keys {
        let mut keys = Vec::new();
        let found = self.found.value.as_ref();
        if self.ready() {
            keys.push(("Enter", "make the records"));
        }
        if !self.act {
            if found.is_some_and(|found| found.has("elsewhere")) {
                keys.push((
                    "x",
                    if self.replace {
                        "leave others"
                    } else {
                        "replace others"
                    },
                ));
            }
            if self.proxiable() {
                keys.push((
                    "p",
                    if self.proxied() {
                        "DNS only"
                    } else {
                        "through proxy"
                    },
                ));
            }
            if self.panel {
                keys.push((
                    "v",
                    if self.request.vpn {
                        "public"
                    } else {
                        "only in the VPN"
                    },
                ));
            }
        }
        keys.extend([("r", "try again"), ("Esc", "close")]);
        keys
    }

    fn overlay(&self) -> bool {
        true
    }

    fn load(&mut self, cx: &mut Cx) {
        self.start(cx);
    }

    fn poll(&mut self, _cx: &mut Cx) {
        self.found.poll();
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        match key.code {
            KeyCode::Esc => cx.close(),
            KeyCode::Enter if self.ready() => {
                let found = self.found.value.as_ref();
                let others = found.filter(|_| self.replace).map(DnsLinks::others);
                self.request.replace = others.unwrap_or_default();
                self.act = true;
                self.start(cx);
            }
            KeyCode::Char('r') if !self.found.is_running() => self.start(cx),
            KeyCode::Char('x') if !self.act => self.replace = !self.replace,
            KeyCode::Char('p') if !self.act && self.proxiable() => {
                self.request.proxied = Some(!self.proxied());
                self.start(cx);
            }
            KeyCode::Char('v') if !self.act && self.panel => {
                self.request.vpn = !self.request.vpn;
                self.request.proxied = None;
                self.start(cx);
            }
            _ => return self.text.key(key),
        }
        true
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        let mut lines = Vec::new();
        if let Some(found) = &self.found.value {
            lines = colored(&found.text(), theme);
            if !self.act && found.has("elsewhere") {
                let text = if self.replace {
                    "⚠ What leads elsewhere is replaced. Visitors go to this server from then on."
                } else {
                    "What leads elsewhere stays as it is. Press x to replace it."
                };
                lines.push(Line::default());
                lines.push(theme.span(text, Tone::Attention).into());
            }
        }
        if let Some(error) = &self.found.error {
            let text = format!("✕ {}", clean(error));
            lines.push(theme.span(text, Tone::Bad).into());
        } else if self.found.is_running() {
            lines.push(theme.span("Asking the DNS provider…", Tone::Muted).into());
        }
        let width = area.width.min(100);
        let height = wrap(&lines, width.saturating_sub(4)).len();
        let height = u16::try_from(height).unwrap_or(u16::MAX).saturating_add(2);
        self.text.replace(lines);
        let inside = window(frame, area, theme, "DNS records", (width, height));
        self.text.draw(frame, inside, theme);
    }
}
