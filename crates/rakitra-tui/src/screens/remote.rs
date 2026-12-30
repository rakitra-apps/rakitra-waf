// SPDX-License-Identifier: AGPL-3.0-only
//! Opens and closes the panel for other computers.

use crossterm::event::{KeyCode, KeyEvent};
use rakitra_client::{AcmeConsent, AppOptions, RemoteAccess, RemoteChange};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::Line;

use crate::form::{Form, FormWindow};
use crate::review::{Review, Step};
use crate::theme::{Theme, Tone};
use crate::ui::{Cx, Keys, Screen, Slot, Text, clean, pair, verdict};

const TERMS: &str = "Accept the terms of Let's Encrypt";

#[derive(Default)]
pub struct Remote {
    /// The inner one is absent when the panel is closed.
    found: Slot<(Option<RemoteAccess>, AppOptions)>,
}

fn change(change: RemoteChange) -> Review {
    Review::new(
        "Remote access",
        "remote",
        async move |client, step: Step| {
            let change = RemoteChange {
                dry_run: step.dry_run,
                accept_loosening: step.accept_loosening,
                ..change.clone()
            };
            client.set_remote_access(&change).await
        },
    )
}

/// The names in addresses such as `https://waf.example.com:9443`.
fn names(urls: &[String]) -> String {
    let name = |url: &String| {
        let host = url.trim_start_matches("https://");
        let host = match host.split_once(']') {
            Some((address, _)) => address.trim_start_matches('['),
            None => host.split(':').next().unwrap_or_default(),
        };
        host.to_owned()
    };
    urls.iter().map(name).collect::<Vec<_>>().join(", ")
}

fn form(present: Option<&RemoteAccess>, options: &AppOptions) -> FormWindow {
    let asks = !options.acme;
    let certificate = present.is_none_or(|remote| remote.acme);
    let mut form = Form::default()
        .text(
            "Domains",
            "For example waf.example.com. It has to point to this server.",
            &present.map(|remote| names(&remote.urls)).unwrap_or_default(),
        )
        .text(
            "Who may connect",
            "IPs or networks, such as 203.0.113.0/24. Write everyone to allow all.",
            &present.map_or(String::new(), |remote| match remote.allow.as_slice() {
                [] => "everyone".into(),
                some => some.join(", "),
            }),
        )
        .text(
            "Address",
            "IP and port. Empty uses the HTTPS address of the proxy, so no other port has to be open.",
            present.map_or("", |remote| &remote.listen),
        )
        .yes_no(
            "Use Let's Encrypt",
            "Without it, the certificate file of the configuration is used, or one that browsers warn about.",
            certificate,
        );
    if asks {
        form = form.yes_no(TERMS, "https://letsencrypt.org/repository/", false);
    }
    FormWindow::new("Allow other computers", form, move |form, cx| {
        let acme = form.is("Use Let's Encrypt");
        let agreed = asks && form.is(TERMS);
        if acme && asks && !agreed {
            return Err("Let's Encrypt needs you to accept its terms".into());
        }
        form.needs("Domains")?;
        let allow = match form.needs("Who may connect")?.as_str() {
            "everyone" => Vec::new(),
            _ => form.list("Who may connect"),
        };
        cx.push(change(RemoteChange {
            enabled: true,
            listen: form.get("Address").trim().to_owned(),
            names: form.list("Domains"),
            allow,
            acme,
            consent: (acme && agreed).then(|| AcmeConsent {
                email: String::new(),
                accept_terms: true,
            }),
            dry_run: true,
            accept_loosening: false,
        }));
        Ok(())
    })
}

impl Screen for Remote {
    fn title(&self) -> String {
        "Remote access".into()
    }

    fn about(&self) -> &'static str {
        "Open the panel, the command line, and this program from other computers."
    }

    fn keys(&self) -> Keys {
        vec![("e", "open or change"), ("d", "close")]
    }

    fn load(&mut self, cx: &mut Cx) {
        self.found.load(cx, async |client| {
            Ok((client.remote_access().await?, client.app_options().await?))
        });
    }

    fn poll(&mut self, _cx: &mut Cx) {
        self.found.poll();
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        let Some((present, options)) = &self.found.value else {
            return false;
        };
        match (key.code, present) {
            (KeyCode::Char('e'), present) => cx.push(form(present.as_ref(), options)),
            (KeyCode::Char('d'), Some(present)) => cx.push(change(RemoteChange {
                enabled: false,
                listen: present.listen.clone(),
                names: Vec::new(),
                allow: Vec::new(),
                acme: false,
                consent: None,
                dry_run: true,
                accept_loosening: false,
            })),
            _ => return false,
        }
        true
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        let Some((present, _)) = &self.found.value else {
            let line = self.found.missing(theme).unwrap_or_default();
            frame.render_widget(line, area);
            return;
        };
        let Some(remote) = present else {
            let text = "This is the safest. Everybody who wants in has to sign in to the server \
                        first. Press e to open it.";
            let lines = verdict(theme, Tone::Muted, "Closed for other computers", text);
            Text::new(lines).draw(frame, area, theme);
            return;
        };
        let (tone, title, text) = match (&remote.error, remote.own_certificate, remote.acme) {
            (Some(error), ..) => (
                Tone::Bad,
                "There is a problem with the certificate",
                clean(error),
            ),
            (None, true, true) => (
                Tone::Attention,
                "Open",
                "The certificate from Let's Encrypt is not there yet. Until then, browsers show a \
                 warning."
                    .into(),
            ),
            (None, true, false) => (
                Tone::Attention,
                "Open",
                "The server made its own certificate, so browsers show a warning.".into(),
            ),
            (None, false, _) => (Tone::Good, "Open", "The certificate is valid.".into()),
        };
        let allowed = match remote.allow.as_slice() {
            [] => "everyone".into(),
            some => some.join(", "),
        };
        let mut lines = verdict(theme, tone, title, &text);
        lines.push(Line::default());
        for url in &remote.urls {
            lines.push(pair(theme, "Address", clean(url)));
        }
        lines.push(pair(theme, "Allowed", allowed));
        lines.push(pair(theme, "Listens on", remote.listen.clone()));
        if let Some(days) = remote.days_left {
            lines.push(pair(theme, "Days left", days.to_string()));
        }
        if let Some(fingerprint) = &remote.fingerprint {
            lines.push(pair(theme, "Fingerprint", fingerprint.clone()));
        }
        Text::new(lines).draw(frame, area, theme);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_names_of_addresses() {
        let urls = [
            "https://waf.shop.test:9443".to_owned(),
            "https://waf.shop.test".into(),
            "https://[2001:db8::1]:9443".into(),
        ];
        assert_eq!(names(&urls), "waf.shop.test, waf.shop.test, 2001:db8::1");
    }
}
