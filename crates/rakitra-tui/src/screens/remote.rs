// SPDX-License-Identifier: AGPL-3.0-only
//! Opens and closes the panel for other computers.

use std::net::IpAddr;

use crossterm::event::{KeyCode, KeyEvent};
use rakitra_client::text::moment;
use rakitra_client::{
    AcmeConsent, AppOptions, CertificateUpload, PanelCertificate, RemoteAccess, RemoteChange,
    VpnAccess, VpnChange,
};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::Line;

use super::links::Links;
use super::read;
use crate::form::{Form, FormWindow, split};
use crate::review::{Review, Step};
use crate::theme::{Theme, Tone};
use crate::ui::{Cx, Keys, Screen, Slot, Text, clean, pair, verdict};

const TERMS: &str = "Accept the terms of Let's Encrypt";

#[derive(Default)]
pub struct Remote {
    /// The inner one is absent when the panel is closed.
    found: Slot<(Option<RemoteAccess>, AppOptions, VpnAccess)>,
}

fn change_vpn(change: VpnChange) -> Review {
    Review::new(
        "Panel in the VPN",
        "remote",
        async move |client, step: Step| {
            let change = VpnChange {
                dry_run: step.dry_run,
                accept_loosening: step.accept_loosening,
                ..change.clone()
            };
            client.set_vpn_access(&change).await
        },
    )
}

fn vpn_form(vpn: &VpnAccess) -> FormWindow {
    let open = vpn.open.as_ref();
    // The most likely one comes first, those that lead to the internet are no use.
    let likely = vpn.interfaces.iter().find(|one| !one.outgoing);
    let address = open.map(|open| &open.address);
    let address = address.or(likely.map(|one| &one.address));
    let allow = open.map(|open| open.allow.join(", "));
    let allow = allow.or(likely.map(|one| one.network.clone()));
    let form = Form::default()
        .text(
            "Address in the VPN",
            "The IP of this server in the VPN, for example 10.8.0.1. Not its public or LAN address.",
            address.map_or("", |address| address),
        )
        .text(
            "Who may connect",
            "Devices such as 10.8.0.2, or the whole VPN such as 10.8.0.0/24.",
            &allow.unwrap_or_default(),
        );
    FormWindow::new("Open in the VPN", form, |form, cx| {
        form.needs("Who may connect")?;
        cx.push(change_vpn(VpnChange {
            enabled: true,
            address: form.needs("Address in the VPN")?,
            allow: form.list("Who may connect"),
            ..VpnChange::default()
        }));
        Ok(())
    })
}

/// `new` are the names that the panel did not have before.
fn change(change: RemoteChange, new: Vec<String>) -> Review {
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
    .then(move |cx| {
        if !new.is_empty() {
            cx.push(Links::panel(new));
        }
    })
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
    let source = match present {
        None => "acme",
        Some(_) => "keep",
    };
    let files = present.map(|remote| (remote.certificate.clone(), remote.key.clone()));
    let (file, key) = files.unwrap_or_default();
    let present_names = present.map(|remote| split(&names(&remote.urls)));
    let present_names = present_names.unwrap_or_default();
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
            "CDN or proxy",
            "IPs or networks of Cloudflare or another proxy in front of the panel. Empty if there is none.",
            &present
                .map(|remote| remote.trusted_proxies.join(", "))
                .unwrap_or_default(),
        )
        .text(
            "Header with the visitor's IP",
            "Most proxies use x-forwarded-for. For Cloudflare, use cf-connecting-ip.",
            present.map_or("x-forwarded-for", |remote| &remote.client_ip_header),
        )
        .text(
            "Address",
            "IP and port. Empty uses the HTTPS address of the proxy, so no other port has to be open.",
            present.map_or("", |remote| &remote.listen),
        )
        .choice(
            "Certificate",
            "Browsers warn about one that the server makes itself.",
            [
                ("keep", "Keep the present one"),
                ("acme", "Let's Encrypt, renewed for you"),
                ("upload", "Upload my own from this computer"),
                ("files", "Files on the server"),
                ("own", "Made by the server"),
            ],
            source,
        )
        .text(
            "Certificate file",
            "PEM, with its intermediates. Only for your own or for files on the server.",
            &file.unwrap_or_default(),
        )
        .text("Key file", "PEM. Never shown again.", &key.unwrap_or_default());
    if asks {
        form = form.yes_no(TERMS, "https://letsencrypt.org/repository/", false);
    }
    FormWindow::new("Allow other computers", form, move |form, cx| {
        let source = match form.get("Certificate") {
            "acme" => PanelCertificate::Acme,
            "upload" => PanelCertificate::Upload,
            "files" => PanelCertificate::Files,
            "own" => PanelCertificate::Own,
            _ => PanelCertificate::Keep,
        };
        let acme = source == PanelCertificate::Acme;
        let upload = match source {
            PanelCertificate::Upload => Some(CertificateUpload {
                certificate: read(&form.needs("Certificate file")?)?,
                key: read(&form.needs("Key file")?)?,
            }),
            _ => None,
        };
        let files = source == PanelCertificate::Files;
        let agreed = asks && form.is(TERMS);
        if acme && asks && !agreed {
            return Err("Let's Encrypt needs you to accept its terms".into());
        }
        form.needs("Domains")?;
        let allow = match form.needs("Who may connect")?.as_str() {
            "everyone" => Vec::new(),
            _ => form.list("Who may connect"),
        };
        let mut new = form.list("Domains");
        new.retain(|name| !present_names.contains(name) && name.parse::<IpAddr>().is_err());
        let wanted = RemoteChange {
            enabled: true,
            listen: form.get("Address").trim().to_owned(),
            names: form.list("Domains"),
            allow,
            trusted_proxies: Some(form.list("CDN or proxy")),
            client_ip_header: Some(form.get("Header with the visitor's IP").trim().to_owned()),
            acme,
            source: Some(source),
            upload,
            certificate: form.some("Certificate file").filter(|_| files),
            key: form.some("Key file").filter(|_| files),
            consent: (acme && agreed).then(|| AcmeConsent {
                email: String::new(),
                accept_terms: true,
            }),
            dry_run: true,
            accept_loosening: false,
        };
        cx.push(change(wanted, new));
        Ok(())
    })
}

/// The panel in the VPN, below the rest.
fn in_vpn(theme: Theme, vpn: &VpnAccess) -> Vec<Line<'static>> {
    let mut lines = vec![Line::default()];
    match &vpn.open {
        None => lines.push(pair(
            theme,
            "In the VPN",
            "closed, press v to open it".to_owned(),
        )),
        Some(open) => {
            lines.push(pair(theme, "In the VPN", clean(&open.url)));
            lines.push(pair(theme, "Allowed", clean(&open.allow.join(", "))));
            if let Some(error) = &open.error {
                let text = format!("waiting for the address, is the VPN on? {error}");
                lines.push(pair(theme, "Problem", clean(&text)));
            }
        }
    }
    lines
}

impl Screen for Remote {
    fn title(&self) -> String {
        "Remote access".into()
    }

    fn about(&self) -> &'static str {
        "Open the panel, the command line, and this program from other computers."
    }

    fn keys(&self) -> Keys {
        vec![
            ("e", "open or change"),
            ("d", "close"),
            ("n", "DNS"),
            ("v", "open in the VPN"),
            ("x", "close in the VPN"),
        ]
    }

    fn load(&mut self, cx: &mut Cx) {
        self.found.load(cx, async |client| {
            Ok((
                client.remote_access().await?,
                client.app_options().await?,
                client.vpn_access().await?,
            ))
        });
    }

    fn poll(&mut self, _cx: &mut Cx) {
        self.found.poll();
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        let Some((present, options, vpn)) = &self.found.value else {
            return false;
        };
        match (key.code, present) {
            (KeyCode::Char('e'), present) => cx.push(form(present.as_ref(), options)),
            (KeyCode::Char('d'), Some(_)) => cx.push(change(RemoteChange::default(), Vec::new())),
            (KeyCode::Char('n'), Some(remote)) => {
                let mut names = split(&names(&remote.urls));
                names.retain(|name| name.parse::<IpAddr>().is_err());
                cx.push(Links::panel(names));
            }
            (KeyCode::Char('v'), _) => cx.push(vpn_form(vpn)),
            (KeyCode::Char('x'), _) if vpn.open.is_some() => {
                cx.push(change_vpn(VpnChange::default()));
            }
            _ => return false,
        }
        true
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        let Some((present, _, vpn)) = &self.found.value else {
            let line = self.found.missing(theme).unwrap_or_default();
            frame.render_widget(line, area);
            return;
        };
        let Some(remote) = present else {
            let text = "This is the safest. Everybody who wants in has to sign in to the server \
                        first. Press e to open it.";
            let mut lines = verdict(theme, Tone::Muted, "Closed for other computers", text);
            lines.extend(in_vpn(theme, vpn));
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
            [] => "! everyone on the internet can try to sign in".into(),
            some => some.join(", "),
        };
        let mut lines = verdict(theme, tone, title, &text);
        lines.push(Line::default());
        for url in &remote.urls {
            lines.push(pair(theme, "Address", clean(url)));
        }
        lines.push(pair(theme, "Allowed", allowed));
        if !remote.trusted_proxies.is_empty() {
            let proxies = remote.trusted_proxies.join(", ");
            lines.push(pair(theme, "CDN or proxy", clean(&proxies)));
        }
        lines.push(pair(theme, "Listens on", remote.listen.clone()));
        if let Some(days) = remote.days_left {
            lines.push(pair(theme, "Days left", days.to_string()));
        }
        if let Some(fingerprint) = &remote.fingerprint {
            lines.push(pair(theme, "Fingerprint", fingerprint.clone()));
        }
        if let Some(error) = &remote.acme_error {
            lines.push(pair(theme, "Last attempt", clean(error)));
        }
        if let Some(retry) = remote.acme_retry {
            lines.push(pair(theme, "Next try", moment(retry)));
        }
        lines.extend(in_vpn(theme, vpn));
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
