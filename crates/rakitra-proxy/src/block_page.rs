// SPDX-License-Identifier: AGPL-3.0-only
//! Pages shown to visitors. They never mention which rule matched (EZ-05).

use std::io::Read;
use std::path::Path;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use bytes::Bytes;
use http::StatusCode;
use rakitra_rules::{BlockPageConfig, fill};

const JSON: &str = r#"{"error":"request_rejected","id":"{{id}}"}"#;
const TITLE: &str = "Access denied";
const MESSAGE: &str = "Your request was not processed. A security check on this website stopped \
                       it. This can also happen to real visitors by mistake.";
/// Only below the usual message. Who writes their own says there what to do, maybe in another
/// language. It has to be true for every reason, also for limits and blocked countries.
const HELP: &str = "<h2>What you can do</h2>\n<ol>\n\
    <li>Wait a moment, then go back and try again.</li>\n\
    <li>If you use a VPN or a proxy, turn it off and try again.</li>\n\
    <li>If it happens again, send the block ID to the owner of this website. With it, they can \
    find out what happened.</li>\n</ol>";
/// In place of a logo.
const SHIELD: &str = r#"<div class="shield"><svg width="28" height="28" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l7.5 3v5.5c0 4.6-3.2 8-7.5 9.5-4.3-1.5-7.5-4.9-7.5-9.5V6zM12 8.5v4M12 15.8v.01"/></svg></div>"#;
/// It is part of every page, see `rakitra_rules::BlockPageConfig`.
const MAX_LOGO: usize = 32 * 1024;

/// Identifier a visitor can report, for example `RKT-7F3A-91C2`.
pub(crate) fn new_id() -> Result<String, getrandom::Error> {
    let mut raw = [0; 4];
    getrandom::fill(&mut raw)?;
    let [a, b, c, d] = raw;
    Ok(format!("RKT-{a:02X}{b:02X}-{c:02X}{d:02X}"))
}

/// An image that was checked.
#[derive(Debug, Clone)]
pub struct Logo {
    pub bytes: Vec<u8>,
    /// How the name of its file ends.
    pub extension: &'static str,
    content_type: &'static str,
}

impl Logo {
    /// Explains in the language of the user why it cannot be used.
    pub fn new(bytes: Vec<u8>) -> Result<Self, String> {
        if bytes.len() > MAX_LOGO {
            return Err(format!("the logo is at most {} KB", MAX_LOGO / 1024));
        }
        let (extension, content_type) = match &bytes[..] {
            [0x89, b'P', b'N', b'G', ..] => ("png", "image/png"),
            [0xff, 0xd8, 0xff, ..] => ("jpg", "image/jpeg"),
            [
                b'R',
                b'I',
                b'F',
                b'F',
                _,
                _,
                _,
                _,
                b'W',
                b'E',
                b'B',
                b'P',
                ..,
            ] => ("webp", "image/webp"),
            // Browsers do not run scripts in an image.
            other if std::str::from_utf8(other).is_ok_and(|text| text.contains("<svg")) => {
                ("svg", "image/svg+xml")
            }
            _ => return Err("the logo must be PNG, JPEG, WebP, or SVG".into()),
        };
        Ok(Self {
            bytes,
            extension,
            content_type,
        })
    }

    pub fn from_base64(text: &str) -> Result<Self, String> {
        let bytes = BASE64_STANDARD
            .decode(text)
            .map_err(|_| "the logo is not valid base64".to_owned())?;
        Self::new(bytes)
    }

    pub fn read(path: &Path) -> Result<Self, String> {
        let mut bytes = Vec::new();
        // One byte more shows that it is too large.
        let most = u64::try_from(MAX_LOGO + 1).unwrap_or(u64::MAX);
        std::fs::File::open(path)
            .and_then(|file| file.take(most).read_to_end(&mut bytes))
            .map_err(|error| format!("logo {}: {error}", path.display()))?;
        Self::new(bytes)
    }

    fn html(&self) -> String {
        let data = BASE64_STANDARD.encode(&self.bytes);
        format!(
            r#"<img class="logo" src="data:{};base64,{data}" alt="" style="max-width:100%;max-height:64px">"#,
            self.content_type
        )
    }
}

/// The page of one application, in which only the id is missing.
pub(crate) struct BlockPage {
    html: String,
    json: String,
}

pub(crate) struct Page {
    pub content_type: &'static str,
    pub body: Bytes,
}

impl BlockPage {
    pub fn new(config: &BlockPageConfig, logo: Option<&Logo>) -> Self {
        let template = config.html.as_deref().unwrap_or(include_str!("block.html"));
        let own = |text: &Option<String>| {
            let text = text.as_deref().map(str::trim);
            text.filter(|text| !text.is_empty()).map(escape)
        };
        let contact = Contact::new(config.contact.as_deref().unwrap_or_default());
        let html = fill(template, |name| match name {
            "title" => Some(own(&config.title).unwrap_or_else(|| TITLE.into())),
            "message" => Some(own(&config.message).unwrap_or_else(|| MESSAGE.into())),
            "logo" => Some(logo.map(Logo::html).unwrap_or_default()),
            "contact" => Some(contact.paragraph()),
            // Only of the built-in page: `BlockPageConfig::problems` refuses them in others.
            "mark" => Some(logo.map_or_else(|| SHIELD.into(), Logo::html)),
            "help" if own(&config.message).is_none() => Some(HELP.into()),
            "help" => Some(String::new()),
            "contact_row" => Some(contact.row()),
            "contact_button" => Some(contact.button()),
            _ => None,
        });
        let json = config.json.as_deref().unwrap_or(JSON);
        Self {
            html,
            json: fill(json, |_| None),
        }
    }

    pub fn render(&self, id: &str, json: bool) -> Page {
        let (content_type, template) = if json {
            ("application/json", &self.json)
        } else {
            ("text/html; charset=utf-8", &self.html)
        };
        Page {
            content_type,
            body: template.replace("{{id}}", id).into(),
        }
    }
}

/// The page with an example of an id, for people who are changing it.
pub fn preview_block_page(config: &BlockPageConfig, logo: Option<&Logo>) -> Bytes {
    BlockPage::new(config, logo)
        .render("RKT-7F3A-91C2", false)
        .body
}

/// Requests that are only blocked get the status that the application chose.
pub(crate) fn status(config: &BlockPageConfig, status: StatusCode) -> StatusCode {
    if status == StatusCode::FORBIDDEN {
        StatusCode::from_u16(config.status).unwrap_or(status)
    } else {
        status
    }
}

fn escape(text: &str) -> String {
    let mut safe = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => safe.push_str("&amp;"),
            '<' => safe.push_str("&lt;"),
            '>' => safe.push_str("&gt;"),
            '"' => safe.push_str("&quot;"),
            '\'' => safe.push_str("&#39;"),
            c => safe.push(c),
        }
    }
    safe
}

/// How to reach the owner of the site. Everything in it is safe to use in HTML.
struct Contact {
    text: String,
    /// Where a link leads.
    link: Option<String>,
}

impl Contact {
    fn new(text: &str) -> Self {
        let text = text.trim();
        let safe = escape(text);
        let single = !text.contains(char::is_whitespace);
        let link = if single && (text.starts_with("https://") || text.starts_with("http://")) {
            Some(safe.clone())
        } else if single && text.contains('@') && !text.contains([':', '?']) {
            // `render` puts the id there.
            Some(format!("mailto:{safe}?subject=Block%20ID%20{{{{id}}}}"))
        } else {
            None
        };
        Self { text: safe, link }
    }

    fn shown(&self) -> String {
        match &self.link {
            Some(link) => format!(r#"<a href="{link}">{}</a>"#, self.text),
            None => self.text.clone(),
        }
    }

    /// For pages that people wrote themselves.
    fn paragraph(&self) -> String {
        if self.text.is_empty() {
            return String::new();
        }
        format!("<p>Contact: {}</p>", self.shown())
    }

    fn row(&self) -> String {
        if self.text.is_empty() {
            return String::new();
        }
        format!(
            r#"<div class="row"><dt>Contact</dt><dd>{}</dd></div>"#,
            self.shown()
        )
    }

    fn button(&self) -> String {
        self.link.as_ref().map_or_else(String::new, |link| {
            format!(r#"<a class="button main" href="{link}">Contact us</a>"#)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nisi";

    fn show(config: &BlockPageConfig, logo: Option<&Logo>, json: bool) -> String {
        let page = BlockPage::new(config, logo).render("RKT-1", json);
        String::from_utf8(page.body.to_vec()).unwrap()
    }

    #[test]
    fn texts_cannot_become_html() {
        let config = BlockPageConfig {
            title: Some("<b>Sorry</b> {{logo}}".into()),
            contact: Some("a@shop.test\"onclick=x".into()),
            ..BlockPageConfig::default()
        };
        let page = show(&config, None, false);
        assert!(page.contains("&lt;b&gt;Sorry&lt;/b&gt; {{logo}}"), "{page}");
        assert!(page.contains("mailto:a@shop.test&quot;onclick=x"), "{page}");
        assert!(page.contains("RKT-1") && page.contains("Your request"));
        assert_eq!(
            Contact::new("javascript:alert(1)@x").paragraph(),
            "<p>Contact: javascript:alert(1)@x</p>"
        );
    }

    #[test]
    fn the_page_fits_what_is_known() {
        let usual = show(&BlockPageConfig::default(), None, false);
        assert!(usual.contains("What you can do") && usual.contains("class=\"shield\""));
        assert!(
            !usual.contains("Contact") && !usual.contains("{{"),
            "{usual}"
        );
        // It answers every attack, so it has to stay small.
        assert!(usual.len() < 8 * 1024, "{} bytes", usual.len());

        let config = BlockPageConfig {
            message: Some("Hubungi kami.".into()),
            contact: Some("help@shop.test".into()),
            ..BlockPageConfig::default()
        };
        let logo = Logo::new(PNG.into()).unwrap();
        let page = show(&config, Some(&logo), false);
        assert!(!page.contains("What you can do") && !page.contains("class=\"shield\""));
        assert_eq!(
            page.matches("mailto:help@shop.test?subject=Block%20ID%20RKT-1\"")
                .count(),
            2
        );
        assert!(!page.contains("{{"), "{page}");
    }

    #[test]
    fn pages_can_be_replaced() {
        let config = BlockPageConfig {
            html: Some("{{ logo }}<i>{{ id }}</i>{{contact}}".into()),
            json: Some(r#"{"code": "{{ id }}"}"#.into()),
            ..BlockPageConfig::default()
        };
        let logo = Logo::new(PNG.into()).unwrap();
        let page = show(&config, Some(&logo), false);
        assert!(
            page.starts_with("<img class=\"logo\" src=\"data:image/png;base64,iVBORw")
                && page.ends_with("<i>RKT-1</i>"),
            "{page}"
        );
        assert_eq!(show(&config, None, true), r#"{"code": "RKT-1"}"#);
        let usual = show(&BlockPageConfig::default(), None, true);
        assert_eq!(usual, r#"{"error":"request_rejected","id":"RKT-1"}"#);
    }

    #[test]
    fn only_images_become_a_logo() {
        assert_eq!(Logo::new(PNG.into()).unwrap().extension, "png");
        assert_eq!(Logo::new(b"<svg/>".into()).unwrap().extension, "svg");
        assert!(Logo::new(b"root:x:0:0".into()).is_err());
        assert!(
            Logo::new(vec![0x89; MAX_LOGO + 1])
                .unwrap_err()
                .contains("32 KB")
        );
        assert!(Logo::from_base64("%%").is_err());
    }
}
