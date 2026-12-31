// SPDX-License-Identifier: AGPL-3.0-only
//! The screens T01 to T14 of the wireframe.

pub mod access;
pub mod accounts;
pub mod advice;
pub mod advisor;
pub mod api;
pub mod app;
pub mod apps;
pub mod audit;
pub mod backup;
pub mod chat;
pub mod data;
pub mod dns;
pub mod event;
pub mod events;
pub mod exceptions;
pub mod history;
pub mod home;
pub mod incidents;
pub mod integrations;
pub mod links;
pub mod packages;
pub mod remote;
pub mod replay;
pub mod rules;
pub mod scale;
pub mod server;
pub mod statistics;
pub mod update;
pub mod wizard;

use std::io::Write;
use std::path::Path;

use crossterm::event::{KeyCode, KeyEvent};
use rakitra_client::text::{clock, moment};
use rakitra_client::{AuditQuery, ClientError, Done, EventQuery};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};

use crate::form::{Form, FormWindow};
use crate::review::Review;
use crate::theme::{Theme, Tone};
use crate::ui::{Cx, Keys, Screen, intro};
use crate::words::category;

/// In the order of the keys `1` to `7`, the same as the menu of the panel.
pub const SECTIONS: [&str; 7] = [
    "Home",
    "Applications",
    "Activity",
    "Protection",
    "Server",
    // Short, so that the menu fits into 80 columns.
    "DNS",
    "Settings",
];

/// Places to go to: a main screen and its tab.
pub type Place = (usize, usize);
pub const HOME: Place = (0, 0);
pub const APPS: Place = (1, 0);
pub const EVENTS: Place = (2, 0);
pub const INCIDENTS: Place = (2, 1);
pub const FALSE_POSITIVES: Place = (2, 2);
pub const EXCEPTIONS: Place = (2, 3);
pub const STATISTICS: Place = (2, 4);
pub const CHAT: Place = (2, 5);
pub const RULES: Place = (3, 0);
pub const ACCESS: Place = (3, 1);
pub const API: Place = (3, 2);
pub const READINESS: Place = (3, 3);
pub const REPLAY: Place = (3, 4);
pub const PACKAGES: Place = (3, 5);
pub const DOCTOR: Place = (4, 0);
pub const SERVERS: Place = (4, 1);
pub const MONITORING: Place = (4, 2);
pub const BACKUP: Place = (4, 3);
pub const UPDATES: Place = (4, 4);
pub const REMOTE: Place = (4, 5);
pub const DNS: Place = (5, 0);
pub const USERS: Place = (6, 0);
pub const TOKENS: Place = (6, 1);
pub const NOTIFICATIONS: Place = (6, 2);
pub const ADVISOR: Place = (6, 3);
pub const DATA: Place = (6, 4);
pub const CONFIGURATION: Place = (6, 5);
pub const AUDIT: Place = (6, 6);

/// `(value, label)`
pub const PERIODS: [(&str, &str); 4] = [
    ("1", "1 hour"),
    ("24", "24 hours"),
    ("168", "7 days"),
    ("720", "30 days"),
];
pub const MODES: [(&str, &str); 3] = [
    ("block", "Protect: attacks are blocked"),
    ("detect", "Detect: attacks are only recorded"),
    ("off", "Off: nothing is inspected"),
];

pub fn section((index, tab): Place) -> Box<dyn Screen> {
    match index {
        0 => Box::new(home::Home::default()),
        1 => Box::new(apps::Apps::default()),
        2 => Tabs::boxed(
            "Activity",
            tab,
            vec![
                ("Events", Box::new(events::Events::default())),
                ("Incidents", Box::new(incidents::Incidents::default())),
                (
                    "Blocked by mistake?",
                    Box::new(exceptions::FalsePositives::default()),
                ),
                ("Exceptions", Box::new(exceptions::Exceptions::default())),
                ("Statistics", Box::new(statistics::Numbers::default())),
                ("AI chat", Box::new(chat::Chats::default())),
            ],
        ),
        3 => Tabs::boxed(
            "Protection",
            tab,
            vec![
                ("Rules", Box::new(rules::Rules::default())),
                ("IPs and countries", Box::new(access::Access::default())),
                ("API protection", Box::new(api::ApiLists::default())),
                ("Ready to block?", Box::new(rules::Ready::default())),
                ("Try a change", Box::new(replay::Setup::default())),
                ("Rule packages", Box::new(packages::Packages::default())),
            ],
        ),
        4 => Tabs::boxed(
            "Server",
            tab,
            vec![
                ("Security check", Box::new(server::Doctor::default())),
                ("Servers", Box::new(scale::Servers::default())),
                ("Monitoring", Box::new(integrations::Metrics::default())),
                ("Backup", Box::new(backup::Backup::default())),
                ("Updates", Box::new(update::Update::default())),
                ("Remote access", Box::new(remote::Remote::default())),
            ],
        ),
        5 => Box::new(dns::Dns::default()),
        _ => Tabs::boxed(
            "Settings",
            tab,
            vec![
                ("Users", Box::new(accounts::Users::default())),
                ("API tokens", Box::new(accounts::Tokens::default())),
                ("Notifications", Box::new(integrations::Outlets::default())),
                ("AI Advisor", Box::new(advisor::Advisor::default())),
                ("Data and privacy", Box::new(data::Data::default())),
                ("Configuration", Box::new(history::History::default())),
                ("Audit log", Box::new(audit::Audit::default())),
            ],
        ),
    }
}

/// Screens next to each other.
struct Tabs {
    title: &'static str,
    tabs: Vec<(&'static str, Box<dyn Screen>)>,
    current: usize,
}

impl Tabs {
    fn boxed(
        title: &'static str,
        current: usize,
        tabs: Vec<(&'static str, Box<dyn Screen>)>,
    ) -> Box<dyn Screen> {
        Box::new(Self {
            title,
            current: current.min(tabs.len() - 1),
            tabs,
        })
    }

    fn screen(&self) -> &dyn Screen {
        &*self.tabs[self.current].1
    }

    fn screen_mut(&mut self) -> &mut dyn Screen {
        &mut *self.tabs[self.current].1
    }
}

impl Screen for Tabs {
    fn title(&self) -> String {
        self.title.into()
    }

    fn keys(&self) -> Keys {
        let mut keys = self.screen().keys();
        if !self.typing() {
            keys.push(("Tab", "switch tab"));
        }
        keys
    }

    fn typing(&self) -> bool {
        self.screen().typing()
    }

    fn load(&mut self, cx: &mut Cx) {
        self.screen_mut().load(cx);
    }

    fn tick(&mut self, cx: &mut Cx) {
        self.screen_mut().tick(cx);
    }

    fn poll(&mut self, cx: &mut Cx) {
        self.screen_mut().poll(cx);
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        let count = self.tabs.len();
        if !self.typing() {
            let next = match key.code {
                KeyCode::Tab => self.current + 1,
                KeyCode::BackTab => self.current + count - 1,
                _ => self.current,
            };
            if next != self.current {
                self.current = next % count;
                self.load(cx);
                return true;
            }
        }
        self.screen_mut().key(key, cx)
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        let [line, rest] =
            Layout::vertical([Constraint::Length(1), Constraint::Fill(1)]).areas(area);
        let names: Vec<_> = self.tabs.iter().map(|(name, _)| *name).collect();
        frame.render_widget(tab_line(theme, &names, self.current, line.width), line);
        let rest = intro(frame, rest, theme, self.screen().about());
        self.screen_mut().draw(frame, rest, theme);
    }
}

/// `[Rules]  IPs and countries  API protection ›`. The arrows stand for tabs that do not fit.
fn tab_line(theme: Theme, names: &[&str], current: usize, width: u16) -> Line<'static> {
    const ARROW: usize = 2;
    let last = names.len().saturating_sub(1);
    let wide = |name: &str| name.chars().count() + 3;
    let used = |from: usize, to: usize| -> usize {
        let arrows = ARROW * (usize::from(from > 0) + usize::from(to < last));
        names[from..=to]
            .iter()
            .map(|name| wide(name))
            .sum::<usize>()
            + arrows
    };
    let width = usize::from(width);
    // The next one stays in sight, so that it is clear that there is more.
    let next = (current + 1).min(last);
    let from = (0..=current).find(|from| used(*from, next) <= width);
    let from = from.unwrap_or(current);
    let to = (current..=last).rev().find(|to| used(from, *to) <= width);
    let to = to.unwrap_or(current);
    let mut spans = Vec::new();
    if from > 0 {
        spans.push(theme.span("‹ ", Tone::Brand));
    }
    for (index, name) in names.iter().enumerate().take(to + 1).skip(from) {
        let span = if index == current {
            Span::styled(format!("[{name}]"), theme.heading())
        } else {
            theme.span(format!(" {name} "), Tone::Muted)
        };
        spans.extend([span, Span::raw(" ")]);
    }
    if to < last {
        spans.push(theme.span("› ", Tone::Brand));
    }
    spans.into()
}

/// `4 h`
fn duration(seconds: u64) -> String {
    let minutes = seconds / 60;
    match minutes {
        0 => "less than 1 minute".into(),
        1..60 => format!("{minutes} min"),
        60..1440 => format!("{} h", minutes / 60),
        _ => format!("{} d", minutes / 1440),
    }
}

/// `(value, label)` of all categories.
fn categories() -> Vec<(&'static str, &'static str)> {
    const NAMES: [&str; 21] = [
        "command_injection",
        "crlf",
        "data_leak",
        "error_leak",
        "ldap_injection",
        "malformed_body",
        "path_traversal",
        "sql_injection",
        "ssrf",
        "upload",
        "webshell",
        "xpath_injection",
        "xss",
        "xxe",
        "access",
        "limit",
        "rate",
        "login",
        "bot",
        "custom",
        "removed",
    ];
    let mut all = vec![("", "All")];
    all.extend(NAMES.map(|name| (name, category(name))));
    all
}

/// Choices of an application, with one for all of them.
fn app_options(apps: &[String], all: &str) -> Vec<(String, String)> {
    let mut options = vec![(String::new(), all.to_owned())];
    options.extend(apps.iter().map(|name| (name.clone(), name.clone())));
    options
}

/// Asks for a file name, and writes a new file that only this person can read.
fn export(cx: &mut Cx, name: &str, content: String) {
    let form = Form::default().text(
        "File",
        "A new file on this server that does not exist yet.",
        name,
    );
    let window = FormWindow::new("Export", form, move |form, cx| {
        let path = form.needs("File")?;
        crate::create(Path::new(&path), content.as_bytes())
            .map_err(|error| format!("{error:#}"))?;
        cx.close();
        cx.say(Tone::Good, format!("✓ Written to {path}"));
        Ok(())
    });
    cx.push(window);
}

/// What can be exported as a whole.
#[derive(Clone)]
enum Everything {
    Events(EventQuery),
    Audit(AuditQuery),
}

/// Asks for a file name, and then writes all that matches to a new file that only this person can
/// read, not only what is on the screen.
fn export_all(cx: &mut Cx, name: &str, what: Everything) {
    let form = Form::default().text(
        "File",
        "A new file on this server that does not exist yet.",
        name,
    );
    let window = FormWindow::new("Export", form, move |form, cx| {
        let path = form.needs("File")?;
        let what = what.clone();
        let about = format!("Everything matching the filter is written to {path}.");
        cx.push(Review::act("Export", "", about, async move |client| {
            let file = Path::new(&path);
            let mut out = crate::new_file(file).map_err(ClientError::Write)?;
            let take = |bytes: &[u8]| out.write_all(bytes);
            let written = match &what {
                Everything::Events(query) => client.export_events(query, take).await,
                Everything::Audit(query) => client.export_audit(query, take).await,
            };
            match written {
                Ok(count) => Ok(Done {
                    message: format!("✓ Rows written: {count}, to {path}"),
                }),
                // Half of it would look like all of it.
                Err(error) => {
                    let _ = std::fs::remove_file(file);
                    Err(error)
                }
            }
        }));
        Ok(())
    });
    cx.push(window);
}

fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|error| format!("cannot read {path}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_times() {
        assert_eq!(duration(59), "less than 1 minute");
        assert_eq!(duration(7300), "2 h");
        assert_eq!(duration(200_000), "2 d");
    }

    #[test]
    fn tabs_that_do_not_fit_can_still_be_reached() {
        let names = [
            "Rules",
            "IPs and countries",
            "API protection",
            "Try a change",
        ];
        let theme = Theme::without_colors();
        let text = |current, width| tab_line(theme, &names, current, width).to_string();
        assert_eq!(
            text(0, 80),
            "[Rules]  IPs and countries   API protection   Try a change  "
        );
        for width in [30, 40, 50] {
            for (current, name) in names.iter().enumerate() {
                let line = text(current, width);
                assert!(line.contains(&format!("[{name}]")), "{line}");
                assert!(line.chars().count() <= usize::from(width), "{line}");
                assert_eq!(line.starts_with('‹'), !line.contains("Rules"), "{line}");
                assert_eq!(line.contains('›'), !line.contains("Try"), "{line}");
            }
        }
    }
}
