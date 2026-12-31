// SPDX-License-Identifier: AGPL-3.0-only
//! T02

use std::cell::RefCell;
use std::rc::Rc;

use crossterm::event::{KeyCode, KeyEvent};
use rakitra_client::text::hours;
use rakitra_client::{App, AppCheck, AppRemoval, ModeChange, RequestCheck};
use ratatui::Frame;
use ratatui::layout::{Constraint, Rect};
use ratatui::text::Line;

use super::MODES;
use super::app::AppView;
use super::links::{forget, marked};
use super::wizard::Wizard;
use crate::form::{Form, FormWindow};
use crate::review::{Outcome, Review, Step};
use crate::theme::{Theme, Tone, badge};
use crate::ui::{Cx, Keys, List, Screen, Slot, Text, clean, number, rate, span};

/// Seconds between refreshes.
const REFRESH: u32 = 5;

#[derive(Default)]
pub struct Apps {
    pub apps: Slot<Vec<App>>,
    list: List,
    seconds: u32,
}

/// The mode, unless visitors get no answer at all.
pub fn state(app: &App) -> &str {
    if app.upstreams.iter().any(|upstream| upstream.healthy) {
        &app.mode
    } else {
        "offline"
    }
}

/// Asks for a mode, and shows what it changes.
pub fn mode_form(name: String, mode: &str) -> FormWindow {
    let form = Form::default()
        .choice(
            "Attacks",
            "Turning protection off needs a reason, and ends by itself.",
            MODES,
            mode,
        )
        .text("Reason", "Only for turning off.", "")
        .text("Turn back on after", "E.g. 2h. Only for turning off.", "");
    FormWindow::new(format!("Protection of {name}"), form, move |form, cx| {
        let mode = form.get("Attacks");
        let duration = if mode == "off" {
            form.needs("Reason")?;
            Some(hours(&form.needs("Turn back on after")?)?)
        } else {
            None
        };
        cx.push(change_mode(
            name.clone(),
            mode,
            form.get("Reason"),
            duration,
        ));
        Ok(())
    })
}

pub fn change_mode(name: String, mode: &str, reason: &str, hours: Option<u32>) -> Review {
    let change = ModeChange {
        mode: mode.into(),
        reason: reason.into(),
        hours,
        ..ModeChange::default()
    };
    let title = format!("{name}: {}", badge(mode).0);
    let object = name.clone();
    Review::new(title, object, async move |client, step: Step| {
        let change = ModeChange {
            dry_run: step.dry_run,
            accept_loosening: step.accept_loosening,
            ..change.clone()
        };
        client.set_mode(&name, &change).await
    })
}

/// `leave` closes the screen of the application, which is gone then.
pub fn removal(name: String, leave: bool) -> Review {
    let object = name.clone();
    let old = Rc::new(RefCell::new(Vec::new()));
    let records = Rc::clone(&old);
    let title = format!("Delete application {name}");
    Review::new(title, object, async move |client, step: Step| {
        let request = AppRemoval {
            dry_run: step.dry_run,
            accept_loosening: step.accept_loosening,
        };
        if step.dry_run {
            let domains = client.app(&name).await?.settings.domains;
            *records.borrow_mut() = marked(&client, &domains).await;
        }
        let mut outcome = Outcome::from(client.remove_app(&name, &request).await?);
        let text = "Visitors cannot open this application through this server anymore.";
        outcome.warnings.insert(0, text.into());
        Ok(outcome)
    })
    .then(move |cx| {
        if leave {
            cx.close();
        }
        let old = old.take();
        if !old.is_empty() {
            cx.push(forget(old));
        }
    })
    .risky()
}

impl Screen for Apps {
    fn title(&self) -> String {
        "Applications".into()
    }

    fn about(&self) -> &'static str {
        "The websites and APIs that Rakitra WAF protects."
    }

    fn keys(&self) -> Keys {
        vec![
            ("Enter", "open"),
            ("n", "add"),
            ("m", "protection"),
            ("t", "is it working?"),
            ("d", "delete"),
            ("/", "search"),
        ]
    }

    fn load(&mut self, cx: &mut Cx) {
        self.apps.load(cx, async |client| client.apps().await);
    }

    fn tick(&mut self, cx: &mut Cx) {
        self.seconds = (self.seconds + 1) % REFRESH;
        if self.seconds == 0 && !self.apps.is_running() {
            self.load(cx);
        }
    }

    fn poll(&mut self, _cx: &mut Cx) {
        self.apps.poll();
    }

    fn typing(&self) -> bool {
        self.list.typing()
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        if self.list.key(key) {
            return true;
        }
        if key.code == KeyCode::Char('n') {
            cx.push(Wizard::default());
            return true;
        }
        let apps = self.apps.value.as_deref().unwrap_or_default();
        let Some(app) = self.list.of(apps) else {
            return false;
        };
        match key.code {
            KeyCode::Enter => cx.push(AppView::new(&app.name)),
            KeyCode::Char('m') => cx.push(mode_form(app.name.clone(), &app.mode)),
            KeyCode::Char('t') => cx.push(Check::new(app.name.clone())),
            KeyCode::Char('d') => cx.push(removal(app.name.clone(), false)),
            _ => return false,
        }
        true
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        if let Some(line) = self.apps.missing(theme) {
            frame.render_widget(line, area);
            return;
        }
        // Next to an open application there is less room.
        let wide = area.width >= 70;
        let mut columns = vec![
            ("NAME", Constraint::Fill(2)),
            ("DOMAIN", Constraint::Fill(4)),
            ("PROTECTION", Constraint::Length(10)),
            ("SERVERS", Constraint::Length(10)),
            ("BLOCKED 24H", Constraint::Length(11)),
        ];
        if wide {
            columns.insert(4, ("REQ/S", Constraint::Length(7)));
        }
        let apps = self.apps.value.iter().flatten();
        let rows = apps.map(|app| {
            let healthy = app.upstreams.iter().filter(|upstream| upstream.healthy);
            let more = match app.domains.len() {
                0 | 1 => String::new(),
                count => format!(" +{}", count - 1),
            };
            let (up, all) = (healthy.count(), app.upstreams.len());
            let servers = match all - up {
                0 => theme.span(format!("● {up} up"), Tone::Good),
                _ => theme.span(format!("✕ {up} of {all}"), Tone::Bad),
            };
            let domain = app.domains.first().map_or("", |domain| domain);
            let mut row = vec![
                span(app.name.clone()),
                span(format!("{domain}{more}")),
                theme.badge(state(app)),
                servers,
                span(format!("{:>11}", number(app.blocked))),
            ];
            if wide {
                row.insert(4, span(format!("{:>7}", rate(app.requests_per_second))));
            }
            row
        });
        let empty = "No applications yet. Press n to add the first one. It takes a few minutes.";
        self.list
            .draw(frame, area, theme, &columns, rows.collect(), empty);
    }
}

/// Whether visitors reach an application, and are protected (OP-08).
pub struct Check {
    name: String,
    answer: Slot<AppCheck>,
    text: Text,
}

impl Check {
    pub fn new(name: String) -> Self {
        Self {
            name,
            answer: Slot::default(),
            text: Text::default(),
        }
    }
}

fn request_line(theme: Theme, what: &str, check: &RequestCheck) -> Line<'static> {
    let (symbol, tone) = if check.passed {
        ("✓", Tone::Good)
    } else {
        ("✕", Tone::Bad)
    };
    let time = check.milliseconds.map(|time| format!(" ({time} ms)"));
    let text = format!(
        " {what}: {}{}",
        clean(&check.message),
        time.unwrap_or_default()
    );
    vec![theme.span(symbol, tone), span(text)].into()
}

pub fn check_lines(theme: Theme, check: &AppCheck) -> Vec<Line<'static>> {
    let mut lines: Vec<Line> = Vec::new();
    for item in &check.domains {
        let (symbol, tone, found) = match (item.addresses.is_empty(), item.here) {
            (true, _) => ("✕", Tone::Bad, "not found".into()),
            (_, true) => (
                "✓",
                Tone::Good,
                format!("{}, this server", item.addresses.join(", ")),
            ),
            _ => (
                "ℹ",
                Tone::Note,
                format!(
                    "{}. Make sure that this is the public address of this server, or a CDN in front of it",
                    item.addresses.join(", ")
                ),
            ),
        };
        let text = format!(" DNS {}: {}", clean(&item.domain), clean(&found));
        lines.push(vec![theme.span(symbol, tone), span(text)].into());
    }
    lines.push(request_line(theme, "Front page", &check.visit));
    lines.push(request_line(theme, "Sample attack", &check.attack));
    lines
}

impl Screen for Check {
    fn title(&self) -> String {
        format!("Is {} working?", self.name)
    }

    fn keys(&self) -> Keys {
        vec![("r", "repeat"), ("Esc", "close")]
    }

    fn overlay(&self) -> bool {
        true
    }

    fn load(&mut self, cx: &mut Cx) {
        let name = self.name.clone();
        self.answer.value = None;
        self.answer
            .load(cx, async move |client| client.check_app(&name).await);
    }

    fn poll(&mut self, cx: &mut Cx) {
        if self.answer.poll()
            && let Some(check) = &self.answer.value
        {
            self.text = Text::new(check_lines(cx.theme, check));
        }
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        match key.code {
            KeyCode::Char('r') => self.load(cx),
            KeyCode::Enter => cx.close(),
            _ => return self.text.key(key),
        }
        true
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        let size = (area.width.min(90), area.height.min(12));
        let inside = crate::ui::window(frame, area, theme, &self.title(), size);
        match self.answer.missing(theme) {
            Some(line) => Text::new(vec![line]).draw(frame, inside, theme),
            None => self.text.draw(frame, inside, theme),
        }
    }
}
