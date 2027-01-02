// SPDX-License-Identifier: AGPL-3.0-only
//! T11

use std::cell::RefCell;
use std::fmt::Write;
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crossterm::event::{KeyCode, KeyEvent};
use rakitra_client::text::{day_bounds, hours, spark};
use rakitra_client::{
    Client, EventQuery, NewShare, Pulse, ShareAddresses, Statistics, StatisticsQuery, Target,
};
use rakitra_rules::Day;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use tokio::task::AbortHandle;

use super::accounts::for_apps;
use super::events::Events;
use super::home::{draw_charts, draw_totals};
use super::rules::RuleView;
use super::{PERIODS, category, export, tab_line};
use crate::form::{Form, FormWindow};
use crate::review::Review;
use crate::theme::{Theme, Tone};
use crate::ui::{Cx, Keys, List, Screen, Slot, bar, number, span, time};
use crate::words::Titles;

const PANELS: [&str; 5] = [
    "Kinds of attacks",
    "Countries",
    "Attackers",
    "Pages",
    "Rules",
];
/// Seconds between refreshes.
const REFRESH: u32 = 30;
/// Seconds that the live chart shows.
const PULSES: usize = 60;

pub struct Numbers {
    statistics: Slot<Statistics>,
    apps: Slot<Vec<String>>,
    /// Counted from 1. All applications when it is 0.
    app: usize,
    period: usize,
    /// Own dates instead of a period. A window chooses them.
    range: Rc<RefCell<Option<Range>>>,
    /// The range that the numbers on the screen were asked for.
    asked: Option<Range>,
    panel: usize,
    list: List,
    live: Option<Live>,
    seconds: u32,
    titles: Titles,
}

impl Default for Numbers {
    fn default() -> Self {
        Self {
            statistics: Slot::default(),
            apps: Slot::default(),
            app: 0,
            period: 1,
            range: Rc::default(),
            asked: None,
            panel: 0,
            list: List::default(),
            live: None,
            seconds: 0,
            titles: Titles::default(),
        }
    }
}

/// Days in the time zone of the person, both included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Range {
    from: Day,
    to: Day,
}

/// The first moment of a day, and of the day after it, in milliseconds.
fn bounds(day: Day) -> (i64, i64) {
    day_bounds(&day.to_string()).unwrap_or_default()
}

fn range_form(range: &Rc<RefCell<Option<Range>>>) -> FormWindow {
    let now = *range.borrow();
    let text = |day: Option<Day>| day.map_or_else(String::new, |day| day.to_string());
    let form = Form::default()
        .text(
            "From",
            "A date, e.g. 2027-01-31.",
            &text(now.map(|range| range.from)),
        )
        .text(
            "To",
            "Including that day.",
            &text(now.map(|range| range.to)),
        );
    let range = Rc::clone(range);
    FormWindow::new("Choose dates", form, move |form, cx| {
        let from: Day = form.needs("From")?.parse()?;
        let to: Day = form.needs("To")?.parse()?;
        if to < from {
            return Err("the end date is before the start date".into());
        }
        *range.borrow_mut() = Some(Range { from, to });
        cx.close();
        Ok(())
    })
}

/// A link to the live traffic. Only the panel shows that traffic and manages the links.
fn share_form(cx: &Cx, app: Option<&str>) -> FormWindow {
    const EMAIL: &str = "Your email";
    // Nobody is signed in on the server itself.
    let local = matches!(*cx.target, Target::Local(_));
    let mut form = Form::default()
        .text("Works for", "E.g. 24h. At most 7d.", "24h")
        .choice(
            "IP addresses",
            "Whoever has the link sees them like this.",
            [
                ("hidden", "Hidden"),
                ("masked", "Shortened, e.g. 203.0.113.x"),
                ("full", "Full"),
            ],
            "masked",
        )
        .text(
            "Applications",
            "Separate with commas. Empty means all.",
            app.unwrap_or_default(),
        );
    if local {
        form = form.text(EMAIL, "Of an admin, whose authenticator app you use.", "");
    }
    let form = form.text("6-digit code", "From the authenticator app.", "");
    FormWindow::new("Share the live traffic", form, move |form, cx| {
        let new = NewShare {
            apps: form.list("Applications"),
            addresses: match form.get("IP addresses") {
                "hidden" => ShareAddresses::Hidden,
                "full" => ShareAddresses::Full,
                _ => ShareAddresses::Masked,
            },
            hours: hours(form.get("Works for"))?,
            code: form.needs("6-digit code")?,
            email: if local {
                Some(form.needs(EMAIL)?)
            } else {
                None
            },
        };
        let about = format!(
            "Someone without an account can watch the requests to {} for {} hours, on one device. \
             The link is shown once.",
            for_apps(&new.apps),
            new.hours
        );
        cx.push(Review::act("Create link", "", about, async move |client| {
            client.add_share(&new).await
        }));
        Ok(())
    })
}

/// Numbers of every second, until it is dropped.
struct Live {
    pulses: Rc<RefCell<Vec<Pulse>>>,
    task: AbortHandle,
}

impl Live {
    fn open(cx: &Cx, app: Option<String>) -> Self {
        let pulses = Rc::<RefCell<Vec<Pulse>>>::default();
        let (target, wake, seen) = (
            Rc::clone(&cx.target),
            Rc::clone(&cx.wake),
            Rc::clone(&pulses),
        );
        let task = tokio::task::spawn_local(async move {
            // The server ends each stream after a while.
            loop {
                let client = Client::new(&target, "tui");
                let result = client
                    .live(app.as_deref(), |new| {
                        let mut seen = seen.borrow_mut();
                        let last = seen.last().map_or(0, |pulse| pulse.time);
                        seen.extend(new.iter().filter(|pulse| pulse.time > last));
                        let old = seen.len().saturating_sub(PULSES);
                        seen.drain(..old);
                        wake.notify_one();
                        true
                    })
                    .await;
                if result.is_err() {
                    seen.borrow_mut().clear();
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        });
        Self {
            pulses,
            task: task.abort_handle(),
        }
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The series for spreadsheets. All cells are numbers.
fn csv(found: &Statistics) -> String {
    let mut text = "time,requests,blocked,flagged,error_4xx,error_5xx\r\n".to_owned();
    for point in &found.series {
        let _ = write!(
            text,
            "{},{},{},{},{},{}\r\n",
            rakitra_client::text::date(point.time),
            point.requests,
            point.blocked,
            point.flagged,
            point.client_errors,
            point.server_errors
        );
    }
    text
}

impl Numbers {
    fn app_name(&self) -> Option<String> {
        let apps = self.apps.value.as_deref().unwrap_or_default();
        apps.get(self.app.checked_sub(1)?).cloned()
    }

    /// How far back events are searched for what is on the screen. Events are searched until now.
    fn since_hours(&self) -> Option<u32> {
        let Some(range) = self.asked else {
            return PERIODS[self.period].0.parse().ok();
        };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        let since = u128::try_from(bounds(range.from).0).ok()?;
        let hours = now.as_millis().saturating_sub(since).div_ceil(3_600_000);
        u32::try_from(hours.max(1)).ok()
    }

    fn ask(&mut self, cx: &Cx) {
        self.asked = *self.range.borrow();
        let query = StatisticsQuery {
            app: self.app_name(),
            hours: match self.asked {
                Some(_) => None,
                None => PERIODS[self.period].0.parse().ok(),
            },
            since: self.asked.map(|range| bounds(range.from).0),
            until: self.asked.map(|range| bounds(range.to).1),
        };
        self.statistics
            .load(cx, async move |client| client.statistics(&query).await);
    }

    /// Name, count and what else is known, with the events that belong to it.
    fn rows(&self) -> Vec<(String, u64, String, Option<EventQuery>)> {
        let Some(found) = &self.statistics.value else {
            return Vec::new();
        };
        let query = EventQuery {
            app: self.app_name(),
            since_hours: self.since_hours(),
            ..EventQuery::default()
        };
        let blocked = |count: u64| format!("{} blocked", number(count));
        match self.panel {
            0 => {
                let items = found.categories.iter().map(|item| {
                    let query = EventQuery {
                        category: Some(item.name.clone()),
                        ..query.clone()
                    };
                    let name = category(&item.name).to_owned();
                    (name, item.events, blocked(item.blocked), Some(query))
                });
                items.collect()
            }
            1 => {
                let items = found.countries.iter().map(|item| {
                    let query = EventQuery {
                        country: Some(item.name.clone()),
                        ..query.clone()
                    };
                    (
                        item.name.clone(),
                        item.events,
                        blocked(item.blocked),
                        Some(query),
                    )
                });
                items.collect()
            }
            2 => {
                let items = found.clients.iter().map(|item| {
                    let query = EventQuery {
                        client: Some(item.ip.clone()),
                        ..query.clone()
                    };
                    let country = item.country.clone().unwrap_or_default();
                    let network = item.asn.map(|asn| format!(" AS{asn}")).unwrap_or_default();
                    (
                        item.ip.clone(),
                        item.events,
                        format!("{country}{network}"),
                        Some(query),
                    )
                });
                items.collect()
            }
            3 => {
                let items = found.paths.iter();
                items
                    .map(|item| (item.path.clone(), item.events, item.app.clone(), None))
                    .collect()
            }
            _ => {
                let items = found.rules.iter().map(|item| {
                    let query = EventQuery {
                        rule: Some(item.id.clone()),
                        ..query.clone()
                    };
                    let note = match item.mistakes {
                        0 => blocked(item.blocked),
                        count => format!("{}, {count} mistakes", blocked(item.blocked)),
                    };
                    (self.titles.of(&item.id), item.events, note, Some(query))
                });
                items.collect()
            }
        }
    }
}

impl Screen for Numbers {
    fn title(&self) -> String {
        "Statistics".into()
    }

    fn about(&self) -> &'static str {
        "How much traffic there is, who attacks, and how fast requests are handled."
    }

    fn keys(&self) -> Keys {
        let mut keys = vec![
            ("←→", "show"),
            ("p", "period"),
            ("d", "dates"),
            ("a", "application"),
            ("l", "live"),
            ("s", "share"),
            ("Enter", "events"),
            ("x", "CSV"),
            ("X", "JSON"),
        ];
        if self.panel == PANELS.len() - 1 {
            keys.insert(7, ("r", "open rule"));
        }
        keys
    }

    fn load(&mut self, cx: &mut Cx) {
        self.titles = cx.titles.clone();
        self.ask(cx);
        self.apps.load(cx, async |client| {
            let apps = client.apps().await?;
            Ok(apps.into_iter().map(|app| app.name).collect())
        });
    }

    fn tick(&mut self, cx: &mut Cx) {
        self.seconds = (self.seconds + 1) % REFRESH;
        if self.seconds == 0 && !self.statistics.is_running() {
            self.ask(cx);
        }
    }

    fn poll(&mut self, cx: &mut Cx) {
        if *self.range.borrow() != self.asked {
            self.statistics.value = None;
            self.ask(cx);
        }
        self.statistics.poll();
        self.apps.poll();
    }

    fn typing(&self) -> bool {
        self.list.typing()
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        if self.list.key(key) {
            return true;
        }
        match key.code {
            KeyCode::Right => self.panel = (self.panel + 1) % PANELS.len(),
            KeyCode::Left => self.panel = (self.panel + PANELS.len() - 1) % PANELS.len(),
            KeyCode::Char('d') => cx.push(range_form(&self.range)),
            KeyCode::Char('p') => {
                // Leaving own dates goes back to the period from before.
                if self.range.borrow_mut().take().is_none() {
                    self.period = (self.period + 1) % PERIODS.len();
                }
                self.ask(cx);
            }
            KeyCode::Char('a') => {
                let count = self.apps.value.as_ref().map_or(0, Vec::len);
                self.app = (self.app + 1) % (count + 1);
                self.ask(cx);
                if self.live.is_some() {
                    self.live = Some(Live::open(cx, self.app_name()));
                }
            }
            KeyCode::Char('l') => {
                self.live = match self.live.take() {
                    Some(_) => None,
                    None => Some(Live::open(cx, self.app_name())),
                };
            }
            KeyCode::Char('s') => cx.push(share_form(cx, self.app_name().as_deref())),
            KeyCode::Char('x') => match &self.statistics.value {
                Some(found) => export(cx, "rakitra-waf-statistics.csv", csv(found)),
                None => return false,
            },
            KeyCode::Char('X') => {
                let found = self.statistics.value.as_ref();
                match found.and_then(|found| serde_json::to_string_pretty(found).ok()) {
                    Some(text) => export(cx, "rakitra-waf-statistics.json", text),
                    None => return false,
                }
            }
            KeyCode::Char('r') if self.panel == PANELS.len() - 1 => {
                let rules = self.statistics.value.as_ref().map(|found| &*found.rules);
                let chosen = self.list.of(rules.unwrap_or_default());
                if let Some(rule) = chosen.filter(|rule| rule.name.is_some()) {
                    cx.push(RuleView::new(&rule.id));
                }
            }
            KeyCode::Enter => match self.list.of(&self.rows()) {
                Some((.., Some(query))) => cx.push(Events::with(query.clone())),
                _ => return false,
            },
            _ => return false,
        }
        true
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        let [choices, totals, charts, latency, live, _, panels, table] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Length(u16::from(self.live.is_some())),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Fill(1),
        ])
        .areas(area);
        let app = self.app_name().unwrap_or_else(|| "all applications".into());
        let period = match self.asked {
            Some(range) => format!("{} to {}", range.from, range.to),
            None => PERIODS[self.period].1.to_owned(),
        };
        let period = period.as_str();
        let mut line = vec![Span::raw(format!(
            "< {period} >  < {} >",
            crate::ui::clean(&app)
        ))];
        if self.statistics.is_running() {
            line.push(theme.span("  loading…", Tone::Muted));
        }
        if let (Some(error), Some(_)) = (&self.statistics.error, &self.statistics.value) {
            line.push(theme.span(format!("  ✕ {}", crate::ui::clean(error)), Tone::Bad));
        }
        frame.render_widget(Line::from(line), choices);
        let Some(found) = &self.statistics.value else {
            let line = self.statistics.missing(theme).unwrap_or_default();
            frame.render_widget(line, totals);
            return;
        };
        draw_totals(frame, totals, theme, found, period);
        draw_charts(frame, charts, theme, found);
        let show = |name: &str, found: Option<rakitra_client::Latency>| {
            let text = found.map_or("-".into(), |found| {
                let parts = [found.p50, found.p95, found.p99].map(time);
                format!("p50 {}, p95 {}, p99 {}", parts[0], parts[1], parts[2])
            });
            [
                theme.span(format!("{name} "), Tone::Muted),
                span(format!("{text}   ")),
            ]
        };
        let mut line = show("Added delay", found.totals.inspection).to_vec();
        if area.width >= 110 {
            line.extend(show("Response time", found.totals.total));
        }
        frame.render_widget(Line::from(line), latency);
        if let Some(open) = &self.live {
            let pulses = open.pulses.borrow();
            let values: Vec<_> = pulses.iter().map(|pulse| pulse.requests).collect();
            let line = match pulses.last() {
                Some(now) => vec![
                    theme.span("● Live ", Tone::Good),
                    theme.span(spark(&values, PULSES), Tone::Note),
                    span(format!(" {}/s", number(now.requests))),
                ],
                None => vec![theme.span("◐ Connecting…", Tone::Muted)],
            };
            frame.render_widget(Line::from(line), live);
        }
        frame.render_widget(tab_line(theme, &PANELS, self.panel, panels.width), panels);
        let rows = self.rows();
        let most = rows.iter().map(|(_, count, ..)| *count).max().unwrap_or(0);
        let columns = [
            ("", Constraint::Fill(2)),
            ("", Constraint::Length(11)),
            ("", Constraint::Length(12)),
            ("", Constraint::Fill(1)),
        ];
        let rows = rows.into_iter().map(|(name, count, note, _)| {
            vec![
                span(name),
                span(format!("{:>11}", number(count))),
                theme.span(bar(count, most, 12), Tone::Brand),
                theme.span(note, Tone::Muted),
            ]
        });
        let empty = "No attacks in this period.";
        self.list
            .draw(frame, table, theme, &columns, rows.collect(), empty);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_needs_an_admin_and_a_code() {
        let mut cx = Cx::nowhere();
        let form = share_form(&cx, Some("shop"));
        cx.push(form);
        // Nothing is made without them.
        cx.type_in(&[KeyCode::Enter]);
        assert!(cx.effects.is_empty());
        let form = share_form(&cx, None);
        cx.push(form);
        let typed = [
            &[KeyCode::Tab; 3][..],
            &[KeyCode::Char('a'), KeyCode::Tab],
            &[KeyCode::Char('1'), KeyCode::Enter],
        ];
        cx.type_in(&typed.concat());
        assert_eq!(cx.effects.len(), 1);
    }
}
