// SPDX-License-Identifier: AGPL-3.0-only
//! `:` runs commands that are written like those of the CLI.

use crossterm::event::{KeyCode, KeyEvent};
use rakitra_client::AccessChange;
use rakitra_client::text::{hours, own_address};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::widgets::Clear;

use crate::form::Input;
use crate::screens::app::AppView;
use crate::screens::event::EventView;
use crate::screens::rules::RuleView;
use crate::screens::{self, Place, access, apps, server};
use crate::theme::{Theme, Tone};
use crate::ui::{Cx, Effect, Keys, Screen, clean};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    App(String),
    Mode(String, &'static str),
    Access(Box<AccessChange>),
    Event(String),
    Rule(String),
    Go(Place),
    Reload,
    Quit,
}

const EXAMPLES: &str = "app shop mode detect | ip block 203.0.113.9 --expires 24h | event RKT-… \
                        | backup | users";

/// Names of the menu, and those of the commands of the CLI.
const PLACES: [(&str, Place); 56] = [
    ("home", screens::HOME),
    ("applications", screens::APPS),
    ("activity", screens::EVENTS),
    ("events", screens::EVENTS),
    ("event", screens::EVENTS),
    ("incidents", screens::INCIDENTS),
    ("incident", screens::INCIDENTS),
    ("mistakes", screens::FALSE_POSITIVES),
    ("false-positive", screens::FALSE_POSITIVES),
    ("exceptions", screens::EXCEPTIONS),
    ("exception", screens::EXCEPTIONS),
    ("statistics", screens::STATISTICS),
    ("stats", screens::STATISTICS),
    ("chat", screens::CHAT),
    ("ai chat", screens::CHAT),
    ("protection", screens::RULES),
    ("rules", screens::RULES),
    ("rule", screens::RULES),
    ("access", screens::ACCESS),
    ("countries", screens::ACCESS),
    ("ip", screens::ACCESS),
    ("api", screens::API),
    ("api protection", screens::API),
    ("readiness", screens::READINESS),
    ("ready", screens::READINESS),
    ("replay", screens::REPLAY),
    ("try", screens::REPLAY),
    ("packages", screens::PACKAGES),
    ("feeds", screens::PACKAGES),
    ("server", screens::DOCTOR),
    ("doctor", screens::DOCTOR),
    ("security check", screens::DOCTOR),
    ("servers", screens::SERVERS),
    ("cluster", screens::SERVERS),
    ("monitoring", screens::MONITORING),
    ("metrics", screens::MONITORING),
    ("backup", screens::BACKUP),
    ("updates", screens::UPDATES),
    ("update", screens::UPDATES),
    ("remote access", screens::REMOTE),
    ("panel", screens::REMOTE),
    ("dns", screens::DNS),
    ("domains", screens::DNS),
    ("settings", screens::USERS),
    ("users", screens::USERS),
    ("tokens", screens::TOKENS),
    ("api tokens", screens::TOKENS),
    ("notifications", screens::NOTIFICATIONS),
    ("advisor", screens::ADVISOR),
    ("ai advisor", screens::ADVISOR),
    ("data", screens::DATA),
    ("privacy", screens::DATA),
    ("configuration", screens::CONFIGURATION),
    ("config", screens::CONFIGURATION),
    ("history", screens::CONFIGURATION),
    ("audit", screens::AUDIT),
];

fn parse(text: &str) -> Result<Command, String> {
    let words: Vec<&str> = text.split_whitespace().collect();
    Ok(match *words.as_slice() {
        ["app" | "apps", name] => Command::App(name.into()),
        ["app" | "apps", name, "mode", mode] => {
            let mode = match mode {
                "block" | "protect" => "block",
                "detect" => "detect",
                "off" | "disabled" => "off",
                _ => {
                    return Err(format!("unknown mode \"{mode}\": detect, block, off"));
                }
            };
            Command::Mode(name.into(), mode)
        }
        ["ip", list @ ("block" | "deny" | "allow"), ref rest @ ..] => {
            let list = if list == "allow" { "allow" } else { "deny" };
            Command::Access(Box::new(addresses(list, rest)?))
        }
        ["event", id] => Command::Event(id.into()),
        ["rule", id] => Command::Rule(id.into()),
        ["app" | "apps"] => Command::Go(screens::APPS),
        ["reload"] => Command::Reload,
        ["quit" | "q" | "exit"] => Command::Quit,
        [] => return Err("type a command".into()),
        _ => match PLACES.iter().find(|(name, _)| *name == words.join(" ")) {
            Some((_, place)) => Command::Go(*place),
            None => return Err(format!("unknown command \"{text}\"")),
        },
    })
}

/// `203.0.113.9 --expires 24h --app shop --reason vulnerability scanner`
fn addresses(list: &str, words: &[&str]) -> Result<AccessChange, String> {
    let mut change = AccessChange {
        kind: "ip".into(),
        list: list.into(),
        dry_run: true,
        ..AccessChange::default()
    };
    let mut words = words.iter();
    while let Some(word) = words.next() {
        let mut value = || {
            let value = words.next();
            value
                .copied()
                .ok_or_else(|| format!("{word} needs a value"))
        };
        match *word {
            "--expires" => change.expires_hours = Some(hours(value()?)?),
            "--app" => change.app = Some(value()?.into()),
            // The rest of the line, because there are no quotes here.
            "--reason" => {
                let mut reason = value()?.to_owned();
                for word in words.by_ref() {
                    reason = reason + " " + word;
                }
                change.reason = reason;
            }
            option if option.starts_with('-') => {
                return Err(format!(
                    "unknown option {option}: --expires, --app, --reason"
                ));
            }
            address => change.values.push(address.into()),
        }
    }
    if change.values.is_empty() {
        return Err("type an IP address or CIDR".into());
    }
    Ok(change)
}

#[derive(Default)]
pub struct Palette {
    input: Input,
    error: String,
}

impl Screen for Palette {
    fn title(&self) -> String {
        "Command palette".into()
    }

    fn keys(&self) -> Keys {
        vec![("Enter", "run"), ("Esc", "close")]
    }

    fn overlay(&self) -> bool {
        true
    }

    fn typing(&self) -> bool {
        true
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        match key.code {
            KeyCode::Esc => cx.close(),
            KeyCode::Enter => match parse(self.input.text.trim()) {
                Err(error) => self.error = error,
                Ok(command) => {
                    cx.close();
                    match command {
                        Command::App(name) => cx.push(AppView::new(&name)),
                        // Needs a reason and an end.
                        Command::Mode(name, "off") => cx.push(apps::mode_form(name, "off")),
                        Command::Mode(name, mode) => {
                            cx.push(apps::change_mode(name, mode, "", None));
                        }
                        Command::Access(change) => cx.push(access::add(AccessChange {
                            own_address: own_address(),
                            ..*change
                        })),
                        Command::Event(id) => cx.push(EventView::new(&id)),
                        Command::Rule(id) => cx.push(RuleView::new(&id)),
                        Command::Go(place) => cx.effects.push(Effect::Go(place)),
                        Command::Reload => cx.push(server::reload()),
                        Command::Quit => cx.effects.push(Effect::Quit),
                    }
                }
            },
            _ => {
                self.error.clear();
                self.input.key(key);
            }
        }
        true
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        let area = Rect {
            y: area.bottom().saturating_sub(2),
            height: 2,
            ..area
        };
        frame.render_widget(Clear, area);
        frame.buffer_mut().set_style(area, theme.base());
        let line = Rect { height: 1, ..area };
        self.input
            .draw(frame, line, theme.span(": ", Tone::Brand), true, theme);
        let hint = if self.error.is_empty() {
            theme.span(EXAMPLES, Tone::Muted)
        } else {
            theme.span(format!("✕ {}", clean(&self.error)), Tone::Bad)
        };
        frame.render_widget(
            hint,
            Rect {
                y: area.y + 1,
                ..line
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_commands() {
        assert_eq!(
            parse("app shop mode detect"),
            Ok(Command::Mode("shop".into(), "detect"))
        );
        assert_eq!(
            parse("event RKT-7F3A-91C2"),
            Ok(Command::Event("RKT-7F3A-91C2".into()))
        );
        assert_eq!(parse("doctor"), Ok(Command::Go(screens::DOCTOR)));
        assert_eq!(parse("security check"), Ok(Command::Go(screens::DOCTOR)));
        assert_eq!(parse("app"), Ok(Command::Go(screens::APPS)));
        for wrong in [
            "",
            "app shop mode x",
            "ip block",
            "ip block --expires",
            "ip block 1.1.1.1 --x",
        ] {
            assert!(parse(wrong).is_err(), "{wrong}");
        }
        let Ok(Command::Access(change)) =
            parse("ip block 203.0.113.9 --expires 24h --reason vulnerability scanner")
        else {
            panic!("not understood");
        };
        assert_eq!((&*change.list, change.expires_hours), ("deny", Some(24)));
        assert_eq!(change.values, ["203.0.113.9"]);
        assert_eq!(change.reason, "vulnerability scanner");
    }
}
