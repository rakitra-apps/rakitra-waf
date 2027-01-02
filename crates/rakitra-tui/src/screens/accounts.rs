// SPDX-License-Identifier: AGPL-3.0-only
//! T10: people who use the panel, and tokens for programs (SC-01, SC-03, SC-07).

use crossterm::event::{KeyCode, KeyEvent};
use rakitra_client::text::hours;
use rakitra_client::{ApiToken, NewInvitation, NewToken, RoleChange, User};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::Line;

use super::moment;
use crate::form::{Form, FormWindow};
use crate::review::Review;
use crate::theme::{Theme, Tone};
use crate::ui::{Cx, Keys, List, Screen, Slot, Text, clean, span};
use crate::words::{role_about, scopes};

const ROLES: [(&str, &str); 3] = [
    ("viewer", "Viewer: only looks"),
    ("operator", "Operator: daily work"),
    ("admin", "Admin: everything"),
];
const ROLE_HINT: &str = "An operator decides about blocked visitors, makes exceptions, blocks IPs, \
                         and turns protection on or off. An admin also changes rules and settings, \
                         and manages people.";
const SCOPES: &str = "apps:read apps:mode rules:read access:read access:write events:read \
                      events:write exceptions:read exceptions:write replay advisor:ask advisor:chat \
                      config:read config:write doctor:read audit:read backup:write update:write";

const APPS_HINT: &str = "Names, separated by commas. Empty means all, also those that are added \
                         later. An admin always has all.";

/// The applications in a sentence.
pub fn for_apps(apps: &[String]) -> String {
    match apps {
        [] => "all applications".into(),
        some => some.join(", "),
    }
}

#[derive(Default)]
pub struct Users {
    users: Slot<Vec<User>>,
    list: List,
}

fn invite() -> FormWindow {
    let form = Form::default()
        .text("Email", "They choose their own password.", "")
        .choice("Role", ROLE_HINT, ROLES, "viewer")
        .text("Applications", APPS_HINT, "");
    FormWindow::new("Invite someone", form, |form, cx| {
        let email = form.needs("Email")?;
        let role = form.get("Role").to_owned();
        let apps = form.list("Applications");
        let about = format!(
            "You get a token to give to {email}, who then becomes {role} for {}.",
            for_apps(&apps)
        );
        let new = NewInvitation {
            email: Some(email),
            name: None,
            role,
            apps,
        };
        cx.push(Review::act(
            "Invite someone",
            "",
            about,
            async move |client| client.invite(&new).await,
        ));
        Ok(())
    })
}

impl Screen for Users {
    fn title(&self) -> String {
        "Users".into()
    }

    fn about(&self) -> &'static str {
        "People who may open the web panel. Everyone gets their own account, so that you can see \
         who did what."
    }

    fn keys(&self) -> Keys {
        vec![
            ("n", "invite"),
            ("m", "change access"),
            ("r", "reset sign-in"),
            ("d", "turn off/on"),
            ("/", "search"),
        ]
    }

    fn load(&mut self, cx: &mut Cx) {
        self.users.load(cx, async |client| client.users().await);
    }

    fn poll(&mut self, _cx: &mut Cx) {
        self.users.poll();
    }

    fn typing(&self) -> bool {
        self.list.typing()
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        if self.list.key(key) {
            return true;
        }
        let Some(users) = &self.users.value else {
            return false;
        };
        if key.code == KeyCode::Char('n') {
            if users.is_empty() {
                let text = "Create the first admin with `rakitra-waf init` in this terminal first.";
                cx.say(Tone::Attention, text);
            } else {
                cx.push(invite());
            }
            return true;
        }
        let Some(user) = self.list.of(users) else {
            return false;
        };
        let (id, email) = (user.id, user.email.clone());
        match key.code {
            KeyCode::Char('m') => {
                let form = Form::default()
                    .choice("Role", ROLE_HINT, ROLES, &user.role)
                    .text("Applications", APPS_HINT, &user.apps.join(", "));
                let title = format!("What {email} may do");
                cx.push(FormWindow::new(title, form, move |form, cx| {
                    let apps = form.list("Applications");
                    let about = format!(
                        "{email} becomes {} for {}. It works right away.",
                        form.get("Role"),
                        for_apps(&apps)
                    );
                    let role = RoleChange {
                        role: form.get("Role").into(),
                        apps: Some(apps),
                    };
                    cx.push(Review::act(
                        "Change access",
                        &*email,
                        about,
                        async move |client| client.set_role(id, &role).await,
                    ));
                    Ok(())
                }));
            }
            KeyCode::Char('r') => {
                let about = "For someone who lost their password or phone. Both stop working right away, \
                             and you get a token to give to this person.";
                let review = Review::act(
                    format!("Reset the sign-in of {email}"),
                    email,
                    about,
                    async move |client| client.reset_user(id).await,
                );
                cx.push(review.risky());
            }
            KeyCode::Char('d') if user.state == "disabled" => {
                let about = "They can sign in again with the password and phone they had.";
                cx.push(Review::act(
                    format!("Turn on the account of {email}"),
                    "",
                    about,
                    async move |client| client.set_disabled(id, false).await,
                ));
            }
            KeyCode::Char('d') => {
                let about = "They are signed out everywhere, and cannot sign in until you turn the account \
                             on again.";
                let title = format!("Turn off the account of {email}");
                let review = Review::act(title, email, about, async move |client| {
                    client.set_disabled(id, true).await
                });
                cx.push(review.risky());
            }
            _ => return false,
        }
        true
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        if let Some(line) = self.users.missing(theme) {
            frame.render_widget(line, area);
            return;
        }
        let [table, below] =
            Layout::vertical([Constraint::Fill(1), Constraint::Length(4)]).areas(area);
        let columns = [
            ("EMAIL", Constraint::Fill(3)),
            ("NAME", Constraint::Fill(2)),
            ("ROLE", Constraint::Length(8)),
            ("STATUS", Constraint::Length(12)),
            ("LAST SIGN-IN", Constraint::Length(12)),
        ];
        let rows = self.users.value.iter().flatten().map(|user| {
            vec![
                span(user.email.clone()),
                span(user.name.clone()),
                span(user.role.clone()),
                theme.badge(&user.state),
                span(user.last_login.map_or("never".into(), moment)),
            ]
        });
        let empty = "No accounts yet. Create the first one with `rakitra-waf init`.";
        self.list
            .draw(frame, table, theme, &columns, rows.collect(), empty);
        let users = self.users.value.as_deref().unwrap_or_default();
        if let Some(user) = self.list.of(users) {
            let places = match user.sessions {
                0 => "Not signed in now.".into(),
                1 => "Signed in on 1 device now.".into(),
                many => format!("Signed in on {many} devices now."),
            };
            let waiting = match user.state.as_str() {
                "reset" => "Has to choose a new password first. ",
                _ => "",
            };
            let apps = for_apps(&user.apps);
            let text = format!(
                "{waiting}{} May use {apps}. {places}",
                role_about(&user.role)
            );
            let line = theme.span(text, Tone::Muted);
            Text::new(vec![Line::default(), line.into()]).draw(frame, below, theme);
        }
    }
}

#[derive(Default)]
pub struct Tokens {
    tokens: Slot<Vec<ApiToken>>,
    /// Also those that ended.
    all: bool,
    list: List,
}

impl Tokens {
    fn shown(&self) -> Vec<&ApiToken> {
        let all = self.tokens.value.iter().flatten();
        all.filter(|token| self.all || token.state == "active")
            .collect()
    }
}

fn new_token() -> FormWindow {
    let form = Form::default()
        .text("Name", "Which program it is for.", "")
        .text("What it may do", SCOPES, "events:read")
        .text("Applications", "Separate with commas. Empty means all.", "")
        .text("Ends after", "E.g. 90d.", "90d");
    FormWindow::new("New token", form, |form, cx| {
        let new = NewToken {
            name: form.needs("Name")?,
            scopes: form.list("What it may do"),
            apps: form.list("Applications"),
            expires_days: hours(form.get("Ends after"))?.div_ceil(24),
        };
        let apps = for_apps(&new.apps);
        let about = format!(
            "{}: {} for {apps}, {} days. The token is shown once.",
            clean(&new.name),
            scopes(&new.scopes),
            new.expires_days
        );
        cx.push(Review::act(
            "Create token",
            "",
            about,
            async move |client| client.add_token(&new).await,
        ));
        Ok(())
    })
}

impl Screen for Tokens {
    fn title(&self) -> String {
        "API tokens".into()
    }

    fn about(&self) -> &'static str {
        "A token is a password for a program, such as a script. Give each program its own, with \
         only what it needs."
    }

    fn keys(&self) -> Keys {
        vec![
            ("n", "new"),
            ("d", "withdraw"),
            ("h", if self.all { "hide ended" } else { "show ended" }),
            ("/", "search"),
        ]
    }

    fn load(&mut self, cx: &mut Cx) {
        self.tokens.load(cx, async |client| client.tokens().await);
    }

    fn poll(&mut self, _cx: &mut Cx) {
        self.tokens.poll();
    }

    fn typing(&self) -> bool {
        self.list.typing()
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        if self.list.key(key) {
            return true;
        }
        match key.code {
            KeyCode::Char('n') => cx.push(new_token()),
            KeyCode::Char('h') => self.all = !self.all,
            KeyCode::Char('d') => {
                let shown = self.shown();
                let Some(token) = self.list.of(&shown).filter(|token| token.state == "active")
                else {
                    return false;
                };
                let (id, name) = (token.id, token.name.clone());
                let about = "Programs that use it are refused right away.";
                let title = format!("Withdraw token {name}");
                let review = Review::act(title, name.trim(), about, async move |client| {
                    client.revoke_token(id).await
                });
                cx.push(review.risky());
            }
            _ => return false,
        }
        true
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        if let Some(line) = self.tokens.missing(theme) {
            frame.render_widget(line, area);
            return;
        }
        let [table, below] =
            Layout::vertical([Constraint::Fill(1), Constraint::Length(4)]).areas(area);
        let columns = [
            ("NAME", Constraint::Fill(2)),
            ("STATUS", Constraint::Length(10)),
            ("APPLICATIONS", Constraint::Fill(1)),
            ("ENDS", Constraint::Length(11)),
            ("LAST USED", Constraint::Length(12)),
        ];
        let shown = self.shown();
        let rows = shown.iter().map(|token| {
            let apps = if token.apps.is_empty() {
                "all".into()
            } else {
                token.apps.join(", ")
            };
            vec![
                span(token.name.clone()),
                theme.badge(&token.state),
                span(apps),
                span(moment(token.expires)),
                span(token.last_used.map_or("never".into(), moment)),
            ]
        });
        let rows = rows.collect();
        let about = self.list.of(&shown).map(|token| {
            format!(
                "Made by {}. May use: {}",
                token.creator,
                scopes(&token.scopes)
            )
        });
        self.list.draw(
            frame,
            table,
            theme,
            &columns,
            rows,
            "No tokens. Press n to make one.",
        );
        if let Some(about) = about {
            let line = theme.span(clean(&about), Tone::Muted);
            Text::new(vec![Line::default(), line.into()]).draw(frame, below, theme);
        }
    }
}
