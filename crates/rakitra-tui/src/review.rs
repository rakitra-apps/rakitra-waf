// SPDX-License-Identifier: AGPL-3.0-only
//! Shows what a change does before it is made. Every change goes through here.

use std::pin::Pin;
use std::rc::Rc;

use crossterm::event::{KeyCode, KeyEvent};
use rakitra_client::text::{date, describe_replay, localize, one_line};
use rakitra_client::{
    AccessPlan, BackupFile, Client, ClientError, CreatedShare, CreatedToken, Done, Exception,
    ExceptionPlan, Feeds, Invited, MetricsPlan, PendingRestore, Plan, Replay, Target, UpdateInfo,
    Updates,
};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::Line;

use crate::form::Input;
use crate::theme::{Theme, Tone, badge};
use crate::ui::{Cx, Effect, Keys, Screen, Slot, Text, clean, lines, window, wrap};

#[derive(Debug, Clone, Copy)]
pub struct Step {
    pub dry_run: bool,
    pub accept_loosening: bool,
}

/// What a change does, or did.
#[derive(Default)]
pub struct Outcome {
    pub text: String,
    /// How it protects less (BR-01).
    pub loosened: Vec<String>,
    pub warnings: Vec<String>,
    pub unchanged: bool,
    pub message: String,
    /// A token that is only shown once. Stays on the screen until the person closes it.
    pub secret: Option<String>,
}

impl From<Plan> for Outcome {
    fn from(plan: Plan) -> Self {
        Self {
            unchanged: plan.diff.is_empty(),
            message: match plan.version {
                Some(version) => format!("Applied as version {version}."),
                None => "No changes.".into(),
            },
            text: plan.diff,
            loosened: plan.loosened,
            warnings: plan.warnings,
            secret: None,
        }
    }
}

impl From<MetricsPlan> for Outcome {
    fn from(done: MetricsPlan) -> Self {
        let outcome = Self::from(done.plan);
        match done.token {
            None => outcome,
            secret => Self {
                text: "Save it for Prometheus now, this token will not be shown again.".into(),
                secret,
                ..outcome
            },
        }
    }
}

impl From<BackupFile> for Outcome {
    fn from(file: BackupFile) -> Self {
        Self {
            message: format!("✓ {} created.", file.name),
            ..Self::default()
        }
    }
}

impl From<PendingRestore> for Outcome {
    fn from(pending: PendingRestore) -> Self {
        Self {
            message: "The restore is ready. Restart the service to apply it.".into(),
            warnings: pending
                .missing
                .iter()
                .map(|path| format!("Not on this server: {path}"))
                .collect(),
            ..Self::default()
        }
    }
}

impl From<UpdateInfo> for Outcome {
    fn from(staged: UpdateInfo) -> Self {
        Self {
            message: format!(
                "✓ Version {} is ready. Restart the service to install it.",
                staged.version
            ),
            ..Self::default()
        }
    }
}

impl From<Updates> for Outcome {
    fn from(found: Updates) -> Self {
        Self {
            message: match found.available {
                Some(info) => format!("Version {} is available.", info.version),
                None => "There is no newer version.".into(),
            },
            ..Self::default()
        }
    }
}

impl From<Feeds> for Outcome {
    fn from(feeds: Feeds) -> Self {
        Self {
            message: format!("✓ Fixes of package version {}.", feeds.patch_version),
            ..Self::default()
        }
    }
}

impl From<Done> for Outcome {
    fn from(done: Done) -> Self {
        Self {
            message: done.message,
            ..Self::default()
        }
    }
}

impl From<Invited> for Outcome {
    fn from(invited: Invited) -> Self {
        Self {
            text: format!(
                "Give this token to the person over a safe channel. They use it on the \
                 web panel's /setup page, or with `rakitra-waf init --token`.\n\nCan be used \
                 once, until {}.",
                date(invited.expires)
            ),
            secret: Some(invited.token),
            message: "Invitation token created.".into(),
            ..Self::default()
        }
    }
}

impl From<CreatedToken> for Outcome {
    fn from(created: CreatedToken) -> Self {
        Self {
            text: format!(
                "Save it now, this token will not be shown again.\n\nValid until {}.",
                date(created.details.expires)
            ),
            secret: Some(created.token),
            message: "Token created.".into(),
            ..Self::default()
        }
    }
}

impl From<CreatedShare> for Outcome {
    fn from(created: CreatedShare) -> Self {
        let address = created.urls.first().map_or("", String::as_str);
        let place = if address.is_empty() {
            "\n\nPut the address of the panel in front. It can only be opened on this server, so \
             the link does not work for others yet. See Server, Remote access."
        } else {
            ""
        };
        Self {
            text: format!(
                "Save it now, this link will not be shown again. It works on the first device \
                 that uses it.{place}\n\nWorks until {}.",
                date(created.share.expires)
            ),
            secret: Some(format!("{address}{}", created.path)),
            message: "Link created.".into(),
            ..Self::default()
        }
    }
}

impl From<AccessPlan> for Outcome {
    fn from(plan: AccessPlan) -> Self {
        const SHOWN: usize = 10;
        let mut text = String::new();
        for entry in plan.entries.iter().take(SHOWN) {
            let prefix = if entry.kind == "asn" { "AS" } else { "" };
            let app = entry.app.as_deref().unwrap_or("all applications");
            let end = entry
                .expires
                .map_or("permanent".into(), |time| format!("until {}", date(time)));
            text += &format!(
                "{}  {prefix}{}  {app}  {end}\n",
                badge(&entry.list).0,
                one_line(&entry.value)
            );
        }
        if plan.entries.len() > SHOWN {
            text += &format!("and {} more\n", plan.entries.len() - SHOWN);
        }
        if let Some(impact) = &plan.impact {
            text += "\nEffect on the last 7 days of recordings\n";
            text += &replay_text(impact);
        }
        Self {
            text,
            unchanged: plan.entries.is_empty(),
            message: format!("Entries changed: {}.", plan.entries.len()),
            warnings: plan.warnings,
            ..Self::default()
        }
    }
}

impl From<ExceptionPlan> for Outcome {
    fn from(plan: ExceptionPlan) -> Self {
        let found = &plan.exception;
        Self {
            text: format!(
                "{}\nEffect on the last 7 days of recordings\n{}",
                exception_text(found),
                replay_text(&plan.impact)
            ),
            message: format!(
                "Exception {} is active until {}.",
                found.id,
                date(found.expires)
            ),
            warnings: plan.warnings,
            ..Self::default()
        }
    }
}

pub fn exception_text(item: &Exception) -> String {
    let methods = if item.methods.is_empty() {
        "all methods".into()
    } else {
        item.methods.join(", ")
    };
    let place = item.location.as_deref().unwrap_or("whole request");
    format!(
        "Page      {} {methods} {}\nValue     {}\nRules     {}\nBecause   {}\nUntil     {}\n",
        item.app,
        one_line(&item.path),
        one_line(place),
        item.rules.join(", "),
        one_line(&item.reason),
        date(item.expires),
    )
}

pub fn replay_text(replay: &Replay) -> String {
    let mut text = Vec::new();
    // Writing to memory does not fail.
    let _ = describe_replay(&mut text, replay);
    String::from_utf8_lossy(&text).into_owned()
}

/// A diff with its colors.
pub fn colored(text: &str, theme: Theme) -> Vec<Line<'static>> {
    let mut all = lines(text);
    for line in &mut all {
        let tone = match line.spans.first().map_or("", |span| &span.content) {
            text if text.starts_with("+++") || text.starts_with("---") => Tone::Muted,
            text if text.starts_with('+') => Tone::Good,
            text if text.starts_with('-') => Tone::Bad,
            text if text.starts_with("@@") => Tone::Note,
            _ => continue,
        };
        line.style = theme.style(tone);
    }
    all
}

type Then = Box<dyn FnOnce(&mut Cx)>;
type Answer = Pin<Box<dyn Future<Output = Result<Outcome, ClientError>>>>;
type Send = Rc<dyn Fn(Rc<Target>, Step) -> Answer>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Asks what would happen.
    Trying,
    /// Waits for the person.
    Asking,
    Sending,
    /// Shows a secret.
    Finished,
}

pub struct Review {
    title: String,
    /// What the person types to confirm something risky.
    object: String,
    risky: bool,
    /// What `loosened` is called, when it is not about protection.
    heading: &'static str,
    /// Whether that comes before the changed lines, which can fill a small terminal.
    first: bool,
    send: Send,
    phase: Phase,
    answer: Slot<Outcome>,
    plan: Outcome,
    typed: Input,
    text: Text,
    then: Option<Then>,
}

impl Review {
    pub fn new<T: Into<Outcome>>(
        title: impl Into<String>,
        object: impl Into<String>,
        send: impl AsyncFn(Client<'_>, Step) -> Result<T, ClientError> + 'static,
    ) -> Self {
        let send = Rc::new(send);
        Self {
            title: title.into(),
            object: object.into(),
            risky: false,
            heading: "This change weakens protection:",
            first: false,
            send: Rc::new(move |target, step| {
                let send = Rc::clone(&send);
                Box::pin(async move {
                    let answer = send(Client::new(&target, "tui"), step).await;
                    answer.map(Into::into)
                })
            }),
            phase: Phase::Trying,
            answer: Slot::default(),
            plan: Outcome::default(),
            typed: Input::default(),
            text: Text::default(),
            then: None,
        }
    }

    /// For something the server cannot try first. `about` says what happens.
    pub fn act<T: Into<Outcome>>(
        title: impl Into<String>,
        object: impl Into<String>,
        about: impl Into<String>,
        send: impl AsyncFn(Client<'_>) -> Result<T, ClientError> + 'static,
    ) -> Self {
        let mut review = Self::new(title, object, async move |client: Client<'_>, _| {
            send(client).await
        });
        review.phase = Phase::Asking;
        review.plan.text = about.into();
        review
    }

    /// The person has to type the name of the object.
    pub fn risky(mut self) -> Self {
        self.risky = true;
        self
    }

    /// The person agrees that data goes somewhere, instead of to weaker protection.
    pub fn consent(mut self) -> Self {
        self.heading = "What you agree to:";
        self.first = true;
        self
    }

    /// Runs after the change was made.
    pub fn then(mut self, work: impl FnOnce(&mut Cx) + 'static) -> Self {
        self.then = Some(Box::new(work));
        self
    }

    fn ask(&mut self, cx: &Cx, step: Step) {
        let work = (self.send)(Rc::clone(&cx.target), step);
        self.answer.load(cx, async move |_| work.await);
    }

    fn must_type(&self) -> bool {
        self.phase == Phase::Asking
            && !self.plan.unchanged
            && (self.risky || !self.plan.loosened.is_empty())
    }

    fn describe(&mut self, theme: Theme) {
        let mut all = colored(&self.plan.text, theme);
        if let Some(secret) = &self.plan.secret {
            all.insert(0, Line::default());
            all.insert(0, theme.span(clean(secret), Tone::Brand).into());
        }
        if self.plan.unchanged {
            all.push("Nothing changes.".into());
        }
        if !self.plan.loosened.is_empty() {
            let mut agree = Vec::new();
            let text = format!("⚠ {}", self.heading);
            agree.push(theme.span(text, Tone::Bad).into());
            let items = self.plan.loosened.iter();
            agree.extend(items.map(|item| Line::from(format!("  - {}", clean(item)))));
            if self.first {
                agree.push(Line::default());
                all.splice(0..0, agree);
            } else {
                all.push(Line::default());
                all.extend(agree);
            }
        }
        for warning in &self.plan.warnings {
            let text = format!("⚠ {}", localize(&clean(warning)));
            all.push(theme.span(text, Tone::Attention).into());
        }
        self.text = Text::new(all);
    }

    fn finish(&mut self, cx: &mut Cx) {
        cx.effects.push(Effect::Done);
        cx.say(Tone::Good, format!("✓ {}", self.plan.message));
        if let Some(then) = self.then.take() {
            then(cx);
        }
    }
}

impl Screen for Review {
    fn title(&self) -> String {
        self.title.clone()
    }

    fn keys(&self) -> Keys {
        match self.phase {
            Phase::Trying => vec![("Esc", "cancel")],
            Phase::Sending => vec![],
            Phase::Finished => vec![("c", "copy"), ("Enter", "saved, close")],
            Phase::Asking if self.plan.unchanged || self.answer.error.is_some() => {
                vec![("↑↓", "scroll"), ("Esc", "close")]
            }
            Phase::Asking => vec![("↑↓", "scroll"), ("Enter", "apply"), ("Esc", "cancel")],
        }
    }

    fn overlay(&self) -> bool {
        true
    }

    fn typing(&self) -> bool {
        // Other keys must not leave while a change is on its way.
        self.must_type() || matches!(self.phase, Phase::Sending | Phase::Finished)
    }

    fn load(&mut self, cx: &mut Cx) {
        match self.phase {
            Phase::Trying => self.ask(
                cx,
                Step {
                    dry_run: true,
                    accept_loosening: false,
                },
            ),
            _ => self.describe(cx.theme),
        }
    }

    fn poll(&mut self, cx: &mut Cx) {
        if !self.answer.poll() {
            return;
        }
        let Some(outcome) = self.answer.value.take() else {
            // Shows the reason. The person can go back and change something.
            self.phase = Phase::Asking;
            return;
        };
        self.plan = outcome;
        match self.phase {
            Phase::Trying => self.phase = Phase::Asking,
            _ if self.plan.secret.is_some() => self.phase = Phase::Finished,
            _ => return self.finish(cx),
        }
        self.describe(cx.theme);
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        match (self.phase, key.code) {
            (Phase::Sending, _) => {}
            (Phase::Finished, KeyCode::Enter) => self.finish(cx),
            (Phase::Finished, KeyCode::Char('c')) => {
                let secret = self.plan.secret.clone();
                cx.effects.extend(secret.map(Effect::Copy));
            }
            // It would be lost.
            (Phase::Finished, KeyCode::Esc) => {}
            (Phase::Trying | Phase::Asking, KeyCode::Esc) => cx.close(),
            (Phase::Asking, KeyCode::Enter)
                if !self.plan.unchanged && self.answer.error.is_none() =>
            {
                if self.must_type() && self.typed.text.trim() != self.object {
                    cx.say(Tone::Attention, format!("Type {} to approve.", self.object));
                    return true;
                }
                self.phase = Phase::Sending;
                // Only what was shown is accepted. The server refuses when something else came up.
                let step = Step {
                    dry_run: false,
                    accept_loosening: !self.plan.loosened.is_empty(),
                };
                self.ask(cx, step);
            }
            (_, KeyCode::Up | KeyCode::Down | KeyCode::PageUp | KeyCode::PageDown) => {
                self.text.key(key);
            }
            _ if self.must_type() => self.typed.key(key),
            _ => return self.text.key(key),
        }
        true
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        let width = area.width.min(100);
        let state = match (&self.answer.error, self.phase) {
            (Some(error), _) => {
                self.text = Text::new(colored(error, theme));
                theme.span("✕ Refused, nothing changed", Tone::Bad)
            }
            (None, Phase::Trying) => theme.span("Calculating the impact…", Tone::Muted),
            (None, Phase::Sending) => theme.span("Applying…", Tone::Muted),
            _ => theme.span("", Tone::Plain),
        };
        let typing = self.must_type() && self.answer.error.is_none();
        let bottom = u16::from(!state.content.is_empty()) + 2 * u16::from(typing);
        let height = wrap(&self.text.lines, width - 4).len();
        let height = u16::try_from(height).unwrap_or(u16::MAX).max(1);
        let size = (width, height.saturating_add(bottom + 2));
        let inside = window(frame, area, theme, &self.title, size);
        let top = Rect {
            height: inside.height.saturating_sub(bottom),
            ..inside
        };
        self.text.draw(frame, top, theme);
        let last = Rect {
            y: inside.bottom().saturating_sub(1),
            height: 1,
            ..inside
        };
        if typing {
            let label = theme.span(format!("Type {} to approve: ", self.object), Tone::Brand);
            self.typed.draw(frame, last, label, true, theme);
        } else {
            frame.render_widget(state, last);
        }
    }
}
