// SPDX-License-Identifier: AGPL-3.0-only
//! The stack of screens, and what is the same everywhere.

use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use rakitra_client::text::zone_offset;
use rakitra_client::{ClientError, Health, Identity, RuleSummary, Servers, Target, Url};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders};

use crate::form::{Form, FormWindow};
use crate::login::Login;
use crate::palette::Palette;
use crate::screens::{HOME, Place, SECTIONS, section};
use crate::theme::{Theme, Tone};
use crate::ui::{Accept, Cx, Effect, Reader, Screen, Slot, clean, intro};

/// The smallest terminal that everything fits in (UI-08).
const SMALLEST: (u16, u16) = (80, 24);
/// From here on a screen is next to the one it was opened from.
const WIDE: u16 = 121;
/// Seconds between questions whether the server is there.
const HEALTH: u32 = 5;

/// What the app asks of the code around it.
pub enum Outside {
    Edit {
        suffix: &'static str,
        text: String,
        accept: Accept,
    },
    Copy(String),
    Quit,
}

pub struct App {
    pub cx: Cx,
    pub outside: Vec<Outside>,
    section: usize,
    stack: Vec<Box<dyn Screen>>,
    health: Slot<Health>,
    /// `None` inside when the server does not know who this is.
    me: Slot<Option<Identity>>,
    /// For what they are called.
    rules: Slot<Vec<RuleSummary>>,
    seconds: u32,
    user: String,
}

impl App {
    pub fn new(target: Target, theme: Theme) -> Self {
        let user = ["SUDO_USER", "USER"].into_iter();
        let mut user = user.filter_map(|name| std::env::var(name).ok());
        let mut app = Self {
            cx: Cx::new(target, theme),
            outside: Vec::new(),
            section: 0,
            stack: Vec::new(),
            health: Slot::default(),
            me: Slot::default(),
            rules: Slot::default(),
            seconds: 0,
            user: user.find(|name| !name.is_empty()).unwrap_or("local".into()),
        };
        app.check_health();
        app.learn_names();
        app.go(HOME);
        app
    }

    fn learn_names(&mut self) {
        self.rules
            .load(&self.cx, async |client| client.rules().await);
    }

    fn check_health(&mut self) {
        self.health
            .load(&self.cx, async |client| client.health().await);
        // On the server itself nobody has to log in.
        if self.cx.target.remote().is_some() {
            self.me
                .load(&self.cx, async |client| match client.me().await {
                    Ok(me) => Ok(Some(me)),
                    Err(ClientError::Unauthenticated(_)) => Ok(None),
                    Err(error) => Err(error),
                });
        }
    }

    /// Asks who this is when the session is over, on top of what was open.
    fn ask_to_log_in(&mut self) {
        let Some(remote) = self.cx.target.remote() else {
            return;
        };
        let asking = self.stack.iter().any(|screen| screen.is_login());
        if !asking && matches!(self.me.value, Some(None)) {
            let login = Login::new(remote.clone());
            self.cx.push(login);
        }
    }

    fn go(&mut self, place: Place) {
        self.section = place.0;
        self.stack = vec![section(place)];
        self.load();
        self.settle();
    }

    fn load(&mut self) {
        for screen in &mut self.stack {
            screen.load(&mut self.cx);
        }
    }

    pub fn tick(&mut self) {
        self.seconds = (self.seconds + 1) % HEALTH;
        if self.seconds == 0 && !self.health.is_running() {
            self.check_health();
        }
        for screen in &mut self.stack {
            screen.tick(&mut self.cx);
        }
        self.settle();
    }

    pub fn poll(&mut self) {
        let lost = self.health.error.is_some();
        if self.health.poll() {
            if self.health.error.is_some() {
                self.health.value = None;
            } else if lost {
                self.learn_names();
                self.load();
            }
        }
        if self.rules.poll()
            && let Some(rules) = &self.rules.value
        {
            self.cx.titles.learn(rules);
        }
        if self.me.poll() {
            self.ask_to_log_in();
        }
        for screen in &mut self.stack {
            screen.poll(&mut self.cx);
        }
        self.settle();
    }

    pub fn event(&mut self, event: &Event) {
        match event {
            Event::Key(key) if key.kind != KeyEventKind::Release => self.key(*key),
            Event::Paste(text) if self.top().is_some_and(|screen| screen.typing()) => {
                for c in text.chars().filter(|c| !c.is_control()) {
                    self.send(KeyCode::Char(c).into());
                }
            }
            _ => return,
        }
        self.settle();
    }

    fn top(&self) -> Option<&dyn Screen> {
        self.stack.last().map(|screen| &**screen)
    }

    fn send(&mut self, key: KeyEvent) -> bool {
        let screen = self.stack.last_mut();
        screen.is_some_and(|screen| screen.key(key, &mut self.cx))
    }

    pub fn key(&mut self, key: KeyEvent) {
        self.cx.message = None;
        let control = key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
        if control && key.code == KeyCode::Char('c') {
            self.outside.push(Outside::Quit);
            return;
        }
        if control
            && key.code == KeyCode::Char('s')
            && self.top().is_some_and(|screen| screen.is_login())
        {
            return self.choose_server();
        }
        if self.top().is_some_and(|screen| screen.typing()) {
            self.send(key);
            return;
        }
        if control || self.send(key) {
            return;
        }
        let overlay = self.top().is_some_and(|screen| screen.overlay());
        match key.code {
            KeyCode::Esc if self.stack.len() > 1 => drop(self.stack.pop()),
            _ if overlay => {}
            KeyCode::Char(digit @ '1'..='7') => {
                let index = usize::try_from(u32::from(digit) - u32::from('1'));
                self.cx.effects.push(Effect::Go((index.unwrap_or(0), 0)));
            }
            KeyCode::Char('q') => self.outside.push(Outside::Quit),
            KeyCode::Char('?') => self.help(),
            KeyCode::Char(':') => self.cx.push(Palette::default()),
            KeyCode::Char('S') => self.choose_server(),
            _ => {}
        }
    }

    fn choose_server(&mut self) {
        let form = Form::default().text(
            "Server",
            "This server's Unix socket path, or https://name:port.",
            &self.cx.target.to_string(),
        );
        let window = FormWindow::new("Switch server", form, |form, cx| {
            let server = form.needs("Server")?;
            let target = if server.contains("://") {
                let servers = Servers::open().map_err(|error| error.to_string())?;
                let remote = servers.remote(Url::parse(&server)?, None)?;
                Target::Remote(Box::new(remote))
            } else {
                Target::Local(server.strip_prefix("unix:").unwrap_or(&server).into())
            };
            cx.effects.push(Effect::Connect(target));
            Ok(())
        });
        self.cx.push(window);
    }

    fn help(&mut self) {
        let theme = self.cx.theme;
        let row = |(key, text): (&str, &str)| {
            Line::from(vec![
                theme.span(format!("{key:<10}"), Tone::Brand),
                Span::raw(text.to_owned()),
            ])
        };
        let title = self.top().map(|screen| screen.title()).unwrap_or_default();
        let keys = self.top().map(|screen| screen.keys()).unwrap_or_default();
        let about = self.top().map_or("", |screen| screen.about());
        let mut lines = Vec::new();
        if !about.is_empty() {
            lines.extend([Line::from(about), Line::default()]);
        }
        lines.push(theme.span("This screen", Tone::Muted).into());
        lines.extend(keys.into_iter().map(row));
        lines.push(Line::default());
        lines.push(theme.span("Everywhere", Tone::Muted).into());
        let everywhere = [
            (
                "1-7",
                "Home, Applications, Activity, Protection, Server, DNS, Settings",
            ),
            ("↑↓ / j k", "move between rows"),
            ("Enter", "open"),
            ("Esc", "back"),
            ("Tab", "switch tab"),
            ("/", "search the list"),
            (
                ":",
                "go somewhere or do something, e.g. app shop mode detect",
            ),
            ("S", "switch server"),
            ("q", "quit"),
        ];
        lines.extend(everywhere.map(row));
        self.cx
            .push(Reader::new(format!("Help: {title}"), lines).window());
    }

    /// The editor closed.
    pub fn edited(
        &mut self,
        suffix: &'static str,
        before: &str,
        text: anyhow::Result<String>,
        accept: Accept,
    ) {
        match text {
            Err(error) => self.cx.say(Tone::Bad, format!("✕ {error:#}")),
            Ok(text) if text == before => self.cx.say(Tone::Muted, "Nothing was changed."),
            Ok(text) => {
                if let Err(problem) = accept(&text, &mut self.cx) {
                    self.cx.push(Wrong {
                        suffix,
                        text,
                        problem,
                        accept,
                    });
                }
            }
        }
        self.settle();
    }

    /// Does what the screens asked for.
    fn settle(&mut self) {
        while !self.cx.effects.is_empty() {
            for effect in std::mem::take(&mut self.cx.effects) {
                match effect {
                    Effect::Push(mut screen) => {
                        screen.load(&mut self.cx);
                        self.stack.push(screen);
                    }
                    Effect::Close => {
                        if self.stack.len() > 1 {
                            self.stack.pop();
                        }
                    }
                    Effect::Done => {
                        while self.stack.len() > 1 && self.top().is_some_and(|top| top.overlay()) {
                            self.stack.pop();
                        }
                        self.learn_names();
                        self.load();
                    }
                    Effect::Go(place) => self.go(place),
                    Effect::Edit {
                        suffix,
                        text,
                        accept,
                    } => self.outside.push(Outside::Edit {
                        suffix,
                        text,
                        accept,
                    }),
                    Effect::Copy(text) => {
                        self.outside.push(Outside::Copy(text));
                        let text = "Sent to the clipboard. Not every terminal supports this.";
                        self.cx.say(Tone::Note, text);
                    }
                    Effect::Connect(target) => {
                        self.cx.target = target.into();
                        self.health = Slot::default();
                        self.me = Slot::default();
                        self.check_health();
                        self.learn_names();
                        self.go(HOME);
                    }
                    Effect::LoggedIn(target) => {
                        self.cx.target = target.into();
                        self.me = Slot::default();
                        self.check_health();
                        self.stack.retain(|screen| !screen.is_login());
                        self.learn_names();
                        self.load();
                    }
                    Effect::Quit => self.outside.push(Outside::Quit),
                }
            }
        }
    }

    pub fn draw(&mut self, frame: &mut Frame) {
        let theme = self.cx.theme;
        let area = frame.area();
        frame.buffer_mut().set_style(area, theme.base());
        if area.width < SMALLEST.0 || area.height < SMALLEST.1 {
            let text = format!(
                "Enlarge the terminal to {}x{} (currently {}x{}).",
                SMALLEST.0, SMALLEST.1, area.width, area.height
            );
            frame.render_widget(Line::from(text), area);
            return;
        }
        let [header, menu, title, content, message, keys] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Fill(1),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .areas(area);
        self.draw_header(frame, header);
        self.draw_menu(frame, menu);
        let full = self.stack.iter().filter(|screen| !screen.overlay()).count();
        let titles = self
            .stack
            .iter()
            .take(full)
            .map(|screen| clean(&screen.title()));
        let titles: Vec<_> = titles.filter(|title| !title.is_empty()).collect();
        frame.render_widget(
            Block::new()
                .borders(Borders::TOP)
                .border_style(theme.border())
                .title(Span::styled(
                    format!("─ {} ", titles.join(" › ")),
                    theme.heading(),
                )),
            title,
        );
        let content = Rect {
            x: content.x + 1,
            width: content.width - 2,
            ..content
        };
        if full >= 2 && area.width >= WIDE {
            let [left, right] =
                Layout::horizontal([Constraint::Percentage(45), Constraint::Fill(1)])
                    .spacing(3)
                    .areas(content);
            let line = Rect {
                x: right.x - 2,
                width: 1,
                ..right
            };
            let border = Block::new()
                .borders(Borders::LEFT)
                .border_style(theme.border());
            frame.render_widget(border, line);
            for (screen, area) in self.stack[full - 2..].iter_mut().zip([left, right]) {
                let area = intro(frame, area, theme, screen.about());
                screen.draw(frame, area, theme);
            }
        } else if full > 0 {
            let screen = &mut self.stack[full - 1];
            let area = intro(frame, content, theme, screen.about());
            screen.draw(frame, area, theme);
        }
        for screen in &mut self.stack[full..] {
            screen.draw(frame, content, theme);
        }
        if let Some((tone, text)) = &self.cx.message {
            let line = theme.span(format!(" {}", clean(text)), *tone);
            frame.render_widget(line, message);
        }
        self.draw_keys(frame, keys);
        crate::ui::harmless(frame);
    }

    /// `[1 Home]  2 Applications`
    fn draw_menu(&self, frame: &mut Frame, area: Rect) {
        let theme = self.cx.theme;
        let mut spans = vec![Span::raw(" ")];
        for (index, name) in SECTIONS.iter().enumerate() {
            let number = index + 1;
            spans.push(if index == self.section {
                Span::styled(format!("[{number} {name}]"), theme.heading())
            } else {
                theme.span(format!(" {number} {name} "), Tone::Muted)
            });
        }
        frame.render_widget(Line::from(spans), area);
    }

    fn draw_header(&self, frame: &mut Frame, area: Rect) {
        let theme = self.cx.theme;
        let name = vec![
            Span::raw(" RAKITRA ").patch_style(Modifier::BOLD),
            Span::styled("WAF", theme.heading()),
        ];
        frame.render_widget(Line::from(name), area);
        let state = match (&self.health.value, &self.health.error) {
            (Some(_), _) => theme.span("● Online", Tone::Good),
            (None, Some(_)) => theme.span("✕ Disconnected", Tone::Bad),
            (None, None) => theme.span("… Connecting", Tone::Muted),
        };
        let user = match (self.cx.target.remote(), &self.me.value) {
            (None, _) => format!("  {} (admin) ", clean(&self.user)),
            (Some(_), Some(Some(me))) => {
                let role = me.role.as_ref().map(|role| format!(" ({role})"));
                format!("  {}{} ", clean(&me.name), role.unwrap_or_default())
            }
            (Some(remote), _) => format!("  {} ", remote.url),
        };
        // All times on the screen are for this time zone.
        let zone = theme.span(format!("  {}", zone_offset()), Tone::Muted);
        let right = Line::from(vec![state, zone, theme.span(user, Tone::Muted)]);
        let width = u16::try_from(right.width()).unwrap_or(area.width);
        // A long name must not cover the name of the program.
        let width = width.min(area.width.saturating_sub(14));
        let place = Rect {
            x: area.right() - width,
            width,
            ..area
        };
        frame.render_widget(right, place);
    }

    fn draw_keys(&self, frame: &mut Frame, area: Rect) {
        let theme = self.cx.theme;
        let Some(screen) = self.top() else { return };
        let mut keys = screen.keys();
        let more = [("?", "help")];
        if !screen.typing() && !screen.overlay() {
            keys.extend(more);
        }
        let mut spans = vec![Span::raw(" ")];
        let mut used = 1;
        let count = keys.len();
        for (index, (key, text)) in keys.into_iter().enumerate() {
            let part = [
                theme.span(format!("[{key}]"), Tone::Brand),
                theme.span(format!(" {text}  "), Tone::Muted),
            ];
            let width: usize = part.iter().map(Span::width).sum();
            // Help has all of them, so there is always room for its key.
            let reserve = if index + 1 < count { 13 } else { 0 };
            if used + width + reserve > usize::from(area.width) + 2 {
                continue;
            }
            used += width;
            spans.extend(part);
        }
        frame.render_widget(Line::from(spans), area);
    }
}

/// What the person wrote in the editor has a mistake. It must not be lost.
struct Wrong {
    suffix: &'static str,
    text: String,
    problem: String,
    accept: Accept,
}

impl Screen for Wrong {
    fn title(&self) -> String {
        "Cannot be used yet".into()
    }

    fn keys(&self) -> crate::ui::Keys {
        vec![("Enter", "fix in editor"), ("Esc", "discard")]
    }

    fn overlay(&self) -> bool {
        true
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        if key.code != KeyCode::Enter {
            return false;
        }
        cx.close();
        cx.effects.push(Effect::Edit {
            suffix: self.suffix,
            text: std::mem::take(&mut self.text),
            accept: Accept::clone(&self.accept),
        });
        true
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        let mut lines = crate::ui::lines(&self.problem);
        for line in &mut lines {
            line.style = theme.style(Tone::Bad);
        }
        let mut reader = Reader::new(self.title(), lines).window();
        reader.draw(frame, area, theme);
    }
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::style::Color;

    use super::*;

    /// Runs with an app whose server is not there.
    fn with_app(theme: Theme, work: impl AsyncFnOnce(&mut App)) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let mut app = App::new(Target::Local("/does/not/exist.sock".into()), theme);
            for _ in 0..100 {
                if app.health.error.is_some() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                app.poll();
            }
            work(&mut app).await;
        });
    }

    fn draw(app: &mut App, width: u16, height: u16) -> Terminal<TestBackend> {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| app.draw(frame)).unwrap();
        terminal
    }

    fn text(app: &mut App, width: u16, height: u16) -> String {
        draw(app, width, height).backend().to_string()
    }

    fn press(app: &mut App, keys: &str) {
        for c in keys.chars() {
            let code = match c {
                '\n' => KeyCode::Enter,
                '\u{1b}' => KeyCode::Esc,
                '\t' => KeyCode::Tab,
                c => KeyCode::Char(c),
            };
            app.event(&Event::Key(code.into()));
        }
    }

    #[test]
    fn every_screen_fits_a_small_terminal_without_colors() {
        with_app(Theme::without_colors(), async |app| {
            for section in "123456".chars() {
                press(app, &section.to_string());
                for _ in 0..7 {
                    let terminal = draw(app, 80, 24);
                    let buffer = terminal.backend().buffer();
                    let colored = buffer
                        .content
                        .iter()
                        .find(|cell| (cell.fg, cell.bg) != (Color::Reset, Color::Reset));
                    assert_eq!(colored, None);
                    let text = terminal.backend().to_string();
                    let name = SECTIONS[app.section];
                    assert!(text.contains(&format!("[{section} {name}]")), "{text}");
                    assert!(text.contains("✕ Disconnected"), "{text}");
                    assert!(text.contains("[?] help"), "{text}");
                    press(app, "\t");
                }
            }
        });
    }

    #[test]
    fn says_why_there_is_nothing_and_how_large_it_has_to_be() {
        with_app(Theme::without_colors(), async |app| {
            press(app, "2");
            for _ in 0..20 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                app.poll();
            }
            assert!(text(app, 80, 24).contains("/does/not/exist.sock"));
            assert!(text(app, 79, 24).contains("Enlarge the terminal to 80x24 (currently 79x24)"));
        });
    }

    #[test]
    fn letters_are_text_while_typing() {
        with_app(Theme::without_colors(), async |app| {
            press(app, ":q12");
            assert!(app.outside.is_empty());
            assert!(text(app, 80, 24).contains(": q12"));
            press(app, "\n");
            assert!(text(app, 80, 24).contains("unknown"));
            press(app, "\u{1b}");
            assert_eq!((app.section, app.stack.len()), (0, 1));
            press(app, "q");
            assert!(matches!(app.outside[..], [Outside::Quit]));
        });
    }

    #[test]
    fn pasting_never_presses_keys() {
        with_app(Theme::without_colors(), async |app| {
            app.event(&Event::Paste("q2\n".into()));
            assert_eq!((app.section, app.outside.len()), (0, 0));
            press(app, ":");
            app.event(&Event::Paste("doctor\n".into()));
            assert!(text(app, 80, 24).contains(": doctor"));
            press(app, "\n");
            assert_eq!(app.section, 4);
        });
    }

    #[test]
    fn a_mistake_in_the_editor_is_not_lost() {
        with_app(Theme::without_colors(), async |app| {
            press(app, "4n");
            let Some(Outside::Edit {
                suffix,
                text: before,
                accept,
            }) = app.outside.pop()
            else {
                panic!("no editor");
            };
            app.edited(suffix, &before, Ok("id: [".into()), accept);
            assert!(text(app, 80, 24).contains("Cannot be used yet"));
            press(app, "\n");
            assert!(matches!(&app.outside[..], [Outside::Edit { text, .. }] if text == "id: ["));
        });
    }
}
