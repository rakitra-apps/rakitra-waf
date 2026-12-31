// SPDX-License-Identifier: AGPL-3.0-only
//! Fields to fill in.

use std::borrow::Cow;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};

use crate::theme::{Theme, Tone};
use crate::ui::{Cx, Keys, Screen, clean, cursor, span, window, wrap};

/// Text of one line.
#[derive(Debug, Default, Clone)]
pub struct Input {
    pub text: String,
    /// In characters.
    at: usize,
}

impl Input {
    pub fn new(text: impl Into<String>) -> Self {
        let text = text.into();
        Self {
            at: text.chars().count(),
            text,
        }
    }

    pub fn key(&mut self, key: KeyEvent) {
        let length = self.text.chars().count();
        let byte = |at: usize| {
            let place = self.text.char_indices().nth(at);
            place.map_or(self.text.len(), |(index, _)| index)
        };
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('u') if control => *self = Self::default(),
            KeyCode::Char(c) if !control && !c.is_control() => {
                self.text.insert(byte(self.at), c);
                self.at += 1;
            }
            KeyCode::Backspace if self.at > 0 => {
                self.text.remove(byte(self.at - 1));
                self.at -= 1;
            }
            KeyCode::Delete if self.at < length => drop(self.text.remove(byte(self.at))),
            KeyCode::Left => self.at = self.at.saturating_sub(1),
            KeyCode::Right => self.at = (self.at + 1).min(length),
            KeyCode::Home => self.at = 0,
            KeyCode::End => self.at = length,
            _ => {}
        }
    }

    /// Shows the part around the cursor when the text is longer than the line.
    pub fn draw(
        &self,
        frame: &mut Frame,
        area: Rect,
        label: Span<'static>,
        focused: bool,
        theme: Theme,
    ) {
        let label_width = u16::try_from(label.width()).unwrap_or(0).min(area.width);
        let room = usize::from((area.width - label_width).max(2)) - 1;
        let wide = |c: char| Span::raw(c.to_string()).width();
        let before: Vec<char> = self.text.chars().take(self.at).collect();
        let mut used = 0;
        let visible = before.iter().rev().take_while(|c| {
            used += wide(**c);
            used <= room
        });
        let hidden = before.len() - visible.count();
        let column: usize = before[hidden..].iter().map(|c| wide(*c)).sum();
        let text: String = self.text.chars().skip(hidden).collect();
        let tone = if focused { Tone::Plain } else { Tone::Muted };
        let line = Line::from(vec![label, theme.span(clean(&text), tone)]);
        frame.render_widget(line, area);
        if focused {
            let column = u16::try_from(column).unwrap_or(0);
            cursor(frame, area.x + label_width + column, area.y);
        }
    }
}

#[derive(Debug, Clone)]
enum Kind {
    Text(Input),
    Secret(Input),
    /// Values and what they are called.
    Choice(Vec<(String, String)>, usize),
}

/// Some come from the server.
type Words = Cow<'static, str>;

#[derive(Debug, Clone)]
struct Field {
    label: Words,
    hint: Words,
    kind: Kind,
}

impl Field {
    fn new(label: impl Into<Words>, hint: impl Into<Words>, kind: Kind) -> Self {
        Self {
            label: label.into(),
            hint: hint.into(),
            kind,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct Form {
    fields: Vec<Field>,
    focus: usize,
}

/// What a key means for the form as a whole.
pub enum Answer {
    Submit,
    Cancel,
    None,
}

impl Form {
    /// Text that is not shown.
    pub fn secret(mut self, label: impl Into<Words>, hint: impl Into<Words>) -> Self {
        let kind = Kind::Secret(Input::default());
        self.fields.push(Field::new(label, hint, kind));
        self
    }

    pub fn text(mut self, label: impl Into<Words>, hint: impl Into<Words>, value: &str) -> Self {
        let kind = Kind::Text(Input::new(value));
        self.fields.push(Field::new(label, hint, kind));
        self
    }

    /// Starts with the option that has this value, or else the first one.
    pub fn choice<V: Into<String>, L: Into<String>>(
        mut self,
        label: impl Into<Words>,
        hint: impl Into<Words>,
        options: impl IntoIterator<Item = (V, L)>,
        value: &str,
    ) -> Self {
        let options: Vec<(String, String)> = options
            .into_iter()
            .map(|(value, label)| (value.into(), label.into()))
            .collect();
        let index = options.iter().position(|(known, _)| known == value);
        let kind = Kind::Choice(options, index.unwrap_or(0));
        self.fields.push(Field::new(label, hint, kind));
        self
    }

    pub fn yes_no(self, label: impl Into<Words>, hint: impl Into<Words>, value: bool) -> Self {
        let value = if value { "yes" } else { "no" };
        self.choice(label, hint, [("no", "No"), ("yes", "Yes")], value)
    }

    /// The value of the field with this label.
    pub fn get(&self, label: &str) -> &str {
        let field = self.fields.iter().find(|field| field.label == label);
        debug_assert!(field.is_some(), "there is no field \"{label}\"");
        match field {
            Some(Field { kind, .. }) => match kind {
                Kind::Text(input) => input.text.trim(),
                Kind::Secret(input) => &input.text,
                Kind::Choice(options, index) => options.get(*index).map_or("", |(value, _)| value),
            },
            None => "",
        }
    }

    pub fn is(&self, label: &str) -> bool {
        self.get(label) == "yes"
    }

    /// `None` when it is empty.
    pub fn some(&self, label: &str) -> Option<String> {
        Some(self.get(label).to_owned()).filter(|text| !text.is_empty())
    }

    /// Separated by commas or spaces.
    pub fn list(&self, label: &str) -> Vec<String> {
        split(self.get(label))
    }

    pub fn needs(&self, label: &str) -> Result<String, String> {
        self.some(label)
            .ok_or_else(|| format!("{label} is required"))
    }

    pub fn key(&mut self, key: KeyEvent) -> Answer {
        let count = self.fields.len().max(1);
        match key.code {
            KeyCode::Enter => return Answer::Submit,
            KeyCode::Esc => return Answer::Cancel,
            KeyCode::Tab | KeyCode::Down => self.focus = (self.focus + 1) % count,
            KeyCode::BackTab | KeyCode::Up => self.focus = (self.focus + count - 1) % count,
            code => match self.fields.get_mut(self.focus).map(|field| &mut field.kind) {
                Some(Kind::Text(input) | Kind::Secret(input)) => input.key(key),
                Some(Kind::Choice(options, index)) => {
                    let count = options.len().max(1);
                    match code {
                        KeyCode::Right | KeyCode::Char(' ') => *index = (*index + 1) % count,
                        KeyCode::Left => *index = (*index + count - 1) % count,
                        _ => {}
                    }
                }
                None => {}
            },
        }
        Answer::None
    }

    /// Two lines: the field, and its hint while it has the focus. Scrolls when they do not fit.
    pub fn draw(&self, frame: &mut Frame, area: Rect, theme: Theme) {
        let label_width = self.fields.iter().map(|field| field.label.chars().count());
        let label_width = label_width.max().unwrap_or(0);
        let hint = self.fields.get(self.focus).map_or("", |field| &*field.hint);
        let hint = wrap(
            &[theme.span(hint.to_owned(), Tone::Muted).into()],
            area.width,
        );
        let hint_height = if self.fields.iter().all(|field| field.hint.is_empty()) {
            0
        } else {
            u16::try_from(hint.len() + 1).unwrap_or(2)
        };
        let rows = area.height.saturating_sub(hint_height).max(1);
        let skip = (self.focus + 1).saturating_sub(usize::from(rows));
        for (index, field) in self.fields.iter().enumerate().skip(skip).take(rows.into()) {
            let y = area.y + u16::try_from(index - skip).unwrap_or(0);
            let row = Rect {
                y,
                height: 1,
                ..area
            };
            let focused = index == self.focus;
            let mark = if focused { ">" } else { " " };
            let tone = if focused { Tone::Brand } else { Tone::Muted };
            let label = theme.span(format!("{mark} {:<label_width$}  ", field.label), tone);
            match &field.kind {
                Kind::Text(input) => input.draw(frame, row, label, focused, theme),
                Kind::Secret(input) => {
                    let hidden = Input {
                        text: "•".repeat(input.text.chars().count()),
                        at: input.at,
                    };
                    hidden.draw(frame, row, label, focused, theme);
                }
                Kind::Choice(options, index) => {
                    let text = options.get(*index).map_or("", |(_, label)| label);
                    let value = Span::styled(
                        format!("< {} >", clean(text)),
                        if focused {
                            theme.selected()
                        } else {
                            theme.style(Tone::Muted)
                        },
                    );
                    frame.render_widget(Line::from(vec![label, value]), row);
                }
            }
        }
        let used = self.fields.len() - skip;
        let below = u16::try_from(used).unwrap_or(rows).min(rows) + 1;
        for (line, index) in hint.iter().zip(0..) {
            if hint_height > 0 && below + index < area.height {
                let y = area.y + below + index;
                frame.render_widget(
                    line,
                    Rect {
                        y,
                        height: 1,
                        ..area
                    },
                );
            }
        }
    }

    pub fn height(&self) -> u16 {
        let hints = self
            .fields
            .iter()
            .map(|field| field.hint.chars().count().div_ceil(60));
        let hint = hints.max().unwrap_or(0);
        let hint = if hint == 0 { 0 } else { hint + 1 };
        u16::try_from(self.fields.len() + hint).unwrap_or(u16::MAX)
    }
}

pub fn split(text: &str) -> Vec<String> {
    text.split([',', ' '])
        .filter(|part| !part.is_empty())
        .map(Into::into)
        .collect()
}

type Submit = Box<dyn Fn(&Form, &mut Cx) -> Result<(), String>>;

/// A form in a window.
pub struct FormWindow {
    title: String,
    form: Form,
    about: String,
    error: String,
    submit: Submit,
}

impl FormWindow {
    /// `submit` explains what is wrong, or opens or closes something.
    pub fn new(
        title: impl Into<String>,
        form: Form,
        submit: impl Fn(&Form, &mut Cx) -> Result<(), String> + 'static,
    ) -> Self {
        Self {
            title: title.into(),
            form,
            about: String::new(),
            error: String::new(),
            submit: Box::new(submit),
        }
    }

    pub fn about(mut self, text: impl Into<String>) -> Self {
        self.about = text.into();
        self
    }
}

pub const FORM_KEYS: [(&str, &str); 3] = [
    ("↑↓", "move between fields"),
    ("←→", "change choice"),
    ("Enter", "next"),
];

impl Screen for FormWindow {
    fn title(&self) -> String {
        self.title.clone()
    }

    fn keys(&self) -> Keys {
        let mut keys = FORM_KEYS.to_vec();
        keys.push(("Esc", "cancel"));
        keys
    }

    fn overlay(&self) -> bool {
        true
    }

    fn typing(&self) -> bool {
        true
    }

    fn key(&mut self, key: KeyEvent, cx: &mut Cx) -> bool {
        match self.form.key(key) {
            Answer::Submit => self.error = (self.submit)(&self.form, cx).err().unwrap_or_default(),
            Answer::Cancel => cx.close(),
            Answer::None => {}
        }
        true
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        let width = area.width.min(76);
        let mut top = Vec::new();
        if !self.about.is_empty() {
            top.push(Line::from(span(clean(&self.about))));
            top.push(Line::default());
        }
        let top = wrap(&top, width - 4);
        let error = match &*self.error {
            "" => Vec::new(),
            error => wrap(
                &[theme.span(format!("✕ {}", clean(error)), Tone::Bad).into()],
                width - 4,
            ),
        };
        let extra = u16::try_from(top.len() + error.len() + 2).unwrap_or(2);
        let height = self.form.height().saturating_add(extra);
        let inside = window(frame, area, theme, &self.title, (width, height));
        for (line, row) in top.iter().zip(inside.rows()) {
            frame.render_widget(line, row);
        }
        let (above, below) = (top.len() as u16, error.len() as u16);
        for (line, row) in error.iter().zip(
            inside
                .rows()
                .skip(usize::from(inside.height.saturating_sub(below))),
        ) {
            frame.render_widget(line, row);
        }
        let fields = Rect {
            y: inside.y + above.min(inside.height),
            height: inside.height.saturating_sub(above + below),
            ..inside
        };
        self.form.draw(frame, fields, theme);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn type_in(form: &mut Form, keys: &[KeyCode]) {
        for code in keys {
            form.key((*code).into());
        }
    }

    #[test]
    fn edits_text_and_choices() {
        let mut form = Form::default().text("Name", "", "tko").choice(
            "Mode",
            "",
            [("detect", "Detect"), ("block", "Block")],
            "block",
        );
        type_in(
            &mut form,
            &[KeyCode::Home, KeyCode::Right, KeyCode::Char('ö')],
        );
        assert_eq!(form.get("Name"), "töko");
        type_in(
            &mut form,
            &[KeyCode::Backspace, KeyCode::Char('o'), KeyCode::End],
        );
        type_in(&mut form, &[KeyCode::Char('s'), KeyCode::Down]);
        assert_eq!(form.get("Name"), "tokos");
        assert_eq!(form.get("Mode"), "block");
        type_in(&mut form, &[KeyCode::Right]);
        assert_eq!(form.get("Mode"), "detect");
        assert!(matches!(form.key(KeyCode::Enter.into()), Answer::Submit));
    }

    #[test]
    fn splits_lists() {
        assert_eq!(split("a, b  c,"), ["a", "b", "c"]);
    }
}
