// SPDX-License-Identifier: MIT

//! The message model as Telegram HTML (docs/architecture/platforms.md#conversation-layer).
//!
//! All text is escaped, only `http`/`https` links become links (docs/architecture/security.md),
//! and messages are split below Telegram's 4096-character limit. Inline actions become buttons
//! when their data fits Telegram's 64-byte callback data; otherwise their command is shown.

use cybersecurity_notify_bot_conversation::message::{Span, is_safe_link, plain_spans};
use cybersecurity_notify_bot_conversation::{ActionKind, ButtonStyle};
use cybersecurity_notify_bot_conversation::{Block, Message};

/// Telegram's limit on a message's text, in characters after entity parsing. Lengths are measured
/// on the HTML source in UTF-16 code units, which is never less than what Telegram counts.
pub const MAX_MESSAGE_LENGTH: usize = 4096;

/// Telegram's limit on callback data, in bytes.
pub const MAX_CALLBACK_DATA: usize = 64;

/// Telegram's limit on the text of a copy button, in characters.
pub const MAX_COPY_TEXT: usize = 256;

/// An inline keyboard button.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Button {
    /// Label.
    pub label: String,
    /// Callback data sent back when pressed.
    pub data: String,
    /// Text copied to the clipboard instead of a callback (copy buttons).
    pub copy: Option<String>,
    /// Bot API button color (`danger`, `success`, `primary`), if any.
    pub style: Option<&'static str>,
}

/// The Bot API `style` of a button.
fn style(style: ButtonStyle) -> Option<&'static str> {
    match style {
        ButtonStyle::Plain => None,
        ButtonStyle::Primary => Some("primary"),
        ButtonStyle::Success => Some("success"),
        ButtonStyle::Danger => Some("danger"),
    }
}

/// A message ready to send: HTML parts in order, buttons attached to the last part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    /// HTML texts, each within [`MAX_MESSAGE_LENGTH`].
    pub parts: Vec<String>,
    /// Buttons, in rows.
    pub buttons: Vec<Vec<Button>>,
    /// Placeholder of the reply field opened for a typed answer (`ForceReply`).
    pub prompt: Option<String>,
    /// Documents sent after the text, as `(name, bytes)`.
    pub files: Vec<(String, Vec<u8>)>,
}

/// Escapes text for Telegram HTML.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            other => out.push(other),
        }
    }
    out
}

fn units(text: &str) -> usize {
    text.encode_utf16().count()
}

/// Telegram turns `@word` into a mention of that account, so `@scope/name` packages and titles
/// such as `@babel/core` would link to unrelated users: a word joiner after `@` prevents it.
fn break_mentions(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(c);
        if c == '@'
            && chars
                .peek()
                .is_some_and(|n| n.is_alphanumeric() || *n == '_')
        {
            out.push('\u{2060}');
        }
    }
    out
}

/// Visible text: mentions broken, then escaped.
fn visible(text: &str) -> String {
    escape(&break_mentions(text))
}

/// One block as HTML, and as plain text for the rare block that alone exceeds the limit.
fn block(block: &Block) -> (String, String) {
    match block {
        Block::Heading(text) => (format!("<b>{}</b>", visible(text)), text.clone()),
        Block::Text(text) => (visible(text), text.clone()),
        Block::Field { label, value } => (
            format!("<b>{}:</b> {}", visible(label), visible(value)),
            format!("{label}: {value}"),
        ),
        Block::Item(text) => (format!("• {}", visible(text)), format!("• {text}")),
        Block::Link { label, url } if is_safe_link(url) => (
            format!("<a href=\"{}\">{}</a>", escape(url), visible(label)),
            format!("{label}: {url}"),
        ),
        Block::Link { label, .. } => (visible(label), label.clone()),
        Block::Line(spans) => (spans_html(spans), plain_spans(spans)),
        Block::Quote { text, collapsed } => {
            let tag = if *collapsed {
                "<blockquote expandable>"
            } else {
                "<blockquote>"
            };
            (format!("{tag}{}</blockquote>", visible(text)), text.clone())
        }
    }
}

/// A line of spans as HTML; unsafe links keep only their label.
fn spans_html(spans: &[Span]) -> String {
    spans
        .iter()
        .map(|span| match span {
            Span::Text(text) => visible(text),
            Span::Bold(text) => format!("<b>{}</b>", visible(text)),
            Span::Code(text) => format!("<code>{}</code>", escape(text)),
            Span::Link { label, url } if is_safe_link(url) => {
                format!("<a href=\"{}\">{}</a>", escape(url), visible(label))
            }
            Span::Link { label, .. } => visible(label),
        })
        .collect()
}

/// Cuts plain text into escaped pieces within the limit, never inside an escape sequence, and
/// after the last whitespace of a piece when it has one, so words are not cut in half.
fn split_plain(text: &str) -> Vec<String> {
    let mut pieces = Vec::new();
    let mut current = String::new();
    // Byte offset in `current` just after its last whitespace.
    let mut last_break = None;
    for c in text.chars() {
        let escaped = escape(c.encode_utf8(&mut [0; 4]));
        if units(&current) + units(&escaped) > MAX_MESSAGE_LENGTH {
            match last_break.take() {
                // Only a break in the second half: the carried rest stays well within the limit.
                Some(at) if at > current.len() / 2 && at < current.len() => {
                    let rest = current.split_off(at);
                    pieces.push(std::mem::replace(&mut current, rest));
                }
                _ => pieces.push(std::mem::take(&mut current)),
            }
        }
        current.push_str(&escaped);
        if c.is_whitespace() {
            last_break = Some(current.len());
        }
    }
    if !current.is_empty() {
        pieces.push(current);
    }
    pieces
}

/// Renders a message for Telegram.
pub fn render(message: &Message) -> Rendered {
    let mut lines: Vec<(String, String)> = message.blocks.iter().map(block).collect();
    let mut buttons = Vec::new();
    for row in &message.actions {
        let mut cells = Vec::new();
        for action in row {
            if let ActionKind::Copy(text) = &action.kind {
                cells.push(Button {
                    label: action.label.clone(),
                    data: String::new(),
                    copy: Some(text.chars().take(MAX_COPY_TEXT).collect()),
                    style: style(action.style),
                });
                continue;
            }
            if !action.data.is_empty() && action.data.len() <= MAX_CALLBACK_DATA {
                cells.push(Button {
                    label: action.label.clone(),
                    data: action.data.clone(),
                    copy: None,
                    style: style(action.style),
                });
                continue;
            }
            if action.command.is_empty() {
                continue;
            }
            lines.push((
                format!(
                    "{}: <code>{}</code>",
                    visible(&action.label),
                    escape(&action.command)
                ),
                format!("{}: {}", action.label, action.command),
            ));
        }
        if !cells.is_empty() {
            buttons.push(cells);
        }
    }
    let mut parts = Vec::new();
    let mut current = String::new();
    for (html, plain) in lines {
        let pieces = if units(&html) > MAX_MESSAGE_LENGTH {
            split_plain(&break_mentions(&plain))
        } else {
            vec![html]
        };
        for piece in pieces {
            let separator = usize::from(!current.is_empty());
            if units(&current) + separator + units(&piece) > MAX_MESSAGE_LENGTH {
                parts.push(std::mem::take(&mut current));
            }
            if !current.is_empty() {
                current.push('\n');
            }
            current.push_str(&piece);
        }
    }
    if !current.is_empty() || parts.is_empty() {
        parts.push(current);
    }
    Rendered {
        parts,
        buttons,
        prompt: message.prompt.clone(),
        files: message
            .files
            .iter()
            .map(|f| (f.name.clone(), f.bytes.clone()))
            .collect(),
    }
}
