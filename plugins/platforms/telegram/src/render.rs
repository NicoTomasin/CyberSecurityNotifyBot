// SPDX-License-Identifier: AGPL-3.0-or-later

//! The message model as Telegram HTML (docs/architecture/platforms.md#conversation-layer).
//!
//! All text is escaped, only `http`/`https` links become links (docs/architecture/security.md),
//! and messages are split below Telegram's 4096-character limit. Inline actions become buttons
//! when their data fits Telegram's 64-byte callback data; otherwise their command is shown.

use secure_notify_conversation::message::is_safe_link;
use secure_notify_conversation::{Block, Message};

/// Telegram's limit on a message's text, in characters after entity parsing. Lengths are measured
/// on the HTML source in UTF-16 code units, which is never less than what Telegram counts.
pub const MAX_MESSAGE_LENGTH: usize = 4096;

/// Telegram's limit on callback data, in bytes.
pub const MAX_CALLBACK_DATA: usize = 64;

/// An inline keyboard button.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Button {
    /// Label.
    pub label: String,
    /// Callback data sent back when pressed.
    pub data: String,
}

/// A message ready to send: HTML parts in order, buttons attached to the last part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    /// HTML texts, each within [`MAX_MESSAGE_LENGTH`].
    pub parts: Vec<String>,
    /// Buttons, one per row.
    pub buttons: Vec<Button>,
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

/// One block as HTML, and as plain text for the rare block that alone exceeds the limit.
fn block(block: &Block) -> (String, String) {
    match block {
        Block::Heading(text) => (format!("<b>{}</b>", escape(text)), text.clone()),
        Block::Text(text) => (escape(text), text.clone()),
        Block::Field { label, value } => (
            format!("<b>{}:</b> {}", escape(label), escape(value)),
            format!("{label}: {value}"),
        ),
        Block::Item(text) => (format!("• {}", escape(text)), format!("• {text}")),
        Block::Link { label, url } if is_safe_link(url) => (
            format!("<a href=\"{}\">{}</a>", escape(url), escape(label)),
            format!("{label}: {url}"),
        ),
        Block::Link { label, .. } => (escape(label), label.clone()),
    }
}

/// Cuts plain text into escaped pieces within the limit, never inside an escape sequence.
fn split_plain(text: &str) -> Vec<String> {
    let mut pieces = Vec::new();
    let mut current = String::new();
    for c in text.chars() {
        let escaped = escape(c.encode_utf8(&mut [0; 4]));
        if units(&current) + units(&escaped) > MAX_MESSAGE_LENGTH {
            pieces.push(std::mem::take(&mut current));
        }
        current.push_str(&escaped);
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
    for action in &message.actions {
        if !action.data.is_empty() && action.data.len() <= MAX_CALLBACK_DATA {
            buttons.push(Button {
                label: action.label.clone(),
                data: action.data.clone(),
            });
        } else if !action.command.is_empty() {
            lines.push((
                format!(
                    "{}: <code>{}</code>",
                    escape(&action.label),
                    escape(&action.command)
                ),
                format!("{}: {}", action.label, action.command),
            ));
        }
    }
    let mut parts = Vec::new();
    let mut current = String::new();
    for (html, plain) in lines {
        let pieces = if units(&html) > MAX_MESSAGE_LENGTH {
            split_plain(&plain)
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
    Rendered { parts, buttons }
}
