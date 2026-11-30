// SPDX-License-Identifier: MIT

//! The platform-neutral message model and its plain-text rendering
//! (docs/architecture/platforms.md#conversation-layer). Platform plugins render the model
//! natively; the console uses the plain-text renderer.

/// A message to one chat.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Message {
    /// Content, in order.
    pub blocks: Vec<Block>,
    /// Inline actions in rows; rendered as buttons or as command hints.
    pub actions: Vec<Vec<Action>>,
    /// When the message answers a button, platforms that can edit messages replace the message
    /// that carried the button instead of sending a new one (navigation, toggles).
    pub replace: bool,
    /// Asks for a typed answer: platforms open the reply field with this placeholder (Telegram:
    /// `ForceReply`). The next plain text the subscriber sends is the answer. Messages with a
    /// prompt have no actions and are never edited in place.
    pub prompt: Option<String>,
    /// Files sent with the message, after its text (Telegram: documents).
    pub files: Vec<OutgoingFile>,
    /// A short confirmation for the button that caused this reply, shown briefly by platforms
    /// that answer button presses (Telegram: the `answerCallbackQuery` text); others ignore it,
    /// so the message itself still says what happened.
    pub toast: Option<String>,
    /// A code the message hands out, so the console can offer it as `{pairing_code}`,
    /// `{invite_code}`, or `{link_code}`.
    pub generated_code: Option<GeneratedCode>,
}

/// A piece of content. Text from sources is kept as given; renderers escape it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// A title line.
    Heading(String),
    /// A paragraph.
    Text(String),
    /// A labeled value.
    Field {
        /// Label, localized.
        label: String,
        /// Value.
        value: String,
    },
    /// A list item.
    Item(String),
    /// A link; renderers show only `http` and `https` URLs.
    Link {
        /// Link text.
        label: String,
        /// Target URL.
        url: String,
    },
    /// A line of mixed content, such as a list item whose title is a link.
    Line(Vec<Span>),
    /// Quoted text from a source, such as an advisory summary. Collapsed quotes show their
    /// first lines and expand on demand where the platform can (Telegram: expandable quote).
    Quote {
        /// Text, as published.
        text: String,
        /// Shown collapsed.
        collapsed: bool,
    },
}

/// Part of a [`Block::Line`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Span {
    /// Plain text.
    Text(String),
    /// Emphasized text.
    Bold(String),
    /// A command or value to type, shown in monospace so it can be copied (a command hint must not
    /// become a link that runs the command without its arguments).
    Code(String),
    /// A link; renderers show only `http` and `https` URLs, and the label alone otherwise.
    Link {
        /// Link text.
        label: String,
        /// Target URL.
        url: String,
    },
}

/// An inline action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    /// Button label, localized.
    pub label: String,
    /// Opaque data the platform sends back when the button is pressed.
    pub data: String,
    /// The equivalent command, for platforms without buttons; empty for navigation buttons that
    /// have no use without buttons.
    pub command: String,
    /// What pressing the button does.
    pub kind: ActionKind,
    /// Color hint for platforms that can color buttons; others ignore it.
    pub style: ButtonStyle,
}

/// How a button stands out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ButtonStyle {
    /// The platform's usual look.
    #[default]
    Plain,
    /// The recommended next step.
    Primary,
    /// A confirmation of something that went well, or finishing.
    Success,
    /// A destructive action, such as clearing or removing.
    Danger,
}

/// What pressing an action's button does.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ActionKind {
    /// Sends its data back to the bot.
    #[default]
    Callback,
    /// Copies this text to the clipboard (Telegram: copy button), without involving the bot.
    Copy(String),
}

impl Action {
    /// An action whose data is its command.
    pub fn command(label: String, command: String) -> Self {
        Self {
            label,
            data: command.clone(),
            command,
            kind: ActionKind::Callback,
            style: ButtonStyle::Plain,
        }
    }

    /// The same action with a color hint.
    #[must_use]
    pub fn styled(mut self, style: ButtonStyle) -> Self {
        self.style = style;
        self
    }

    /// A button with no command equivalent (pages, confirmations, details).
    pub fn button(label: String, data: String) -> Self {
        Self {
            label,
            data,
            command: String::new(),
            kind: ActionKind::Callback,
            style: ButtonStyle::Plain,
        }
    }

    /// A button that copies `text`; without buttons, the text is shown.
    pub fn copy(label: String, text: String) -> Self {
        Self {
            label,
            data: String::new(),
            command: String::new(),
            kind: ActionKind::Copy(text),
            style: ButtonStyle::Plain,
        }
    }
}

/// A file the bot sends.
#[derive(Clone, PartialEq, Eq)]
pub struct OutgoingFile {
    /// File name shown to the subscriber.
    pub name: String,
    /// Media type, such as `application/pdf`.
    pub media_type: String,
    /// Content.
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for OutgoingFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OutgoingFile({}, {} bytes)", self.name, self.bytes.len())
    }
}

/// A code handed out in a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedCode {
    /// What the code is for.
    pub kind: CodeKind,
    /// The code.
    pub value: String,
}

/// Kinds of codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeKind {
    /// The one-time pairing code.
    Pairing,
    /// An invite code.
    Invite,
    /// A link code.
    Link,
}

impl Message {
    /// A message of text paragraphs.
    pub fn text(paragraphs: impl IntoIterator<Item = String>) -> Self {
        Self {
            blocks: paragraphs.into_iter().map(Block::Text).collect(),
            ..Self::default()
        }
    }

    /// Every action, row by row.
    pub fn all_actions(&self) -> impl Iterator<Item = &Action> {
        self.actions.iter().flatten()
    }
}

/// Whether `url` may be rendered as a link (docs/architecture/security.md).
pub fn is_safe_link(url: &str) -> bool {
    let lower = url.trim_start().to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://")
}

/// A line of spans as plain text; links show their URL in parentheses.
pub fn plain_spans(spans: &[Span]) -> String {
    spans
        .iter()
        .map(|span| match span {
            Span::Text(text) | Span::Bold(text) | Span::Code(text) => text.clone(),
            Span::Link { label, url } if is_safe_link(url) => format!("{label} ({url})"),
            Span::Link { label, .. } => label.clone(),
        })
        .collect()
}

/// Renders a message as plain text. Actions with a command are listed as `[label] command`;
/// buttons without one are listed as `(label)` so the console can press them.
pub fn render_plain(message: &Message) -> String {
    let mut lines = Vec::new();
    for block in &message.blocks {
        match block {
            Block::Heading(text) | Block::Text(text) => lines.push(text.clone()),
            Block::Field { label, value } => lines.push(format!("{label}: {value}")),
            Block::Item(text) => lines.push(format!("• {text}")),
            Block::Link { label, url } if is_safe_link(url) => {
                lines.push(format!("{label}: {url}"));
            }
            Block::Link { label, .. } => lines.push(label.clone()),
            Block::Line(spans) => lines.push(plain_spans(spans)),
            Block::Quote { text, .. } => {
                lines.extend(text.lines().map(|line| format!("│ {line}")));
            }
        }
    }
    for row in &message.actions {
        let cells: Vec<String> = row
            .iter()
            .map(|action| {
                if let ActionKind::Copy(text) = &action.kind {
                    format!("({}: {text})", action.label)
                } else if action.command.is_empty() {
                    format!("({})", action.label)
                } else {
                    format!("[{}] {}", action.label, action.command)
                }
            })
            .collect();
        if !cells.is_empty() {
            lines.push(cells.join("  "));
        }
    }
    if let Some(prompt) = &message.prompt {
        lines.push(format!("↩ {prompt}"));
    }
    for file in &message.files {
        lines.push(format!(
            "📎 {} ({}, {} bytes)",
            file.name,
            file.media_type,
            file.bytes.len()
        ));
        // Text files are shown too, so console transcripts carry them.
        if file.media_type.starts_with("text/") {
            lines.push(String::from_utf8_lossy(&file.bytes).into_owned());
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_http_and_https_links_are_rendered() {
        // security.md: only `http`/`https` links are rendered.
        let message = Message {
            blocks: vec![
                Block::Link {
                    label: "Advisory".to_string(),
                    url: "https://example.org/a".to_string(),
                },
                Block::Link {
                    label: "Trap".to_string(),
                    url: "javascript:alert(1)".to_string(),
                },
                Block::Line(vec![
                    Span::Text("• ".to_string()),
                    Span::Link {
                        label: "Inline trap".to_string(),
                        url: "javascript:alert(1)".to_string(),
                    },
                ]),
            ],
            ..Message::default()
        };
        assert_eq!(
            render_plain(&message),
            "Advisory: https://example.org/a\nTrap\n• Inline trap"
        );
    }

    #[test]
    fn actions_show_their_command_equivalent() {
        // delivery.md#inline-actions: without buttons, the equivalent commands are listed.
        let message = Message {
            actions: vec![vec![
                Action::command("Mute story".to_string(), "/mutes add story 1".to_string()),
                Action::button("Details".to_string(), "details:1".to_string()),
            ]],
            ..Message::default()
        };
        assert_eq!(
            render_plain(&message),
            "[Mute story] /mutes add story 1  (Details)"
        );
    }
}
