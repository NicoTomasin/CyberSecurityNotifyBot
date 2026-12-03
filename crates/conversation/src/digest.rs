// SPDX-License-Identifier: MIT

//! Digests (docs/architecture/delivery.md#queue-and-dispatcher, #message-content): one message
//! with the stories of one subscriber that were due together, grouped by severity (most severe
//! first), then by kind, one line per story.

use cybersecurity_notify_bot_core::app::Store;
use cybersecurity_notify_bot_core::delivery::Notice;
use cybersecurity_notify_bot_core::matching::NoticeKind;
use cybersecurity_notify_bot_core::schedule::LEVELS;
use cybersecurity_notify_bot_model::EventKind;
use fluent_bundle::FluentArgs;

use crate::display::severity_badge;
use crate::handler::Conversation;
use crate::message::{Action, Block, Message, Span};

/// Stories of a digest that get a "Details" button.
const DIGEST_BUTTONS: usize = 8;
/// Buttons per row.
const BUTTONS_PER_ROW: usize = 4;

impl<S: Store> Conversation<S> {
    /// Renders a digest of `notices` (never empty) for a subscriber who reads `language`.
    pub fn render_digest(&self, notices: &[Notice], language: &str) -> Message {
        let text = |key: &str, args: Option<&FluentArgs<'_>>| self.i18n().text(language, key, args);
        let mut count = FluentArgs::new();
        count.set("count", notices.len());
        let mut blocks = vec![Block::Heading(text("digest-header", Some(&count)))];
        let summary: Vec<_> = notices
            .iter()
            .map(|n| (n.story.clone(), n.reason.clone()))
            .collect();
        blocks.push(Block::Text(self.severity_counts(language, &summary)));

        let mut number = 0;
        let mut buttons = Vec::new();
        for level in LEVELS {
            let in_level: Vec<&Notice> = notices
                .iter()
                .filter(|n| n.story.severity == level)
                .collect();
            if in_level.is_empty() {
                continue;
            }
            let mut args = FluentArgs::new();
            args.set("badge", severity_badge(level));
            args.set(
                "severity",
                text(&format!("severity-{}", level.as_str()), None),
            );
            args.set("count", in_level.len());
            blocks.push(Block::Heading(text("digest-severity", Some(&args))));
            // Kinds in order of first appearance.
            let mut kinds: Vec<EventKind> = Vec::new();
            for notice in &in_level {
                if !kinds.contains(&notice.story.kind) {
                    kinds.push(notice.story.kind);
                }
            }
            for kind in kinds {
                blocks.push(Block::Text(text(&format!("kind-{}", kind.as_str()), None)));
                for notice in in_level.iter().filter(|n| n.story.kind == kind) {
                    number += 1;
                    let mut line =
                        self.story_line(language, Some(number), &notice.story, &notice.reason);
                    if let (NoticeKind::Update, Block::Line(spans)) = (notice.kind, &mut line) {
                        spans.insert(
                            1,
                            Span::Text(format!("{}: ", text("digest-update-mark", None))),
                        );
                    }
                    blocks.push(line);
                    if number <= DIGEST_BUTTONS {
                        buttons.push(Action::button(
                            number.to_string(),
                            format!("details:{}", notice.story.id.0),
                        ));
                    }
                }
            }
        }
        if !buttons.is_empty() {
            blocks.push(Block::Text(text("digest-hint", None)));
        }
        Message {
            blocks,
            actions: buttons
                .chunks(BUTTONS_PER_ROW)
                .map(<[Action]>::to_vec)
                .collect(),
            ..Message::default()
        }
    }
}
