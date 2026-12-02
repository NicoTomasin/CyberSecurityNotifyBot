// SPDX-License-Identifier: MIT

//! Notifications as platform-neutral messages (docs/architecture/delivery.md#message-content,
//! #inline-actions). Source content (titles, summaries, URLs) is passed through as published;
//! platform renderers escape it.

use cybersecurity_notify_bot_core::app::Store;
use cybersecurity_notify_bot_core::delivery::Notice;
use cybersecurity_notify_bot_core::matching::{NoticeKind, Relevance};
use cybersecurity_notify_bot_core::severity;
use cybersecurity_notify_bot_model::EventKind;
use fluent_bundle::FluentArgs;

use crate::display::{component_name, severity_badge};
use crate::handler::Conversation;
use crate::message::{Action, Block, Message, Span};

/// Longest summary shown in a notification; it is a collapsed quote, so it can be long.
const MAX_SUMMARY_CHARS: usize = 1500;

impl<S: Store> Conversation<S> {
    /// An entity as people read it: the taxonomy name, or a free-form organization without its
    /// `org:` prefix.
    pub(crate) fn entity_name(&self, id: &str) -> String {
        self.core().watches.taxonomy().get(id).map_or_else(
            || id.strip_prefix("org:").unwrap_or(id).to_string(),
            |e| e.name.clone(),
        )
    }

    /// Renders a notification for a subscriber who reads `language`.
    pub fn render_notice(&self, notice: &Notice, language: &str) -> Message {
        let i18n = self.i18n();
        let story = &notice.story;
        let text = |key: &str, args: Option<&FluentArgs<'_>>| i18n.text(language, key, args);
        let mut header = FluentArgs::new();
        header.set(
            "severity",
            text(&format!("severity-{}", story.severity.as_str()), None),
        );
        header.set("kind", text(&format!("kind-{}", story.kind.as_str()), None));
        header.set("badge", severity_badge(story.severity));
        let header_key = match notice.kind {
            NoticeKind::New => "notice-header",
            NoticeKind::Update => "notice-update-header",
        };
        let mut blocks = vec![
            Block::Heading(text(header_key, Some(&header))),
            Block::Heading(story.title.clone()),
        ];
        if story.exploited {
            blocks.push(Block::Text(text("notice-exploited", None)));
        } else if story.exploit_available {
            blocks.push(Block::Text(text("notice-exploit-available", None)));
        }
        if let Some(previous) = &notice.previous {
            let mut changes = Vec::new();
            if severity::increased(previous.severity, story.severity) {
                let mut args = FluentArgs::new();
                args.set(
                    "severity",
                    text(&format!("severity-{}", story.severity.as_str()), None),
                );
                changes.push(text("change-severity", Some(&args)));
            }
            if story.exploited && !previous.exploited {
                changes.push(text("change-exploited", None));
            }
            if story.exploit_available && !previous.exploit_available {
                changes.push(text("change-exploit-available", None));
            }
            if story.fix_available && !previous.fix_available {
                changes.push(text("change-fix-available", None));
            }
            for change in changes {
                blocks.push(Block::Item(change));
            }
        }
        match notice.reason.relevance {
            Relevance::ExactVersion | Relevance::Component => {
                for entry in &notice.reason.entries {
                    let mut args = FluentArgs::new();
                    args.set("component", component_name(&entry.component));
                    let key = match (&entry.version, entry.fixed.is_empty()) {
                        (Some(version), false) => {
                            args.set("version", version.clone());
                            args.set("fixed", entry.fixed.join(", "));
                            "reason-version-fixed"
                        }
                        (Some(version), true) => {
                            args.set("version", version.clone());
                            "reason-version"
                        }
                        (None, _) => "reason-component",
                    };
                    blocks.push(Block::Text(text(key, Some(&args))));
                }
            }
            _ => {
                for entity in &notice.reason.entities {
                    let mut args = FluentArgs::new();
                    args.set("name", self.entity_name(entity));
                    let key = if notice.reason.relevance == Relevance::Organization {
                        "reason-organization"
                    } else {
                        "reason-watch"
                    };
                    blocks.push(Block::Text(text(key, Some(&args))));
                }
            }
        }
        if let Some(summary) = &story.summary {
            // Sources write Markdown; its backticks would show literally.
            let summary = summary.replace('`', "");
            blocks.push(Block::Quote {
                text: shorten(&summary, MAX_SUMMARY_CHARS),
                collapsed: true,
            });
        }
        if let Some((version, score)) = &story.cvss {
            blocks.push(Block::Field {
                label: text("field-cvss", None),
                value: format!("{score:.1} (v{version})"),
            });
        }
        if let Some(epss) = story.epss {
            blocks.push(Block::Field {
                label: text("field-epss", None),
                value: format!("{:.1}%", epss * 100.0),
            });
        }
        let mut sources = FluentArgs::new();
        sources.set("count", story.sources);
        let mut line = vec![Span::Text(text("notice-sources", Some(&sources)))];
        if let Some(url) = &story.url {
            line.push(Span::Text(" · ".to_string()));
            // Incident and news stories link to a report, not to an advisory.
            let link_key = match story.kind {
                EventKind::Breach | EventKind::Attack | EventKind::Outage | EventKind::News => {
                    "notice-link-report"
                }
                _ => "notice-link",
            };
            line.push(Span::Link {
                label: text(link_key, None),
                url: url.clone(),
            });
        }
        blocks.push(Block::Line(line));
        Message {
            blocks,
            actions: self.notice_actions(notice, language),
            replace: false,
            ..Message::default()
        }
    }

    /// Inline actions in rows; each one is a command, which platforms without buttons show as
    /// text, except **Details**, which is a button only.
    fn notice_actions(&self, notice: &Notice, language: &str) -> Vec<Vec<Action>> {
        let i18n = self.i18n();
        let action = |key: &str, args: Option<&FluentArgs<'_>>, command: String| {
            Action::command(i18n.text(language, key, args), command)
        };
        let mut rows = vec![vec![
            action(
                "action-mute-story",
                None,
                format!("/mutes add story {}", notice.story.id.0),
            ),
            Action::button(
                i18n.text(language, "action-details", None),
                format!("details:{}", notice.story.id.0),
            ),
        ]];
        for entry in &notice.reason.entries {
            let mut args = FluentArgs::new();
            args.set("component", component_name(&entry.component));
            let mut row = vec![action(
                "action-mute-component",
                Some(&args),
                format!("/mutes add component {}", entry.component),
            )];
            if let Some(version) = &entry.version {
                args.set("version", version.clone());
                row.push(action(
                    "action-no-longer-used",
                    Some(&args),
                    format!("/inventory remove {}@{version}", entry.component),
                ));
            }
            rows.push(row);
        }
        let entities: Vec<Action> = notice
            .reason
            .entities
            .iter()
            .map(|entity| {
                let mut args = FluentArgs::new();
                args.set("name", self.entity_name(entity));
                action(
                    "action-mute-entity",
                    Some(&args),
                    format!("/mutes add entity {entity}"),
                )
            })
            .collect();
        if !entities.is_empty() {
            rows.push(entities);
        }
        rows
    }
}

/// `text` cut to at most `max` characters at a word boundary, with an ellipsis when cut.
fn shorten(text: &str, max: usize) -> String {
    let text = text.trim();
    if text.chars().count() <= max {
        return text.to_string();
    }
    let cut: String = text.chars().take(max).collect();
    let at_word = cut
        .rfind(char::is_whitespace)
        .filter(|&i| i > max / 2)
        .map_or(cut.as_str(), |i| &cut[..i]);
    format!("{}…", at_word.trim_end_matches([',', ';', ':', '.', ' ']))
}

#[cfg(test)]
mod tests {
    use super::shorten;

    #[test]
    fn summaries_are_cut_at_a_word_with_an_ellipsis() {
        assert_eq!(shorten("short", 10), "short");
        assert_eq!(shorten("one two three four", 12), "one two…");
        assert_eq!(shorten("abcdefghijklmnop", 5), "abcde…");
    }
}
