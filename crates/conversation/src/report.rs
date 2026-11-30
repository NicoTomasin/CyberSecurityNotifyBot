// SPDX-License-Identifier: MIT

//! `/report` and the initial scan report (docs/architecture/platforms.md#command-set,
//! docs/architecture/inventory.md#upload-flow): a summary by severity first, then the stories
//! one line each, with pages and a preview of each story's notification.

use std::fmt::Write as _;

use cybersecurity_notify_bot_core::app::Store;
use cybersecurity_notify_bot_core::correlation::StoryId;
use cybersecurity_notify_bot_core::delivery::{Notice, StoryView};
use cybersecurity_notify_bot_core::health::SourceHealth;
use cybersecurity_notify_bot_core::matching::{MatchedEntry, NoticeKind, Reason};
use cybersecurity_notify_bot_core::ports::StoreError;
use cybersecurity_notify_bot_core::scan::{HeldBack, ScanReport};
use cybersecurity_notify_bot_core::subscribers::Subscriber;
use cybersecurity_notify_bot_model::SeverityLevel;
use fluent_bundle::FluentArgs;

use crate::display::{self, component_name, severity_badge};
use crate::handler::{Conversation, format_time};
use crate::message::{Action, Block, Message, Span};

/// Stories per report page.
const REPORT_PAGE: usize = 8;
/// Stories listed in an initial scan report before the link to the full report.
const SCAN_TOP: usize = 5;

impl<S: Store> Conversation<S> {
    fn label(&self, language: &str, key: &str, args: Option<&FluentArgs<'_>>) -> String {
        self.i18n().text(language, key, args)
    }

    /// `🔴 3 critical · 🟠 20 high`, for the severities present.
    fn severity_counts(&self, language: &str, stories: &[(StoryView, Reason)]) -> String {
        let levels = [
            SeverityLevel::Critical,
            SeverityLevel::High,
            SeverityLevel::Medium,
            SeverityLevel::Low,
            SeverityLevel::Unknown,
        ];
        levels
            .iter()
            .filter_map(|level| {
                let count = stories.iter().filter(|(s, _)| s.severity == *level).count();
                (count > 0).then(|| {
                    let mut args = FluentArgs::new();
                    args.set("count", count);
                    format!(
                        "{} {}",
                        severity_badge(*level),
                        self.label(language, &format!("count-{}", level.as_str()), Some(&args))
                    )
                })
            })
            .collect::<Vec<_>>()
            .join(" · ")
    }

    /// The affected inventory entries of a story, in short form.
    fn entries_text(&self, language: &str, entries: &[MatchedEntry]) -> String {
        entries
            .iter()
            .map(|entry| {
                let mut args = FluentArgs::new();
                args.set("component", component_name(&entry.component));
                let key = match (&entry.version, entry.fixed.is_empty()) {
                    (Some(version), false) => {
                        args.set("version", version.clone());
                        args.set("fixed", entry.fixed.join(", "));
                        "scan-entry-fixed"
                    }
                    (Some(version), true) => {
                        args.set("version", version.clone());
                        "scan-entry"
                    }
                    (None, _) => "scan-entry-unknown",
                };
                self.label(language, key, Some(&args))
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// One story as a list line: number, badge, linked title, and why it is relevant.
    fn story_line(
        &self,
        language: &str,
        number: Option<usize>,
        story: &StoryView,
        reason: &Reason,
    ) -> Block {
        let mut spans = Vec::new();
        let mut lead = String::new();
        if let Some(number) = number {
            let _ = write!(lead, "{number}. ");
        }
        lead.push_str(severity_badge(story.severity));
        lead.push(' ');
        if story.exploited {
            lead.push_str("🔥 ");
        }
        spans.push(Span::Text(lead));
        match &story.url {
            Some(url) => spans.push(Span::Link {
                label: story.title.clone(),
                url: url.clone(),
            }),
            None => spans.push(Span::Bold(story.title.clone())),
        }
        let detail = if reason.entries.is_empty() {
            reason
                .entities
                .iter()
                .map(|e| {
                    self.core()
                        .watches
                        .taxonomy()
                        .get(e)
                        .map_or_else(|| e.clone(), |t| t.name.clone())
                })
                .collect::<Vec<_>>()
                .join(", ")
        } else {
            self.entries_text(language, &reason.entries)
        };
        if !detail.is_empty() {
            spans.push(Span::Text(format!(" — {detail}")));
        }
        Block::Line(spans)
    }

    /// One line per source: whether its data is current.
    async fn sources_line(&self, language: &str) -> Result<String, StoreError> {
        let (sources, _) = self.core().status.report().await?;
        let parts: Vec<String> = sources
            .into_iter()
            .filter_map(|source| {
                let mut args = FluentArgs::new();
                args.set("name", source.name);
                let key = match source.health {
                    SourceHealth::Disabled => return None,
                    SourceHealth::FirstSync => "report-source-syncing",
                    SourceHealth::Healthy { last_success } => {
                        args.set("time", format_time(last_success));
                        "report-source-ok"
                    }
                    SourceHealth::Failing { .. } => "report-source-failing",
                };
                Some(self.label(language, key, Some(&args)))
            })
            .collect();
        let mut args = FluentArgs::new();
        args.set("sources", parts.join(" · "));
        Ok(self.label(language, "report-sources", Some(&args)))
    }

    /// `/report [page <n>]` and `/report show <story>`.
    pub(crate) async fn report(
        &self,
        subscriber: &Subscriber,
        args: &[&str],
    ) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let requested = match args {
            [] => 1,
            ["page", page] => page.parse().unwrap_or(1),
            ["show", story] => return self.report_preview(subscriber, story).await,
            ["held"] => return self.report_held(subscriber, 1).await,
            ["held", "page", page] => {
                return self
                    .report_held(subscriber, page.parse().unwrap_or(1))
                    .await;
            }
            _ => {
                return Ok(Message {
                    blocks: vec![self.note(language, "report-usage", None)],
                    ..Message::default()
                });
            }
        };
        let report = self.core().reports.report(subscriber.id).await?;
        let mut header = FluentArgs::new();
        header.set("entries", report.entries);
        let mut blocks = vec![Block::Heading(self.label(
            language,
            "report-header",
            Some(&header),
        ))];
        if report.stories.is_empty() {
            blocks.push(Block::Text(self.label(language, "report-none", None)));
        } else {
            let mut count = FluentArgs::new();
            count.set("count", report.stories.len());
            blocks.push(Block::Text(self.label(
                language,
                "report-count",
                Some(&count),
            )));
            blocks.push(Block::Text(self.severity_counts(language, &report.stories)));
        }
        if !report.held.is_empty() {
            let mut args = FluentArgs::new();
            args.set("count", report.held.len());
            blocks.push(Block::Text(self.label(
                language,
                "report-held-back",
                Some(&args),
            )));
        }
        let (current, pages, shown) = display::page(&report.stories, requested, REPORT_PAGE);
        let first = (current - 1) * REPORT_PAGE;
        let mut numbers = Vec::new();
        for (i, (story, reason)) in shown.iter().enumerate() {
            blocks.push(self.story_line(language, Some(first + i + 1), story, reason));
            numbers.push(Action::button(
                (first + i + 1).to_string(),
                format!("/report show {}", story.id.0),
            ));
        }
        if current == 1 && !report.watched.is_empty() {
            blocks.push(Block::Heading(self.label(language, "report-watched", None)));
            let start = report.stories.len().min(REPORT_PAGE) + 1;
            for (i, (story, reason)) in report.watched.iter().enumerate() {
                blocks.push(self.story_line(language, Some(start + i), story, reason));
                numbers.push(Action::button(
                    (start + i).to_string(),
                    format!("/report show {}", story.id.0),
                ));
            }
        }
        blocks.push(Block::Text(self.sources_line(language).await?));
        let hint = if numbers.is_empty() {
            "report-hint-empty"
        } else {
            "report-hint"
        };
        blocks.push(Block::Text(self.label(language, hint, None)));
        let mut actions: Vec<Vec<Action>> = numbers.chunks(7).map(<[Action]>::to_vec).collect();
        let nav = display::pager(current, pages, |p| format!("/report page {p}"));
        if !nav.is_empty() {
            actions.push(nav);
        }
        if !report.held.is_empty() {
            let mut args = FluentArgs::new();
            args.set("count", report.held.len());
            actions.push(vec![Action::command(
                self.label(language, "button-report-held", Some(&args)),
                "/report held".to_string(),
            )]);
        }
        Ok(Message {
            blocks,
            actions,
            replace: true,
            ..Message::default()
        })
    }

    /// `/report held [page <n>]`: the stories that affect the inventory but do not alert the
    /// subscriber, each with the reason (docs/architecture/platforms.md#command-set).
    async fn report_held(
        &self,
        subscriber: &Subscriber,
        requested: usize,
    ) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let report = self.core().reports.report(subscriber.id).await?;
        let mut count = FluentArgs::new();
        count.set("count", report.held.len());
        let mut blocks = vec![Block::Heading(self.label(
            language,
            "report-held-header",
            Some(&count),
        ))];
        if report.held.is_empty() {
            blocks.push(Block::Text(self.label(language, "report-held-none", None)));
        }
        let (current, pages, shown) = display::page(&report.held, requested, REPORT_PAGE);
        let first = (current - 1) * REPORT_PAGE;
        let mut numbers = Vec::new();
        for (i, (story, reason, why)) in shown.iter().enumerate() {
            let mut line = self.story_line(language, Some(first + i + 1), story, reason);
            if let Block::Line(spans) = &mut line {
                let key = match why {
                    HeldBack::MinimumSeverity => "held-minimum",
                    HeldBack::Rule => "held-rule",
                    HeldBack::Mute => "held-mute",
                };
                spans.push(Span::Text(format!(
                    " · {}",
                    self.label(language, key, None)
                )));
            }
            blocks.push(line);
            numbers.push(Action::button(
                (first + i + 1).to_string(),
                format!("/report show {}", story.id.0),
            ));
        }
        blocks.push(Block::Line(display::marked(&self.label(
            language,
            "report-held-hint",
            None,
        ))));
        let mut actions: Vec<Vec<Action>> = numbers.chunks(7).map(<[Action]>::to_vec).collect();
        let nav = display::pager(current, pages, |p| format!("/report held page {p}"));
        if !nav.is_empty() {
            actions.push(nav);
        }
        actions.push(vec![
            Action::command(
                self.label(language, "button-rules", None),
                "/rules".to_string(),
            ),
            Action::command(
                self.label(language, "button-mutes", None),
                "/mutes".to_string(),
            ),
            Action::button(
                self.label(language, "button-back-report", None),
                "/report".to_string(),
            ),
        ]);
        Ok(Message {
            blocks,
            actions,
            replace: true,
            ..Message::default()
        })
    }

    /// `/report show <story>`: the story's notification exactly as it would be sent.
    async fn report_preview(
        &self,
        subscriber: &Subscriber,
        story: &str,
    ) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let report = self.core().reports.report(subscriber.id).await?;
        let found = story
            .parse::<i64>()
            .ok()
            .and_then(|id| report.find(StoryId(id)));
        let Some((view, reason)) = found else {
            return Ok(Message::text([self.label(language, "details-gone", None)]));
        };
        let notice = Notice {
            kind: NoticeKind::New,
            story: view.clone(),
            reason: reason.clone(),
            previous: None,
        };
        let mut message = self.render_notice(&notice, language);
        message
            .blocks
            .insert(0, Block::Text(self.label(language, "report-preview", None)));
        Ok(message)
    }

    /// Renders the report of an initial scan (docs/architecture/inventory.md#upload-flow): a
    /// summary by severity, the most severe stories, and a button to the full report.
    pub fn render_scan_report(&self, report: &ScanReport, language: &str) -> Message {
        let mut header = FluentArgs::new();
        header.set("entries", report.entries);
        header.set("count", report.stories.len());
        if report.stories.is_empty() {
            return Message::text([self.label(language, "scan-none", Some(&header))]);
        }
        let mut blocks = vec![
            Block::Heading(self.label(language, "scan-header", Some(&header))),
            Block::Text(self.severity_counts(language, &report.stories)),
        ];
        for (story, reason) in report.stories.iter().take(SCAN_TOP) {
            blocks.push(self.story_line(language, None, story, reason));
        }
        if report.stories.len() > SCAN_TOP {
            let mut more = FluentArgs::new();
            more.set("count", report.stories.len() - SCAN_TOP);
            blocks.push(Block::Text(self.label(language, "scan-more", Some(&more))));
        }
        Message {
            blocks,
            actions: vec![vec![Action::command(
                self.label(language, "button-full-report", None),
                "/report".to_string(),
            )]],
            ..Message::default()
        }
    }
}
