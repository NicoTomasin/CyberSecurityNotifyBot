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
use crate::export;
use crate::handler::{Conversation, format_time};
use crate::message::{Action, Block, Message, OutgoingFile, Span};

/// Stories per report page.
const REPORT_PAGE: usize = 8;
/// Stories listed in an initial scan report before the link to the full report.
const SCAN_TOP: usize = 5;
/// Sources named per state (first synchronization, failing) in the report's data line.
const SOURCES_NAMED: usize = 5;

impl<S: Store> Conversation<S> {
    pub(crate) fn label(&self, language: &str, key: &str, args: Option<&FluentArgs<'_>>) -> String {
        self.i18n().text(language, key, args)
    }

    /// `🔴 3 critical · 🟠 20 high`, for the severities present.
    pub(crate) fn severity_counts(
        &self,
        language: &str,
        stories: &[(StoryView, Reason)],
    ) -> String {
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
    pub(crate) fn entries_text(&self, language: &str, entries: &[MatchedEntry]) -> String {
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
    pub(crate) fn story_line(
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
                .map(|e| self.entity_name(e))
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

    /// Whether the data is current, in one short line: how many sources are current and since
    /// when, then the sources still in their first synchronization and the failing ones by name,
    /// at most [`SOURCES_NAMED`] of each.
    async fn sources_line(&self, language: &str, timezone: &str) -> Result<String, StoreError> {
        let (sources, _) = self.core().status.report().await?;
        let mut current = 0_usize;
        let mut oldest = None;
        let mut syncing = Vec::new();
        let mut failing = Vec::new();
        for source in sources {
            match source.health {
                SourceHealth::Disabled | SourceHealth::MissingSecret { .. } => {}
                SourceHealth::FirstSync => syncing.push(source.name),
                SourceHealth::Healthy { last_success } => {
                    current += 1;
                    oldest =
                        Some(oldest.map_or(last_success, |o: jiff::Timestamp| o.min(last_success)));
                }
                SourceHealth::Failing { .. } => failing.push(source.name),
            }
        }
        let mut parts = Vec::new();
        if let Some(oldest) = oldest {
            let mut args = FluentArgs::new();
            args.set("count", current);
            args.set("time", format_time(oldest, timezone));
            parts.push(self.label(language, "report-sources-current", Some(&args)));
        }
        for (names, key) in [
            (syncing, "report-sources-syncing"),
            (failing, "report-sources-failing"),
        ] {
            if names.is_empty() {
                continue;
            }
            let mut list = names
                .iter()
                .take(SOURCES_NAMED)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            if names.len() > SOURCES_NAMED {
                let mut args = FluentArgs::new();
                args.set("count", names.len() - SOURCES_NAMED);
                let _ = write!(
                    list,
                    " {}",
                    self.label(language, "report-sources-more", Some(&args))
                );
            }
            let mut args = FluentArgs::new();
            args.set("count", names.len());
            args.set("names", list);
            parts.push(self.label(language, key, Some(&args)));
        }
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
            ["file", format] => return self.report_file(subscriber, format).await,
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
        blocks.push(Block::Text(
            self.sources_line(language, &subscriber.timezone).await?,
        ));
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
        actions.push(vec![
            Action::command(
                self.label(language, "button-download-pdf", None),
                "/report file pdf".to_string(),
            ),
            Action::command(
                self.label(language, "button-download-md", None),
                "/report file md".to_string(),
            ),
            Action::command(
                self.label(language, "button-history", None),
                "/history".to_string(),
            ),
        ]);
        Ok(Message {
            blocks,
            actions,
            replace: true,
            ..Message::default()
        })
    }

    /// `/report file pdf|md`: the whole report, not paged, as a file
    /// (docs/architecture/platforms.md#command-set).
    async fn report_file(
        &self,
        subscriber: &Subscriber,
        format: &str,
    ) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let (extension, media_type) = match format.to_ascii_lowercase().as_str() {
            "pdf" => ("pdf", "application/pdf"),
            "md" | "markdown" => ("md", "text/markdown"),
            _ => {
                return Ok(Message {
                    blocks: vec![self.note(language, "report-usage", None)],
                    ..Message::default()
                });
            }
        };
        let document = self.report_document(subscriber).await?;
        let bytes = if extension == "pdf" {
            export::pdf::render(&document)
        } else {
            export::markdown::render(&document).into_bytes()
        };
        let now = self.core().now();
        let mut args = FluentArgs::new();
        args.set("format", extension.to_uppercase());
        Ok(Message {
            blocks: vec![Block::Text(self.label(
                language,
                "report-file-ready",
                Some(&args),
            ))],
            files: vec![OutgoingFile {
                name: format!("security-report-{}.{extension}", now.strftime("%Y-%m-%d")),
                media_type: media_type.to_string(),
                bytes,
            }],
            ..Message::default()
        })
    }

    /// The report as a document for downloads. Labels avoid emoji, so the PDF can use the
    /// standard fonts.
    async fn report_document(
        &self,
        subscriber: &Subscriber,
    ) -> Result<export::Document, StoreError> {
        let language = &subscriber.language;
        let report = self.core().reports.report(subscriber.id).await?;
        let item = |story: &StoryView, reason: &Reason, extra: Option<String>| {
            let mut lines = Vec::new();
            if !reason.entries.is_empty() {
                lines.push(self.entries_text(language, &reason.entries));
            }
            let mut scores = Vec::new();
            if let Some((version, score)) = &story.cvss {
                let mut args = FluentArgs::new();
                args.set("version", version.clone());
                args.set("score", format!("{score:.1}"));
                scores.push(self.label(language, "details-cvss", Some(&args)));
            }
            if let Some(epss) = story.epss {
                let mut args = FluentArgs::new();
                args.set("epss", format!("{:.1}%", epss * 100.0));
                scores.push(self.label(language, "details-epss", Some(&args)));
            }
            if story.exploited {
                scores.push(self.label(language, "export-exploited", None));
            }
            if !scores.is_empty() {
                lines.push(scores.join(" · "));
            }
            lines.extend(extra);
            export::Item {
                severity: story.severity,
                severity_label: self.label(
                    language,
                    &format!("level-{}", story.severity.as_str()),
                    None,
                ),
                title: story.title.clone(),
                url: story.url.clone(),
                lines,
            }
        };
        let mut meta = FluentArgs::new();
        meta.set("time", format_time(self.core().now(), &subscriber.timezone));
        meta.set("entries", report.entries);
        let min = self.core().rules.min_severity(subscriber.id).await?;
        let filter = match min {
            Some(level) => {
                let mut args = FluentArgs::new();
                args.set(
                    "level",
                    self.label(language, &format!("level-{}", level.as_str()), None),
                );
                self.label(language, "export-filter", Some(&args))
            }
            None => self.label(language, "export-filter-none", None),
        };
        let counts = self.plain_counts(language, &report.stories);
        let held_reason = |why: &HeldBack| {
            self.label(
                language,
                match why {
                    HeldBack::MinimumSeverity => "held-minimum",
                    HeldBack::Rule => "held-rule",
                    HeldBack::Mute => "held-mute",
                },
                None,
            )
        };
        let (sources, _) = self.core().status.report().await?;
        let freshness: Vec<String> = sources
            .into_iter()
            .filter_map(|source| {
                let mut args = FluentArgs::new();
                args.set("name", source.name);
                let key = match source.health {
                    SourceHealth::Disabled | SourceHealth::MissingSecret { .. } => return None,
                    SourceHealth::FirstSync => "export-source-syncing",
                    SourceHealth::Healthy { last_success } => {
                        args.set("time", format_time(last_success, &subscriber.timezone));
                        "export-source-ok"
                    }
                    SourceHealth::Failing { .. } => "export-source-failing",
                };
                Some(self.label(language, key, Some(&args)))
            })
            .collect();
        let mut footer = Vec::new();
        if !freshness.is_empty() {
            let mut args = FluentArgs::new();
            args.set("sources", freshness.join(", "));
            footer.push(self.label(language, "export-sources", Some(&args)));
        }
        footer.push(crate::handler::ATTRIBUTION.to_string());
        let none = self.label(language, "export-none", None);
        Ok(export::Document {
            title: self.label(language, "export-title", None),
            meta: vec![
                self.label(language, "export-generated", Some(&meta)),
                filter,
            ],
            summary: (!counts.is_empty()).then_some(counts),
            sections: vec![
                export::Section {
                    heading: self.label(language, "export-section-affected", None),
                    empty: none.clone(),
                    items: report
                        .stories
                        .iter()
                        .map(|(story, reason)| item(story, reason, None))
                        .collect(),
                },
                export::Section {
                    heading: self.label(language, "export-section-held", None),
                    empty: none.clone(),
                    items: report
                        .held
                        .iter()
                        .map(|(story, reason, why)| item(story, reason, Some(held_reason(why))))
                        .collect(),
                },
                export::Section {
                    heading: self.label(language, "export-section-watched", None),
                    empty: none,
                    items: report
                        .watched
                        .iter()
                        .map(|(story, reason)| item(story, reason, None))
                        .collect(),
                },
            ],
            footer,
        })
    }

    /// `3 critical, 20 high`, without emoji.
    fn plain_counts(&self, language: &str, stories: &[(StoryView, Reason)]) -> String {
        [
            SeverityLevel::Critical,
            SeverityLevel::High,
            SeverityLevel::Medium,
            SeverityLevel::Low,
            SeverityLevel::Unknown,
        ]
        .iter()
        .filter_map(|level| {
            let count = stories.iter().filter(|(s, _)| s.severity == *level).count();
            (count > 0).then(|| {
                let mut args = FluentArgs::new();
                args.set("count", count);
                self.label(language, &format!("count-{}", level.as_str()), Some(&args))
            })
        })
        .collect::<Vec<_>>()
        .join(", ")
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
