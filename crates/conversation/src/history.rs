// SPDX-License-Identifier: MIT

//! `/history`: what the subscriber received, the last initial scan, and each alert again
//! (docs/architecture/platforms.md#command-set).

use cybersecurity_notify_bot_core::app::Store;
use cybersecurity_notify_bot_core::delivery::Notice;
use cybersecurity_notify_bot_core::history::{Delivery, DeliveryKind};
use cybersecurity_notify_bot_core::matching::{NoticeKind, Reason, Relevance};
use cybersecurity_notify_bot_core::ports::StoreError;
use cybersecurity_notify_bot_core::subscribers::Subscriber;
use fluent_bundle::FluentArgs;

use crate::display;
use crate::handler::{Conversation, format_date, format_time};
use crate::message::{Action, Block, Message, Span};

/// Deliveries per page.
const HISTORY_PAGE: usize = 8;

/// A reason that names nothing, for rows recorded before reasons were stored.
fn unknown_reason() -> Reason {
    Reason {
        relevance: Relevance::Technology,
        entries: Vec::new(),
        entities: Vec::new(),
    }
}

impl<S: Store> Conversation<S> {
    /// `/history [page <n>]`, `/history scan`, `/history show <n>`.
    pub(crate) async fn history(
        &self,
        subscriber: &Subscriber,
        args: &[&str],
    ) -> Result<Message, StoreError> {
        match args {
            [] => self.history_page(subscriber, 1).await,
            ["page", page] => {
                self.history_page(subscriber, page.parse().unwrap_or(1))
                    .await
            }
            ["scan"] => self.history_scan(subscriber).await,
            ["show", id] => self.history_show(subscriber, id).await,
            _ => Ok(Message {
                blocks: vec![self.note(&subscriber.language, "history-usage", None)],
                ..Message::default()
            }),
        }
    }

    /// One delivery as a list line: number, date, the story line, and how it was sent.
    fn delivery_line(&self, subscriber: &Subscriber, number: usize, delivery: &Delivery) -> Block {
        let language = &subscriber.language;
        let reason = delivery.reason.clone().unwrap_or_else(unknown_reason);
        let mut line = self.story_line(language, Some(number), &delivery.story, &reason);
        if let Block::Line(spans) = &mut line {
            let date = format_date(delivery.sent_at, &subscriber.timezone);
            spans.insert(1, Span::Text(format!("{date} · ")));
            let tag = match delivery.kind {
                DeliveryKind::New => None,
                DeliveryKind::Update => Some("history-kind-update"),
                DeliveryKind::Scan => Some("history-kind-scan"),
            };
            if let Some(tag) = tag {
                spans.push(Span::Text(format!(
                    " · {}",
                    self.i18n().text(language, tag, None)
                )));
            }
        }
        line
    }

    async fn history_page(
        &self,
        subscriber: &Subscriber,
        requested: usize,
    ) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let requested = requested.max(1);
        let history = &self.core().history;
        let (mut page, total) = history.page(subscriber.id, requested, HISTORY_PAGE).await?;
        let pages = total.div_ceil(HISTORY_PAGE).max(1);
        let current = requested.min(pages);
        if current != requested {
            page = history.page(subscriber.id, current, HISTORY_PAGE).await?.0;
        }
        let mut count = FluentArgs::new();
        count.set("count", total);
        let mut blocks = vec![Block::Heading(self.i18n().text(
            language,
            "history-header",
            Some(&count),
        ))];
        let mut actions = Vec::new();
        if total == 0 {
            blocks.push(Block::Text(self.i18n().text(
                language,
                "history-empty",
                None,
            )));
        } else {
            let first = (current - 1) * HISTORY_PAGE;
            let mut numbers = Vec::new();
            for (i, delivery) in page.iter().enumerate() {
                blocks.push(self.delivery_line(subscriber, first + i + 1, delivery));
                numbers.push(Action::button(
                    (first + i + 1).to_string(),
                    format!("/history show {}", delivery.id),
                ));
            }
            blocks.push(Block::Text(self.i18n().text(
                language,
                "history-hint",
                None,
            )));
            actions.extend(numbers.chunks(8).map(<[Action]>::to_vec));
            let nav = display::pager(current, pages, |p| format!("/history page {p}"));
            if !nav.is_empty() {
                actions.push(nav);
            }
        }
        actions.push(vec![
            Action::command(
                self.i18n().text(language, "button-last-scan", None),
                "/history scan".to_string(),
            ),
            Action::command(
                self.i18n().text(language, "button-report", None),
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

    /// `/history scan`: the last initial scan report again, with the time it was sent.
    async fn history_scan(&self, subscriber: &Subscriber) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let rows = self.core().history.last_scan(subscriber.id).await?;
        let Some(first) = rows.first() else {
            return Ok(Message {
                blocks: vec![Block::Text(self.i18n().text(
                    language,
                    "history-scan-none",
                    None,
                ))],
                actions: vec![vec![Action::button(
                    self.i18n().text(language, "button-back-history", None),
                    "/history".to_string(),
                )]],
                replace: true,
                ..Message::default()
            });
        };
        let mut args = FluentArgs::new();
        args.set("time", format_time(first.sent_at, &subscriber.timezone));
        args.set("count", rows.len());
        let mut blocks = vec![Block::Heading(self.i18n().text(
            language,
            "history-scan-header",
            Some(&args),
        ))];
        let mut numbers = Vec::new();
        for (i, delivery) in rows.iter().enumerate() {
            let reason = delivery.reason.clone().unwrap_or_else(unknown_reason);
            blocks.push(self.story_line(language, Some(i + 1), &delivery.story, &reason));
            numbers.push(Action::button(
                (i + 1).to_string(),
                format!("/history show {}", delivery.id),
            ));
        }
        let mut actions: Vec<Vec<Action>> = numbers.chunks(8).map(<[Action]>::to_vec).collect();
        actions.push(vec![Action::button(
            self.i18n().text(language, "button-back-history", None),
            "/history".to_string(),
        )]);
        Ok(Message {
            blocks,
            actions,
            replace: true,
            ..Message::default()
        })
    }

    /// `/history show <n>`: that alert again, as it would arrive now, with when it was sent.
    async fn history_show(&self, subscriber: &Subscriber, id: &str) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let delivery = match id.parse::<i64>() {
            Ok(id) => self.core().history.get(subscriber.id, id).await?,
            Err(_) => None,
        };
        let Some(delivery) = delivery else {
            return Ok(Message::text([self.i18n().text(
                language,
                "details-gone",
                None,
            )]));
        };
        // Rows from before reasons were recorded take the reason the current report gives.
        let reason = match delivery.reason.clone() {
            Some(reason) => reason,
            None => self
                .core()
                .reports
                .report(subscriber.id)
                .await?
                .find(delivery.story.id)
                .map_or_else(unknown_reason, |(_, reason)| reason.clone()),
        };
        let notice = Notice {
            kind: NoticeKind::New,
            story: delivery.story.clone(),
            reason,
            previous: None,
        };
        let mut message = self.render_notice(&notice, language);
        let mut args = FluentArgs::new();
        args.set("time", format_time(delivery.sent_at, &subscriber.timezone));
        message.blocks.insert(
            0,
            Block::Text(self.i18n().text(language, "history-sent", Some(&args))),
        );
        Ok(message)
    }
}
