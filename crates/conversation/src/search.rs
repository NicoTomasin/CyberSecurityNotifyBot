// SPDX-License-Identifier: MIT

//! `/search <query>`: stored stories by CVE or GHSA, package, or title, each with whether it
//! affects the subscriber (docs/architecture/platforms.md#command-set).

use std::fmt::Write as _;

use cybersecurity_notify_bot_core::app::Store;
use cybersecurity_notify_bot_core::ports::StoreError;
use cybersecurity_notify_bot_core::subscribers::Subscriber;
use fluent_bundle::FluentArgs;

use crate::display::severity_badge;
use crate::handler::Conversation;
use crate::message::{Action, Block, Message, Span};

/// Results shown for one search.
const SEARCH_RESULTS: usize = 8;

impl<S: Store> Conversation<S> {
    /// `/search <query>`.
    pub(crate) async fn search(
        &self,
        subscriber: &Subscriber,
        query: &str,
    ) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let query = query.trim();
        if query.is_empty() {
            return Ok(Message {
                blocks: vec![self.note(language, "search-usage", None)],
                actions: vec![vec![Action::button(
                    self.i18n().text(language, "button-search", None),
                    "ask:search".to_string(),
                )]],
                ..Message::default()
            });
        }
        let found = self
            .core()
            .subscribers
            .store()
            .search_stories(query, SEARCH_RESULTS)
            .await?;
        let mut args = FluentArgs::new();
        args.set("query", query.to_string());
        args.set("count", found.len());
        if found.is_empty() {
            return Ok(Message {
                blocks: vec![self.note(language, "search-none", Some(&args))],
                actions: vec![vec![Action::button(
                    self.i18n().text(language, "button-search", None),
                    "ask:search".to_string(),
                )]],
                ..Message::default()
            });
        }
        let report = self.core().reports.report(subscriber.id).await?;
        let mut blocks = vec![Block::Heading(self.i18n().text(
            language,
            "search-header",
            Some(&args),
        ))];
        let ids: Vec<_> = found.iter().map(|s| s.id).collect();
        let watched = self
            .core()
            .reports
            .watched_among(subscriber.id, &ids)
            .await?;
        let mut numbers = Vec::new();
        for (i, story) in found.iter().enumerate() {
            let status = if report.stories.iter().any(|(s, _)| s.id == story.id) {
                "search-affects"
            } else if report.held.iter().any(|(s, _, _)| s.id == story.id) {
                "search-held"
            } else if watched.contains(&story.id) {
                "search-watched"
            } else {
                "search-not-affected"
            };
            let mut lead = String::new();
            let _ = write!(lead, "{}. {} ", i + 1, severity_badge(story.severity));
            if story.exploited {
                lead.push_str("🔥 ");
            }
            let mut spans = vec![Span::Text(lead)];
            spans.push(match &story.url {
                Some(url) => Span::Link {
                    label: story.title.clone(),
                    url: url.clone(),
                },
                None => Span::Bold(story.title.clone()),
            });
            spans.push(Span::Text(format!(
                " · {}",
                self.i18n().text(language, status, None)
            )));
            if let Some(epss) = story.epss {
                let mut values = FluentArgs::new();
                values.set("epss", format!("{:.1}%", epss * 100.0));
                spans.push(Span::Text(format!(
                    " · {}",
                    self.i18n().text(language, "details-epss", Some(&values))
                )));
            }
            blocks.push(Block::Line(spans));
            numbers.push(Action::button(
                (i + 1).to_string(),
                format!("details:{}", story.id.0),
            ));
        }
        blocks.push(Block::Text(self.i18n().text(language, "search-hint", None)));
        let mut actions: Vec<Vec<Action>> = numbers.chunks(8).map(<[Action]>::to_vec).collect();
        actions.push(vec![Action::button(
            self.i18n().text(language, "button-search-again", None),
            "ask:search".to_string(),
        )]);
        Ok(Message {
            blocks,
            actions,
            ..Message::default()
        })
    }
}
