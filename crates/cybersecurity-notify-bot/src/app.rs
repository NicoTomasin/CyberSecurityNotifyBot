// SPDX-License-Identifier: MIT

//! Wiring of the core to its adapters.

use std::sync::Arc;

use cybersecurity_notify_bot_conversation::{About, Conversation, I18n};
use cybersecurity_notify_bot_core::app::Core;
use cybersecurity_notify_bot_core::correlation::Correlator;
use cybersecurity_notify_bot_core::delivery::{DispatchCounts, Dispatcher, Outbox};
use cybersecurity_notify_bot_core::health::{Alerter, SourceEntry, mirrors};
use cybersecurity_notify_bot_core::inventory::Parser;
use cybersecurity_notify_bot_core::matching::Matcher;
use cybersecurity_notify_bot_core::ports::{Clock, Random};
use cybersecurity_notify_bot_core::scan::Scanner;
use cybersecurity_notify_bot_core::sources::HealthObserver;
use cybersecurity_notify_bot_core::sources::{
    BoxFuture, FetchOutput, RawItem, Source, SourceError, SourceHttp, SourceInfo, SourceState,
    schedule,
};
use cybersecurity_notify_bot_parser_bun::BunParser;
use cybersecurity_notify_bot_parser_npm::NpmParser;
use cybersecurity_notify_bot_parser_pnpm::PnpmParser;
use cybersecurity_notify_bot_platform_telegram::Telegram;
use cybersecurity_notify_bot_storage::Database;

use crate::config::Settings;

/// Random bytes from the operating system's secure generator.
pub(crate) struct OsRandom;

impl Random for OsRandom {
    fn fill(&self, buf: &mut [u8]) {
        // Codes must never come from a weak source; without the OS generator the instance cannot
        // run safely, so this is treated as fatal.
        if let Err(error) = getrandom::fill(buf) {
            panic!("the operating system's random generator failed: {error}");
        }
    }
}

/// The built-in parser plugins.
pub(crate) fn parsers() -> Arc<[Arc<dyn Parser>]> {
    Arc::new([
        Arc::new(NpmParser) as Arc<dyn Parser>,
        Arc::new(PnpmParser),
        Arc::new(BunParser),
    ])
}

/// Whether a source runs, from `[sources.<id>] enabled` or its default.
fn enabled(settings: &Settings, source: &dyn Source) -> bool {
    settings
        .instance
        .sources
        .get(&source.info().id)
        .and_then(|o| o.enabled)
        .unwrap_or(source.info().default_enabled)
}

/// Every built-in source, with whether the operator enabled it.
pub(crate) fn source_entries(settings: &Settings) -> Result<Arc<[SourceEntry]>, String> {
    Ok(crate::sources::registry()?
        .iter()
        .map(|s| SourceEntry::new(s.info(), enabled(settings, s.as_ref())))
        .collect())
}

/// Builds the conversation layer over the database.
pub(crate) fn conversation(
    settings: &Settings,
    database: Database,
    clock: Arc<dyn Clock>,
) -> Result<Conversation<Database>, String> {
    let i18n = I18n::load().map_err(|e| format!("cannot load translations: {e}"))?;
    let taxonomy = crate::content::embedded_taxonomy()?;
    let core = Core::new(
        database,
        Arc::new(taxonomy),
        clock,
        Arc::new(OsRandom),
        parsers(),
        source_entries(settings)?,
    );
    let about = About {
        version: env!("CARGO_PKG_VERSION").to_string(),
        source_url: settings.source_url.clone(),
    };
    Ok(Conversation::new(core, i18n, about))
}

/// Starts the Telegram bot when a token is configured: registers its commands and polls for
/// updates in the background (docs/architecture/platforms.md#platform-plugins).
pub(crate) fn start_telegram(
    settings: &Settings,
    conversation: &Arc<Conversation<Database>>,
) -> Result<Option<Arc<Telegram>>, String> {
    let Some(token) = &settings.telegram_bot_token else {
        return Ok(None);
    };
    let telegram = Arc::new(Telegram::new(token.expose())?);
    let (bot, conversation) = (Arc::clone(&telegram), Arc::clone(conversation));
    tokio::spawn(async move {
        if let Err(error) = bot.register_commands(&conversation).await {
            tracing::warn!(error = %error, "cannot register the Telegram commands");
        }
        tracing::info!("Telegram bot polling for updates");
        bot.run(conversation).await;
    });
    Ok(Some(telegram))
}

/// While no admin exists, makes sure a pairing code exists and prints it to the logs
/// (docs/operations/self-hosting.md#first-run).
pub(crate) async fn announce_pairing_code(
    conversation: &Conversation<Database>,
) -> Result<(), String> {
    let code = conversation
        .subscribers()
        .ensure_pairing_code()
        .await
        .map_err(|e| format!("cannot prepare the pairing code: {e}"))?;
    if let Some(code) = code {
        tracing::info!(
            pairing_code = %code,
            "no admin yet: send /start <pairing_code> to the bot to become the admin"
        );
    }
    Ok(())
}

/// The pipeline stages after ingestion.
pub(crate) struct Pipeline {
    /// Correlates events into stories.
    pub(crate) correlator: Arc<Correlator<Database>>,
    /// Queues stories for the subscribers they concern.
    pub(crate) matcher: Arc<Matcher<Database>>,
    /// Runs pending initial scans.
    pub(crate) scanner: Arc<Scanner<Database>>,
    /// Sends due notifications.
    pub(crate) dispatcher: Arc<Dispatcher<Database>>,
}

impl Pipeline {
    /// Runs every stage that has due work, until none has.
    pub(crate) async fn settle(&self) {
        match self.matcher.run_once().await {
            Ok(0) => {}
            Ok(stories) => tracing::info!(stories, "stories matched"),
            Err(error) => tracing::error!(error = %error, "matching failed"),
        }
        match self.scanner.run_once().await {
            Ok(0) => {}
            Ok(reports) => tracing::info!(reports, "initial scans reported"),
            Err(error) => tracing::error!(error = %error, "initial scan failed"),
        }
        match self.dispatcher.run_once().await {
            Ok(counts) if counts == DispatchCounts::default() => {}
            Ok(counts) => tracing::info!(
                sent = counts.sent,
                dropped = counts.dropped,
                retried = counts.retried,
                "notifications dispatched"
            ),
            Err(error) => tracing::error!(error = %error, "dispatch failed"),
        }
    }
}

/// Starts the pipeline tasks: one scheduled task per enabled source, and the daily retention pass.
/// Unknown source IDs in `[sources]` stop the instance.
pub(crate) fn start_pipeline(
    settings: &Settings,
    database: &Database,
    clock: Arc<dyn Clock>,
    outbox: Arc<dyn Outbox>,
) -> Result<Arc<Pipeline>, String> {
    let registry = crate::sources::registry()?;
    for id in settings.instance.sources.keys() {
        if !registry.iter().any(|s| &s.info().id == id) {
            return Err(format!(
                "invalid setting sources.{id}: no source with this ID"
            ));
        }
    }
    let taxonomy = Arc::new(crate::content::embedded_taxonomy()?);
    let correlator = Arc::new(Correlator::new(
        database.clone(),
        taxonomy,
        clock.clone(),
        settings.instance.correlation.grace_window,
    ));
    let temp_dir = settings.data_dir.join("tmp");
    std::fs::create_dir_all(&temp_dir)
        .map_err(|e| format!("cannot create {}: {e}", temp_dir.display()))?;
    let http = crate::sources::http_client(Some(temp_dir))?;
    let alerter: Arc<dyn HealthObserver> =
        Arc::new(Alerter::new(database.clone(), Arc::clone(&outbox)));
    for source in registry {
        let overrides = settings.instance.sources.get(&source.info().id);
        if !enabled(settings, source.as_ref()) {
            tracing::info!(source = %source.info().id, "source disabled");
            continue;
        }
        let source: Arc<dyn Source> = match overrides.and_then(|o| o.interval) {
            Some(interval) => Arc::new(WithInterval::new(source, interval)),
            None => source,
        };
        let scoped: Arc<dyn SourceHttp> = Arc::new(http.scoped(source.info().hosts.clone()));
        tokio::spawn(schedule(
            source,
            scoped,
            database.clone(),
            Arc::clone(&correlator),
            Arc::clone(&alerter),
        ));
    }
    let (store, retention, retention_clock) = (
        database.clone(),
        settings.instance.retention.clone(),
        clock.clone(),
    );
    let matcher_clock = clock;
    tokio::spawn(async move {
        loop {
            match crate::app::retention_pass(&store, retention_clock.as_ref(), &retention).await {
                Ok(()) => {}
                Err(error) => tracing::error!(error = %error, "retention pass failed"),
            }
            tokio::time::sleep(std::time::Duration::from_hours(24)).await;
        }
    });
    let scanner = Arc::new(Scanner::new(
        database.clone(),
        Arc::clone(&outbox),
        mirrors(&source_entries(settings)?),
        matcher_clock.clone(),
    ));
    let dispatcher = Arc::new(Dispatcher::new(
        database.clone(),
        outbox,
        matcher_clock.clone(),
    ));
    let matcher = Arc::new(Matcher::new(database.clone(), matcher_clock));
    let pipeline = Arc::new(Pipeline {
        correlator,
        matcher,
        scanner,
        dispatcher,
    });
    let background = Arc::clone(&pipeline);
    tokio::spawn(async move {
        loop {
            background.settle().await;
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        }
    });
    Ok(pipeline)
}

async fn retention_pass(
    store: &Database,
    clock: &dyn Clock,
    retention: &crate::config::RetentionConfig,
) -> Result<(), String> {
    let counts = cybersecurity_notify_bot_core::retention::run(
        store,
        clock.now(),
        retention.events,
        retention.dedup,
    )
    .await
    .map_err(|e| e.to_string())?;
    tracing::info!(
        payloads_expired = counts.payloads_expired,
        stories_compacted = counts.stories_compacted,
        stories_deleted = counts.stories_deleted,
        "retention pass finished"
    );
    Ok(())
}

/// A source with the operator's interval instead of its own.
struct WithInterval {
    inner: Arc<dyn Source>,
    info: SourceInfo,
}

impl WithInterval {
    fn new(inner: Arc<dyn Source>, interval: jiff::SignedDuration) -> Self {
        let mut info = inner.info().clone();
        info.interval = interval;
        Self { inner, info }
    }
}

impl Source for WithInterval {
    fn info(&self) -> &SourceInfo {
        &self.info
    }

    fn fetch<'a>(
        &'a self,
        http: &'a dyn SourceHttp,
        state: &'a mut SourceState,
    ) -> BoxFuture<'a, Result<FetchOutput, SourceError>> {
        self.inner.fetch(http, state)
    }

    fn normalize(
        &self,
        item: &RawItem,
    ) -> Result<cybersecurity_notify_bot_model::NormalizedEvent, String> {
        self.inner.normalize(item)
    }
}
