// SPDX-License-Identifier: MIT

//! Wiring of the core to its adapters.

use std::collections::BTreeMap;
use std::sync::Arc;

use cybersecurity_notify_bot_conversation::{About, Conversation, I18n};
use cybersecurity_notify_bot_core::Secret;
use cybersecurity_notify_bot_core::app::Core;
use cybersecurity_notify_bot_core::correlation::Correlator;
use cybersecurity_notify_bot_core::delivery::{DispatchCounts, Dispatcher, Outbox};
use cybersecurity_notify_bot_core::enrichers::{
    self, EnrichInput, Enricher, Enrichment, EnrichmentLookup, ScoreBatches,
};
use cybersecurity_notify_bot_core::health::{Alerter, SourceEntry, mirrors};
use cybersecurity_notify_bot_core::inventory::Parser;
use cybersecurity_notify_bot_core::matching::Matcher;
use cybersecurity_notify_bot_core::mirror_gate::{InventoryGate, MirrorGate};
use cybersecurity_notify_bot_core::ports::{Clock, Random, StoreError};
use cybersecurity_notify_bot_core::scan::Scanner;
use cybersecurity_notify_bot_core::secret_http::SecretHttp;
use cybersecurity_notify_bot_core::sources::{
    BoxFuture, FetchOutput, RawItem, Source, SourceError, SourceHttp, SourceInfo, SourceState,
    schedule,
};
use cybersecurity_notify_bot_core::sources::{FETCH_CONCURRENCY, HealthObserver};
use cybersecurity_notify_bot_parser_bun::BunParser;
use cybersecurity_notify_bot_parser_cargo::CargoParser;
use cybersecurity_notify_bot_parser_dotnet::DotnetParser;
use cybersecurity_notify_bot_parser_go::GoParser;
use cybersecurity_notify_bot_parser_java::JavaParser;
use cybersecurity_notify_bot_parser_npm::NpmParser;
use cybersecurity_notify_bot_parser_php::PhpParser;
use cybersecurity_notify_bot_parser_pnpm::PnpmParser;
use cybersecurity_notify_bot_parser_python::PythonParser;
use cybersecurity_notify_bot_parser_ruby::RubyParser;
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
        Arc::new(PythonParser),
        Arc::new(CargoParser),
        Arc::new(GoParser),
        Arc::new(RubyParser),
        Arc::new(PhpParser),
        Arc::new(JavaParser),
        Arc::new(DotnetParser),
    ])
}

/// Whether a source runs, from `[sources.<id>] enabled` or its default.
fn enabled(settings: &Settings, source: &dyn Source) -> bool {
    settings.instance.source_enabled(source.info())
}

/// The environment variable of the required secret `info` declares and `secrets` lacks.
fn missing_secret<'a>(secrets: &BTreeMap<String, Secret>, info: &'a SourceInfo) -> Option<&'a str> {
    let declared = info.secret.as_ref()?;
    (declared.required && !secrets.contains_key(&declared.name)).then_some(declared.name.as_str())
}

/// The HTTP a source runs with: when it declares a secret the operator provided, the HTTP layer
/// adds it to requests, so the source never holds the value. A source with an optional secret that
/// is absent runs without injection.
fn secured_http(
    secrets: &BTreeMap<String, Secret>,
    info: &SourceInfo,
    http: Arc<dyn SourceHttp>,
) -> Arc<dyn SourceHttp> {
    let Some(declared) = &info.secret else {
        return http;
    };
    match secrets.get(&declared.name) {
        Some(value) => Arc::new(SecretHttp::new(
            http,
            value.clone(),
            declared.placement.clone(),
            declared.target_hosts(&info.hosts).to_vec(),
        )),
        None => http,
    }
}

/// Every built-in source, with whether the operator enabled it.
pub(crate) fn source_entries(settings: &Settings) -> Result<Arc<[SourceEntry]>, String> {
    let mut entries: Vec<SourceEntry> = crate::sources::registry()?
        .iter()
        .map(|s| {
            let entry = SourceEntry::new(s.info(), enabled(settings, s.as_ref()));
            match missing_secret(&settings.source_secrets, s.info()) {
                Some(name) => entry.missing_secret(name),
                None => entry,
            }
        })
        .collect();
    // Enrichers are scheduled and reported like sources.
    entries.extend(
        crate::sources::enrichers()?
            .iter()
            .map(|e| SourceEntry::new(e.info(), settings.instance.source_enabled(e.info()))),
    );
    Ok(entries.into())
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
    /// Correlates events into stories; the development console ingests through it.
    #[cfg(feature = "dev")]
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
    let enrichers = crate::sources::enrichers()?;
    for id in settings.instance.sources.keys() {
        if !registry.iter().any(|s| &s.info().id == id)
            && !enrichers.iter().any(|e| &e.info().id == id)
        {
            return Err(format!(
                "invalid setting sources.{id}: no source with this ID"
            ));
        }
    }
    let taxonomy = Arc::new(crate::content::embedded_taxonomy()?);
    let mut enabled_enrichers: Vec<Arc<dyn Enricher>> = Vec::new();
    for enricher in enrichers {
        if !settings.instance.source_enabled(enricher.info()) {
            tracing::info!(enricher = %enricher.info().id, "enricher disabled");
            continue;
        }
        enabled_enrichers.push(
            match settings
                .instance
                .sources
                .get(&enricher.info().id)
                .and_then(|o| o.interval)
            {
                Some(interval) => Arc::new(WithIntervalEnricher::new(enricher, interval)),
                None => enricher,
            },
        );
    }
    let correlator = Arc::new(
        Correlator::new(
            database.clone(),
            taxonomy,
            clock.clone(),
            settings.instance.correlation.grace_window,
        )
        .with_enrichers(enabled_enrichers.clone()),
    );
    let temp_dir = settings.data_dir.join("tmp");
    std::fs::create_dir_all(&temp_dir)
        .map_err(|e| format!("cannot create {}: {e}", temp_dir.display()))?;
    let http = crate::sources::http_client(Some(temp_dir))?;
    let alerter: Arc<dyn HealthObserver> =
        Arc::new(Alerter::new(database.clone(), Arc::clone(&outbox)));
    let mut enabled_sources: Vec<Arc<dyn Source>> = Vec::new();
    for source in registry {
        let overrides = settings.instance.sources.get(&source.info().id);
        if !enabled(settings, source.as_ref()) {
            tracing::info!(source = %source.info().id, "source disabled");
            continue;
        }
        if let Some(name) = missing_secret(&settings.source_secrets, source.info()) {
            tracing::warn!(
                source = %source.info().id,
                secret = name,
                "source not scheduled: required secret is not set"
            );
            continue;
        }
        enabled_sources.push(match overrides.and_then(|o| o.interval) {
            Some(interval) => Arc::new(WithInterval::new(source, interval)),
            None => source,
        });
    }
    // Declared rates apply before any source runs, so a host is paced by the strictest of them.
    for source in &enabled_sources {
        let info = source.info();
        if let Some(rate) = info.rate {
            http.declare_interval(&info.hosts, rate.interval());
        }
    }
    let fetch_limit = Arc::new(tokio::sync::Semaphore::new(FETCH_CONCURRENCY));
    let gate: Arc<dyn MirrorGate> = Arc::new(InventoryGate::new(database.clone()));
    for source in enabled_sources {
        let scoped: Arc<dyn SourceHttp> = secured_http(
            &settings.source_secrets,
            source.info(),
            Arc::new(http.scoped(source.info().hosts.clone())),
        );
        tokio::spawn(schedule(
            source,
            scoped,
            database.clone(),
            Arc::clone(&correlator),
            Arc::clone(&alerter),
            Arc::clone(&fetch_limit),
            Arc::clone(&gate),
        ));
    }
    for enricher in enabled_enrichers {
        let scoped: Arc<dyn SourceHttp> = Arc::new(http.scoped(enricher.info().hosts.clone()));
        tokio::spawn(enrichers::schedule(
            enricher,
            scoped,
            database.clone(),
            Arc::new(database.clone()),
            Arc::clone(&alerter),
            Arc::clone(&fetch_limit),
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
        #[cfg(feature = "dev")]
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

/// An enricher with the operator's interval instead of its own.
struct WithIntervalEnricher {
    inner: Arc<dyn Enricher>,
    info: SourceInfo,
}

impl WithIntervalEnricher {
    fn new(inner: Arc<dyn Enricher>, interval: jiff::SignedDuration) -> Self {
        let mut info = inner.info().clone();
        info.interval = interval;
        Self { inner, info }
    }
}

impl Enricher for WithIntervalEnricher {
    fn info(&self) -> &SourceInfo {
        &self.info
    }

    fn fetch<'a>(
        &'a self,
        http: &'a dyn SourceHttp,
        state: &'a mut SourceState,
    ) -> BoxFuture<'a, Result<ScoreBatches, SourceError>> {
        self.inner.fetch(http, state)
    }

    fn enrich(
        &self,
        story: &EnrichInput<'_>,
        data: &mut dyn EnrichmentLookup,
    ) -> Result<Enrichment, StoreError> {
        self.inner.enrich(story, data)
    }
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

#[cfg(test)]
mod tests {
    use cybersecurity_notify_bot_core::ports::{HttpError, HttpRequest, HttpResponse};
    use cybersecurity_notify_bot_core::sources::Download;
    use cybersecurity_notify_bot_model::{SecretPlacement, SourceSecret};

    use super::*;

    fn info(required: bool) -> SourceInfo {
        SourceInfo {
            id: "keyed".to_string(),
            name: "Keyed".to_string(),
            interval: jiff::SignedDuration::from_secs(3600),
            mirror: false,
            ecosystems: Vec::new(),
            default_enabled: true,
            structured: false,
            hosts: vec!["api.example.com".to_string()],
            rate: None,
            secret: Some(SourceSecret {
                name: "EXAMPLE_API_KEY".to_string(),
                required,
                placement: SecretPlacement::Header {
                    name: "apiKey".to_string(),
                    prefix: None,
                },
                hosts: Vec::new(),
            }),
        }
    }

    fn provided() -> BTreeMap<String, Secret> {
        BTreeMap::from([("EXAMPLE_API_KEY".to_string(), Secret::new("value"))])
    }

    /// Answers with the headers it received, one per line.
    struct Echo;

    impl SourceHttp for Echo {
        fn get(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
            Box::pin(async move {
                let headers: Vec<String> = request
                    .headers
                    .iter()
                    .map(|(n, v)| format!("{n}={v}"))
                    .collect();
                Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: headers.join("\n").into_bytes(),
                })
            })
        }

        fn download(&self, _: HttpRequest, _: u64) -> BoxFuture<'_, Result<Download, HttpError>> {
            Box::pin(async { Err(HttpError::Refused("unused".to_string())) })
        }
    }

    async fn sent_headers(http: &dyn SourceHttp) -> String {
        let request = HttpRequest {
            url: "https://api.example.com/v1".to_string(),
            headers: Vec::new(),
        };
        String::from_utf8(http.get(request).await.unwrap().body).unwrap()
    }

    #[test]
    fn only_a_required_secret_that_is_not_provided_counts_as_missing() {
        let none = BTreeMap::new();
        assert_eq!(missing_secret(&none, &info(true)), Some("EXAMPLE_API_KEY"));
        assert_eq!(missing_secret(&none, &info(false)), None);
        assert_eq!(missing_secret(&provided(), &info(true)), None);
        let mut keyless = info(true);
        keyless.secret = None;
        assert_eq!(missing_secret(&none, &keyless), None);
    }

    #[tokio::test]
    async fn a_provided_secret_is_injected_and_an_absent_optional_one_is_not() {
        let with = secured_http(&provided(), &info(false), Arc::new(Echo));
        assert_eq!(sent_headers(with.as_ref()).await, "apiKey=value");
        let without = secured_http(&BTreeMap::new(), &info(false), Arc::new(Echo));
        assert_eq!(sent_headers(without.as_ref()).await, "");
    }

    #[tokio::test]
    async fn a_scoped_secret_is_not_sent_to_the_other_declared_hosts() {
        let mut scoped = info(false);
        scoped.hosts.push("files.example.com".to_string());
        scoped.secret.as_mut().unwrap().hosts = vec!["api.example.com".to_string()];
        let http = secured_http(&provided(), &scoped, Arc::new(Echo));
        assert_eq!(sent_headers(http.as_ref()).await, "apiKey=value");
        let request = HttpRequest {
            url: "https://files.example.com/archive.zip".to_string(),
            headers: Vec::new(),
        };
        let body = http.get(request).await.unwrap().body;
        assert!(body.is_empty(), "the key must not reach files.example.com");
    }
}
