// SPDX-License-Identifier: MIT

//! Sources: the contract, the normalizer, and the runner that keeps state, backfills on the first
//! synchronization, tracks health, and backs off on failures
//! (docs/architecture/plugins.md#sources, docs/architecture/deduplication.md#backfill).

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use cybersecurity_notify_bot_model::{
    NormalizedEvent, PluginKind, RateLimit, SourceSecret, load_manifest,
};
use jiff::{SignedDuration, Timestamp};

use crate::ports::{HttpError, HttpRequest, HttpResponse, StoreError};
use crate::time::parse_duration;

/// A boxed future, for the object-safe source contract.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Persistent key/value state of a source: its cursors, plus the runner's keys under `sync.` and
/// `health.`.
pub type SourceState = BTreeMap<String, String>;

/// State key set once the first synchronization (the backfill) succeeded.
pub const BACKFILL_DONE: &str = "sync.backfill_done";
/// Health keys (docs/operations/self-hosting.md#operations).
pub const LAST_SUCCESS: &str = "health.last_success";
/// Time of the last failed run.
pub const LAST_FAILURE: &str = "health.last_failure";
/// Message of the last failure.
pub const LAST_ERROR: &str = "health.last_error";
/// Time of the last attempt, successful or not.
pub const LAST_ATTEMPT: &str = "health.last_attempt";
/// Consecutive failed runs.
pub const FAILURES: &str = "health.failures";
/// Seconds the host asked to wait (`Retry-After`) after the last failed run; absent otherwise.
pub const RETRY_AFTER: &str = "health.retry_after";
/// Events accepted since the source was first run.
pub const ITEMS: &str = "health.items";

/// Consecutive failed runs after which admins are told, once per streak
/// (docs/operations/self-hosting.md#operations).
pub const FAILURE_STREAK: u32 = 3;

/// Longest delay between attempts while a source keeps failing.
pub const MAX_BACKOFF: SignedDuration = SignedDuration::from_hours(24);

/// Source runs that fetch at the same time; the rest wait for a permit
/// (docs/architecture/plugins.md#source-context).
pub const FETCH_CONCURRENCY: usize = 4;

/// How often a mirror held back by its gate is checked again
/// (docs/architecture/inventory.md#inventory-stays-local).
pub const GATE_RECHECK: std::time::Duration = std::time::Duration::from_secs(60);

/// Longest startup spread of a source's first run.
const MAX_STARTUP_SPREAD: SignedDuration = SignedDuration::from_mins(5);

/// One raw item, as fetched; `normalize` turns it into one event.
#[derive(Debug, Clone, PartialEq)]
pub struct RawItem {
    /// The item's ID within the source, used in logs.
    pub id: String,
    /// The item's data.
    pub data: serde_json::Value,
}

/// What the runner needs to know about a source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceInfo {
    /// Source ID; the `source` of its events.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Time between runs.
    pub interval: SignedDuration,
    /// Whether the source mirrors a whole database (exempt from retention).
    pub mirror: bool,
    /// Purl types a mirror covers (`npm`); its first synchronization defers initial scans of
    /// entries of those types (docs/architecture/inventory.md#initial-scan-before-the-first-synchronization).
    pub ecosystems: Vec<String>,
    /// Whether it is enabled when the operator says nothing.
    pub default_enabled: bool,
    /// Whether it is a structured database (its titles win over feeds and news).
    pub structured: bool,
    /// The only hosts it may contact.
    pub hosts: Vec<String>,
    /// The API key it needs. The source never sees the value: the HTTP layer adds it to requests
    /// to `hosts` ([`crate::secret_http::SecretHttp`]).
    pub secret: Option<SourceSecret>,
    /// Request limit to its hosts, stricter than the default when set.
    pub rate: Option<RateLimit>,
}

impl SourceInfo {
    /// Builds the info of a native source from its embedded `plugin.toml`, the single source of
    /// truth for what the instance reads (docs/architecture/plugins.md#plugin-manifest).
    /// `id` is the plugin's directory name under `plugins/sources/`.
    pub fn from_manifest(id: &str, text: &str, structured: bool) -> Result<Self, String> {
        Self::from_manifest_of_kind(PluginKind::Source, id, text, structured)
    }

    /// Like [`SourceInfo::from_manifest`], for a scheduled enricher whose manifest is under
    /// `plugins/enrichers/<id>/` (docs/architecture/plugins.md#enrichers).
    pub fn from_enricher_manifest(id: &str, text: &str) -> Result<Self, String> {
        Self::from_manifest_of_kind(PluginKind::Enricher, id, text, false)
    }

    fn from_manifest_of_kind(
        kind: PluginKind,
        id: &str,
        text: &str,
        structured: bool,
    ) -> Result<Self, String> {
        let manifest = load_manifest(kind.directory(), id, text)
            .map_err(|problems| format!("plugin manifest of `{id}`: {}", problems.join("; ")))?;
        let bad = |what: &str| format!("plugin manifest of `{id}`: {what}");
        if manifest.kind != kind {
            return Err(bad(&format!("is not a {}", kind.directory())));
        }
        let interval = manifest
            .interval
            .as_deref()
            .ok_or_else(|| bad("a scheduled plugin needs an `interval`"))
            .and_then(|text| parse_duration(text).map_err(|e| bad(&e)))?;
        let rate = manifest
            .rate
            .as_deref()
            .map(RateLimit::parse)
            .transpose()
            .map_err(|e| bad(&e))?;
        Ok(Self {
            id: manifest.id,
            name: manifest.name,
            interval,
            mirror: manifest.mirror,
            ecosystems: manifest.ecosystems,
            default_enabled: manifest.default_enabled,
            structured,
            hosts: manifest.capabilities.hosts,
            secret: manifest.secret,
            rate,
        })
    }
}

/// A response body written to an anonymous temporary file, deleted when the file is closed.
#[derive(Debug)]
pub struct Download {
    /// HTTP status code.
    pub status: u16,
    /// Response headers, names in lowercase.
    pub headers: Vec<(String, String)>,
    /// The body, positioned at its start.
    pub file: std::fs::File,
    /// Body length in bytes.
    pub len: u64,
}

impl Download {
    /// The first value of header `name` (lowercase).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// HTTP as seen by a source: the shared client, restricted to the source's declared hosts.
pub trait SourceHttp: Send + Sync {
    /// Performs a `GET` request.
    fn get(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>>;

    /// Performs a `GET` request and streams the body to a temporary file, for bulk data larger
    /// than responses held in memory. `max_bytes` replaces the client's response size limit.
    fn download(
        &self,
        request: HttpRequest,
        max_bytes: u64,
    ) -> BoxFuture<'_, Result<Download, HttpError>>;
}

/// Raw items in batches, so a bulk synchronization stays within the memory budget
/// (docs/architecture/performance.md#budgets).
pub type Batches = Box<dyn Iterator<Item = Result<Vec<RawItem>, SourceError>> + Send>;

/// What a fetch produced.
pub struct FetchOutput {
    /// New or changed items, in batches. Reading a batch may block (it can read a file), so the
    /// runner reads batches off the async executor.
    pub batches: Batches,
    /// IDs (`source_item_id`) of items the source withdrew; their events are removed.
    pub withdrawn: Vec<String>,
}

impl FetchOutput {
    /// A fetch that produced one batch of items and withdrew nothing.
    pub fn items(items: Vec<RawItem>) -> Self {
        Self {
            batches: Box::new(std::iter::once(Ok(items))),
            withdrawn: Vec::new(),
        }
    }
}

/// Why a fetch failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SourceError {
    /// The HTTP request failed.
    #[error("{0}")]
    Http(#[from] HttpError),
    /// The source answered something unexpected.
    #[error("unexpected response: {0}")]
    Response(String),
}

/// The source contract (docs/architecture/plugins.md#sources).
pub trait Source: Send + Sync {
    /// Source information.
    fn info(&self) -> &SourceInfo;

    /// Fetches raw items, incrementally, keeping cursors in `state`. The runner saves `state`
    /// only after every batch was ingested.
    fn fetch<'a>(
        &'a self,
        http: &'a dyn SourceHttp,
        state: &'a mut SourceState,
    ) -> BoxFuture<'a, Result<FetchOutput, SourceError>>;

    /// Turns one raw item into one event; a pure function of the item.
    fn normalize(&self, item: &RawItem) -> Result<NormalizedEvent, String>;
}

/// Persistence for source state.
pub trait SourceStateStore: Send + Sync {
    /// The state of a source (empty if it never ran).
    fn source_state(
        &self,
        source: &str,
    ) -> impl Future<Output = Result<SourceState, StoreError>> + Send;

    /// Replaces the state of a source.
    fn save_source_state(
        &self,
        source: &str,
        state: &SourceState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// Where validated events go (the correlator).
pub trait EventSink: Send + Sync {
    /// Ingests events of one run. Returns how many were new or changed.
    fn ingest(
        &self,
        source: &SourceInfo,
        events: Vec<NormalizedEvent>,
        backfill: bool,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send;

    /// Removes the events of items a source withdrew, and stories left without events. Returns
    /// how many events were removed.
    fn withdraw(
        &self,
        source: &SourceInfo,
        items: Vec<String>,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send;
}

/// Normalizes and validates raw items. Invalid items are dropped and logged; they never stop the
/// run (docs/architecture/plugins.md#sources). Returns the valid events and the number dropped.
pub fn normalize_items(source: &dyn Source, items: &[RawItem]) -> (Vec<NormalizedEvent>, usize) {
    let id = &source.info().id;
    let mut events = Vec::with_capacity(items.len());
    let mut dropped = 0;
    for item in items {
        let event = source.normalize(item).and_then(|event| {
            if &event.source != id {
                return Err(format!("event source `{}` is not `{id}`", event.source));
            }
            event.validate().map_err(|e| e.to_string())?;
            Ok(event)
        });
        match event {
            Ok(event) => events.push(event),
            Err(reason) => {
                dropped += 1;
                tracing::warn!(source = %id, item = %item.id, reason = %reason, "item dropped");
            }
        }
    }
    (events, dropped)
}

/// When a source should run next: one interval after the last attempt, doubled for every
/// consecutive failure, or the delay the host asked for with `Retry-After` when that is longer,
/// never more than [`MAX_BACKOFF`]. A source that never ran is due now.
pub fn next_run(info: &SourceInfo, state: &SourceState, now: Timestamp) -> Timestamp {
    let Some(last) = state
        .get(LAST_ATTEMPT)
        .and_then(|t| t.parse::<Timestamp>().ok())
    else {
        return now;
    };
    let failures: u32 = state
        .get(FAILURES)
        .and_then(|f| f.parse().ok())
        .unwrap_or(0);
    let factor = 2_i32.saturating_pow(failures.min(16));
    let delay = info
        .interval
        .checked_mul(factor)
        .map_or(MAX_BACKOFF, |d| d.min(MAX_BACKOFF));
    let delay = if failures == 0 { info.interval } else { delay };
    let requested = state
        .get(RETRY_AFTER)
        .and_then(|s| s.parse::<i64>().ok())
        .map_or(SignedDuration::ZERO, SignedDuration::from_secs);
    let delay = delay.max(requested.min(MAX_BACKOFF));
    last.checked_add(delay).unwrap_or(now)
}

/// How long the first run of a source waits after startup, so sources do not all fetch at
/// once: a stable hash of the ID, modulo the shorter of the interval and five minutes. Mirrors
/// run at once, because their backfill gates other work.
pub fn startup_spread(info: &SourceInfo) -> SignedDuration {
    if info.mirror {
        return SignedDuration::ZERO;
    }
    let window = info.interval.min(MAX_STARTUP_SPREAD).as_secs();
    if window <= 0 {
        return SignedDuration::ZERO;
    }
    // FNV-1a: stable across releases, unlike the standard hasher.
    let hash = info.id.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    SignedDuration::from_secs(i64::try_from(hash % window.unsigned_abs()).unwrap_or(0))
}

/// Result of one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReport {
    /// Whether the run was the backfill.
    pub backfill: bool,
    /// Items fetched.
    pub fetched: usize,
    /// Items dropped by normalization or validation.
    pub dropped: usize,
    /// Events the sink accepted as new or changed.
    pub ingested: usize,
    /// The failure, if the run failed.
    pub error: Option<String>,
    /// Consecutive failed runs after this one (0 when it succeeded).
    pub failures: u32,
}

/// Runs a source once: fetch, normalize, validate, ingest, and record state and health. A failure
/// is recorded and reported, never propagated to other sources.
pub async fn run_once<St, Sk>(
    source: &dyn Source,
    http: &dyn SourceHttp,
    store: &St,
    sink: &Sk,
    now: Timestamp,
) -> Result<RunReport, StoreError>
where
    St: SourceStateStore,
    Sk: EventSink,
{
    let info = source.info();
    let mut state = store.source_state(&info.id).await?;
    let backfill = !state.contains_key(BACKFILL_DONE);
    let mut cursors = state.clone();
    let outcome = source.fetch(http, &mut cursors).await;
    // The runner's own keys come from `state`; cursors only from a successful fetch.
    let mut report = RunReport {
        backfill,
        fetched: 0,
        dropped: 0,
        ingested: 0,
        error: None,
        failures: 0,
    };
    state.insert(LAST_ATTEMPT.to_string(), now.to_string());
    let outcome = match outcome {
        Ok(output) => ingest_batches(source, sink, output, backfill, &mut report).await?,
        Err(error) => Err(error),
    };
    match outcome {
        Ok(()) => record_success(&mut state, cursors, now, report.ingested),
        Err(error) => record_failure(&mut state, &mut report, &error, now),
    }
    store.save_source_state(&info.id, &state).await?;
    Ok(report)
}

/// Records a failed run in `state` and `report`: the failure streak, the last error, and the delay
/// the host asked for.
pub(crate) fn record_failure(
    state: &mut SourceState,
    report: &mut RunReport,
    error: &SourceError,
    now: Timestamp,
) {
    let failures: u32 = state
        .get(FAILURES)
        .and_then(|f| f.parse().ok())
        .unwrap_or(0);
    state.insert(FAILURES.to_string(), (failures + 1).to_string());
    report.failures = failures + 1;
    state.insert(LAST_FAILURE.to_string(), now.to_string());
    state.insert(LAST_ERROR.to_string(), error.to_string());
    match error {
        SourceError::Http(HttpError::RateLimited {
            retry_after: Some(delay),
        }) => {
            state.insert(RETRY_AFTER.to_string(), delay.as_secs().to_string());
        }
        _ => {
            state.remove(RETRY_AFTER);
        }
    }
    report.error = Some(error.to_string());
}

/// Records a successful run in `state`: the new cursors, the item count, and the health keys.
pub(crate) fn record_success(
    state: &mut SourceState,
    cursors: SourceState,
    now: Timestamp,
    ingested: usize,
) {
    for (key, value) in cursors {
        if !key.starts_with("sync.") && !key.starts_with("health.") {
            state.insert(key, value);
        }
    }
    let total: usize = state.get(ITEMS).and_then(|n| n.parse().ok()).unwrap_or(0);
    state.insert(ITEMS.to_string(), (total + ingested).to_string());
    state.insert(LAST_SUCCESS.to_string(), now.to_string());
    state.insert(FAILURES.to_string(), "0".to_string());
    state.remove(RETRY_AFTER);
    state.insert(BACKFILL_DONE.to_string(), "true".to_string());
}

/// Reads the batches of a fetch off the async executor, normalizing, validating, and ingesting
/// each one, then removes withdrawn items. A source error stops the run; a storage error is
/// returned as such.
async fn ingest_batches<Sk: EventSink>(
    source: &dyn Source,
    sink: &Sk,
    output: FetchOutput,
    backfill: bool,
    report: &mut RunReport,
) -> Result<Result<(), SourceError>, StoreError> {
    let info = source.info();
    let mut batches = Some(output.batches);
    loop {
        let Some(mut iterator) = batches.take() else {
            break;
        };
        let (iterator, next) = tokio::task::spawn_blocking(move || {
            let next = iterator.next();
            (iterator, next)
        })
        .await
        .map_err(|e| StoreError(format!("batch reader failed: {e}")))?;
        let items = match next {
            None => break,
            Some(Err(error)) => return Ok(Err(error)),
            Some(Ok(items)) => items,
        };
        batches = Some(iterator);
        let (events, dropped) = normalize_items(source, &items);
        report.fetched += items.len();
        report.dropped += dropped;
        report.ingested += sink.ingest(info, events, backfill).await?;
    }
    if !output.withdrawn.is_empty() {
        let removed = sink.withdraw(info, output.withdrawn).await?;
        tracing::info!(source = %info.id, removed, "withdrawn items removed");
    }
    Ok(Ok(()))
}

/// Told when a source's consecutive failures reach [`FAILURE_STREAK`], once per streak.
pub trait HealthObserver: Send + Sync {
    /// `source` failed `failures` times in a row; `error` is the last failure.
    fn source_failing<'a>(
        &'a self,
        source: &'a SourceInfo,
        failures: u32,
        error: &'a str,
    ) -> BoxFuture<'a, ()>;
}

/// Whether a run ends a streak of exactly [`FAILURE_STREAK`] failures, the one moment admins are
/// told about it.
pub fn streak_reached(report: &RunReport) -> bool {
    report.failures == FAILURE_STREAK
}

/// Sleeps until `info` is due: its startup spread before the first run, else one interval after
/// the last attempt with the failure backoff.
pub(crate) async fn wait_until_due<St: SourceStateStore>(info: &SourceInfo, store: &St) {
    let now = Timestamp::now();
    let wait = match store.source_state(&info.id).await {
        Ok(state) if !state.contains_key(LAST_ATTEMPT) => startup_spread(info),
        Ok(state) => next_run(info, &state, now).duration_since(now),
        Err(error) => {
            tracing::error!(source = %info.id, error = %error, "cannot read source state");
            SignedDuration::from_mins(1)
        }
    };
    if let Ok(wait) = std::time::Duration::try_from(wait) {
        tokio::time::sleep(wait).await;
    }
}

/// Runs a source forever on its schedule, in real time: sources never follow the console's
/// development clock (docs/engineering/local-development.md#console-platform). A failure is
/// recorded and backed off; it never affects other sources. At most [`FETCH_CONCURRENCY`] runs
/// fetch at once (`limit` is shared by every scheduled source), and a source's first run waits for
/// its [`startup_spread`]. A mirror whose `gate` is closed waits, checking again every
/// [`GATE_RECHECK`], and runs as soon as it opens.
pub async fn schedule<St, Sk>(
    source: std::sync::Arc<dyn Source>,
    http: std::sync::Arc<dyn SourceHttp>,
    store: St,
    sink: std::sync::Arc<Sk>,
    observer: std::sync::Arc<dyn HealthObserver>,
    limit: std::sync::Arc<tokio::sync::Semaphore>,
    gate: std::sync::Arc<dyn crate::mirror_gate::MirrorGate>,
) where
    St: SourceStateStore,
    Sk: EventSink,
{
    let info = source.info().clone();
    loop {
        wait_until_due(&info, &store).await;
        // A held-back mirror is re-checked often, so it starts soon after the first entry of its
        // ecosystem arrives; it then runs at once, as its schedule is already due.
        loop {
            match gate.is_open(&info).await {
                Ok(true) => break,
                Ok(false) => {}
                Err(error) => {
                    tracing::error!(source = %info.id, error = %error, "cannot check the mirror gate");
                }
            }
            tokio::time::sleep(GATE_RECHECK).await;
        }
        let Ok(permit) = limit.acquire().await else {
            return;
        };
        let outcome = run_once(
            source.as_ref(),
            http.as_ref(),
            &store,
            sink.as_ref(),
            Timestamp::now(),
        )
        .await;
        drop(permit);
        match outcome {
            Ok(report) if report.error.is_none() => tracing::info!(
                source = %info.id,
                backfill = report.backfill,
                fetched = report.fetched,
                dropped = report.dropped,
                ingested = report.ingested,
                "source run finished"
            ),
            Ok(report) => {
                let error = report.error.as_deref().unwrap_or_default();
                tracing::warn!(
                    source = %info.id,
                    failures = report.failures,
                    error,
                    "source run failed"
                );
                if streak_reached(&report) {
                    observer.source_failing(&info, report.failures, error).await;
                }
            }
            Err(error) => {
                tracing::error!(source = %info.id, error = %error, "source run could not be recorded");
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            }
        }
    }
}
