// SPDX-License-Identifier: MIT

//! Enrichers: plugins that add data to stories after correlation. An enricher synchronizes a bulk
//! dataset into local state on its own schedule and answers for each story from that local state,
//! never with one request per story (docs/architecture/plugins.md#enrichers).
//!
//! The runner shares its schedule, state keys, backoff, and failure alerts with sources, so
//! `/status` reports an enricher like a source.

use std::future::Future;
use std::sync::Arc;

use jiff::Timestamp;

use crate::ports::StoreError;
use crate::sources::{
    BACKFILL_DONE, BoxFuture, HealthObserver, LAST_ATTEMPT, RunReport, SourceError, SourceHttp,
    SourceInfo, SourceState, SourceStateStore, record_failure, record_success, streak_reached,
    wait_until_due,
};

/// One EPSS value of the dataset.
#[derive(Debug, Clone, PartialEq)]
pub struct EpssScore {
    /// The CVE, uppercase (`CVE-2024-3094`).
    pub cve: String,
    /// Probability of exploitation in the next 30 days, 0 to 1.
    pub score: f64,
    /// Share of all CVEs with a score at or below this one, 0 to 1.
    pub percentile: f64,
}

/// Dataset rows in batches, so a bulk synchronization stays within the memory budget
/// (docs/architecture/performance.md#budgets).
pub type ScoreBatches = Box<dyn Iterator<Item = Result<Vec<EpssScore>, SourceError>> + Send>;

/// What an enricher is told about a story: its identifiers as `(kind, value)`.
#[derive(Debug, Clone, Copy)]
pub struct EnrichInput<'a> {
    /// The story's identifiers.
    pub identifiers: &'a [(String, String)],
}

/// The fields an enricher adds: a partial severity. A field it leaves `None` is left unchanged.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Enrichment {
    /// EPSS (score, percentile).
    pub epss: Option<(f64, f64)>,
}

/// Read access to the locally synchronized enrichment data.
pub trait EnrichmentLookup {
    /// The EPSS value of `cve` (uppercase), if the dataset has it.
    fn epss(&mut self, cve: &str) -> Result<Option<(f64, f64)>, StoreError>;
}

/// The smallest EPSS score change that makes the matcher look at a story again.
pub const REMATCH_DELTA: f64 = 0.01;

/// Write access to the enrichment data, and the pass that applies it to stories.
pub trait EnrichmentStore: Send + Sync {
    /// Inserts or updates EPSS rows. Returns how many rows changed.
    fn store_epss(
        &self,
        batch: Vec<EpssScore>,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send;

    /// Applies the stored EPSS values to the stories that carry the CVEs. Stories whose score
    /// moved by at least [`REMATCH_DELTA`] (or had none) are handed to the matcher again, so
    /// `min_epss` rules see the new value; no update notice follows
    /// (docs/architecture/deduplication.md#update-notices). Returns how many stories changed.
    fn apply_epss(&self) -> impl Future<Output = Result<usize, StoreError>> + Send;
}

/// The enricher contract (docs/architecture/plugins.md#enrichers).
pub trait Enricher: Send + Sync {
    /// Enricher information; its interval is the time between dataset synchronizations.
    fn info(&self) -> &SourceInfo;

    /// Fetches the dataset, keeping validators in `state` (an unchanged dataset yields no
    /// batches). The runner saves `state` only after every batch was stored.
    fn fetch<'a>(
        &'a self,
        http: &'a dyn SourceHttp,
        state: &'a mut SourceState,
    ) -> BoxFuture<'a, Result<ScoreBatches, SourceError>>;

    /// The fields for one story, answered from local data. Idempotent; `None` fields mean the
    /// dataset knows nothing about the story.
    fn enrich(
        &self,
        story: &EnrichInput<'_>,
        data: &mut dyn EnrichmentLookup,
    ) -> Result<Enrichment, StoreError>;
}

/// Runs enrichers over a story, merging their answers (the first enricher with a value wins).
pub fn enrich(
    enrichers: &[Arc<dyn Enricher>],
    story: &EnrichInput<'_>,
    data: &mut dyn EnrichmentLookup,
) -> Result<Enrichment, StoreError> {
    let mut merged = Enrichment::default();
    for enricher in enrichers {
        let answer = enricher.enrich(story, data)?;
        merged.epss = merged.epss.or(answer.epss);
    }
    Ok(merged)
}

/// Runs an enricher once: fetch, store the dataset in batches, apply it to stories, and record
/// state and health. A failure is recorded and reported, never propagated.
pub async fn run_once<St, Es>(
    enricher: &dyn Enricher,
    http: &dyn SourceHttp,
    store: &St,
    data: &Es,
    now: Timestamp,
) -> Result<RunReport, StoreError>
where
    St: SourceStateStore,
    Es: EnrichmentStore,
{
    let info = enricher.info();
    let mut state = store.source_state(&info.id).await?;
    let mut cursors = state.clone();
    let mut report = RunReport {
        backfill: !state.contains_key(BACKFILL_DONE),
        fetched: 0,
        dropped: 0,
        ingested: 0,
        error: None,
        failures: 0,
    };
    state.insert(LAST_ATTEMPT.to_string(), now.to_string());
    let outcome = match enricher.fetch(http, &mut cursors).await {
        Ok(batches) => store_batches(data, batches, &mut report).await?,
        Err(error) => Err(error),
    };
    match outcome {
        Ok(()) => {
            // Rows are stored even when no story carries the CVE yet; stories created later get
            // the value from the correlator.
            report.ingested = data.apply_epss().await?;
            record_success(&mut state, cursors, now, report.ingested);
        }
        Err(error) => record_failure(&mut state, &mut report, &error, now),
    }
    store.save_source_state(&info.id, &state).await?;
    Ok(report)
}

/// Reads the batches off the async executor and stores each one.
async fn store_batches<Es: EnrichmentStore>(
    data: &Es,
    batches: ScoreBatches,
    report: &mut RunReport,
) -> Result<Result<(), SourceError>, StoreError> {
    let mut batches = Some(batches);
    while let Some(mut iterator) = batches.take() {
        let (iterator, next) = tokio::task::spawn_blocking(move || {
            let next = iterator.next();
            (iterator, next)
        })
        .await
        .map_err(|e| StoreError(format!("batch reader failed: {e}")))?;
        let rows = match next {
            None => break,
            Some(Err(error)) => return Ok(Err(error)),
            Some(Ok(rows)) => rows,
        };
        batches = Some(iterator);
        report.fetched += rows.len();
        data.store_epss(rows).await?;
    }
    Ok(Ok(()))
}

/// Runs an enricher forever on its schedule, in real time. A failure is recorded and backed off;
/// it never affects sources or other enrichers. It shares the fetch limit with sources.
pub async fn schedule<St, Es>(
    enricher: Arc<dyn Enricher>,
    http: Arc<dyn SourceHttp>,
    store: St,
    data: Arc<Es>,
    observer: Arc<dyn HealthObserver>,
    limit: Arc<tokio::sync::Semaphore>,
) where
    St: SourceStateStore,
    Es: EnrichmentStore,
{
    let info = enricher.info().clone();
    loop {
        wait_until_due(&info, &store).await;
        let Ok(permit) = limit.acquire().await else {
            return;
        };
        let outcome = run_once(
            enricher.as_ref(),
            http.as_ref(),
            &store,
            data.as_ref(),
            Timestamp::now(),
        )
        .await;
        drop(permit);
        match outcome {
            Ok(report) if report.error.is_none() => tracing::info!(
                enricher = %info.id,
                rows = report.fetched,
                stories_updated = report.ingested,
                "enricher run finished"
            ),
            Ok(report) => {
                let error = report.error.as_deref().unwrap_or_default();
                tracing::warn!(
                    enricher = %info.id,
                    failures = report.failures,
                    error,
                    "enricher run failed"
                );
                if streak_reached(&report) {
                    observer.source_failing(&info, report.failures, error).await;
                }
            }
            Err(error) => {
                tracing::error!(enricher = %info.id, error = %error, "enricher run could not be recorded");
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            }
        }
    }
}
