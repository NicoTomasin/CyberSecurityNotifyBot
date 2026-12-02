// SPDX-License-Identifier: MIT

//! The enricher runner with fakes at its ports: scheduling, health, and failure isolation
//! (docs/architecture/plugins.md#enrichers).

#![allow(clippy::unwrap_used, clippy::unused_async_trait_impl)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cybersecurity_notify_bot_core::enrichers::{
    EnrichInput, Enricher, Enrichment, EnrichmentLookup, EnrichmentStore, EpssScore, ScoreBatches,
    enrich, run_once, schedule,
};
use cybersecurity_notify_bot_core::ports::{HttpError, HttpRequest, HttpResponse, StoreError};
use cybersecurity_notify_bot_core::sources::{
    BACKFILL_DONE, BoxFuture, Download, FAILURES, HealthObserver, ITEMS, LAST_ERROR, LAST_SUCCESS,
    SourceError, SourceHttp, SourceInfo, SourceState, SourceStateStore,
};
use jiff::SignedDuration;

struct NoHttp;

impl SourceHttp for NoHttp {
    fn get(&self, _: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async { Err(HttpError::Refused("no network in tests".to_string())) })
    }

    fn download(&self, _: HttpRequest, _: u64) -> BoxFuture<'_, Result<Download, HttpError>> {
        Box::pin(async { Err(HttpError::Refused("no network in tests".to_string())) })
    }
}

fn info() -> SourceInfo {
    SourceInfo {
        id: "scores".to_string(),
        name: "Scores".to_string(),
        interval: SignedDuration::from_secs(1),
        mirror: false,
        ecosystems: Vec::new(),
        default_enabled: true,
        structured: false,
        hosts: vec!["example.org".to_string()],
        secret: None,
        rate: None,
    }
}

/// Yields two rows in two batches, or fails.
struct Fake {
    info: SourceInfo,
    fail: bool,
    fetches: AtomicUsize,
}

impl Enricher for Fake {
    fn info(&self) -> &SourceInfo {
        &self.info
    }

    fn fetch<'a>(
        &'a self,
        _: &'a dyn SourceHttp,
        state: &'a mut SourceState,
    ) -> BoxFuture<'a, Result<ScoreBatches, SourceError>> {
        Box::pin(async move {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            state.insert("http.etag".to_string(), "\"v1\"".to_string());
            if self.fail {
                return Err(SourceError::Response("HTTP 503".to_string()));
            }
            let row = |cve: &str| EpssScore {
                cve: cve.to_string(),
                score: 0.5,
                percentile: 0.6,
            };
            Ok(Box::new(
                vec![
                    Ok(vec![row("CVE-2024-0001")]),
                    Ok(vec![row("CVE-2024-0002")]),
                ]
                .into_iter(),
            ) as ScoreBatches)
        })
    }

    fn enrich(
        &self,
        story: &EnrichInput<'_>,
        data: &mut dyn EnrichmentLookup,
    ) -> Result<Enrichment, StoreError> {
        let cve = story.identifiers.iter().find(|(k, _)| k == "cve");
        Ok(Enrichment {
            epss: match cve {
                Some((_, value)) => data.epss(value)?,
                None => None,
            },
        })
    }
}

#[derive(Default)]
struct Memory {
    state: Mutex<HashMap<String, SourceState>>,
    rows: Mutex<Vec<EpssScore>>,
    applied: AtomicUsize,
}

impl SourceStateStore for Memory {
    async fn source_state(&self, source: &str) -> Result<SourceState, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .get(source)
            .cloned()
            .unwrap_or_default())
    }

    async fn save_source_state(&self, source: &str, state: &SourceState) -> Result<(), StoreError> {
        self.state
            .lock()
            .unwrap()
            .insert(source.to_string(), state.clone());
        Ok(())
    }
}

impl EnrichmentStore for Memory {
    async fn store_epss(&self, batch: Vec<EpssScore>) -> Result<usize, StoreError> {
        let count = batch.len();
        self.rows.lock().unwrap().extend(batch);
        Ok(count)
    }

    async fn apply_epss(&self) -> Result<usize, StoreError> {
        self.applied.fetch_add(1, Ordering::SeqCst);
        Ok(3)
    }
}

/// Both ports over one memory, as the database is both in production.
#[derive(Clone, Default)]
struct Shared(Arc<Memory>);

impl SourceStateStore for Shared {
    async fn source_state(&self, source: &str) -> Result<SourceState, StoreError> {
        self.0.source_state(source).await
    }

    async fn save_source_state(&self, source: &str, state: &SourceState) -> Result<(), StoreError> {
        self.0.save_source_state(source, state).await
    }
}

struct CountAlerts(AtomicUsize);

impl HealthObserver for CountAlerts {
    fn source_failing<'a>(&'a self, _: &'a SourceInfo, _: u32, _: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.0.fetch_add(1, Ordering::SeqCst);
        })
    }
}

#[tokio::test]
async fn a_run_stores_every_batch_applies_it_and_records_health() {
    let enricher = Fake {
        info: info(),
        fail: false,
        fetches: AtomicUsize::new(0),
    };
    let memory = Memory::default();
    let report = run_once(
        &enricher,
        &NoHttp,
        &memory,
        &memory,
        "2026-12-01T12:00:00Z".parse().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        (report.fetched, report.ingested, report.error),
        (2, 3, None)
    );
    assert_eq!(memory.rows.lock().unwrap().len(), 2);
    assert_eq!(memory.applied.load(Ordering::SeqCst), 1);
    let state = memory.source_state("scores").await.unwrap();
    assert_eq!(state[LAST_SUCCESS], "2026-12-01T12:00:00Z");
    assert_eq!(state[FAILURES], "0");
    assert_eq!(state[ITEMS], "3");
    assert_eq!(state[BACKFILL_DONE], "true");
    assert_eq!(state["http.etag"], "\"v1\"");
}

#[tokio::test]
async fn a_failed_run_stores_nothing_and_keeps_the_previous_validators() {
    let enricher = Fake {
        info: info(),
        fail: true,
        fetches: AtomicUsize::new(0),
    };
    let memory = Memory::default();
    let report = run_once(
        &enricher,
        &NoHttp,
        &memory,
        &memory,
        "2026-12-01T12:00:00Z".parse().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(report.failures, 1);
    assert!(memory.rows.lock().unwrap().is_empty());
    assert_eq!(memory.applied.load(Ordering::SeqCst), 0);
    let state = memory.source_state("scores").await.unwrap();
    assert!(state[LAST_ERROR].contains("HTTP 503"));
    assert_eq!(state[FAILURES], "1");
    assert!(
        !state.contains_key("http.etag"),
        "validators of a failed run are not kept, so the next run downloads again"
    );
}

#[tokio::test(start_paused = true)]
async fn a_failing_enricher_backs_off_and_admins_hear_once_per_streak() {
    let enricher = Arc::new(Fake {
        info: info(),
        fail: true,
        fetches: AtomicUsize::new(0),
    });
    let store = Shared::default();
    let alerts = Arc::new(CountAlerts(AtomicUsize::new(0)));
    let task = tokio::spawn(schedule(
        enricher.clone(),
        Arc::new(NoHttp),
        store.clone(),
        store.0.clone(),
        alerts.clone(),
        Arc::new(tokio::sync::Semaphore::new(1)),
    ));
    // Attempts back off 1s, 2s, 4s, ...: the third failure comes within a minute, and a long wait
    // adds more failures but no second alert.
    tokio::time::sleep(std::time::Duration::from_mins(1)).await;
    tokio::time::sleep(std::time::Duration::from_hours(2)).await;
    task.abort();
    assert!(enricher.fetches.load(Ordering::SeqCst) > 3);
    assert_eq!(alerts.0.load(Ordering::SeqCst), 1);
}

#[test]
fn enrichers_are_merged_with_the_first_value_winning() {
    struct Table;
    impl EnrichmentLookup for Table {
        fn epss(&mut self, cve: &str) -> Result<Option<(f64, f64)>, StoreError> {
            Ok((cve == "CVE-2024-0001").then_some((0.4, 0.8)))
        }
    }
    let enrichers: Vec<Arc<dyn Enricher>> = vec![
        Arc::new(Fake {
            info: info(),
            fail: false,
            fetches: AtomicUsize::new(0),
        }),
        Arc::new(Fake {
            info: info(),
            fail: false,
            fetches: AtomicUsize::new(0),
        }),
    ];
    let ids = vec![("cve".to_string(), "CVE-2024-0001".to_string())];
    let merged = enrich(&enrichers, &EnrichInput { identifiers: &ids }, &mut Table).unwrap();
    assert_eq!(merged.epss, Some((0.4, 0.8)));
    let none = enrich(&enrichers, &EnrichInput { identifiers: &[] }, &mut Table).unwrap();
    assert_eq!(none, Enrichment::default());
}
