// SPDX-License-Identifier: MIT

//! The source runner with fakes at its ports (docs/architecture/plugins.md#sources,
//! docs/architecture/deduplication.md#backfill).

// The fakes implement async ports synchronously.
#![allow(clippy::unwrap_used, clippy::unused_async_trait_impl)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cybersecurity_notify_bot_core::ports::{HttpError, HttpRequest, HttpResponse, StoreError};
use cybersecurity_notify_bot_core::sources::{
    BACKFILL_DONE, BoxFuture, Download, EventSink, FAILURE_STREAK, FAILURES, FetchOutput,
    HealthObserver, LAST_ERROR, RETRY_AFTER, RawItem, Source, SourceError, SourceHttp, SourceInfo,
    SourceState, SourceStateStore, next_run, run_once, schedule, startup_spread, streak_reached,
};
use cybersecurity_notify_bot_model::NormalizedEvent;
use jiff::{SignedDuration, Timestamp};
use serde_json::json;

struct NoHttp;

impl SourceHttp for NoHttp {
    fn get(&self, _: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async { Err(HttpError::Refused("no network in tests".to_string())) })
    }

    fn download(&self, _: HttpRequest, _: u64) -> BoxFuture<'_, Result<Download, HttpError>> {
        Box::pin(async { Err(HttpError::Refused("no network in tests".to_string())) })
    }
}

/// Yields the configured items and moves a cursor, or fails.
#[derive(Clone)]
struct FakeSource {
    info: SourceInfo,
    items: Vec<RawItem>,
    fail: bool,
    withdrawn: Vec<String>,
}

impl Source for FakeSource {
    fn info(&self) -> &SourceInfo {
        &self.info
    }

    fn fetch<'a>(
        &'a self,
        _: &'a dyn SourceHttp,
        state: &'a mut SourceState,
    ) -> BoxFuture<'a, Result<FetchOutput, SourceError>> {
        Box::pin(async move {
            state.insert("cursor".to_string(), "next".to_string());
            if self.fail {
                Err(SourceError::Response("HTTP 503".to_string()))
            } else {
                let mut output = FetchOutput::items(self.items.clone());
                output.withdrawn.clone_from(&self.withdrawn);
                Ok(output)
            }
        })
    }

    fn normalize(&self, item: &RawItem) -> Result<NormalizedEvent, String> {
        serde_json::from_value(item.data.clone()).map_err(|e| e.to_string())
    }
}

#[derive(Default)]
struct Memory {
    state: Mutex<HashMap<String, SourceState>>,
    ingested: Mutex<Vec<(usize, bool)>>,
    withdrawn: Mutex<Vec<String>>,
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

impl EventSink for Memory {
    async fn ingest(
        &self,
        _: &SourceInfo,
        events: Vec<NormalizedEvent>,
        backfill: bool,
    ) -> Result<usize, StoreError> {
        self.ingested.lock().unwrap().push((events.len(), backfill));
        Ok(events.len())
    }

    async fn withdraw(&self, _: &SourceInfo, items: Vec<String>) -> Result<usize, StoreError> {
        let count = items.len();
        self.withdrawn.lock().unwrap().extend(items);
        Ok(count)
    }
}

fn info() -> SourceInfo {
    SourceInfo {
        id: "fake".to_string(),
        name: "Fake".to_string(),
        interval: SignedDuration::from_mins(30),
        mirror: false,
        ecosystems: Vec::new(),
        default_enabled: true,
        structured: false,
        hosts: Vec::new(),
        secret: None,
        rate: None,
    }
}

fn item(source: &str, id: &str) -> RawItem {
    RawItem {
        id: id.to_string(),
        data: json!({
            "schema_version": "1", "source": source, "source_item_id": id,
            "title": "Example advisory", "kind": "vulnerability"
        }),
    }
}

fn now(text: &str) -> Timestamp {
    text.parse().unwrap()
}

#[tokio::test]
async fn the_first_successful_run_is_a_backfill_and_later_runs_are_not() {
    let source = FakeSource {
        info: info(),
        items: vec![item("fake", "A-1")],
        fail: false,
        withdrawn: Vec::new(),
    };
    let memory = Memory::default();
    let first = run_once(
        &source,
        &NoHttp,
        &memory,
        &memory,
        now("2026-11-27T10:00:00Z"),
    )
    .await
    .unwrap();
    let second = run_once(
        &source,
        &NoHttp,
        &memory,
        &memory,
        now("2026-11-27T10:30:00Z"),
    )
    .await
    .unwrap();
    assert!(first.backfill);
    assert!(!second.backfill);
    assert_eq!(*memory.ingested.lock().unwrap(), [(1, true), (1, false)]);
}

#[tokio::test]
async fn a_failed_first_run_keeps_the_backfill_pending_and_no_cursor() {
    let failing = FakeSource {
        info: info(),
        items: Vec::new(),
        fail: true,
        withdrawn: Vec::new(),
    };
    let memory = Memory::default();
    let report = run_once(
        &failing,
        &NoHttp,
        &memory,
        &memory,
        now("2026-11-27T10:00:00Z"),
    )
    .await
    .unwrap();
    assert_eq!(
        report.error.as_deref(),
        Some("unexpected response: HTTP 503")
    );
    let state = memory.state.lock().unwrap()["fake"].clone();
    assert_eq!(state.get(FAILURES).map(String::as_str), Some("1"));
    assert_eq!(
        state.get(LAST_ERROR).map(String::as_str),
        Some("unexpected response: HTTP 503")
    );
    assert!(
        !state.contains_key("cursor"),
        "a failed fetch must not move the cursor"
    );
    assert!(!state.contains_key(BACKFILL_DONE));
    // The next successful run is still the backfill.
    let working = FakeSource {
        info: info(),
        items: vec![item("fake", "A-1")],
        fail: false,
        withdrawn: Vec::new(),
    };
    let report = run_once(
        &working,
        &NoHttp,
        &memory,
        &memory,
        now("2026-11-27T11:00:00Z"),
    )
    .await
    .unwrap();
    assert!(report.backfill);
}

#[tokio::test]
async fn invalid_items_are_dropped_without_stopping_the_run() {
    // plugins.md: invalid events are dropped and logged, and never crash the pipeline.
    let mut bad = item("fake", "A-2");
    bad.data["kind"] = json!("rumor");
    let items = vec![item("fake", "A-1"), bad, item("other-source", "A-3")];
    let source = FakeSource {
        info: info(),
        items,
        fail: false,
        withdrawn: Vec::new(),
    };
    let memory = Memory::default();
    let report = run_once(
        &source,
        &NoHttp,
        &memory,
        &memory,
        now("2026-11-27T10:00:00Z"),
    )
    .await
    .unwrap();
    assert_eq!((report.fetched, report.dropped, report.ingested), (3, 2, 1));
}

#[test]
fn failing_sources_back_off_exponentially_up_to_a_day() {
    let info = info();
    let last = "2026-11-27T10:00:00Z";
    let mut state = SourceState::new();
    assert_eq!(
        next_run(&info, &state, now(last)),
        now(last),
        "never ran: due now"
    );
    state.insert("health.last_attempt".to_string(), last.to_string());
    let cases = [
        ("0", "2026-11-27T10:30:00Z"),
        ("1", "2026-11-27T11:00:00Z"),
        ("2", "2026-11-27T12:00:00Z"),
        ("10", "2026-11-28T10:00:00Z"),
    ];
    for (failures, expected) in cases {
        state.insert(FAILURES.to_string(), failures.to_string());
        assert_eq!(
            next_run(&info, &state, now(last)),
            now(expected),
            "{failures} failures"
        );
    }
}

#[tokio::test]
async fn withdrawn_items_reported_by_a_source_are_removed() {
    let source = FakeSource {
        info: info(),
        items: Vec::new(),
        fail: false,
        withdrawn: vec!["A-1".to_string()],
    };
    let memory = Memory::default();
    run_once(
        &source,
        &NoHttp,
        &memory,
        &memory,
        now("2026-11-27T10:00:00Z"),
    )
    .await
    .unwrap();
    assert_eq!(*memory.withdrawn.lock().unwrap(), ["A-1"]);
}

#[tokio::test]
async fn admins_are_told_once_per_failure_streak() {
    // self-hosting.md#operations: at most once per failure streak.
    let failing = FakeSource {
        info: info(),
        items: Vec::new(),
        fail: true,
        withdrawn: Vec::new(),
    };
    let working = FakeSource {
        fail: false,
        items: vec![item("fake", "A-1")],
        ..failing.clone()
    };
    let memory = Memory::default();
    let mut told = Vec::new();
    for (i, source) in [
        &failing, &failing, &failing, &failing, &working, &failing, &failing, &failing,
    ]
    .into_iter()
    .enumerate()
    {
        let report = run_once(
            source,
            &NoHttp,
            &memory,
            &memory,
            now("2026-11-27T10:00:00Z"),
        )
        .await
        .unwrap();
        if streak_reached(&report) {
            told.push(i);
        }
        if i == 3 {
            assert_eq!(report.failures, 4);
        }
        if i == 4 {
            assert_eq!(report.failures, 0);
        }
    }
    assert_eq!(told, [2, 7]);
    assert_eq!(FAILURE_STREAK, 3);
}

#[test]
fn retry_after_delays_the_next_run_up_to_the_maximum_backoff() {
    // The delay is the longer of the failure backoff and what the host asked for, never more than
    // a day (plugins.md#source-context).
    let info = info();
    let last = "2026-11-27T10:00:00Z";
    let mut state = SourceState::new();
    state.insert("health.last_attempt".to_string(), last.to_string());
    state.insert(FAILURES.to_string(), "1".to_string());
    let cases = [
        // The backoff after one failure is 1 h.
        ("600", "2026-11-27T11:00:00Z"),
        ("7200", "2026-11-27T12:00:00Z"),
        ("604800", "2026-11-28T10:00:00Z"),
    ];
    for (retry_after, expected) in cases {
        state.insert(RETRY_AFTER.to_string(), retry_after.to_string());
        assert_eq!(
            next_run(&info, &state, now(last)),
            now(expected),
            "retry after {retry_after}"
        );
    }
}

/// Fails with a rate limit asking for two hours, or succeeds.
struct Limited {
    info: SourceInfo,
    limited: bool,
}

impl Source for Limited {
    fn info(&self) -> &SourceInfo {
        &self.info
    }

    fn fetch<'a>(
        &'a self,
        _: &'a dyn SourceHttp,
        _: &'a mut SourceState,
    ) -> BoxFuture<'a, Result<FetchOutput, SourceError>> {
        Box::pin(async move {
            if self.limited {
                Err(SourceError::Http(HttpError::RateLimited {
                    retry_after: Some(std::time::Duration::from_secs(7200)),
                }))
            } else {
                Ok(FetchOutput::items(Vec::new()))
            }
        })
    }

    fn normalize(&self, _: &RawItem) -> Result<NormalizedEvent, String> {
        Err("no items".to_string())
    }
}

#[tokio::test]
async fn a_rate_limited_run_fails_and_schedules_after_the_requested_delay() {
    let memory = Memory::default();
    let at = "2026-11-27T10:00:00Z";
    let limited = Limited {
        info: info(),
        limited: true,
    };
    let report = run_once(&limited, &NoHttp, &memory, &memory, now(at))
        .await
        .unwrap();
    assert_eq!(report.failures, 1, "a rate limit still counts as a failure");
    let state = memory.source_state("fake").await.unwrap();
    assert_eq!(state[RETRY_AFTER], "7200");
    assert_eq!(
        next_run(&limited.info, &state, now(at)),
        now("2026-11-27T12:00:00Z")
    );
    let ok = Limited {
        limited: false,
        ..limited
    };
    run_once(&ok, &NoHttp, &memory, &memory, now(at))
        .await
        .unwrap();
    let state = memory.source_state("fake").await.unwrap();
    assert!(!state.contains_key(RETRY_AFTER), "success clears the delay");
}

#[test]
fn startup_spread_is_stable_bounded_and_skips_mirrors() {
    let mut info = info();
    let mut spreads = Vec::new();
    for id in ["a", "b", "c", "d", "e", "f", "g", "h"] {
        info.id = id.to_string();
        let spread = startup_spread(&info);
        assert_eq!(spread, startup_spread(&info), "deterministic");
        assert!(
            spread >= SignedDuration::ZERO && spread < SignedDuration::from_mins(5),
            "{id}: {spread}"
        );
        spreads.push(spread);
    }
    spreads.sort();
    spreads.dedup();
    assert!(spreads.len() > 1, "IDs spread over the window");
    info.interval = SignedDuration::from_secs(20);
    assert!(startup_spread(&info) < SignedDuration::from_secs(20));
    info.mirror = true;
    assert_eq!(startup_spread(&info), SignedDuration::ZERO);
}

/// Records how many fetches run at once.
struct Probe {
    info: SourceInfo,
    running: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
}

impl Source for Probe {
    fn info(&self) -> &SourceInfo {
        &self.info
    }

    fn fetch<'a>(
        &'a self,
        _: &'a dyn SourceHttp,
        _: &'a mut SourceState,
    ) -> BoxFuture<'a, Result<FetchOutput, SourceError>> {
        Box::pin(async move {
            let now = self.running.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            self.running.fetch_sub(1, Ordering::SeqCst);
            Ok(FetchOutput::items(Vec::new()))
        })
    }

    fn normalize(&self, _: &RawItem) -> Result<NormalizedEvent, String> {
        Err("no items".to_string())
    }
}

/// A store shared by every scheduled source.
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

struct Quiet;

impl HealthObserver for Quiet {
    fn source_failing<'a>(&'a self, _: &'a SourceInfo, _: u32, _: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

#[tokio::test]
async fn scheduled_sources_fetch_within_the_concurrency_limit() {
    let running = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let limit = Arc::new(tokio::sync::Semaphore::new(2));
    let store = Shared::default();
    let mut tasks = Vec::new();
    for n in 0..6 {
        let mut info = info();
        info.id = format!("probe-{n}");
        // A one-second interval leaves no startup spread, so all six are due at once.
        info.interval = SignedDuration::from_secs(1);
        let source: Arc<dyn Source> = Arc::new(Probe {
            info,
            running: running.clone(),
            peak: peak.clone(),
        });
        tasks.push(tokio::spawn(schedule(
            source,
            Arc::new(NoHttp),
            store.clone(),
            store.0.clone(),
            Arc::new(Quiet),
            limit.clone(),
            Arc::new(cybersecurity_notify_bot_core::mirror_gate::AlwaysOpen),
        )));
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    for task in tasks {
        task.abort();
    }
    assert_eq!(
        peak.load(Ordering::SeqCst),
        2,
        "six sources due at once, two permits"
    );
}

/// A gate the test opens by hand.
struct Switch(std::sync::atomic::AtomicBool);

impl cybersecurity_notify_bot_core::mirror_gate::MirrorGate for Switch {
    fn is_open<'a>(&'a self, _: &'a SourceInfo) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async { Ok(self.0.load(Ordering::SeqCst)) })
    }
}

#[tokio::test(start_paused = true)]
async fn a_mirror_held_by_its_gate_does_not_run_until_the_gate_opens() {
    let running = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let mut mirror = info();
    mirror.mirror = true;
    mirror.ecosystems = vec!["pypi".to_string()];
    let source: Arc<dyn Source> = Arc::new(Probe {
        info: mirror,
        running,
        peak: peak.clone(),
    });
    let gate = Arc::new(Switch(std::sync::atomic::AtomicBool::new(false)));
    let store = Shared::default();
    let task = tokio::spawn(schedule(
        source,
        Arc::new(NoHttp),
        store.clone(),
        store.0.clone(),
        Arc::new(Quiet),
        Arc::new(tokio::sync::Semaphore::new(1)),
        gate.clone(),
    ));
    // Several rechecks pass with the gate closed: nothing runs and no state is written.
    tokio::time::sleep(cybersecurity_notify_bot_core::sources::GATE_RECHECK * 5).await;
    assert_eq!(peak.load(Ordering::SeqCst), 0, "held back");
    assert!(store.0.source_state("fake").await.unwrap().is_empty());
    // The first inventory entry of the ecosystem arrives: the next recheck lets it run.
    gate.0.store(true, Ordering::SeqCst);
    tokio::time::sleep(cybersecurity_notify_bot_core::sources::GATE_RECHECK * 2).await;
    assert_eq!(peak.load(Ordering::SeqCst), 1, "runs once the gate opens");
    assert!(
        store
            .0
            .source_state("fake")
            .await
            .unwrap()
            .contains_key(BACKFILL_DONE)
    );
    task.abort();
}
