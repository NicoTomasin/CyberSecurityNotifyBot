// SPDX-License-Identifier: MIT

//! The EPSS enricher end to end over real SQLite with the real migrations: the daily dataset is
//! synchronized from the recorded fixture, stories get their score, and the matcher is asked to
//! look again only when the score moved enough (docs/architecture/plugins.md#enrichers,
//! docs/architecture/deduplication.md#update-notices). Expected scores were read by hand from
//! `plugins/enrichers/first-epss/fixtures/README.md`'s dataset rows.

#![allow(clippy::unwrap_used, clippy::unused_async_trait_impl)]

use std::sync::{Arc, Mutex};

use cybersecurity_notify_bot_core::correlation::Correlator;
use cybersecurity_notify_bot_core::enrichers::{self, Enricher};
use cybersecurity_notify_bot_core::ports::{Clock, HttpError, HttpRequest, HttpResponse};
use cybersecurity_notify_bot_core::sources::{
    BoxFuture, Download, FAILURES, LAST_ERROR, LAST_SUCCESS, SourceHttp, SourceStateStore,
};
use cybersecurity_notify_bot_core::taxonomy::Taxonomy;
use cybersecurity_notify_bot_enricher_first_epss::EpssEnricher;
use cybersecurity_notify_bot_storage::{Database, OpenOptions};
use jiff::{SignedDuration, Timestamp};
use serde_json::json;

const DATASET: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../plugins/enrichers/first-epss/fixtures/response-0.body"
);

struct TestClock(Mutex<Timestamp>);

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        *self.0.lock().unwrap()
    }
}

/// Serves the recorded dataset with `status`, counting downloads.
struct Dataset {
    status: u16,
    downloads: Mutex<usize>,
}

impl Dataset {
    fn new(status: u16) -> Self {
        Self {
            status,
            downloads: Mutex::new(0),
        }
    }
}

impl SourceHttp for Dataset {
    fn get(&self, _: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async { Err(HttpError::Refused("enrichers download in bulk".to_string())) })
    }

    fn download(&self, _: HttpRequest, _: u64) -> BoxFuture<'_, Result<Download, HttpError>> {
        Box::pin(async move {
            *self.downloads.lock().unwrap() += 1;
            let file = std::fs::File::open(DATASET).unwrap();
            let len = file.metadata().unwrap().len();
            Ok(Download {
                status: self.status,
                headers: vec![("etag".to_string(), "\"day-1\"".to_string())],
                file,
                len,
            })
        })
    }
}

struct Instance {
    db: Database,
    correlator: Correlator<Database>,
    enricher: Arc<dyn Enricher>,
    _dir: tempfile::TempDir,
}

impl Instance {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let options = OpenOptions {
            path: dir.path().join("db.sqlite3"),
            backup_dir: dir.path().join("backups"),
            now: "2026-12-01T12:00:00Z".parse().unwrap(),
            readers: 2,
        };
        let db = Database::open(&options).unwrap().0;
        let clock = Arc::new(TestClock(Mutex::new(
            "2026-12-01T12:00:00Z".parse().unwrap(),
        )));
        let enricher: Arc<dyn Enricher> = Arc::new(EpssEnricher::new().unwrap());
        let correlator = Correlator::new(
            db.clone(),
            Arc::new(Taxonomy::default()),
            clock,
            SignedDuration::from_mins(5),
        )
        .with_enrichers(vec![Arc::clone(&enricher)]);
        Self {
            db,
            correlator,
            enricher,
            _dir: dir,
        }
    }

    async fn ingest(&self, item: &str, cves: &[&str], backfill: bool) {
        let event = json!({
            "schema_version": "1", "source": "osv", "source_item_id": item,
            "title": item, "kind": "vulnerability",
            "identifiers": {"cve": cves}
        });
        let event =
            cybersecurity_notify_bot_model::parse_event(event.to_string().as_bytes()).unwrap();
        self.correlator
            .ingest_events(true, false, vec![event], backfill)
            .await
            .unwrap();
    }

    async fn run(&self, http: &Dataset) -> cybersecurity_notify_bot_core::sources::RunReport {
        enrichers::run_once(
            self.enricher.as_ref(),
            http,
            &self.db,
            &self.db,
            "2026-12-01T13:00:00Z".parse().unwrap(),
        )
        .await
        .unwrap()
    }

    /// `(epss_score, epss_percentile, needs_match)` of the story of `item`.
    async fn story(&self, item: &str) -> (Option<f64>, Option<f64>, bool) {
        let item = item.to_string();
        self.db
            .read(move |conn| {
                Ok(conn.query_row(
                    "SELECT s.epss_score, s.epss_percentile, s.needs_match FROM stories s \
                     JOIN events e ON e.story_id = s.id WHERE e.source_item_id = ?1",
                    [item],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?)
            })
            .await
            .unwrap()
    }

    async fn settle(&self) {
        // Pretend the matcher processed every story.
        self.db
            .write(|tx| Ok(tx.execute("UPDATE stories SET needs_match = 0", [])?))
            .await
            .unwrap();
    }

    async fn set_score(&self, cve: &str, score: f64) {
        let sql = format!("UPDATE epss_scores SET score = {score} WHERE cve = '{cve}'");
        self.db
            .write(move |tx| Ok(tx.execute(&sql, [])?))
            .await
            .unwrap();
    }

    async fn apply(&self) -> usize {
        use cybersecurity_notify_bot_core::enrichers::EnrichmentStore;
        self.db.apply_epss().await.unwrap()
    }
}

#[tokio::test]
async fn a_run_gives_existing_stories_their_score_and_asks_the_matcher_to_look_again() {
    let i = Instance::new();
    i.ingest("a", &["CVE-2021-44228"], false).await;
    i.ingest("b", &["CVE-2014-0160", "CVE-1999-0001"], false)
        .await;
    i.ingest("c", &["CVE-2099-0001"], false).await;
    i.ingest("d", &["CVE-2017-0144"], true).await;
    i.settle().await;
    assert_eq!(i.story("a").await, (None, None, false));

    let report = i.run(&Dataset::new(200)).await;
    assert_eq!(report.error, None);
    assert_eq!(report.fetched, 10);

    // Log4Shell: 0.99999 / 1.0.
    assert_eq!(i.story("a").await, (Some(0.99999), Some(1.0), true));
    // Two CVEs: the higher score wins (Heartbleed 0.99999 over CVE-1999-0001 0.04753).
    assert_eq!(i.story("b").await, (Some(0.99999), Some(0.99997), true));
    // Absent from the dataset: left unchanged.
    assert_eq!(i.story("c").await, (None, None, false));
    // Backfilled stories get the value but are not matched again (deduplication.md#backfill).
    assert_eq!(i.story("d").await, (Some(0.9923), Some(0.99936), false));

    let state = i.db.source_state("first-epss").await.unwrap();
    assert!(state.contains_key(LAST_SUCCESS));
    assert_eq!(state.get(FAILURES).map(String::as_str), Some("0"));
    assert_eq!(
        state.get("http.etag").map(String::as_str),
        Some("\"day-1\"")
    );
}

#[tokio::test]
async fn running_twice_changes_nothing_the_second_time() {
    let i = Instance::new();
    i.ingest("a", &["CVE-2021-44228"], false).await;
    i.run(&Dataset::new(200)).await;
    i.settle().await;
    let report = i.run(&Dataset::new(200)).await;
    assert_eq!(report.ingested, 0);
    assert_eq!(i.story("a").await, (Some(0.99999), Some(1.0), false));
}

#[tokio::test]
async fn a_story_created_after_the_sync_gets_its_score_from_local_data() {
    let i = Instance::new();
    let http = Dataset::new(200);
    i.run(&http).await;
    i.ingest("new", &["CVE-2024-3094"], false).await;
    assert_eq!(i.story("new").await, (Some(0.909), Some(0.99805), true));
    assert_eq!(*http.downloads.lock().unwrap(), 1);
}

#[tokio::test]
async fn a_score_that_barely_moved_does_not_wake_the_matcher() {
    // The score is stored, but only a move of 0.01 or more is worth another look; nothing here
    // is an update notice (deduplication.md#update-notices).
    let i = Instance::new();
    i.ingest("a", &["CVE-2024-3094"], false).await;
    i.run(&Dataset::new(200)).await;
    i.settle().await;

    i.set_score("CVE-2024-3094", 0.912).await;
    assert_eq!(i.apply().await, 1);
    assert_eq!(i.story("a").await, (Some(0.912), Some(0.99805), false));

    i.set_score("CVE-2024-3094", 0.5).await;
    assert_eq!(i.apply().await, 1);
    assert_eq!(i.story("a").await, (Some(0.5), Some(0.99805), true));
}

#[tokio::test]
async fn a_failed_download_is_recorded_and_keeps_the_data_already_stored() {
    let i = Instance::new();
    i.ingest("a", &["CVE-2021-44228"], false).await;
    i.run(&Dataset::new(200)).await;

    let report = i.run(&Dataset::new(503)).await;
    assert_eq!(report.failures, 1);
    let state = i.db.source_state("first-epss").await.unwrap();
    assert_eq!(state.get(FAILURES).map(String::as_str), Some("1"));
    assert!(state[LAST_ERROR].contains("HTTP 503"));
    assert_eq!(i.story("a").await.0, Some(0.99999));
}

#[test]
fn the_manifest_declares_one_daily_bulk_download_from_one_host() {
    let enricher = EpssEnricher::new().unwrap();
    assert_eq!(enricher.info().hosts, ["epss.empiricalsecurity.com"]);
    assert_eq!(enricher.info().interval, SignedDuration::from_hours(24));
}
