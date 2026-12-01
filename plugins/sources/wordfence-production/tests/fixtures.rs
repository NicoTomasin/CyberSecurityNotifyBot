// SPDX-License-Identifier: MIT

//! The Wordfence source against a hand-built fixture (fixtures/README.md). Expected values were
//! read by hand from the fixture.

#![allow(clippy::unwrap_used)]

use std::sync::Mutex;

use cybersecurity_notify_bot_core::ports::{HttpError, HttpRequest, HttpResponse};
use cybersecurity_notify_bot_core::sources::{
    BoxFuture, Download, FetchOutput, RawItem, Source, SourceHttp, SourceState, normalize_items,
};
use cybersecurity_notify_bot_model::{EventKind, SeverityLevel};
use cybersecurity_notify_bot_source_wordfence_production::{FEED_URL, WordfenceSource};

const BODY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/response-0.body");

/// Serves the feed, or `304` when the request carries the expected validator.
struct Feed {
    requests: Mutex<Vec<HttpRequest>>,
}

impl SourceHttp for Feed {
    fn get(&self, _: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async { Err(HttpError::Refused("not used".to_string())) })
    }

    fn download(&self, request: HttpRequest, _: u64) -> BoxFuture<'_, Result<Download, HttpError>> {
        Box::pin(async move {
            assert_eq!(request.url, FEED_URL);
            let conditional = request
                .headers
                .iter()
                .any(|(n, v)| n == "If-None-Match" && v == "\"wf-1\"");
            self.requests.lock().unwrap().push(request);
            let file = std::fs::File::open(BODY).unwrap();
            let len = file.metadata().unwrap().len();
            Ok(if conditional {
                Download {
                    status: 304,
                    headers: Vec::new(),
                    file: tempfile_empty(),
                    len: 0,
                }
            } else {
                Download {
                    status: 200,
                    headers: vec![("etag".to_string(), "\"wf-1\"".to_string())],
                    file,
                    len,
                }
            })
        })
    }
}

fn tempfile_empty() -> std::fs::File {
    std::fs::File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/index.json")).unwrap()
}

fn feed() -> Feed {
    Feed {
        requests: Mutex::new(Vec::new()),
    }
}

fn items(output: FetchOutput) -> Vec<RawItem> {
    output.batches.flat_map(Result::unwrap).collect()
}

#[tokio::test]
async fn the_first_run_reports_only_the_last_30_days_of_the_feed() {
    let source = WordfenceSource::new().unwrap();
    let mut state = SourceState::new();
    let items = items(source.fetch(&feed(), &mut state).await.unwrap());
    let (events, dropped) = normalize_items(&source, &items);
    assert_eq!(dropped, 0);
    let mut ids: Vec<&str> = events.iter().map(|e| e.source_item_id.as_str()).collect();
    ids.sort_unstable();
    // The 2023 record is more than 30 days before the newest one (2025-11-25).
    assert_eq!(
        ids,
        [
            "0b6f7c1e-3f1a-4c53-9a0e-6a1d2f5b9c01",
            "5d9a2e84-7c3b-41f0-8e6d-2b4c1a7f0d02",
            "c1e8f3a7-92d4-4b6a-a7c5-0e3d9b8f4a03"
        ]
    );
    // The cursor is the newest `updated` time of the whole feed.
    assert_eq!(
        state.get("cursor").map(String::as_str),
        Some("2025-11-25T08:00:00Z")
    );
}

#[tokio::test]
async fn records_become_vulnerabilities_with_namespaced_ids_cvss_and_the_affected_software() {
    let source = WordfenceSource::new().unwrap();
    let mut state = SourceState::new();
    let items = items(source.fetch(&feed(), &mut state).await.unwrap());
    let events = normalize_items(&source, &items).0;
    let plugin = events
        .iter()
        .find(|e| e.source_item_id == "0b6f7c1e-3f1a-4c53-9a0e-6a1d2f5b9c01")
        .unwrap();
    assert_eq!(plugin.kind, EventKind::Vulnerability);
    assert_eq!(plugin.identifiers.cve, ["CVE-2025-90001"]);
    assert_eq!(
        plugin.identifiers.other,
        ["wordfence:0b6f7c1e-3f1a-4c53-9a0e-6a1d2f5b9c01"]
    );
    assert_eq!(plugin.entities.technologies, ["tech:wordpress"]);
    assert!(plugin.affected.is_empty(), "no WordPress purl is invented");
    assert_eq!(plugin.severity.level, Some(SeverityLevel::Medium));
    let cvss = plugin.severity.cvss.as_ref().unwrap();
    assert_eq!((cvss.version.as_str(), cvss.score), ("3.1", 6.4));
    assert_eq!(
        plugin.published_at.unwrap().to_string(),
        "2025-11-20T00:00:00Z"
    );
    assert_eq!(
        plugin.url.as_deref(),
        Some(
            "https://www.wordfence.com/threat-intel/vulnerabilities/id/0b6f7c1e-3f1a-4c53-9a0e-6a1d2f5b9c01"
        )
    );
    assert!(
        plugin
            .links
            .contains(&"https://www.cve.org/CVERecord?id=CVE-2025-90001".to_string())
    );
    let summary = plugin.summary.as_deref().unwrap();
    assert!(
        summary.ends_with(
            "Affected: WordPress plugin Example Gallery (example-gallery) <=2.3.2, fixed in 2.3.3."
        ),
        "{summary}"
    );
    let theme = events
        .iter()
        .find(|e| e.source_item_id == "5d9a2e84-7c3b-41f0-8e6d-2b4c1a7f0d02")
        .unwrap();
    assert_eq!(theme.severity.level, Some(SeverityLevel::Critical));
    let summary = theme.summary.as_deref().unwrap();
    assert!(
        summary.contains("WordPress theme Example Theme (example-theme) >=1.0.0 <=1.4.0; "),
        "{summary}"
    );
    assert!(
        summary.contains("WordPress plugin Example Theme Companion (example-theme-companion) <1.4.0, fixed in 1.4.0."),
        "{summary}"
    );
    let core = events
        .iter()
        .find(|e| e.source_item_id == "c1e8f3a7-92d4-4b6a-a7c5-0e3d9b8f4a03")
        .unwrap();
    assert!(core.identifiers.cve.is_empty() && core.severity.cvss.is_none());
    assert!(
        core.summary
            .as_deref()
            .unwrap()
            .ends_with("Affected: WordPress core <=6.9.8, fixed in 6.9.9.")
    );
}

#[tokio::test]
async fn later_runs_report_records_updated_since_the_cursor_and_skip_an_unchanged_feed() {
    let source = WordfenceSource::new().unwrap();
    let http = feed();
    let mut state = SourceState::new();
    // After the plugin record (11-24) and the theme record (11-22), before the core record.
    state.insert("cursor".to_string(), "2025-11-24T10:00:00Z".to_string());
    let ids: Vec<String> = items(source.fetch(&http, &mut state).await.unwrap())
        .into_iter()
        .map(|i| i.id)
        .collect();
    assert_eq!(ids, ["c1e8f3a7-92d4-4b6a-a7c5-0e3d9b8f4a03"]);
    assert_eq!(
        state.get("cursor").map(String::as_str),
        Some("2025-11-25T08:00:00Z")
    );
    // The feed's validator is sent back, and `304` ends the run without reading the body.
    assert_eq!(state.get("http.etag").map(String::as_str), Some("\"wf-1\""));
    assert!(items(source.fetch(&http, &mut state).await.unwrap()).is_empty());
}
