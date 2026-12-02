// SPDX-License-Identifier: MIT

//! The MSRC CVRF source against its recorded fixtures (fixtures/README.md). Expected values were
//! read by hand from the fixtures.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::sync::Mutex;

use cybersecurity_notify_bot_core::ports::{HttpError, HttpRequest, HttpResponse};
use cybersecurity_notify_bot_core::sources::{
    BoxFuture, Download, FetchOutput, RawItem, Source, SourceHttp, SourceState, normalize_items,
};
use cybersecurity_notify_bot_model::{EventKind, NormalizedEvent, SeverityLevel};
use cybersecurity_notify_bot_source_msrc_cvrf::MsrcSource;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures");
const UPDATES: &str = "https://api.msrc.microsoft.com/cvrf/v3.0/updates";
const DOCUMENT: &str = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/";

/// Serves the fixtures by URL, or the given bodies instead, and records the requests.
struct Fixtures {
    overrides: BTreeMap<String, Vec<u8>>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl Fixtures {
    fn new() -> Self {
        Self {
            overrides: BTreeMap::new(),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn with(mut self, url: &str, body: &str) -> Self {
        self.overrides
            .insert(url.to_string(), body.as_bytes().to_vec());
        self
    }

    fn body(&self, request: &HttpRequest) -> Result<Vec<u8>, HttpError> {
        self.requests.lock().unwrap().push(request.clone());
        if let Some(body) = self.overrides.get(&request.url) {
            return Ok(body.clone());
        }
        let file = match request.url.as_str() {
            UPDATES => "updates.json".to_string(),
            url => match url.strip_prefix(DOCUMENT) {
                Some(id) => format!("cvrf-{id}.json"),
                None => return Err(HttpError::Refused(format!("no fixture for {url}"))),
            },
        };
        std::fs::read(format!("{FIXTURES}/{file}"))
            .map_err(|e| HttpError::Refused(format!("{file}: {e}")))
    }

    fn requested(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.url.clone())
            .collect()
    }
}

impl SourceHttp for Fixtures {
    fn get(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async move {
            Ok(HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: self.body(&request)?,
            })
        })
    }

    fn download(&self, request: HttpRequest, _: u64) -> BoxFuture<'_, Result<Download, HttpError>> {
        Box::pin(async move {
            let body = self.body(&request)?;
            let mut file = anonymous_file();
            std::io::Write::write_all(&mut file, &body).unwrap();
            std::io::Seek::rewind(&mut file).unwrap();
            let len = body.len() as u64;
            Ok(Download {
                status: 200,
                headers: Vec::new(),
                file,
                len,
            })
        })
    }
}

/// An anonymous file: created, then unlinked, so nothing is left behind.
fn anonymous_file() -> std::fs::File {
    let path = std::env::temp_dir().join(format!(
        "msrc-cvrf-test-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    file
}

fn items(output: FetchOutput) -> Vec<RawItem> {
    output.batches.flat_map(Result::unwrap).collect()
}

async fn run(http: &Fixtures, state: &mut SourceState) -> Vec<NormalizedEvent> {
    let source = MsrcSource::new().unwrap();
    let items = items(source.fetch(http, state).await.unwrap());
    let (events, dropped) = normalize_items(&source, &items);
    assert_eq!(dropped, 0);
    events
}

fn event<'a>(events: &'a [NormalizedEvent], cve: &str) -> &'a NormalizedEvent {
    events.iter().find(|e| e.source_item_id == cve).unwrap()
}

#[tokio::test]
async fn the_first_run_reads_the_two_newest_documents_oldest_first_and_skips_advisories() {
    let http = Fixtures::new();
    let mut state = SourceState::new();
    let events = run(&http, &mut state).await;
    let ids: Vec<&str> = events.iter().map(|e| e.source_item_id.as_str()).collect();
    // October first, then November; ADV260001 is an advisory, not a CVE.
    assert_eq!(
        ids,
        [
            "CVE-2026-101899",
            "CVE-2026-96951",
            "CVE-2024-58407",
            "CVE-2026-100081",
            "CVE-2026-103645",
            "CVE-2026-124194"
        ]
    );
    assert_eq!(
        http.requested(),
        [
            UPDATES,
            "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Oct",
            "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Nov"
        ]
    );
    assert_eq!(
        state.get("cursor.2026-Nov").map(String::as_str),
        Some("2026-12-01T01:36:39Z")
    );
    assert_eq!(
        state.get("cursor.2026-Oct").map(String::as_str),
        Some("2026-12-01T01:36:08Z")
    );
    assert!(!state.contains_key("cursor.2026-Sep"));
    // Every request asks for JSON.
    for request in http.requests.lock().unwrap().iter() {
        assert!(
            request
                .headers
                .contains(&("Accept".to_string(), "application/json".to_string())),
            "{}",
            request.url
        );
    }
}

#[tokio::test]
async fn cves_carry_their_identifier_link_scores_and_exploitation() {
    let http = Fixtures::new();
    let events = run(&http, &mut SourceState::new()).await;

    let outlook = event(&events, "CVE-2026-124194");
    assert_eq!(outlook.title, "Microsoft Outlook Spoofing Vulnerability");
    assert_eq!(outlook.kind, EventKind::Vulnerability);
    assert_eq!(outlook.identifiers.cve, ["CVE-2026-124194"]);
    assert_eq!(
        outlook.url.as_deref(),
        Some("https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-124194")
    );
    assert_eq!(outlook.entities.vendors, ["vendor:microsoft"]);
    assert!(outlook.severity.exploited, "Exploited:Yes");
    let cvss = outlook.severity.cvss.as_ref().unwrap();
    assert_eq!((cvss.version.as_str(), cvss.score), ("3.1", 6.5));
    assert_eq!(outlook.severity.level, Some(SeverityLevel::Medium));
    assert_eq!(outlook.summary.as_deref(), Some("Impact: Spoofing."));
    assert_eq!(outlook.published_at, "2026-11-10T08:00:00Z".parse().ok());

    let shell = event(&events, "CVE-2026-96951");
    assert!(shell.severity.exploited);
    assert_eq!(shell.severity.level, Some(SeverityLevel::High), "Important");
    assert_eq!(shell.severity.cvss.as_ref().unwrap().score, 8.8);
    // Revised after its first publication.
    assert_eq!(shell.published_at, "2026-10-13T07:00:00Z".parse().ok());
    assert_eq!(shell.updated_at, "2026-10-26T07:00:00Z".parse().ok());

    // `Exploited:No`, and the highest of several CVSS scores (7.8, 6.0, 7.8, 7.8).
    let xen = event(&events, "CVE-2026-100081");
    assert!(!xen.severity.exploited);
    assert_eq!(xen.severity.cvss.as_ref().unwrap().score, 7.8);

    // No CVSS score at all: the Microsoft rating still gives a level.
    let qt = event(&events, "CVE-2026-103645");
    assert_eq!(qt.severity.cvss, None);
    assert_eq!(qt.severity.level, Some(SeverityLevel::Low));
}

#[tokio::test]
async fn later_runs_read_only_documents_whose_release_date_changed() {
    let http = Fixtures::new();
    let mut state = SourceState::new();
    run(&http, &mut state).await;

    // Nothing changed: only the list is requested.
    let again = Fixtures::new();
    assert!(run(&again, &mut state).await.is_empty());
    assert_eq!(again.requested(), [UPDATES]);

    // October was revised after the cursor: only October is read again.
    state.insert(
        "cursor.2026-Oct".to_string(),
        "2026-11-01T00:00:00Z".to_string(),
    );
    let revised = Fixtures::new();
    let events = run(&revised, &mut state).await;
    assert_eq!(
        revised.requested(),
        [
            UPDATES,
            "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Oct"
        ]
    );
    assert_eq!(events.len(), 2);
    assert_eq!(
        state.get("cursor.2026-Oct").map(String::as_str),
        Some("2026-12-01T01:36:08Z")
    );
}

#[tokio::test]
async fn a_failed_or_malformed_response_is_an_error_not_a_panic() {
    let source = MsrcSource::new().unwrap();
    let http = Fixtures::new().with(UPDATES, "<html>maintenance</html>");
    let error = source
        .fetch(&http, &mut SourceState::new())
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("updates is not JSON"), "{error}");

    // A document that is not CVRF fails when its batch is read.
    let http = Fixtures::new().with(&format!("{DOCUMENT}2026-Nov"), "not json");
    let output = source.fetch(&http, &mut SourceState::new()).await.unwrap();
    let results: Vec<_> = output.batches.collect();
    assert!(results.iter().any(Result::is_err));
}

#[test]
fn a_record_without_a_cve_is_rejected() {
    let error =
        cybersecurity_notify_bot_source_msrc_cvrf::normalize("msrc-cvrf", &serde_json::json!({}))
            .unwrap_err();
    assert!(error.contains("without CVE"), "{error}");
}
