// SPDX-License-Identifier: MIT

//! The NVD source against its recorded fixtures (fixtures/README.md). Expected values were read
//! by hand from the fixtures; tests marked "synthetic" use invented envelopes to reach cases a
//! recording cannot hold.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::sync::Mutex;

use cybersecurity_notify_bot_core::ports::{HttpError, HttpRequest, HttpResponse};
use cybersecurity_notify_bot_core::sources::{
    BoxFuture, Download, FetchOutput, RawItem, Source, SourceError, SourceHttp, SourceState,
    normalize_items,
};
use cybersecurity_notify_bot_model::{EventKind, RangeEvent, RangeType};
use cybersecurity_notify_bot_source_nvd_cves::{BASE, NvdSource, normalize};
use jiff::Timestamp;
use serde_json::{Value, json};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/");

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{DIR}{name}")).unwrap()
}

/// Serves a body per `startIndex`, recording the requested URLs.
struct Pages {
    bodies: BTreeMap<usize, Vec<u8>>,
    status: u16,
    requests: Mutex<Vec<String>>,
}

impl Pages {
    fn new(bodies: &[(usize, Vec<u8>)]) -> Self {
        Self {
            bodies: bodies.iter().cloned().collect(),
            status: 200,
            requests: Mutex::new(Vec::new()),
        }
    }

    fn recorded() -> Self {
        Self::new(&[
            (0, fixture("response-0.body")),
            (2, fixture("response-1.body")),
        ])
    }

    fn urls(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

impl SourceHttp for Pages {
    fn get(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async move {
            assert!(request.url.starts_with(BASE));
            let index: usize = request
                .url
                .rsplit("startIndex=")
                .next()
                .unwrap()
                .parse()
                .unwrap();
            self.requests.lock().unwrap().push(request.url);
            Ok(HttpResponse {
                status: self.status,
                headers: Vec::new(),
                body: self.bodies.get(&index).cloned().unwrap_or_default(),
            })
        })
    }

    fn download(&self, _: HttpRequest, _: u64) -> BoxFuture<'_, Result<Download, HttpError>> {
        Box::pin(async { Err(HttpError::Refused("not used".to_string())) })
    }
}

/// Serves the queued bodies in order, recording the requested URLs.
struct Sequence(Mutex<Vec<Vec<u8>>>, Mutex<Vec<String>>);
impl SourceHttp for Sequence {
    fn get(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async move {
            self.1.lock().unwrap().push(request.url);
            Ok(HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: self.0.lock().unwrap().remove(0),
            })
        })
    }
    fn download(&self, _: HttpRequest, _: u64) -> BoxFuture<'_, Result<Download, HttpError>> {
        Box::pin(async { Err(HttpError::Refused("not used".to_string())) })
    }
}

fn ts(text: &str) -> Timestamp {
    text.parse().unwrap()
}

fn items(output: FetchOutput) -> (Vec<RawItem>, Vec<String>) {
    let withdrawn = output.withdrawn.clone();
    (output.batches.flat_map(Result::unwrap).collect(), withdrawn)
}

const NOW: &str = "2026-12-01T14:00:00Z";

#[tokio::test]
async fn the_first_run_reads_the_last_seven_days_in_pages_and_withdraws_rejected_cves() {
    let source = NvdSource::new().unwrap();
    let http = Pages::recorded();
    let mut state = SourceState::new();
    let (raw, withdrawn) = items(source.fetch_at(&http, &mut state, ts(NOW)).await.unwrap());
    // Seven days before NOW; the second page starts after the two CVEs of the first.
    let window =
        "lastModStartDate=2026-11-24T14:00:00.000Z&lastModEndDate=2026-12-01T14:00:00.000Z";
    assert_eq!(
        http.urls(),
        [
            format!("{BASE}?{window}&resultsPerPage=2000&startIndex=0"),
            format!("{BASE}?{window}&resultsPerPage=2000&startIndex=2"),
        ]
    );
    let ids: Vec<&str> = raw.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, ["CVE-2021-44228", "CVE-2026-63304", "CVE-2026-130488"]);
    assert_eq!(withdrawn, ["CVE-2025-33851"]);
    assert_eq!(state.get("nvd.cursor").unwrap(), NOW);
    let (events, dropped) = normalize_items(&source, &raw);
    assert_eq!((events.len(), dropped), (3, 0));
}

#[tokio::test]
async fn a_later_run_continues_from_the_cursor() {
    let source = NvdSource::new().unwrap();
    let empty = br#"{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[]}"#;
    let http = Pages::new(&[(0, empty.to_vec())]);
    let mut state = SourceState::new();
    state.insert("nvd.cursor".to_string(), "2026-11-30T09:30:00Z".to_string());
    let (raw, _) = items(source.fetch_at(&http, &mut state, ts(NOW)).await.unwrap());
    assert!(raw.is_empty());
    assert_eq!(
        http.urls(),
        [format!(
            "{BASE}?lastModStartDate=2026-11-30T09:30:00.000Z&lastModEndDate=2026-12-01T14:00:00.000Z&resultsPerPage=2000&startIndex=0"
        )]
    );
    assert_eq!(state.get("nvd.cursor").unwrap(), NOW);
}

#[tokio::test]
async fn a_cursor_older_than_the_api_window_catches_up_in_steps() {
    let source = NvdSource::new().unwrap();
    let empty = br#"{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[]}"#;
    let http = Pages::new(&[(0, empty.to_vec())]);
    let mut state = SourceState::new();
    state.insert("nvd.cursor".to_string(), "2026-06-01T00:00:00Z".to_string());
    source.fetch_at(&http, &mut state, ts(NOW)).await.unwrap();
    // 120 days after the cursor, the longest window the API accepts.
    assert!(http.urls()[0].contains("lastModEndDate=2026-09-29T00:00:00.000Z"));
    assert_eq!(state.get("nvd.cursor").unwrap(), "2026-09-29T00:00:00Z");
}

#[tokio::test]
async fn a_window_with_too_many_cves_is_cut_in_half_and_the_cursor_stops_there() {
    // Synthetic: an envelope announcing more CVEs than one run keeps.
    let huge =
        json!({"resultsPerPage": 0, "startIndex": 0, "totalResults": 25000, "vulnerabilities": []});
    let small = br#"{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[]}"#;
    let source = NvdSource::new().unwrap();
    let http = Sequence(
        Mutex::new(vec![huge.to_string().into_bytes(), small.to_vec()]),
        Mutex::new(Vec::new()),
    );
    let mut state = SourceState::new();
    state.insert("nvd.cursor".to_string(), "2026-11-20T00:00:00Z".to_string());
    source.fetch_at(&http, &mut state, ts(NOW)).await.unwrap();
    let urls = http.1.lock().unwrap().clone();
    assert!(urls[0].contains("lastModEndDate=2026-12-01T14:00:00.000Z"));
    // 11 days 14 hours halved: 5 days 19 hours after the cursor.
    assert!(urls[1].contains("lastModEndDate=2026-11-25T19:00:00.000Z"));
    assert_eq!(state.get("nvd.cursor").unwrap(), "2026-11-25T19:00:00Z");
}

#[tokio::test]
async fn a_failed_request_fails_the_run_and_keeps_the_cursor() {
    let source = NvdSource::new().unwrap();
    let mut http = Pages::recorded();
    http.status = 403;
    let mut state = SourceState::new();
    state.insert("nvd.cursor".to_string(), "2026-11-30T09:30:00Z".to_string());
    let error = source
        .fetch_at(&http, &mut state, ts(NOW))
        .await
        .err()
        .unwrap();
    assert_eq!(error, SourceError::Response("HTTP 403".to_string()));
    assert_eq!(state.get("nvd.cursor").unwrap(), "2026-11-30T09:30:00Z");
}

fn recorded_events() -> Vec<cybersecurity_notify_bot_model::NormalizedEvent> {
    let source = NvdSource::new().unwrap();
    let mut raw = Vec::new();
    for name in ["response-0.body", "response-1.body"] {
        let page: Value = serde_json::from_slice(&fixture(name)).unwrap();
        for entry in page["vulnerabilities"].as_array().unwrap() {
            raw.push(RawItem {
                id: entry["cve"]["id"].as_str().unwrap().to_string(),
                data: entry["cve"].clone(),
            });
        }
    }
    // The raw CVEs are the API's own, not the slimmed ones the source keeps: normalize reads both.
    raw.iter()
        .filter(|i| i.data["vulnStatus"] != "Rejected")
        .map(|i| source.normalize(i).unwrap())
        .collect()
}

#[test]
fn a_cve_with_cpe_applicability_keeps_products_ranges_and_the_exploited_flag() {
    let events = recorded_events();
    let log4j = events
        .iter()
        .find(|e| e.source_item_id == "CVE-2021-44228")
        .unwrap();
    assert_eq!(log4j.kind, EventKind::Vulnerability);
    assert_eq!(log4j.identifiers.cve, ["CVE-2021-44228"]);
    assert_eq!(
        log4j.url.as_deref(),
        Some("https://nvd.nist.gov/vuln/detail/CVE-2021-44228")
    );
    assert!(
        log4j
            .title
            .starts_with("CVE-2021-44228: Apache Log4j2 2.0-beta9 through 2.15.0")
    );
    assert!(log4j.title.chars().count() <= 160);
    assert_eq!(
        log4j.published_at.unwrap().to_string(),
        "2021-12-10T10:15:09.143Z"
    );
    // CISA's Known Exploited catalog lists it (`cisaExploitAdd`).
    assert!(log4j.severity.exploited);
    let cvss = log4j.severity.cvss.as_ref().unwrap();
    assert_eq!((cvss.version.as_str(), cvss.score), ("3.1", 10.0));
    assert_eq!(
        cvss.vector.as_deref(),
        Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
    );
    // Five Siemens firmware products and Apache Log4j; the hardware entries are not vulnerable.
    assert_eq!(log4j.affected.len(), 6);
    let siemens = &log4j.affected[0];
    assert_eq!(
        siemens.component.cpe.as_deref(),
        Some("cpe:2.3:o:siemens:6bk1602-0aa12-0tp0_firmware:*:*:*:*:*:*:*:*")
    );
    assert_eq!(siemens.fixed, ["2.7.0"]);
    assert_eq!(
        siemens.ranges[0].events,
        [
            RangeEvent::Introduced("0".to_string()),
            RangeEvent::Fixed("2.7.0".to_string())
        ]
    );
    let apache = log4j
        .affected
        .iter()
        .find(|a| a.component.cpe.as_deref() == Some("cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*"))
        .unwrap();
    assert_eq!(apache.fixed, ["2.3.1", "2.12.2", "2.15.0"]);
    assert!(apache.ranges.iter().all(|r| r.kind == RangeType::Cpe));
    // Three ranges, plus one for the exact version 2.0 that four CPE names (update `-`, `beta9`,
    // `rc1`, `rc2`) state: they collapse into one.
    assert_eq!(apache.ranges.len(), 4);
    assert_eq!(
        apache.ranges[0].events,
        [
            RangeEvent::Introduced("2.0.1".to_string()),
            RangeEvent::Fixed("2.3.1".to_string())
        ]
    );
    assert_eq!(
        apache.ranges[3].events,
        [
            RangeEvent::Introduced("2.0".to_string()),
            RangeEvent::LastAffected("2.0".to_string())
        ]
    );
}

#[test]
fn the_newest_cvss_version_is_used_and_a_cve_without_configurations_has_no_components() {
    let events = recorded_events();
    let avideo = events
        .iter()
        .find(|e| e.source_item_id == "CVE-2026-63304")
        .unwrap();
    let cvss = avideo.severity.cvss.as_ref().unwrap();
    assert_eq!((cvss.version.as_str(), cvss.score), ("4.0", 9.2));
    assert!(avideo.affected.is_empty());
    assert!(!avideo.severity.exploited);
    assert!(
        avideo
            .summary
            .as_deref()
            .unwrap()
            .starts_with("AVideo before 29.1.0")
    );
}

#[test]
fn a_cve_awaiting_analysis_has_unknown_severity_and_a_bare_title_when_it_has_no_description() {
    let events = recorded_events();
    let received = events
        .iter()
        .find(|e| e.source_item_id == "CVE-2026-130488")
        .unwrap();
    assert!(received.severity.cvss.is_none());
    assert!(received.affected.is_empty());
    // Synthetic: a CVE with no description keeps its ID as the title.
    let bare = normalize("nvd-cves", &json!({"id": "CVE-2026-1"})).unwrap();
    assert_eq!(bare.title, "CVE-2026-1");
    assert!(bare.summary.is_none());
}

#[test]
fn malformed_cves_are_errors_not_panics() {
    // Synthetic.
    for data in [
        json!({}),
        json!({"id": 7}),
        json!({"id": "GHSA-xxxx-xxxx-xxxx"}),
        json!([]),
    ] {
        assert!(normalize("nvd-cves", &data).is_err());
    }
    // A match with a malformed CPE name is skipped, not fatal.
    let cve = normalize(
        "nvd-cves",
        &json!({"id": "CVE-2026-2", "configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": true, "criteria": "cpe:2.3:a:vendor"},
            {"vulnerable": true, "criteria": "cpe:2.3:a:v:p:-:*:*:*:*:*:*:*"},
            {"vulnerable": false, "criteria": "cpe:2.3:a:v:q:1.0:*:*:*:*:*:*:*"},
            {"vulnerable": true, "criteria": "cpe:2.3:a:v:r:1\\.0:*:*:*:*:*:*:*"}
        ]}]}]}),
    )
    .unwrap();
    assert_eq!(cve.affected.len(), 1);
    assert_eq!(
        cve.affected[0].ranges[0].events,
        [
            RangeEvent::Introduced("1.0".to_string()),
            RangeEvent::LastAffected("1.0".to_string())
        ]
    );
}

#[tokio::test]
async fn slimming_the_pages_while_parsing_does_not_change_the_events() {
    let source = NvdSource::new().unwrap();
    let http = Pages::recorded();
    let mut state = SourceState::new();
    let (raw, _) = items(source.fetch_at(&http, &mut state, ts(NOW)).await.unwrap());
    let (mut from_slim, dropped) = normalize_items(&source, &raw);
    assert_eq!(dropped, 0);
    // `recorded_events` reads the API's own records, whose references are objects, not the URLs
    // the source keeps, so only the links differ.
    for event in &mut from_slim {
        event.links.clear();
    }
    assert_eq!(from_slim, recorded_events());
}
