// SPDX-License-Identifier: MIT

//! The delta log source against its recorded fixture (fixtures/README.md). Expected values were
//! read by hand from the fixture; tests marked "synthetic" use invented files to reach cases the
//! recording cannot hold.

#![allow(clippy::unwrap_used)]

use std::io::{Seek, Write};
use std::sync::Mutex;

use cybersecurity_notify_bot_core::ports::{HttpError, HttpRequest, HttpResponse};
use cybersecurity_notify_bot_core::sources::{
    BoxFuture, Download, FetchOutput, RawItem, Source, SourceError, SourceHttp, SourceState,
    normalize_items,
};
use cybersecurity_notify_bot_model::EventKind;
use cybersecurity_notify_bot_source_cvelist_v5_deltalog::{
    DELTA_LOG_URL, DeltaLogSource, normalize,
};
use jiff::Timestamp;
use serde_json::json;

const BODY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/response-0.body");
const NOW: &str = "2026-12-01T14:00:00Z";

/// Serves a file by download, or `304` when the request carries the expected validator.
struct Served {
    body: Vec<u8>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl Served {
    fn recorded() -> Self {
        Self::with(std::fs::read(BODY).unwrap())
    }

    fn with(body: Vec<u8>) -> Self {
        Self {
            body,
            requests: Mutex::new(Vec::new()),
        }
    }
}

impl SourceHttp for Served {
    fn get(&self, _: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async { Err(HttpError::Refused("not used".to_string())) })
    }

    fn download(&self, request: HttpRequest, _: u64) -> BoxFuture<'_, Result<Download, HttpError>> {
        Box::pin(async move {
            assert_eq!(request.url, DELTA_LOG_URL);
            let conditional = request
                .headers
                .iter()
                .any(|(n, v)| n == "If-None-Match" && v == "\"log-1\"");
            self.requests.lock().unwrap().push(request);
            let mut file = anonymous_file();
            let (status, headers) = if conditional {
                (304, Vec::new())
            } else {
                file.write_all(&self.body).unwrap();
                file.rewind().unwrap();
                (
                    200,
                    vec![
                        ("etag".to_string(), "\"log-1\"".to_string()),
                        (
                            "last-modified".to_string(),
                            "Tue, 01 Dec 2026 13:59:00 GMT".to_string(),
                        ),
                    ],
                )
            };
            let len = file.metadata().unwrap().len();
            Ok(Download {
                status,
                headers,
                file,
                len,
            })
        })
    }
}

/// An anonymous file in the system temporary directory, deleted on close.
fn anonymous_file() -> std::fs::File {
    let path = std::env::temp_dir().join(format!(
        "deltalog-test-{}-{:?}",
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

fn ts(text: &str) -> Timestamp {
    text.parse().unwrap()
}

fn items(output: FetchOutput) -> Vec<RawItem> {
    output.batches.flat_map(Result::unwrap).collect()
}

fn ids(raw: &[RawItem]) -> Vec<&str> {
    raw.iter().map(|i| i.id.as_str()).collect()
}

#[tokio::test]
async fn the_first_run_reads_the_last_day_and_sets_the_cursor_to_the_newest_delta() {
    let source = DeltaLogSource::new().unwrap();
    let mut state = SourceState::new();
    let raw = items(
        source
            .fetch_at(&Served::recorded(), &mut state, ts(NOW))
            .await
            .unwrap(),
    );
    // Newest delta first, "updated" before "new" within a delta.
    assert_eq!(
        ids(&raw),
        [
            "CVE-2026-115422",
            "CVE-2026-120654",
            "CVE-2026-108045",
            "CVE-2026-115838",
            "CVE-2026-100961",
            "CVE-2026-140588",
            "CVE-2026-137198",
            "CVE-2026-139856",
        ]
    );
    assert_eq!(
        state.get("deltalog.cursor").unwrap(),
        "2026-12-01T13:58:57.732Z"
    );
    assert_eq!(state.get("http.etag").unwrap(), "\"log-1\"");
    let (events, dropped) = normalize_items(&source, &raw);
    assert_eq!((events.len(), dropped), (8, 0));
}

#[tokio::test]
async fn the_first_run_ignores_deltas_older_than_a_day() {
    let source = DeltaLogSource::new().unwrap();
    let mut state = SourceState::new();
    // Only the newest delta (13:58:57) is within 24 hours of this time; the next is 13:52:48.
    let now = ts("2026-12-02T13:55:00Z");
    let raw = items(
        source
            .fetch_at(&Served::recorded(), &mut state, now)
            .await
            .unwrap(),
    );
    assert_eq!(ids(&raw), ["CVE-2026-115422", "CVE-2026-120654"]);
}

#[tokio::test]
async fn a_later_run_reads_only_deltas_after_the_cursor_and_sends_the_validators() {
    let source = DeltaLogSource::new().unwrap();
    let http = Served::recorded();
    let mut state = SourceState::new();
    state.insert(
        "deltalog.cursor".to_string(),
        "2026-12-01T13:50:00.000Z".to_string(),
    );
    state.insert("http.etag".to_string(), "\"old\"".to_string());
    let raw = items(source.fetch_at(&http, &mut state, ts(NOW)).await.unwrap());
    // The 13:44 delta is already seen.
    assert_eq!(raw.len(), 6);
    assert!(!ids(&raw).contains(&"CVE-2026-137198"));
    let requests = http.requests.lock().unwrap();
    assert!(
        requests[0]
            .headers
            .contains(&("If-None-Match".to_string(), "\"old\"".to_string()))
    );
}

#[tokio::test]
async fn an_unchanged_file_is_not_downloaded_again() {
    let source = DeltaLogSource::new().unwrap();
    let http = Served::recorded();
    let mut state = SourceState::new();
    state.insert("http.etag".to_string(), "\"log-1\"".to_string());
    state.insert(
        "deltalog.cursor".to_string(),
        "2026-12-01T13:58:57.732Z".to_string(),
    );
    let raw = items(source.fetch_at(&http, &mut state, ts(NOW)).await.unwrap());
    assert!(raw.is_empty());
    assert_eq!(
        state.get("deltalog.cursor").unwrap(),
        "2026-12-01T13:58:57.732Z"
    );
}

#[tokio::test]
async fn a_cve_in_several_deltas_is_emitted_once_with_its_freshest_record() {
    // Synthetic: the same CVE updated in two deltas and added in an older one.
    let entry = |id: &str, updated: &str| {
        json!({"cveId": id, "cveOrgLink": format!("https://www.cve.org/CVERecord?id={id}"),
               "githubLink": "https://example.test/x", "dateUpdated": updated})
    };
    let file = json!([
        {"fetchTime": "2026-12-01T13:00:00.000Z", "new": [],
         "updated": [entry("CVE-2026-1", "2026-12-01T12:59:00.000Z")]},
        {"fetchTime": "2026-12-01T12:00:00.000Z",
         "new": [entry("CVE-2026-1", "2026-12-01T11:00:00.000Z")],
         "updated": [entry("CVE-2026-1", "2026-12-01T11:30:00.000Z")]},
    ]);
    let source = DeltaLogSource::new().unwrap();
    let mut state = SourceState::new();
    let http = Served::with(file.to_string().into_bytes());
    let raw = items(source.fetch_at(&http, &mut state, ts(NOW)).await.unwrap());
    assert_eq!(raw.len(), 1);
    assert_eq!(raw[0].data["dateUpdated"], "2026-12-01T12:59:00.000Z");
}

#[tokio::test]
async fn a_file_that_is_not_the_delta_log_fails_the_run_and_keeps_the_cursor() {
    // Synthetic.
    let source = DeltaLogSource::new().unwrap();
    for body in [
        &b"<html>rate limited</html>"[..],
        br#"{"not":"an array"}"#,
        br#"[{"fetchTime":"yesterday","new":[],"updated":[]}]"#,
        br#"[{"fetchTime":"2026-12-01T13:00:00Z","new":[{"cveId":7}],"updated":[]}]"#,
    ] {
        let mut state = SourceState::new();
        let error = source
            .fetch_at(&Served::with(body.to_vec()), &mut state, ts(NOW))
            .await
            .err()
            .unwrap();
        assert!(matches!(error, SourceError::Response(_)), "{error:?}");
        assert!(!state.contains_key("deltalog.cursor"));
    }
}

#[test]
fn an_entry_becomes_a_vulnerability_with_the_cve_id_as_title() {
    let source = DeltaLogSource::new().unwrap();
    let item = RawItem {
        id: "CVE-2026-115422".to_string(),
        data: json!({
            "cveId": "CVE-2026-115422",
            "cveOrgLink": "https://www.cve.org/CVERecord?id=CVE-2026-115422",
            "dateUpdated": "2026-12-01T13:54:15.349Z"
        }),
    };
    let event = source.normalize(&item).unwrap();
    assert_eq!(event.source_item_id, "CVE-2026-115422");
    assert_eq!(event.title, "CVE-2026-115422");
    assert_eq!(event.kind, EventKind::Vulnerability);
    assert_eq!(event.identifiers.cve, ["CVE-2026-115422"]);
    assert_eq!(
        event.url.as_deref(),
        Some("https://www.cve.org/CVERecord?id=CVE-2026-115422")
    );
    assert_eq!(
        event.updated_at.unwrap().to_string(),
        "2026-12-01T13:54:15.349Z"
    );
    // The delta log states no severity; structured sources provide it.
    assert_eq!(event.severity.level, None);
}

#[test]
fn malformed_entries_are_errors_or_fall_back_not_panics() {
    // Synthetic.
    for data in [json!({}), json!({"cveId": 7}), json!({"cveId": "GHSA-x"})] {
        assert!(normalize("cvelist-v5-deltalog", &data).is_err());
    }
    let event = normalize(
        "cvelist-v5-deltalog",
        &json!({"cveId": "CVE-2026-9", "cveOrgLink": "javascript:alert(1)"}),
    )
    .unwrap();
    assert_eq!(
        event.url.as_deref(),
        Some("https://www.cve.org/CVERecord?id=CVE-2026-9")
    );
    assert!(event.updated_at.is_none());
}
