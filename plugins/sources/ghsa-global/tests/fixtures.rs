// SPDX-License-Identifier: MIT

//! The advisory source against its recorded fixtures (fixtures/README.md). Expected values were
//! read by hand from the fixtures; tests marked "synthetic" use invented responses to reach cases
//! a recording cannot hold.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::sync::Mutex;

use cybersecurity_notify_bot_core::ports::{HttpError, HttpRequest, HttpResponse};
use cybersecurity_notify_bot_core::sources::{
    BoxFuture, Download, FetchOutput, RawItem, Source, SourceError, SourceHttp, SourceState,
    normalize_items,
};
use cybersecurity_notify_bot_model::{EventKind, NormalizedEvent, RangeEvent, SeverityLevel};
use cybersecurity_notify_bot_source_ghsa_global::{BASE, GhsaSource, normalize};
use serde_json::{Value, json};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/");

type Index = BTreeMap<String, String>;

/// Serves the recorded responses with their `link` headers, recording requests.
struct Recorded {
    index: Index,
    fail: Option<String>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl Recorded {
    fn new() -> Self {
        let text = std::fs::read_to_string(format!("{DIR}index.json")).unwrap();
        Self {
            index: serde_json::from_str(&text).unwrap(),
            fail: None,
            requests: Mutex::new(Vec::new()),
        }
    }

    fn urls(&self) -> Vec<String> {
        let requests = self.requests.lock().unwrap();
        requests.iter().map(|r| r.url.clone()).collect()
    }
}

impl SourceHttp for Recorded {
    fn get(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async move {
            let url = request.url.clone();
            self.requests.lock().unwrap().push(request);
            if self.fail.as_ref().is_some_and(|f| url.contains(f.as_str())) {
                return Ok(HttpResponse {
                    status: 403,
                    headers: Vec::new(),
                    body: Vec::new(),
                });
            }
            let file = self.index.get(&url).unwrap();
            let headers_path = format!("{DIR}{}", file.replace(".body", ".headers.json"));
            let headers = std::fs::read(headers_path).map_or_else(
                |_| Vec::new(),
                |text| serde_json::from_slice(&text).unwrap(),
            );
            Ok(HttpResponse {
                status: 200,
                headers,
                body: std::fs::read(format!("{DIR}{file}")).unwrap(),
            })
        })
    }

    fn download(&self, _: HttpRequest, _: u64) -> BoxFuture<'_, Result<Download, HttpError>> {
        Box::pin(async { Err(HttpError::Refused("not used".to_string())) })
    }
}

fn items(output: FetchOutput) -> (Vec<RawItem>, Vec<String>) {
    let withdrawn = output.withdrawn.clone();
    (output.batches.flat_map(Result::unwrap).collect(), withdrawn)
}

fn ids(items: &[RawItem]) -> Vec<&str> {
    items.iter().map(|i| i.id.as_str()).collect()
}

fn page(name: &str) -> Vec<Value> {
    let text = std::fs::read(format!("{DIR}{name}")).unwrap();
    serde_json::from_slice(&text).unwrap()
}

#[tokio::test]
async fn both_streams_are_read_page_by_page_and_withdrawn_advisories_are_withdrawn() {
    let source = GhsaSource::new().unwrap();
    let http = Recorded::new();
    let mut state = SourceState::new();
    let (raw, withdrawn) = items(source.fetch(&http, &mut state).await.unwrap());
    let urls = http.urls();
    assert_eq!(urls.len(), 4);
    assert_eq!(urls[0], BASE);
    assert!(urls[1].contains("&after="));
    assert!(urls[2].ends_with("&type=malware"));
    assert!(urls[3].contains("&type=malware&after="));
    assert_eq!(
        ids(&raw),
        [
            "GHSA-cf2h-pxjq-68xw",
            "GHSA-f858-585q-v7xp",
            "GHSA-phqw-pwxm-86gq",
            "GHSA-499r-g7pc-vmp9",
            "GHSA-crj3-q72p-ggqm",
            "GHSA-865g-m635-qjv6",
            "GHSA-pjqr-2qfv-2m5c",
            "GHSA-m485-9p6r-5cj9",
        ]
    );
    assert_eq!(withdrawn, ["GHSA-x8xr-mj9x-6h7w"]);
    assert_eq!(state["ghsa.reviewed"], "2026-12-01T18:00:16Z");
    assert_eq!(state["ghsa.malware"], "2026-12-01T17:47:40Z");
    let accept = http.requests.lock().unwrap()[0]
        .headers
        .iter()
        .any(|(n, v)| n == "Accept" && v == "application/vnd.github+json");
    assert!(accept);
    let (events, dropped) = normalize_items(&source, &raw);
    assert_eq!((events.len(), dropped), (8, 0));
}

#[tokio::test]
async fn a_stream_stops_at_the_first_advisory_the_cursor_covers() {
    let source = GhsaSource::new().unwrap();
    let http = Recorded::new();
    let mut state = SourceState::new();
    // The third advisory of the first page was updated at 17:35:26Z, before the cursor.
    state.insert(
        "ghsa.reviewed".to_string(),
        "2026-12-01T17:40:00Z".to_string(),
    );
    let (raw, _) = items(source.fetch(&http, &mut state).await.unwrap());
    let reviewed: Vec<&str> = ids(&raw).into_iter().take(2).collect();
    assert_eq!(reviewed, ["GHSA-cf2h-pxjq-68xw", "GHSA-f858-585q-v7xp"]);
    // The second page of the reviewed stream was never requested; the malware stream has no
    // cursor and is read in full.
    let urls = http.urls();
    assert_eq!(urls.len(), 3);
    assert!(
        urls.iter()
            .all(|u| !u.contains("&after=") || u.contains("malware"))
    );
    assert_eq!(raw.len(), 2 + 3);
    assert_eq!(state["ghsa.reviewed"], "2026-12-01T18:00:16Z");
}

#[tokio::test]
async fn an_advisory_updated_exactly_at_the_cursor_is_already_known() {
    let source = GhsaSource::new().unwrap();
    let http = Recorded::new();
    let mut state = SourceState::new();
    // GHSA-f858-585q-v7xp was updated at 17:41:16Z.
    state.insert(
        "ghsa.reviewed".to_string(),
        "2026-12-01T17:41:16Z".to_string(),
    );
    let (raw, _) = items(source.fetch(&http, &mut state).await.unwrap());
    assert_eq!(ids(&raw)[0], "GHSA-cf2h-pxjq-68xw");
    assert_eq!(ids(&raw)[1], "GHSA-865g-m635-qjv6");
}

#[tokio::test]
async fn a_failing_stream_fails_the_run_and_keeps_every_cursor() {
    let source = GhsaSource::new().unwrap();
    let mut http = Recorded::new();
    http.fail = Some("type=malware".to_string());
    let mut state = SourceState::new();
    state.insert(
        "ghsa.reviewed".to_string(),
        "2026-11-01T00:00:00Z".to_string(),
    );
    let error = source.fetch(&http, &mut state).await.err().unwrap();
    assert_eq!(error, SourceError::Response("HTTP 403".to_string()));
    assert_eq!(state["ghsa.reviewed"], "2026-11-01T00:00:00Z");
    assert!(!state.contains_key("ghsa.malware"));
}

/// Synthetic: answers every request with one advisory and a link to yet another page.
struct Endless {
    link_host: &'static str,
    requests: Mutex<usize>,
}

impl SourceHttp for Endless {
    fn get(&self, _: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async move {
            let n = {
                let mut requests = self.requests.lock().unwrap();
                *requests += 1;
                *requests
            };
            let advisory = json!([{"ghsa_id": format!("GHSA-aaaa-bbbb-{n:04}"), "type": "reviewed",
                "updated_at": "2026-12-01T00:00:00Z", "vulnerabilities": []}]);
            let link = format!(
                "<https://{}/advisories?per_page=100&after={n}>; rel=\"next\"",
                self.link_host
            );
            Ok(HttpResponse {
                status: 200,
                headers: vec![("link".to_string(), link)],
                body: advisory.to_string().into_bytes(),
            })
        })
    }

    fn download(&self, _: HttpRequest, _: u64) -> BoxFuture<'_, Result<Download, HttpError>> {
        Box::pin(async { Err(HttpError::Refused("not used".to_string())) })
    }
}

#[tokio::test]
async fn pages_per_stream_are_capped() {
    let source = GhsaSource::new().unwrap();
    let http = Endless {
        link_host: "api.github.com",
        requests: Mutex::new(0),
    };
    let mut state = SourceState::new();
    let (raw, _) = items(source.fetch(&http, &mut state).await.unwrap());
    assert_eq!(*http.requests.lock().unwrap(), 10);
    assert_eq!(raw.len(), 10);
}

#[tokio::test]
async fn a_next_link_to_another_host_is_not_followed() {
    let source = GhsaSource::new().unwrap();
    let http = Endless {
        link_host: "evil.example",
        requests: Mutex::new(0),
    };
    let mut state = SourceState::new();
    source.fetch(&http, &mut state).await.unwrap();
    assert_eq!(*http.requests.lock().unwrap(), 2);
}

fn event(file: &str, id: &str) -> NormalizedEvent {
    let advisory = page(file).into_iter().find(|a| a["ghsa_id"] == id).unwrap();
    normalize("ghsa-global", &advisory).unwrap()
}

#[test]
fn an_npm_advisory_keeps_its_purl_range_fix_cve_and_the_newest_cvss() {
    let e = event("response-0.body", "GHSA-cf2h-pxjq-68xw");
    assert_eq!(e.kind, EventKind::Vulnerability);
    assert_eq!(e.identifiers.ghsa, ["GHSA-cf2h-pxjq-68xw"]);
    assert_eq!(e.identifiers.cve, ["CVE-2026-140008"]);
    assert_eq!(
        e.url.as_deref(),
        Some("https://github.com/advisories/GHSA-cf2h-pxjq-68xw")
    );
    assert_eq!(e.updated_at.unwrap().to_string(), "2026-12-01T18:00:16Z");
    assert_eq!(e.published_at.unwrap().to_string(), "2026-12-01T18:00:15Z");
    assert_eq!(e.severity.level, Some(SeverityLevel::High));
    // The v3 score is 0.0 (absent) and the v4 score is 8.7: the v4 one is used.
    let cvss = e.severity.cvss.unwrap();
    assert_eq!((cvss.version.as_str(), cvss.score), ("4.0", 8.7));
    assert!(cvss.vector.unwrap().starts_with("CVSS:4.0/"));
    assert_eq!(e.affected.len(), 1);
    let affected = &e.affected[0];
    assert_eq!(
        affected.component.purl.as_deref(),
        Some("pkg:npm/minimatch")
    );
    assert_eq!(affected.fixed, ["11.0.7"]);
    assert_eq!(
        affected.ranges[0].events,
        [
            RangeEvent::Introduced("11.0.0".to_string()),
            RangeEvent::LastAffected("11.0.6".to_string())
        ]
    );
}

#[test]
fn maven_and_composer_advisories_map_names_and_merge_ranges_of_one_package() {
    let maven = event("response-0.body", "GHSA-phqw-pwxm-86gq");
    assert_eq!(maven.severity.level, Some(SeverityLevel::Critical));
    assert_eq!(maven.affected.len(), 1);
    assert_eq!(
        maven.affected[0].component.purl.as_deref(),
        Some("pkg:maven/org.apereo.cas/cas-server-webapp")
    );
    assert_eq!(maven.affected[0].ranges.len(), 2);
    assert_eq!(maven.affected[0].fixed, ["7.3.7.3", "8.0.0-RC6"]);
    assert_eq!(
        maven.affected[0].ranges[1].events,
        [
            RangeEvent::Introduced("8.0.0-RC1".to_string()),
            RangeEvent::Fixed("8.0.0-RC6".to_string())
        ]
    );
    let composer = event("response-0.body", "GHSA-499r-g7pc-vmp9");
    assert_eq!(
        composer.affected[0].component.purl.as_deref(),
        Some("pkg:composer/composer/composer")
    );
    assert_eq!(composer.affected[0].ranges.len(), 2);
}

#[test]
fn malware_advisories_are_malicious_packages_with_open_ended_ranges() {
    let npm = event("response-2.body", "GHSA-865g-m635-qjv6");
    assert_eq!(npm.kind, EventKind::MaliciousPackage);
    assert_eq!(npm.severity.level, Some(SeverityLevel::Critical));
    assert!(npm.severity.cvss.is_none());
    assert_eq!(
        npm.affected[0].ranges[0].events,
        [RangeEvent::Introduced("0".to_string())]
    );
    let pypi = event("response-2.body", "GHSA-pjqr-2qfv-2m5c");
    assert_eq!(
        pypi.affected[0].component.purl.as_deref(),
        Some("pkg:pypi/skillspector")
    );
    // `= 0.0.1` is one affected version.
    assert_eq!(
        pypi.affected[0].ranges[0].events,
        [
            RangeEvent::Introduced("0.0.1".to_string()),
            RangeEvent::LastAffected("0.0.1".to_string())
        ]
    );
    assert!(pypi.affected[0].fixed.is_empty());
    assert_eq!(pypi.affected[0].ranges.len(), 9);
}

#[test]
fn an_upper_bound_alone_starts_at_zero() {
    let e = event("response-1.body", "GHSA-crj3-q72p-ggqm");
    assert_eq!(
        e.affected[0].component.purl.as_deref(),
        Some("pkg:npm/%40waline/client")
    );
    assert_eq!(
        e.affected[0].ranges[0].events,
        [
            RangeEvent::Introduced("0".to_string()),
            RangeEvent::LastAffected("3.16.2".to_string())
        ]
    );
}

#[test]
fn malformed_advisories_are_errors_and_unmapped_ecosystems_are_skipped() {
    // Synthetic.
    for data in [
        json!({}),
        json!({"ghsa_id": 3}),
        json!({"ghsa_id": "CVE-2026-1"}),
    ] {
        assert!(normalize("ghsa-global", &data).is_err());
    }
    let e = normalize(
        "ghsa-global",
        &json!({"ghsa_id": "GHSA-aaaa-bbbb-cccc", "vulnerabilities": [
            {"package": {"ecosystem": "actions", "name": "a/b"}, "vulnerable_version_range": "< 1"},
            {"package": {"ecosystem": "npm"}, "vulnerable_version_range": "< 1"}
        ]}),
    )
    .unwrap();
    assert!(e.affected.is_empty());
    assert_eq!(e.title, "GHSA-aaaa-bbbb-cccc");
}
