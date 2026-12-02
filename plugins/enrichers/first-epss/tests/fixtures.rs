// SPDX-License-Identifier: MIT

//! The EPSS enricher against its recorded fixture (fixtures/README.md). Expected values were read
//! by hand from the fixture's rows.

#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{Cursor, Write};
use std::sync::Mutex;

use cybersecurity_notify_bot_core::enrichers::{
    EnrichInput, Enricher, EnrichmentLookup, EpssScore, ScoreBatches,
};
use cybersecurity_notify_bot_core::ports::{HttpError, HttpRequest, HttpResponse, StoreError};
use cybersecurity_notify_bot_core::sources::{
    BoxFuture, Download, SourceError, SourceHttp, SourceState,
};
use cybersecurity_notify_bot_enricher_first_epss::{
    BATCH_ROWS, CsvBatches, DATASET_URL, EpssEnricher, open, parse_row,
};

const BODY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/response-0.body");

/// Serves the recorded dataset, or `304` when the request carries the expected validator.
struct Recorded {
    requests: Mutex<Vec<HttpRequest>>,
}

impl SourceHttp for Recorded {
    fn get(&self, _: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async { Err(HttpError::Refused("bulk data only".to_string())) })
    }

    fn download(&self, request: HttpRequest, _: u64) -> BoxFuture<'_, Result<Download, HttpError>> {
        Box::pin(async move {
            assert_eq!(request.url, DATASET_URL);
            let conditional = request
                .headers
                .iter()
                .any(|(n, v)| n == "If-None-Match" && v == "\"v1\"");
            self.requests.lock().unwrap().push(request);
            let file = std::fs::File::open(BODY).unwrap();
            let len = file.metadata().unwrap().len();
            Ok(Download {
                status: if conditional { 304 } else { 200 },
                headers: vec![
                    ("etag".to_string(), "\"v1\"".to_string()),
                    (
                        "last-modified".to_string(),
                        "Tue, 01 Dec 2026 13:30:37 GMT".to_string(),
                    ),
                ],
                file,
                len,
            })
        })
    }
}

fn recorded() -> Recorded {
    Recorded {
        requests: Mutex::new(Vec::new()),
    }
}

fn rows(batches: ScoreBatches) -> Vec<EpssScore> {
    batches.flat_map(Result::unwrap).collect()
}

#[tokio::test]
async fn the_fixture_yields_every_row_with_its_values() {
    let enricher = EpssEnricher::new().unwrap();
    let mut state = SourceState::new();
    let all = rows(enricher.fetch(&recorded(), &mut state).await.unwrap());
    assert_eq!(all.len(), 10);
    let find = |cve: &str| all.iter().find(|r| r.cve == cve).unwrap();
    // Read from the fixture by hand.
    assert_eq!(
        (
            find("CVE-1999-0001").score,
            find("CVE-1999-0001").percentile
        ),
        (0.04753, 0.92074)
    );
    assert_eq!(
        (
            find("CVE-2021-44228").score,
            find("CVE-2021-44228").percentile
        ),
        (0.99999, 1.0)
    );
    assert_eq!(
        (
            find("CVE-2024-3094").score,
            find("CVE-2024-3094").percentile
        ),
        (0.909, 0.99805)
    );
    assert_eq!(state["http.etag"], "\"v1\"");
    assert_eq!(state["http.last_modified"], "Tue, 01 Dec 2026 13:30:37 GMT");
}

#[tokio::test]
async fn an_unchanged_dataset_yields_nothing() {
    let enricher = EpssEnricher::new().unwrap();
    let http = recorded();
    let mut state = SourceState::new();
    drop(enricher.fetch(&http, &mut state).await.unwrap());
    let again = rows(enricher.fetch(&http, &mut state).await.unwrap());
    assert!(again.is_empty());
    let requests = http.requests.lock().unwrap();
    assert_eq!(requests.len(), 2, "one download per run");
    assert!(
        requests[1]
            .headers
            .iter()
            .any(|(n, v)| n == "If-None-Match" && v == "\"v1\"")
    );
    assert!(
        requests[1]
            .headers
            .iter()
            .any(|(n, _)| n == "If-Modified-Since")
    );
}

#[test]
fn rows_are_parsed_strictly() {
    let row = parse_row("cve-2024-3094,0.909,0.99805").unwrap();
    assert_eq!(row.cve, "CVE-2024-3094");
    for bad in [
        "",
        "CVE-2024-3094",
        "CVE-2024-3094,0.9",
        "CVE-2024-3094,0.9,0.5,extra",
        "CVE-2024-3094,high,0.5",
        "CVE-2024-3094,1.5,0.5",
        "CVE-2024-3094,0.5,-0.1",
        "GHSA-aaaa,0.5,0.5",
        "CVE-2024-3094,NaN,0.5",
    ] {
        assert_eq!(parse_row(bad), None, "{bad}");
    }
}

#[test]
fn malformed_rows_are_skipped_without_failing_the_run() {
    let text = "#model_version:v1,score_date:2026-12-01T00:00:00Z\n\
                cve,epss,percentile\n\
                CVE-2024-0001,0.1,0.2\n\
                broken line\n\
                CVE-2024-0002,2.0,0.2\n\
                CVE-2024-0003,0.3,0.4\n";
    let all = rows(Box::new(CsvBatches::new(Cursor::new(text))));
    let ids: Vec<_> = all.iter().map(|r| r.cve.as_str()).collect();
    assert_eq!(ids, ["CVE-2024-0001", "CVE-2024-0003"]);
}

#[test]
fn a_file_without_valid_rows_is_an_error() {
    let mut batches = CsvBatches::new(Cursor::new("<html>maintenance</html>\n"));
    assert!(matches!(
        batches.next(),
        Some(Err(SourceError::Response(_)))
    ));
    assert!(batches.next().is_none());
}

#[test]
fn rows_arrive_in_bounded_batches() {
    let mut text = String::from("cve,epss,percentile\n");
    for n in 0..(BATCH_ROWS * 2 + 7) {
        writeln!(text, "CVE-2024-{n:05},0.5,0.5").unwrap();
    }
    let sizes: Vec<usize> = CsvBatches::new(Cursor::new(text))
        .map(|b| b.unwrap().len())
        .collect();
    assert_eq!(sizes, [BATCH_ROWS, BATCH_ROWS, 7]);
}

#[test]
fn a_plain_or_gzip_body_is_read_alike() {
    // A proxy may have decompressed the file already.
    let csv = "cve,epss,percentile\nCVE-2024-0001,0.1,0.2\n";
    let plain = open(Cursor::new(csv.as_bytes().to_vec())).unwrap();
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(csv.as_bytes()).unwrap();
    let gzip = open(Cursor::new(encoder.finish().unwrap())).unwrap();
    for reader in [plain, gzip] {
        assert_eq!(rows(Box::new(CsvBatches::new(reader))).len(), 1);
    }
}

/// Local data as the instance's table would hold it.
struct Table(HashMap<&'static str, (f64, f64)>);

impl EnrichmentLookup for Table {
    fn epss(&mut self, cve: &str) -> Result<Option<(f64, f64)>, StoreError> {
        Ok(self.0.get(cve).copied())
    }
}

fn identifiers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn a_story_takes_the_highest_score_of_its_cves() {
    let enricher = EpssEnricher::new().unwrap();
    let mut table = Table(HashMap::from([
        ("CVE-2024-0001", (0.2, 0.5)),
        ("CVE-2024-0002", (0.7, 0.9)),
    ]));
    let ids = identifiers(&[
        ("ghsa", "GHSA-aaaa-bbbb-cccc"),
        ("cve", "CVE-2024-0001"),
        ("cve", "CVE-2024-0002"),
        ("cve", "CVE-2024-0003"),
    ]);
    let input = EnrichInput { identifiers: &ids };
    let answer = enricher.enrich(&input, &mut table).unwrap();
    assert_eq!(answer.epss, Some((0.7, 0.9)));
    // Idempotent.
    assert_eq!(enricher.enrich(&input, &mut table).unwrap(), answer);
}

#[test]
fn a_story_absent_from_the_dataset_is_left_unchanged() {
    let enricher = EpssEnricher::new().unwrap();
    let mut table = Table(HashMap::new());
    let ids = identifiers(&[("cve", "CVE-2024-0001"), ("ghsa", "GHSA-aaaa-bbbb-cccc")]);
    let answer = enricher
        .enrich(&EnrichInput { identifiers: &ids }, &mut table)
        .unwrap();
    assert_eq!(answer.epss, None);
}
