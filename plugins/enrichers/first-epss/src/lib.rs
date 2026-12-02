// SPDX-License-Identifier: MIT

//! FIRST EPSS: downloads the daily score file once, streams it into batches of `(CVE, score,
//! percentile)` rows for the instance's local table, and answers for each story from that table
//! (docs/architecture/plugins.md#enrichers). It adds only `severity.epss`; EPSS never changes the
//! severity level (docs/architecture/matching-and-rules.md#severity-normalization).

use std::io::{BufRead, BufReader};

use cybersecurity_notify_bot_core::enrichers::{
    EnrichInput, Enricher, Enrichment, EnrichmentLookup, EpssScore, ScoreBatches,
};
use cybersecurity_notify_bot_core::ports::{HttpRequest, StoreError};
use cybersecurity_notify_bot_core::sources::{
    BoxFuture, SourceError, SourceHttp, SourceInfo, SourceState,
};
use flate2::bufread::GzDecoder;

/// The current daily file: gzip-compressed CSV, redirected to the dated file.
pub const DATASET_URL: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
const ETAG: &str = "http.etag";
const LAST_MODIFIED: &str = "http.last_modified";
/// Rows per batch: one write transaction each, so memory stays flat whatever the file size.
pub const BATCH_ROWS: usize = 5000;
/// The compressed file is about 3 MB and about 14 MB inflated; this is a ceiling for corruption.
const MAX_DOWNLOAD_BYTES: u64 = 64 * 1024 * 1024;

/// The plugin's `plugin.toml`, the single source of truth for its [`SourceInfo`].
pub const MANIFEST: &str = include_str!("../plugin.toml");

/// The EPSS enricher.
pub struct EpssEnricher {
    info: SourceInfo,
}

impl EpssEnricher {
    /// Creates the enricher from its embedded manifest; a malformed manifest is an error.
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            info: SourceInfo::from_enricher_manifest("first-epss", MANIFEST)?,
        })
    }
}

impl Enricher for EpssEnricher {
    fn info(&self) -> &SourceInfo {
        &self.info
    }

    fn fetch<'a>(
        &'a self,
        http: &'a dyn SourceHttp,
        state: &'a mut SourceState,
    ) -> BoxFuture<'a, Result<ScoreBatches, SourceError>> {
        Box::pin(async move {
            let mut headers = Vec::new();
            if let Some(etag) = state.get(ETAG) {
                headers.push(("If-None-Match".to_string(), etag.clone()));
            }
            if let Some(modified) = state.get(LAST_MODIFIED) {
                headers.push(("If-Modified-Since".to_string(), modified.clone()));
            }
            let download = http
                .download(
                    HttpRequest {
                        url: DATASET_URL.to_string(),
                        headers,
                    },
                    MAX_DOWNLOAD_BYTES,
                )
                .await?;
            if download.status == 304 {
                return Ok(Box::new(std::iter::empty()) as ScoreBatches);
            }
            if download.status != 200 {
                return Err(SourceError::Response(format!("HTTP {}", download.status)));
            }
            for (key, header) in [(ETAG, "etag"), (LAST_MODIFIED, "last-modified")] {
                if let Some(value) = download.header(header) {
                    state.insert(key.to_string(), value.to_string());
                }
            }
            let reader = open(BufReader::new(download.file))
                .map_err(|e| SourceError::Response(format!("cannot read the file: {e}")))?;
            Ok(Box::new(CsvBatches::new(reader)) as ScoreBatches)
        })
    }

    fn enrich(
        &self,
        story: &EnrichInput<'_>,
        data: &mut dyn EnrichmentLookup,
    ) -> Result<Enrichment, StoreError> {
        // A story with several CVEs takes the highest score, the one an operator should worry
        // about; ties go to the lower CVE so the answer never depends on identifier order.
        let mut best: Option<(String, f64, f64)> = None;
        for (kind, value) in story.identifiers {
            if kind != "cve" {
                continue;
            }
            let cve = value.to_ascii_uppercase();
            let Some((score, percentile)) = data.epss(&cve)? else {
                continue;
            };
            let better = best.as_ref().is_none_or(|(held, held_score, _)| {
                match score.total_cmp(held_score) {
                    std::cmp::Ordering::Greater => true,
                    std::cmp::Ordering::Equal => cve < *held,
                    std::cmp::Ordering::Less => false,
                }
            });
            if better {
                best = Some((cve, score, percentile));
            }
        }
        Ok(Enrichment {
            epss: best.map(|(_, score, percentile)| (score, percentile)),
        })
    }
}

/// Wraps `source` in a decompressor when it starts with the gzip magic bytes. The host serves
/// the file as `binary/octet-stream`; a client or proxy that decompressed it already is handled.
pub fn open<R: BufRead + Send + 'static>(
    mut source: R,
) -> std::io::Result<Box<dyn BufRead + Send>> {
    let gzip = source.fill_buf()?.starts_with(&[0x1f, 0x8b]);
    Ok(if gzip {
        Box::new(BufReader::new(GzDecoder::new(source)))
    } else {
        Box::new(source)
    })
}

/// Parses one CSV data line: `CVE-2024-3094,0.84,0.99`. `None` for anything else.
pub fn parse_row(line: &str) -> Option<EpssScore> {
    let mut fields = line.trim().split(',');
    let (cve, score, percentile) = (fields.next()?, fields.next()?, fields.next()?);
    if fields.next().is_some() {
        return None;
    }
    let cve = cve.trim().to_ascii_uppercase();
    if !cve.starts_with("CVE-") {
        return None;
    }
    let unit = |text: &str| {
        text.trim()
            .parse::<f64>()
            .ok()
            .filter(|v| (0.0..=1.0).contains(v))
    };
    Some(EpssScore {
        cve,
        score: unit(score)?,
        percentile: unit(percentile)?,
    })
}

/// Streams the file as batches of rows. Comment lines (`#model_version:...,score_date:...`) and
/// the header are skipped, malformed rows are skipped and counted, and a file without a single
/// valid row is an error rather than an empty success.
pub struct CsvBatches<R> {
    reader: R,
    line: String,
    valid: usize,
    skipped: usize,
    finished: bool,
}

impl<R: BufRead> CsvBatches<R> {
    /// Batches over `reader`.
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            line: String::new(),
            valid: 0,
            skipped: 0,
            finished: false,
        }
    }
}

impl<R: BufRead> Iterator for CsvBatches<R> {
    type Item = Result<Vec<EpssScore>, SourceError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        let mut batch = Vec::with_capacity(BATCH_ROWS);
        while batch.len() < BATCH_ROWS {
            self.line.clear();
            match self.reader.read_line(&mut self.line) {
                Ok(0) => {
                    self.finished = true;
                    break;
                }
                Ok(_) => {}
                Err(error) => {
                    self.finished = true;
                    return Some(Err(SourceError::Response(format!("read failed: {error}"))));
                }
            }
            let text = self.line.trim();
            if text.is_empty() || text.starts_with('#') || text.starts_with("cve,") {
                continue;
            }
            match parse_row(text) {
                Some(row) => batch.push(row),
                None => self.skipped += 1,
            }
        }
        self.valid += batch.len();
        if self.finished {
            if self.skipped > 0 {
                tracing::warn!(skipped = self.skipped, "malformed EPSS rows skipped");
            }
            if self.valid == 0 {
                return Some(Err(SourceError::Response(
                    "the file has no valid rows".to_string(),
                )));
            }
        }
        (!batch.is_empty()).then_some(Ok(batch))
    }
}
