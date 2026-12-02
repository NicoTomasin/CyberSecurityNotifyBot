// SPDX-License-Identifier: MIT

//! The built-in sources, and `plugin test` and `plugin record`
//! (docs/engineering/local-development.md#developer-commands).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cybersecurity_notify_bot_core::enrichers::Enricher;
use cybersecurity_notify_bot_core::ports::{HttpError, HttpRequest, HttpResponse};
use cybersecurity_notify_bot_core::sources::{
    BoxFuture, Download, Source, SourceHttp, SourceState, normalize_items,
};
use cybersecurity_notify_bot_declarative::FeedSource;
use cybersecurity_notify_bot_enricher_first_epss::EpssEnricher;
use cybersecurity_notify_bot_plugin_host::{HttpSettings, SharedHttpClient};
use cybersecurity_notify_bot_source_cisa_kev::KevSource;
use cybersecurity_notify_bot_source_cvelist_v5_deltalog::DeltaLogSource;
use cybersecurity_notify_bot_source_ghsa_global::GhsaSource;
use cybersecurity_notify_bot_source_msrc_cvrf::MsrcSource;
use cybersecurity_notify_bot_source_nvd_cves::NvdSource;
use cybersecurity_notify_bot_source_osv::OsvSource;
use cybersecurity_notify_bot_source_vulncheck_kev::VulncheckKevSource;
use cybersecurity_notify_bot_source_wordfence_production::WordfenceSource;

use crate::content;

/// Every built-in source: declarative sources from the embedded content.
pub(crate) fn registry() -> Result<Vec<Arc<dyn Source>>, String> {
    let mut sources: Vec<Arc<dyn Source>> = Vec::new();
    for definition in content::embedded_feeds()? {
        sources.push(Arc::new(FeedSource::new(definition)?));
    }
    for mirror in OsvSource::all()? {
        sources.push(Arc::new(mirror));
    }
    sources.push(Arc::new(KevSource::new()?));
    sources.push(Arc::new(MsrcSource::new()?));
    sources.push(Arc::new(VulncheckKevSource::new()?));
    sources.push(Arc::new(WordfenceSource::new()?));
    sources.push(Arc::new(NvdSource::new()?));
    sources.push(Arc::new(DeltaLogSource::new()?));
    sources.push(Arc::new(GhsaSource::new()?));
    Ok(sources)
}

/// Every built-in enricher (docs/architecture/plugins.md#enrichers).
pub(crate) fn enrichers() -> Result<Vec<Arc<dyn Enricher>>, String> {
    Ok(vec![Arc::new(EpssEnricher::new()?)])
}

/// The shared HTTP client with the default settings; bulk downloads go to `temp_dir` when given.
pub(crate) fn http_client(temp_dir: Option<PathBuf>) -> Result<Arc<SharedHttpClient>, String> {
    let mut settings = HttpSettings::new(env!("CARGO_PKG_VERSION"), env!("CARGO_PKG_REPOSITORY"));
    settings.temp_dir = temp_dir;
    SharedHttpClient::new(settings)
}

/// Where a source's or enricher's recorded fixtures live.
fn fixture_dir(id: &str) -> PathBuf {
    for kind in ["sources", "enrichers"] {
        let native = Path::new("plugins").join(kind).join(id).join("fixtures");
        if native.parent().is_some_and(Path::is_dir) {
            return native;
        }
    }
    Path::new("content").join("feeds").join("fixtures").join(id)
}

/// The fixtures of `id`: an index of recorded responses and the directory holding them.
fn fixture_http(id: &str) -> Result<FixtureHttp, String> {
    let dir = fixture_dir(id);
    let index_text = std::fs::read_to_string(dir.join("index.json")).map_err(|e| {
        format!(
            "{}: {e}; record fixtures with `plugin record {id}`",
            dir.display()
        )
    })?;
    let index: FixtureIndex = serde_json::from_str(&index_text)
        .map_err(|e| format!("{}/index.json: {e}", dir.display()))?;
    Ok(FixtureHttp { dir, index })
}

/// Recorded responses, `fixtures/.../index.json`: URL → body file.
type FixtureIndex = BTreeMap<String, String>;

/// The part of a URL fixtures are matched on: the query without time-window parameters (names
/// ending in `Date`, such as the NVD `lastModStartDate`), which change on every run.
fn fixture_key(url: &str) -> String {
    let Some((base, query)) = url.split_once('?') else {
        return url.to_string();
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|param| !param.split('=').next().is_some_and(|n| n.ends_with("Date")))
        .collect();
    if kept.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", kept.join("&"))
    }
}

/// The response headers a fixture keeps (`response-N.headers.json`, a list of name and value
/// pairs): only those a source reads to continue, such as `link` for pagination.
const KEPT_HEADERS: [&str; 1] = ["link"];

fn headers_file(body_file: &str) -> String {
    format!(
        "{}.headers.json",
        body_file.strip_suffix(".body").unwrap_or(body_file)
    )
}

/// Serves recorded responses; any other URL is refused, so tests never reach the network.
struct FixtureHttp {
    dir: PathBuf,
    index: FixtureIndex,
}

impl FixtureHttp {
    /// The body file recorded for `url`: an exact match, else one that differs only in
    /// time-window parameters.
    fn file_for(&self, url: &str) -> Option<&String> {
        self.index.get(url).or_else(|| {
            let wanted = fixture_key(url);
            self.index
                .iter()
                .find(|(recorded, _)| fixture_key(recorded) == wanted)
                .map(|(_, file)| file)
        })
    }
}

impl SourceHttp for FixtureHttp {
    fn get(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async move {
            let file = self
                .file_for(&request.url)
                .ok_or_else(|| HttpError::Refused(format!("no fixture for {}", request.url)))?;
            let body = tokio::fs::read(self.dir.join(file))
                .await
                .map_err(|e| HttpError::Transport(format!("{file}: {e}")))?;
            let headers = match tokio::fs::read(self.dir.join(headers_file(file))).await {
                Ok(text) => serde_json::from_slice(&text)
                    .map_err(|e| HttpError::Transport(format!("{file} headers: {e}")))?,
                Err(_) => Vec::new(),
            };
            Ok(HttpResponse {
                status: 200,
                headers,
                body,
            })
        })
    }

    fn download(
        &self,
        request: HttpRequest,
        _max_bytes: u64,
    ) -> BoxFuture<'_, Result<Download, HttpError>> {
        Box::pin(async move {
            let file = self
                .file_for(&request.url)
                .ok_or_else(|| HttpError::Refused(format!("no fixture for {}", request.url)))?;
            let opened = std::fs::File::open(self.dir.join(file))
                .map_err(|e| HttpError::Transport(format!("{file}: {e}")))?;
            let len = opened.metadata().map_or(0, |m| m.len());
            Ok(Download {
                status: 200,
                headers: Vec::new(),
                file: opened,
                len,
            })
        })
    }
}

/// Records every successful response of the live client.
struct RecordingHttp<'a> {
    inner: &'a dyn SourceHttp,
    recorded: Mutex<Vec<Recorded>>,
}

/// One recorded response: URL, body, and the kept headers.
type Recorded = (String, Vec<u8>, Vec<(String, String)>);

impl SourceHttp for RecordingHttp<'_> {
    fn get(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async move {
            let url = request.url.clone();
            let response = self.inner.get(request).await?;
            if response.status == 200 {
                self.recorded
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push((
                        url,
                        response.body.clone(),
                        response
                            .headers
                            .iter()
                            .filter(|(n, _)| KEPT_HEADERS.contains(&n.as_str()))
                            .cloned()
                            .collect(),
                    ));
            }
            Ok(response)
        })
    }

    /// Bulk downloads are passed through without recording; their fixtures are trimmed by hand.
    fn download(
        &self,
        request: HttpRequest,
        max_bytes: u64,
    ) -> BoxFuture<'_, Result<Download, HttpError>> {
        self.inner.download(request, max_bytes)
    }
}

fn find(id: &str) -> Result<Arc<dyn Source>, String> {
    registry()?
        .into_iter()
        .find(|s| s.info().id == id)
        .ok_or_else(|| format!("no source with id `{id}`"))
}

/// Writes to standard output: the events, one JSON document per line.
#[allow(clippy::print_stdout)]
fn print(line: &str) {
    println!("{line}");
}

/// `plugin test <id> [--live]`: fetches with empty state from the fixtures (or once from the
/// real source), normalizes, validates, and prints the events. Fails if any item is dropped.
pub(crate) async fn test(id: &str, live: bool) -> Result<(), String> {
    if let Some(enricher) = enrichers()?.into_iter().find(|e| e.info().id == id) {
        return test_enricher(enricher.as_ref(), live).await;
    }
    let source = find(id)?;
    let mut state = SourceState::new();
    let output = if live {
        let http = http_client(None)?.scoped(source.info().hosts.clone());
        source.fetch(&http, &mut state).await
    } else {
        source.fetch(&fixture_http(id)?, &mut state).await
    }
    .map_err(|e| format!("fetch failed: {e}"))?;
    let (mut fetched, mut valid, mut dropped) = (0, 0, 0);
    for batch in output.batches {
        let items = batch.map_err(|e| format!("fetch failed: {e}"))?;
        let (events, rejected) = normalize_items(source.as_ref(), &items);
        for event in &events {
            print(&serde_json::to_string(event).map_err(|e| e.to_string())?);
        }
        fetched += items.len();
        valid += events.len();
        dropped += rejected;
    }
    tracing::info!(
        source = id,
        live,
        fetched,
        valid,
        dropped,
        withdrawn = output.withdrawn.len(),
        "plugin test finished"
    );
    if dropped > 0 {
        return Err(format!(
            "{dropped} items failed normalization or validation"
        ));
    }
    Ok(())
}

/// `plugin test` for an enricher: downloads its dataset (from the fixtures, or once from the real
/// host) and prints the rows, one JSON document per line. Fails if the dataset has no rows.
async fn test_enricher(enricher: &dyn Enricher, live: bool) -> Result<(), String> {
    let id = &enricher.info().id;
    let mut state = SourceState::new();
    let batches = if live {
        let http = http_client(None)?.scoped(enricher.info().hosts.clone());
        enricher.fetch(&http, &mut state).await
    } else {
        enricher.fetch(&fixture_http(id)?, &mut state).await
    }
    .map_err(|e| format!("fetch failed: {e}"))?;
    let mut rows = 0;
    for batch in batches {
        for row in batch.map_err(|e| format!("fetch failed: {e}"))? {
            print(
                &serde_json::json!({
                    "cve": row.cve,
                    "epss": row.score,
                    "percentile": row.percentile,
                })
                .to_string(),
            );
            rows += 1;
        }
    }
    tracing::info!(enricher = %id, live, rows, "plugin test finished");
    if rows == 0 {
        return Err("the dataset has no rows".to_string());
    }
    Ok(())
}

/// `plugin record <id>`: fetches once from the real source and writes the responses as fixtures.
pub(crate) async fn record(id: &str) -> Result<(), String> {
    let source = find(id)?;
    let live = http_client(None)?.scoped(source.info().hosts.clone());
    let recording = RecordingHttp {
        inner: &live,
        recorded: Mutex::new(Vec::new()),
    };
    let mut state = SourceState::new();
    source
        .fetch(&recording, &mut state)
        .await
        .map_err(|e| format!("fetch failed: {e}"))?;
    let dir = fixture_dir(id);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut index = FixtureIndex::new();
    let recorded = recording
        .recorded
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (n, (url, body, headers)) in recorded.into_iter().enumerate() {
        let file = format!("response-{n}.body");
        std::fs::write(dir.join(&file), body).map_err(|e| format!("{file}: {e}"))?;
        if !headers.is_empty() {
            let text = serde_json::to_string_pretty(&headers).map_err(|e| e.to_string())?;
            std::fs::write(dir.join(headers_file(&file)), format!("{text}\n"))
                .map_err(|e| format!("{file} headers: {e}"))?;
        }
        index.insert(url, file);
    }
    let text = serde_json::to_string_pretty(&index).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("index.json"), format!("{text}\n"))
        .map_err(|e| format!("index.json: {e}"))?;
    tracing::info!(
        source = id,
        dir = %dir.display(),
        responses = index.len(),
        "fixtures recorded; trim them and write their provenance in README.md"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixtures_match_regardless_of_time_window_parameters() {
        let recorded = "https://h/api?lastModStartDate=2026-11-24T14:00:00.000Z&lastModEndDate=2026-12-01T14:00:00.000Z&resultsPerPage=2000&startIndex=2";
        let later = "https://h/api?lastModStartDate=2027-01-01T00:00:00.000Z&lastModEndDate=2027-01-08T00:00:00.000Z&resultsPerPage=2000&startIndex=2";
        let other_page = later.replace("startIndex=2", "startIndex=0");
        assert_eq!(fixture_key(recorded), fixture_key(later));
        assert_ne!(fixture_key(recorded), fixture_key(&other_page));
        assert_eq!(fixture_key("https://h/feed.xml"), "https://h/feed.xml");
        assert_eq!(fixture_key("https://h/x?fromDate=1"), "https://h/x");
    }

    #[test]
    fn a_recorded_body_has_its_headers_in_a_sidecar_file() {
        assert_eq!(headers_file("response-3.body"), "response-3.headers.json");
    }
}
