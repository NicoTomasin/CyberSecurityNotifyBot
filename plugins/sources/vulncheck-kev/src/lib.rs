// SPDX-License-Identifier: MIT

//! `VulnCheck` KEV, the extended Known Exploited Vulnerabilities catalog: each CVE of a record
//! becomes an `exploit` event with `exploited = true`, which sets the `exploited` flag on the
//! story of that CVE (docs/architecture/data-model.md#story).
//!
//! The API answers `GET /v3/backup/vulncheck-kev` with a pre-signed link to a ZIP of the catalog
//! on another host. The ZIP is streamed to a temporary file through `download` and its JSON
//! entry is read in batches. The API key is added by the HTTP layer to the API host only
//! (`hosts` of `[secret]` in `plugin.toml`), never to the download host. The backup's `sha256`
//! is kept in the state: an unchanged backup is not downloaded again.

use std::io::{BufReader, Read};

use cybersecurity_notify_bot_core::ports::HttpRequest;
use cybersecurity_notify_bot_core::sources::{
    Batches, BoxFuture, FetchOutput, RawItem, Source, SourceError, SourceHttp, SourceInfo,
    SourceState,
};
use cybersecurity_notify_bot_model::{
    EventKind, Identifiers, NormalizedEvent, SCHEMA_VERSION, Severity,
};
use jiff::Timestamp;
use serde_json::Value;

/// The backup endpoint of the KEV index.
pub const BACKUP_URL: &str = "https://api.vulncheck.com/v3/backup/vulncheck-kev";
/// State key: `sha256` of the backup already synchronized.
const SHA256: &str = "backup.sha256";
/// Items per batch.
const BATCH: usize = 500;
/// Largest accepted ZIP and largest accepted JSON entry inside it.
const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ENTRY_BYTES: u64 = 512 * 1024 * 1024;
const MAX_SUMMARY_CHARS: usize = 1000;
const MAX_LINKS: usize = 20;

/// The `VulnCheck` KEV source.
pub struct VulncheckKevSource {
    info: SourceInfo,
}

/// The plugin's `plugin.toml`, the single source of truth for its [`SourceInfo`].
pub const MANIFEST: &str = include_str!("../plugin.toml");

impl VulncheckKevSource {
    /// Creates the source from its embedded manifest; a malformed manifest is an error.
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            info: SourceInfo::from_manifest("vulncheck-kev", MANIFEST, true)?,
        })
    }
}

fn response_error(message: impl Into<String>) -> SourceError {
    SourceError::Response(message.into())
}

/// Reads the catalog entry of the ZIP on the first batch, then yields its CVEs in batches.
struct KevBatches {
    archive: Option<zip::ZipArchive<std::fs::File>>,
    items: std::vec::IntoIter<RawItem>,
}

impl KevBatches {
    fn load(archive: &mut zip::ZipArchive<std::fs::File>) -> Result<Vec<RawItem>, SourceError> {
        let mut index = None;
        for i in 0..archive.len() {
            let entry = archive
                .by_index(i)
                .map_err(|e| response_error(format!("bad archive entry: {e}")))?;
            if entry.name().is_ok_and(|n| n.ends_with(".json")) {
                index = Some(i);
                break;
            }
        }
        let index = index.ok_or_else(|| response_error("the archive has no JSON file"))?;
        let entry = archive
            .by_index(index)
            .map_err(|e| response_error(format!("bad archive entry: {e}")))?;
        let reader = BufReader::new(entry.take(MAX_ENTRY_BYTES));
        let catalog: Value = serde_json::from_reader(reader)
            .map_err(|e| response_error(format!("catalog is not JSON: {e}")))?;
        let records = match catalog {
            Value::Array(records) => records,
            Value::Object(mut object) => match object.remove("data") {
                Some(Value::Array(records)) => records,
                _ => return Err(response_error("catalog is not a list of records")),
            },
            _ => return Err(response_error("catalog is not a list of records")),
        };
        let mut items = Vec::with_capacity(records.len());
        for record in &records {
            items.extend(record_items(record));
        }
        Ok(items)
    }
}

/// One raw item per CVE of a record; the item data is the record with its single `cve_id`.
fn record_items(record: &Value) -> Vec<RawItem> {
    let cves: Vec<&str> = match record.get("cve") {
        Some(Value::Array(list)) => list.iter().filter_map(Value::as_str).collect(),
        Some(Value::String(one)) => vec![one.as_str()],
        _ => Vec::new(),
    };
    cves.into_iter()
        .map(|cve| {
            let mut data = record.clone();
            data["cve_id"] = Value::String(cve.to_string());
            RawItem {
                id: cve.to_string(),
                data,
            }
        })
        .collect()
}

impl Iterator for KevBatches {
    type Item = Result<Vec<RawItem>, SourceError>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(mut archive) = self.archive.take() {
            match Self::load(&mut archive) {
                Ok(items) => self.items = items.into_iter(),
                Err(e) => return Some(Err(e)),
            }
        }
        let batch: Vec<RawItem> = self.items.by_ref().take(BATCH).collect();
        (!batch.is_empty()).then_some(Ok(batch))
    }
}

impl Source for VulncheckKevSource {
    fn info(&self) -> &SourceInfo {
        &self.info
    }

    fn fetch<'a>(
        &'a self,
        http: &'a dyn SourceHttp,
        state: &'a mut SourceState,
    ) -> BoxFuture<'a, Result<FetchOutput, SourceError>> {
        Box::pin(async move {
            let response = http
                .get(HttpRequest {
                    url: BACKUP_URL.to_string(),
                    headers: vec![("Accept".to_string(), "application/json".to_string())],
                })
                .await?;
            if response.status != 200 {
                return Err(response_error(format!("backup: HTTP {}", response.status)));
            }
            let index: Value = serde_json::from_slice(&response.body)
                .map_err(|e| response_error(format!("backup answer is not JSON: {e}")))?;
            let backup = index
                .get("data")
                .and_then(Value::as_array)
                .and_then(|list| list.first())
                .ok_or_else(|| response_error("backup answer without data"))?;
            let url = backup
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| response_error("backup answer without url"))?;
            let sha256 = backup.get("sha256").and_then(Value::as_str);
            if sha256.is_some() && sha256 == state.get(SHA256).map(String::as_str) {
                return Ok(FetchOutput::items(Vec::new()));
            }
            let download = http
                .download(
                    HttpRequest {
                        url: url.to_string(),
                        headers: Vec::new(),
                    },
                    MAX_ARCHIVE_BYTES,
                )
                .await?;
            if download.status != 200 {
                return Err(response_error(format!(
                    "backup download: HTTP {}",
                    download.status
                )));
            }
            let archive = zip::ZipArchive::new(download.file)
                .map_err(|e| response_error(format!("backup is not a zip archive: {e}")))?;
            if let Some(sha256) = sha256 {
                state.insert(SHA256.to_string(), sha256.to_string());
            }
            let batches: Batches = Box::new(KevBatches {
                archive: Some(archive),
                items: Vec::new().into_iter(),
            });
            Ok(FetchOutput {
                batches,
                withdrawn: Vec::new(),
            })
        })
    }

    fn normalize(&self, item: &RawItem) -> Result<NormalizedEvent, String> {
        normalize(&self.info.id, &item.data)
    }
}

fn time(record: &Value, key: &str) -> Option<Timestamp> {
    record.get(key)?.as_str()?.parse().ok()
}

fn https_urls<'a>(
    record: &'a Value,
    key: &str,
    field: &'a str,
) -> impl Iterator<Item = &'a str> + 'a {
    record
        .get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(move |entry| entry.get(field)?.as_str())
        .filter(|u| u.starts_with("https://") && !u.chars().any(char::is_whitespace))
}

/// Maps one CVE of a catalog record to an event; a pure function of the item data.
pub fn normalize(source: &str, record: &Value) -> Result<NormalizedEvent, String> {
    let cve = record
        .get("cve_id")
        .and_then(Value::as_str)
        .ok_or("record without cve_id")?;
    let text = |key: &str| {
        record
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|t| !t.is_empty())
    };
    let title = text("vulnerabilityName").unwrap_or(cve).to_string();
    let mut summary = text("shortDescription").unwrap_or_default().to_string();
    if text("knownRansomwareCampaignUse") == Some("Known") {
        if !summary.is_empty() {
            summary.push(' ');
        }
        summary.push_str("Known to be used in ransomware campaigns.");
    }
    let summary = (!summary.is_empty()).then(|| summary.chars().take(MAX_SUMMARY_CHARS).collect());
    // The day VulnCheck first recorded the exploitation.
    let added = time(record, "date_added");
    let links: Vec<String> = https_urls(record, "vulncheck_xdb", "xdb_url")
        .chain(https_urls(record, "vulncheck_reported_exploitation", "url"))
        .take(MAX_LINKS)
        .map(str::to_string)
        .collect();
    let exploit_available = record
        .get("vulncheck_xdb")
        .and_then(Value::as_array)
        .is_some_and(|list| !list.is_empty());
    Ok(NormalizedEvent {
        schema_version: SCHEMA_VERSION.to_string(),
        source: source.to_string(),
        source_item_id: cve.to_string(),
        url: Some(format!("https://nvd.nist.gov/vuln/detail/{cve}")),
        title,
        summary,
        published_at: added,
        updated_at: added,
        kind: EventKind::Exploit,
        identifiers: Identifiers {
            cve: vec![cve.to_string()],
            ..Identifiers::default()
        },
        links,
        affected: Vec::new(),
        entities: cybersecurity_notify_bot_model::Entities::default(),
        severity: Severity {
            exploited: true,
            exploit_available,
            ..Severity::default()
        },
        breach: None,
        incident: None,
    })
}
