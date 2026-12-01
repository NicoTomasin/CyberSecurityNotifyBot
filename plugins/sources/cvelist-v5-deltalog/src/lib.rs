// SPDX-License-Identifier: MIT

//! The CVE Program delta log (`cves/deltaLog.json` of cvelistV5): the CVEs added or updated in the
//! last ~30 days, as a list of deltas, newest first, each with the time it was fetched.
//!
//! The file is about 25 MB and holds tens of thousands of entries, so it is downloaded to a
//! temporary file and deserialized with typed structs through a buffered reader, dropping every
//! delta the source has already seen as soon as it is read: memory stays proportional to the
//! entries that are new, not to the file. The cursor is the newest `fetchTime` processed; a
//! conditional request (`ETag` or `Last-Modified`) avoids downloading an unchanged file.
//!
//! The first run emits only the last 24 hours of deltas. The full 30-day window is backfill
//! noise: the records carry no title or severity, and the NVD source covers their detail.
//!
//! Parsing happens inside `fetch`, on the calling task, because the cursor depends on its result;
//! it takes a fraction of a second once an hour.

use std::io::BufReader;

use cybersecurity_notify_bot_core::ports::HttpRequest;
use cybersecurity_notify_bot_core::sources::{
    BoxFuture, FetchOutput, RawItem, Source, SourceError, SourceHttp, SourceInfo, SourceState,
};
use cybersecurity_notify_bot_model::{
    EventKind, Identifiers, NormalizedEvent, SCHEMA_VERSION, Severity, SeverityLevel,
};
use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use serde::de::{SeqAccess, Visitor};
use serde_json::{Value, json};

/// The delta log.
pub const DELTA_LOG_URL: &str =
    "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json";
/// State key: the newest `fetchTime` processed.
const CURSOR: &str = "deltalog.cursor";
const ETAG: &str = "http.etag";
const LAST_MODIFIED: &str = "http.last_modified";
/// How far back the first run looks.
const FIRST_RUN: SignedDuration = SignedDuration::from_hours(24);
/// Largest file accepted (the file is about 25 MB).
const MAX_BYTES: u64 = 200 * 1024 * 1024;
const MAX_LINK_CHARS: usize = 500;

/// The delta log source.
pub struct DeltaLogSource {
    info: SourceInfo,
}

/// The plugin's `plugin.toml`, the single source of truth for its [`SourceInfo`].
pub const MANIFEST: &str = include_str!("../plugin.toml");

impl DeltaLogSource {
    /// Creates the source from its embedded manifest; a malformed manifest is an error.
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            info: SourceInfo::from_manifest("cvelist-v5-deltalog", MANIFEST, true)?,
        })
    }

    /// Fetches the deltas newer than the cursor, as of `now`.
    pub async fn fetch_at(
        &self,
        http: &dyn SourceHttp,
        state: &mut SourceState,
        now: Timestamp,
    ) -> Result<FetchOutput, SourceError> {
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
                    url: DELTA_LOG_URL.to_string(),
                    headers,
                },
                MAX_BYTES,
            )
            .await?;
        if download.status == 304 {
            return Ok(FetchOutput::items(Vec::new()));
        }
        if download.status != 200 {
            return Err(response_error(format!("HTTP {}", download.status)));
        }
        let after = match state.get(CURSOR).and_then(|c| c.parse::<Timestamp>().ok()) {
            Some(cursor) => cursor,
            None => now
                .checked_sub(FIRST_RUN)
                .map_err(|e| response_error(e.to_string()))?,
        };
        let deltas = read_deltas(BufReader::new(&download.file), after)?;
        let mut newest = after;
        let mut items: Vec<RawItem> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        // Deltas are newest first and "updated" is listed before "new", so the freshest entry of
        // a CVE wins when it appears more than once.
        for delta in &deltas {
            newest = newest.max(delta.time);
            for entry in delta.updated.iter().chain(&delta.new) {
                if seen.insert(entry.cve_id.as_str()) {
                    items.push(RawItem {
                        id: entry.cve_id.clone(),
                        data: json!({
                            "cveId": entry.cve_id,
                            "cveOrgLink": entry.cve_org_link,
                            "dateUpdated": entry.date_updated,
                        }),
                    });
                }
            }
        }
        state.insert(CURSOR.to_string(), newest.to_string());
        for (key, header) in [(ETAG, "etag"), (LAST_MODIFIED, "last-modified")] {
            if let Some(value) = download.header(header) {
                state.insert(key.to_string(), value.to_string());
            }
        }
        Ok(FetchOutput::items(items))
    }
}

impl Source for DeltaLogSource {
    fn info(&self) -> &SourceInfo {
        &self.info
    }

    fn fetch<'a>(
        &'a self,
        http: &'a dyn SourceHttp,
        state: &'a mut SourceState,
    ) -> BoxFuture<'a, Result<FetchOutput, SourceError>> {
        Box::pin(async move { self.fetch_at(http, state, Timestamp::now()).await })
    }

    fn normalize(&self, item: &RawItem) -> Result<NormalizedEvent, String> {
        normalize(&self.info.id, &item.data)
    }
}

fn response_error(message: impl Into<String>) -> SourceError {
    SourceError::Response(message.into())
}

/// One delta of the file, as far as this source reads it.
#[derive(Deserialize)]
struct RawDelta {
    #[serde(rename = "fetchTime")]
    fetch_time: String,
    #[serde(default)]
    new: Vec<Entry>,
    #[serde(default)]
    updated: Vec<Entry>,
}

/// A delta newer than the cursor.
struct Delta {
    time: Timestamp,
    new: Vec<Entry>,
    updated: Vec<Entry>,
}

/// One added or updated CVE record; the GitHub link of the record is not read.
#[derive(Deserialize)]
struct Entry {
    #[serde(rename = "cveId")]
    cve_id: String,
    #[serde(rename = "cveOrgLink")]
    cve_org_link: Option<String>,
    #[serde(rename = "dateUpdated")]
    date_updated: Option<String>,
}

/// Reads the file's array, keeping only the deltas fetched after `after`.
fn read_deltas(reader: impl std::io::Read, after: Timestamp) -> Result<Vec<Delta>, SourceError> {
    struct Newer(Timestamp);

    impl<'de> Visitor<'de> for Newer {
        type Value = Result<Vec<Delta>, String>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an array of deltas")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut kept = Vec::new();
            while let Some(delta) = seq.next_element::<RawDelta>()? {
                let Ok(time) = delta.fetch_time.parse::<Timestamp>() else {
                    return Ok(Err(format!("bad fetchTime `{}`", delta.fetch_time)));
                };
                if time > self.0 {
                    kept.push(Delta {
                        time,
                        new: delta.new,
                        updated: delta.updated,
                    });
                }
            }
            Ok(Ok(kept))
        }
    }

    let mut deserializer = serde_json::Deserializer::from_reader(reader);
    let read = serde::Deserializer::deserialize_seq(&mut deserializer, Newer(after))
        .map_err(|e| response_error(format!("delta log is not JSON: {e}")))?
        .map_err(response_error)?;
    deserializer
        .end()
        .map_err(|e| response_error(format!("delta log is not JSON: {e}")))?;
    Ok(read)
}

/// Maps one entry to an event; a pure function of the entry. The record carries no title, so the
/// title is the CVE ID, and no severity, so the level is left as the declarative feed had it.
pub fn normalize(source: &str, entry: &Value) -> Result<NormalizedEvent, String> {
    let text = |key: &str| entry.get(key).and_then(Value::as_str).map(str::trim);
    let id = text("cveId").ok_or("entry without cveId")?;
    if !id.starts_with("CVE-") {
        return Err(format!("`{id}` is not a CVE ID"));
    }
    let url = text("cveOrgLink")
        .filter(|u| u.starts_with("https://") && u.chars().count() <= MAX_LINK_CHARS)
        .filter(|u| !u.chars().any(char::is_whitespace))
        .map_or_else(
            || format!("https://www.cve.org/CVERecord?id={id}"),
            str::to_string,
        );
    Ok(NormalizedEvent {
        schema_version: SCHEMA_VERSION.to_string(),
        source: source.to_string(),
        source_item_id: id.to_string(),
        links: vec![url.clone()],
        url: Some(url),
        title: id.to_string(),
        summary: None,
        published_at: None,
        updated_at: text("dateUpdated").and_then(|t| t.parse::<Timestamp>().ok()),
        kind: EventKind::Vulnerability,
        identifiers: Identifiers {
            cve: vec![id.to_string()],
            ..Identifiers::default()
        },
        affected: Vec::new(),
        entities: cybersecurity_notify_bot_model::Entities::default(),
        severity: Severity {
            level: Some(SeverityLevel::Medium),
            ..Severity::default()
        },
        breach: None,
        incident: None,
    })
}
