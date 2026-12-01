// SPDX-License-Identifier: MIT

//! Wordfence Intelligence, production feed v3: vulnerabilities of `WordPress` core, plugins, and
//! themes. The feed is one JSON object keyed by Wordfence's vulnerability UUIDs, a full snapshot
//! of tens of megabytes. It is streamed to a temporary file with `download` and read record by
//! record, so only the records newer than the cursor are kept in memory. The first run keeps the
//! records updated in the 30 days before the feed's newest record, because the notification of a years-old vulnerability the
//! instance never saw would be noise; later runs keep the records updated since the newest
//! `updated` time seen. The correlator recognizes unchanged records by their content hash.
//!
//! Affected software is not given as purls: the package URL specification used here has no
//! `WordPress` type the inventory could match, so the events carry the `tech:wordpress` entity and
//! name the plugin or theme, its slug, and its affected versions in the summary.

use std::fmt::{self, Write as _};
use std::io::{BufReader, Seek};

use cybersecurity_notify_bot_core::ports::HttpRequest;
use cybersecurity_notify_bot_core::sources::{
    BoxFuture, FetchOutput, RawItem, Source, SourceError, SourceHttp, SourceInfo, SourceState,
};
use cybersecurity_notify_bot_model::{
    Cvss, Entities, EventKind, Identifiers, NormalizedEvent, SCHEMA_VERSION, Severity,
    SeverityLevel,
};
use jiff::{SignedDuration, Timestamp};
use serde::Deserializer;
use serde::de::{MapAccess, Visitor};
use serde_json::Value;

/// The production feed.
pub const FEED_URL: &str =
    "https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production";
const CURSOR: &str = "cursor";
const ETAG: &str = "http.etag";
const LAST_MODIFIED: &str = "http.last_modified";
/// Records older than this are not reported on the first run.
const FIRST_RUN_DAYS: i64 = 30;
/// Largest accepted feed.
const MAX_FEED_BYTES: u64 = 512 * 1024 * 1024;
const MAX_SUMMARY_CHARS: usize = 1000;
const MAX_LINKS: usize = 20;
const MAX_SOFTWARE_LISTED: usize = 5;

/// The Wordfence production-feed source.
pub struct WordfenceSource {
    info: SourceInfo,
}

/// The plugin's `plugin.toml`, the single source of truth for its [`SourceInfo`].
pub const MANIFEST: &str = include_str!("../plugin.toml");

impl WordfenceSource {
    /// Creates the source from its embedded manifest; a malformed manifest is an error.
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            info: SourceInfo::from_manifest("wordfence-production", MANIFEST, true)?,
        })
    }
}

fn response_error(message: impl Into<String>) -> SourceError {
    SourceError::Response(message.into())
}

fn time(record: &Value, key: &str) -> Option<Timestamp> {
    record.get(key)?.as_str()?.parse().ok()
}

/// Reads the feed's top-level object entry by entry and keeps the records updated at or after
/// `cutoff`, remembering the newest `updated` time of the whole feed.
struct Recent {
    cutoff: Timestamp,
}

struct Kept {
    items: Vec<RawItem>,
    newest: Option<Timestamp>,
}

impl<'de> Visitor<'de> for Recent {
    type Value = Kept;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object of vulnerability records")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Kept, A::Error> {
        let mut kept = Kept {
            items: Vec::new(),
            newest: None,
        };
        while let Some(key) = map.next_key::<String>()? {
            let mut record: Value = map.next_value()?;
            // Records without a time are as old as the feed's oldest: published is the fallback.
            let Some(updated) = time(&record, "updated").or_else(|| time(&record, "published"))
            else {
                continue;
            };
            kept.newest = kept.newest.max(Some(updated));
            if updated < self.cutoff {
                continue;
            }
            let id = record
                .get("id")
                .and_then(Value::as_str)
                .map_or(key, str::to_string);
            record["id"] = Value::String(id.clone());
            kept.items.push(RawItem { id, data: record });
        }
        Ok(kept)
    }
}

/// Reads the feed from its start, keeping the records updated at or after `cutoff`.
fn scan(mut file: &std::fs::File, cutoff: Timestamp) -> Result<Kept, SourceError> {
    file.rewind()
        .map_err(|e| response_error(format!("cannot read the feed: {e}")))?;
    let mut json = serde_json::Deserializer::from_reader(BufReader::new(file));
    let kept = json
        .deserialize_map(Recent { cutoff })
        .map_err(|e| response_error(format!("feed is not a JSON object: {e}")))?;
    json.end()
        .map_err(|e| response_error(format!("feed has trailing content: {e}")))?;
    Ok(kept)
}

impl Source for WordfenceSource {
    fn info(&self) -> &SourceInfo {
        &self.info
    }

    fn fetch<'a>(
        &'a self,
        http: &'a dyn SourceHttp,
        state: &'a mut SourceState,
    ) -> BoxFuture<'a, Result<FetchOutput, SourceError>> {
        Box::pin(async move {
            let cursor = state.get(CURSOR).and_then(|c| c.parse::<Timestamp>().ok());
            let mut headers = vec![("Accept".to_string(), "application/json".to_string())];
            if let Some(etag) = state.get(ETAG) {
                headers.push(("If-None-Match".to_string(), etag.clone()));
            }
            if let Some(modified) = state.get(LAST_MODIFIED) {
                headers.push(("If-Modified-Since".to_string(), modified.clone()));
            }
            let download = http
                .download(
                    HttpRequest {
                        url: FEED_URL.to_string(),
                        headers,
                    },
                    MAX_FEED_BYTES,
                )
                .await?;
            if download.status == 304 {
                return Ok(FetchOutput::items(Vec::new()));
            }
            if download.status != 200 {
                return Err(response_error(format!("HTTP {}", download.status)));
            }
            // The first run reports the last 30 days of the feed itself, not of the clock: a first
            // pass finds the newest `updated` time.
            let (cutoff, kept) = if let Some(cursor) = cursor {
                (cursor, scan(&download.file, cursor)?)
            } else {
                let newest = scan(&download.file, Timestamp::MAX)?.newest;
                let cutoff = newest
                    .and_then(|n| {
                        n.checked_sub(SignedDuration::from_hours(24 * FIRST_RUN_DAYS))
                            .ok()
                    })
                    .unwrap_or(Timestamp::MIN);
                (cutoff, scan(&download.file, cutoff)?)
            };
            for (key, header) in [(ETAG, "etag"), (LAST_MODIFIED, "last-modified")] {
                if let Some(value) = download.header(header) {
                    state.insert(key.to_string(), value.to_string());
                }
            }
            let next = kept.newest.map_or(cutoff, |n| n.max(cutoff));
            state.insert(CURSOR.to_string(), next.to_string());
            Ok(FetchOutput::items(kept.items))
        })
    }

    fn normalize(&self, item: &RawItem) -> Result<NormalizedEvent, String> {
        normalize(&self.info.id, &item.data)
    }
}

/// A version bound as text: `*` is no bound.
fn bound(version: &str, inclusive: bool, lower: bool) -> Option<String> {
    if version.is_empty() || version == "*" {
        return None;
    }
    let operator = match (lower, inclusive) {
        (true, true) => ">=",
        (true, false) => ">",
        (false, true) => "<=",
        (false, false) => "<",
    };
    Some(format!("{operator}{version}"))
}

/// The affected versions of one software entry, such as `>=1.0 <=1.2.3`.
fn affected_versions(software: &Value) -> Vec<String> {
    let Some(ranges) = software.get("affected_versions").and_then(Value::as_object) else {
        return Vec::new();
    };
    ranges
        .iter()
        .map(|(label, range)| {
            let text = |key: &str| range.get(key).and_then(Value::as_str).unwrap_or("*");
            let flag = |key: &str| range.get(key).and_then(Value::as_bool).unwrap_or(true);
            let parts: Vec<String> = [
                bound(text("from_version"), flag("from_inclusive"), true),
                bound(text("to_version"), flag("to_inclusive"), false),
            ]
            .into_iter()
            .flatten()
            .collect();
            if parts.is_empty() {
                // Either all versions or a record without the structured bounds.
                if range.get("from_version").is_some() {
                    "all versions".to_string()
                } else {
                    label.clone()
                }
            } else {
                parts.join(" ")
            }
        })
        .collect()
}

/// `WordPress plugin Name (slug) <=1.2.3, fixed in 1.2.4`, one entry of the summary.
fn software_line(software: &Value) -> Option<String> {
    let text = |key: &str| software.get(key).and_then(Value::as_str).map(str::trim);
    let name = text("name").filter(|n| !n.is_empty())?;
    let kind = match text("type") {
        Some("plugin") => "plugin ",
        Some("theme") => "theme ",
        _ => "",
    };
    let mut line = if text("type") == Some("core") {
        "WordPress core".to_string()
    } else {
        format!("WordPress {kind}{name}")
    };
    if let Some(slug) = text("slug").filter(|s| !s.is_empty() && text("type") != Some("core")) {
        let _ = write!(line, " ({slug})");
    }
    let versions = affected_versions(software);
    if !versions.is_empty() {
        line.push(' ');
        line.push_str(&versions.join(", "));
    }
    let fixed: Vec<&str> = software
        .get("patched_versions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if !fixed.is_empty() {
        let _ = write!(line, ", fixed in {}", fixed.join(", "));
    }
    Some(line)
}

fn cvss(record: &Value) -> Option<Cvss> {
    let cvss = record.get("cvss")?;
    let score = cvss.get("score").and_then(Value::as_f64)?;
    if !(0.0..=10.0).contains(&score) {
        return None;
    }
    let vector = cvss
        .get("vector")
        .and_then(Value::as_str)
        .map(str::to_string);
    let version = vector
        .as_deref()
        .and_then(|v| v.strip_prefix("CVSS:"))
        .and_then(|v| v.split('/').next())
        .filter(|v| matches!(*v, "4.0" | "3.1" | "3.0"))
        .unwrap_or("3.1");
    Some(Cvss {
        version: version.to_string(),
        score,
        vector,
    })
}

/// Maps one feed record to an event; a pure function of the record.
pub fn normalize(source: &str, record: &Value) -> Result<NormalizedEvent, String> {
    let id = record
        .get("id")
        .and_then(Value::as_str)
        .ok_or("record without id")?;
    let text = |key: &str| {
        record
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|t| !t.is_empty())
    };
    let title = text("title").unwrap_or(id).to_string();
    let software: Vec<&Value> = record
        .get("software")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .collect();
    let mut entries: Vec<String> = software
        .iter()
        .filter_map(|s| software_line(s))
        .take(MAX_SOFTWARE_LISTED)
        .collect();
    if software.len() > MAX_SOFTWARE_LISTED {
        entries.push(format!("and {} more", software.len() - MAX_SOFTWARE_LISTED));
    }
    let mut summary = text("description").unwrap_or_default().to_string();
    if !entries.is_empty() {
        if !summary.is_empty() {
            summary.push(' ');
        }
        let _ = write!(summary, "Affected: {}.", entries.join("; "));
    }
    let summary = (!summary.is_empty()).then(|| summary.chars().take(MAX_SUMMARY_CHARS).collect());
    let cve: Vec<String> = text("cve").into_iter().map(str::to_string).collect();
    let references: Vec<String> = record
        .get("references")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .chain(text("cve_link"))
        .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
        .filter(|u| !u.chars().any(char::is_whitespace))
        .take(MAX_LINKS)
        .map(str::to_string)
        .collect();
    let cvss = cvss(record);
    let level = record
        .get("cvss")
        .and_then(|c| c.get("rating"))
        .and_then(Value::as_str)
        .and_then(|r| match r.to_ascii_lowercase().as_str() {
            "critical" => Some(SeverityLevel::Critical),
            "high" => Some(SeverityLevel::High),
            "medium" => Some(SeverityLevel::Medium),
            "low" => Some(SeverityLevel::Low),
            _ => None,
        });
    Ok(NormalizedEvent {
        schema_version: SCHEMA_VERSION.to_string(),
        source: source.to_string(),
        source_item_id: id.to_string(),
        url: Some(format!(
            "https://www.wordfence.com/threat-intel/vulnerabilities/id/{id}"
        )),
        title,
        summary,
        published_at: time(record, "published"),
        updated_at: time(record, "updated"),
        kind: EventKind::Vulnerability,
        identifiers: Identifiers {
            cve,
            other: vec![format!("wordfence:{id}")],
            ..Identifiers::default()
        },
        links: references,
        affected: Vec::new(),
        entities: Entities {
            technologies: vec!["tech:wordpress".to_string()],
            ..Entities::default()
        },
        severity: Severity {
            level,
            cvss,
            ..Severity::default()
        },
        breach: None,
        incident: None,
    })
}
