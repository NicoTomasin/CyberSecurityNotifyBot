// SPDX-License-Identifier: MIT

//! The Microsoft Security Response Center CVRF API v3: each monthly document lists the CVEs of
//! that month's updates, and each CVE becomes one `vulnerability` event.
//!
//! `/updates` lists the documents with their `CurrentReleaseDate`. The first run reads the two
//! newest documents (this month and the previous one); later runs read the documents among the
//! three newest whose `CurrentReleaseDate` changed since the cursor kept in the state, and any
//! newer month. A document is several tens of megabytes, so it is downloaded to a temporary file
//! and read into small records of only the fields used here, never as a whole JSON value.

use std::collections::VecDeque;
use std::io::BufReader;

use cybersecurity_notify_bot_core::ports::HttpRequest;
use cybersecurity_notify_bot_core::sources::{
    Batches, BoxFuture, FetchOutput, RawItem, Source, SourceError, SourceHttp, SourceInfo,
    SourceState,
};
use cybersecurity_notify_bot_model::{
    Cvss, Entities, EventKind, Identifiers, NormalizedEvent, SCHEMA_VERSION, Severity,
    SeverityLevel,
};
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::{Value, json};

/// The list of documents.
const UPDATES_URL: &str = "https://api.msrc.microsoft.com/cvrf/v3.0/updates";
/// A document; the month ID (`2026-Nov`) follows.
const DOCUMENT_URL: &str = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/";
/// State key prefix: `cursor.<document ID>` is the `CurrentReleaseDate` already synchronized.
const CURSOR: &str = "cursor.";
/// Documents read by the first run.
const FIRST_RUN_DOCUMENTS: usize = 2;
/// Newest documents a later run looks at.
const WATCHED_DOCUMENTS: usize = 3;
/// Records per batch.
const BATCH: usize = 500;
/// Largest accepted document.
const MAX_DOCUMENT_BYTES: u64 = 512 * 1024 * 1024;
const MAX_SUMMARY_CHARS: usize = 1000;

/// The MSRC CVRF source.
pub struct MsrcSource {
    info: SourceInfo,
}

/// The plugin's `plugin.toml`, the single source of truth for its [`SourceInfo`].
pub const MANIFEST: &str = include_str!("../plugin.toml");

impl MsrcSource {
    /// Creates the source from its embedded manifest; a malformed manifest is an error.
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            info: SourceInfo::from_manifest("msrc-cvrf", MANIFEST, true)?,
        })
    }
}

fn response_error(message: impl Into<String>) -> SourceError {
    SourceError::Response(message.into())
}

fn json_request(url: String) -> HttpRequest {
    HttpRequest {
        url,
        headers: vec![("Accept".to_string(), "application/json".to_string())],
    }
}

/// An entry of `/updates`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Update {
    #[serde(rename = "ID")]
    id: String,
    initial_release_date: String,
    current_release_date: String,
}

#[derive(Deserialize)]
struct Updates {
    #[serde(default)]
    value: Vec<Update>,
}

/// Whether `id` is a monthly document (`2026-Nov`), as opposed to other documents the API lists
/// (`2017-May-B`, release notes of other products).
fn is_monthly(id: &str) -> bool {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    id.split_once('-').is_some_and(|(year, month)| {
        year.len() == 4 && year.bytes().all(|b| b.is_ascii_digit()) && MONTHS.contains(&month)
    })
}

/// The documents to read, oldest first (a CVE revised in a later month ends with its newest
/// data).
fn select(listing: Vec<Update>, state: &SourceState) -> Vec<Update> {
    let mut monthly: Vec<(Timestamp, Update)> = listing
        .into_iter()
        .filter(|u| is_monthly(&u.id))
        .filter_map(|u| Some((u.initial_release_date.parse::<Timestamp>().ok()?, u)))
        .collect();
    monthly.sort_by_key(|a| std::cmp::Reverse(a.0));
    let first_run = !state.keys().any(|k| k.starts_with(CURSOR));
    let mut chosen: Vec<(Timestamp, Update)> = if first_run {
        monthly.into_iter().take(FIRST_RUN_DOCUMENTS).collect()
    } else {
        // Tracked documents are known by their cursor; a month newer than every tracked one is
        // new. Older untracked months are never read.
        let newest_tracked = monthly
            .iter()
            .filter(|(_, u)| state.contains_key(&format!("{CURSOR}{}", u.id)))
            .map(|(initial, _)| *initial)
            .max();
        monthly
            .into_iter()
            .take(WATCHED_DOCUMENTS)
            .filter(
                |(initial, u)| match state.get(&format!("{CURSOR}{}", u.id)) {
                    Some(cursor) => *cursor != u.current_release_date,
                    None => newest_tracked.is_none_or(|newest| *initial > newest),
                },
            )
            .collect()
    };
    chosen.sort_by_key(|(initial, _)| *initial);
    chosen.into_iter().map(|(_, u)| u).collect()
}

#[derive(Deserialize)]
struct Document {
    #[serde(rename = "Vulnerability", default)]
    vulnerabilities: Vec<Vulnerability>,
}

#[derive(Deserialize, Default)]
struct Text {
    #[serde(rename = "Value")]
    value: Option<String>,
}

#[derive(Deserialize)]
struct Vulnerability {
    #[serde(rename = "CVE")]
    cve: Option<String>,
    #[serde(rename = "Title", default)]
    title: Text,
    #[serde(rename = "Threats", default)]
    threats: Vec<Threat>,
    #[serde(rename = "CVSSScoreSets", default)]
    scores: Vec<Score>,
    #[serde(rename = "RevisionHistory", default)]
    revisions: Vec<Revision>,
}

#[derive(Deserialize)]
struct Threat {
    #[serde(rename = "Type")]
    kind: i64,
    #[serde(rename = "Description", default)]
    description: Text,
}

#[derive(Deserialize)]
struct Score {
    #[serde(rename = "BaseScore")]
    base: Option<f64>,
    #[serde(rename = "Vector")]
    vector: Option<String>,
}

#[derive(Deserialize)]
struct Revision {
    #[serde(rename = "Date")]
    date: Option<String>,
}

/// CVRF threat types.
const THREAT_IMPACT: i64 = 0;
const THREAT_EXPLOIT_STATUS: i64 = 1;
const THREAT_SEVERITY: i64 = 3;

/// A CVRF date has no zone; MSRC publishes UTC.
fn revision_time(date: &str) -> Option<Timestamp> {
    let time = format!("{}Z", date.trim_end_matches('Z'))
        .parse::<Timestamp>()
        .ok()?;
    // `0001-01-01T00:00:00` stands for "not set".
    (time.as_second() > 0).then_some(time)
}

impl Vulnerability {
    /// The record of the CVE as a raw item, or `None` for entries that are not CVEs (the
    /// documents also hold advisories such as `ADV260001`).
    fn raw(&self, document: &str) -> Option<RawItem> {
        let cve = self.cve.as_deref()?.trim();
        if !cve.starts_with("CVE-") {
            return None;
        }
        let threat_texts = |kind: i64| {
            self.threats
                .iter()
                .filter(move |t| t.kind == kind)
                .filter_map(|t| t.description.value.as_deref())
        };
        let mut impacts: Vec<&str> = Vec::new();
        for impact in threat_texts(THREAT_IMPACT) {
            if !impacts.contains(&impact) {
                impacts.push(impact);
            }
        }
        // The most severe rating of any product.
        let severity = threat_texts(THREAT_SEVERITY).max_by_key(|s| severity_rank(s));
        let exploited = threat_texts(THREAT_EXPLOIT_STATUS).any(|s| s.contains("Exploited:Yes"));
        // The highest base score of any product, with its vector.
        let score = self
            .scores
            .iter()
            .filter_map(|s| Some((s.base?, s.vector.as_deref())))
            .max_by(|a, b| a.0.total_cmp(&b.0));
        let times: Vec<Timestamp> = self
            .revisions
            .iter()
            .filter_map(|r| revision_time(r.date.as_deref()?))
            .collect();
        Some(RawItem {
            id: cve.to_string(),
            data: json!({
                "cve": cve,
                "title": self.title.value,
                "document": document,
                "impacts": impacts,
                "severity": severity,
                "exploited": exploited,
                "cvss": score.map(|(base, vector)| json!({"score": base, "vector": vector})),
                "published": times.iter().min().map(ToString::to_string),
                "updated": times.iter().max().map(ToString::to_string),
            }),
        })
    }
}

fn severity_rank(rating: &str) -> u8 {
    match rating {
        "Critical" => 4,
        "Important" => 3,
        "Moderate" => 2,
        "Low" => 1,
        _ => 0,
    }
}

/// Reads downloaded documents one after the other, yielding their CVEs in batches.
struct DocumentBatches {
    documents: VecDeque<(String, std::fs::File)>,
    queue: VecDeque<RawItem>,
}

impl Iterator for DocumentBatches {
    type Item = Result<Vec<RawItem>, SourceError>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.queue.is_empty() {
            let (id, file) = self.documents.pop_front()?;
            let document: Document = match serde_json::from_reader(BufReader::new(file)) {
                Ok(document) => document,
                Err(e) => return Some(Err(response_error(format!("{id} is not CVRF JSON: {e}")))),
            };
            self.queue = document
                .vulnerabilities
                .iter()
                .filter_map(|v| v.raw(&id))
                .collect();
        }
        let take = self.queue.len().min(BATCH);
        Some(Ok(self.queue.drain(..take).collect()))
    }
}

impl Source for MsrcSource {
    fn info(&self) -> &SourceInfo {
        &self.info
    }

    fn fetch<'a>(
        &'a self,
        http: &'a dyn SourceHttp,
        state: &'a mut SourceState,
    ) -> BoxFuture<'a, Result<FetchOutput, SourceError>> {
        Box::pin(async move {
            let response = http.get(json_request(UPDATES_URL.to_string())).await?;
            if response.status != 200 {
                return Err(response_error(format!("updates: HTTP {}", response.status)));
            }
            let listing: Updates = serde_json::from_slice(&response.body)
                .map_err(|e| response_error(format!("updates is not JSON: {e}")))?;
            let mut documents = VecDeque::new();
            for update in select(listing.value, state) {
                let download = http
                    .download(
                        json_request(format!("{DOCUMENT_URL}{}", update.id)),
                        MAX_DOCUMENT_BYTES,
                    )
                    .await?;
                if download.status != 200 {
                    return Err(response_error(format!(
                        "{}: HTTP {}",
                        update.id, download.status
                    )));
                }
                state.insert(
                    format!("{CURSOR}{}", update.id),
                    update.current_release_date,
                );
                documents.push_back((update.id, download.file));
            }
            let batches: Batches = Box::new(DocumentBatches {
                documents,
                queue: VecDeque::new(),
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

/// Maps one condensed CVE record to an event; a pure function of the record.
pub fn normalize(source: &str, data: &Value) -> Result<NormalizedEvent, String> {
    let text = |key: &str| {
        data.get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|t| !t.is_empty())
    };
    let cve = text("cve").ok_or("record without CVE")?;
    let time = |key: &str| text(key).and_then(|t| t.parse::<Timestamp>().ok());
    let level = match text("severity") {
        Some("Critical") => Some(SeverityLevel::Critical),
        Some("Important") => Some(SeverityLevel::High),
        Some("Moderate") => Some(SeverityLevel::Medium),
        Some("Low") => Some(SeverityLevel::Low),
        _ => None,
    };
    let cvss = data.get("cvss").and_then(|c| {
        let vector = c.get("vector").and_then(Value::as_str)?;
        let version = vector.strip_prefix("CVSS:")?.split('/').next()?;
        Some(Cvss {
            version: version.to_string(),
            score: c.get("score").and_then(Value::as_f64)?,
            vector: Some(vector.to_string()),
        })
    });
    let impacts: Vec<&str> = data
        .get("impacts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let summary = (!impacts.is_empty())
        .then(|| format!("Impact: {}.", impacts.join(", ")))
        .map(|s| s.chars().take(MAX_SUMMARY_CHARS).collect());
    Ok(NormalizedEvent {
        schema_version: SCHEMA_VERSION.to_string(),
        source: source.to_string(),
        source_item_id: cve.to_string(),
        url: Some(format!(
            "https://msrc.microsoft.com/update-guide/vulnerability/{cve}"
        )),
        title: text("title").unwrap_or(cve).to_string(),
        summary,
        published_at: time("published"),
        updated_at: time("updated"),
        kind: EventKind::Vulnerability,
        identifiers: Identifiers {
            cve: vec![cve.to_string()],
            ..Identifiers::default()
        },
        links: Vec::new(),
        affected: Vec::new(),
        entities: Entities {
            vendors: vec!["vendor:microsoft".to_string()],
            ..Entities::default()
        },
        severity: Severity {
            level,
            cvss,
            exploited: data
                .get("exploited")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            ..Severity::default()
        },
        breach: None,
        incident: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update(id: &str, initial: &str, current: &str) -> Update {
        Update {
            id: id.to_string(),
            initial_release_date: initial.to_string(),
            current_release_date: current.to_string(),
        }
    }

    fn listing() -> Vec<Update> {
        vec![
            update("1999-Sep", "1999-09-02T00:00:00Z", "2026-11-16T22:14:32Z"),
            update("2026-Sep", "2026-09-08T07:00:00Z", "2026-12-01T01:35:19Z"),
            update("2026-Nov", "2026-11-10T08:00:00Z", "2026-12-01T01:36:39Z"),
            update("2017-May-B", "2017-05-09T07:00:00Z", "2017-05-09T07:00:00Z"),
            update("2026-Oct", "2026-10-13T07:00:00Z", "2026-12-01T01:36:08Z"),
            update("2026-Aug", "2026-08-11T07:00:00Z", "2026-12-01T01:35:40Z"),
        ]
    }

    fn ids(updates: &[Update]) -> Vec<&str> {
        updates.iter().map(|u| u.id.as_str()).collect()
    }

    #[test]
    fn only_monthly_documents_count() {
        assert!(is_monthly("2026-Nov"));
        assert!(!is_monthly("2017-May-B"));
        assert!(!is_monthly("1999-Sep-x"));
        assert!(!is_monthly("2026-Foo"));
        assert!(!is_monthly("Mariner"));
    }

    #[test]
    fn the_first_run_reads_the_current_and_previous_month_oldest_first() {
        let chosen = select(listing(), &SourceState::new());
        assert_eq!(ids(&chosen), ["2026-Oct", "2026-Nov"]);
    }

    #[test]
    fn later_runs_read_changed_documents_and_new_months_only() {
        let mut state = SourceState::new();
        state.insert(
            "cursor.2026-Nov".to_string(),
            "2026-12-01T01:36:39Z".to_string(),
        );
        state.insert(
            "cursor.2026-Oct".to_string(),
            "2026-11-20T00:00:00Z".to_string(),
        );
        // Oct changed; Nov did not; Sep is older than every tracked month and was never read.
        assert_eq!(ids(&select(listing(), &state)), ["2026-Oct"]);
        // A new month is read with the changed ones, oldest first.
        let mut with_dec = listing();
        with_dec.push(update(
            "2026-Dec",
            "2026-12-08T08:00:00Z",
            "2026-12-08T08:00:00Z",
        ));
        assert_eq!(ids(&select(with_dec, &state)), ["2026-Oct", "2026-Dec"]);
    }
}
