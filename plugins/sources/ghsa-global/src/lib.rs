// SPDX-License-Identifier: MIT

//! The global advisories of the GitHub Advisory Database: reviewed advisories (vulnerabilities)
//! and malware advisories, newest update first.
//!
//! Each stream is read page by page (`per_page=100`, `sort=updated`, following the `Link` header's
//! `rel="next"`) until an advisory is not newer than the stream's cursor, at most 5 pages per run:
//! the unauthenticated limit is 60 requests per hour and two streams are read. The first run has
//! no cursor and so reads the 500 most recently updated advisories of each stream; older ones
//! reach the instance through the OSV mirror, which aggregates this database for its ecosystems.
//! The correlator merges advisories by GHSA ID, so what both report collapses into one story; this
//! source adds timeliness and GitHub's severity. Withdrawn advisories are withdrawn.
//!
//! The token is optional. The shared HTTP layer adds it as a bearer `Authorization` header when
//! the operator provides it; this code never sees it.

use cybersecurity_notify_bot_core::ports::HttpRequest;
use cybersecurity_notify_bot_core::sources::{
    BoxFuture, FetchOutput, RawItem, Source, SourceError, SourceHttp, SourceInfo, SourceState,
};
use cybersecurity_notify_bot_model::{
    Affected, Component, Cvss, EventKind, Identifiers, NormalizedEvent, Range, RangeEvent,
    RangeType, SCHEMA_VERSION, Severity, SeverityLevel, ecosystem_purl,
};
use jiff::Timestamp;
use serde_json::Value;

/// The advisories endpoint, without the stream selector.
pub const BASE: &str = "https://api.github.com/advisories?per_page=100&sort=updated&direction=desc";
/// The streams: state key suffix and the query that selects it.
const STREAMS: [(&str, &str); 2] = [("reviewed", ""), ("malware", "&type=malware")];
/// Most pages read per stream and run.
const MAX_PAGES: usize = 5;
const MAX_SUMMARY_CHARS: usize = 1000;
const MAX_LINKS: usize = 20;
const MAX_AFFECTED: usize = 100;
const MAX_RANGES: usize = 50;

/// The advisory source.
pub struct GhsaSource {
    info: SourceInfo,
}

/// The plugin's `plugin.toml`, the single source of truth for its [`SourceInfo`].
pub const MANIFEST: &str = include_str!("../plugin.toml");

impl GhsaSource {
    /// Creates the source from its embedded manifest; a malformed manifest is an error.
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            info: SourceInfo::from_manifest("ghsa-global", MANIFEST, true)?,
        })
    }
}

fn response_error(message: impl Into<String>) -> SourceError {
    SourceError::Response(message.into())
}

/// The `rel="next"` URL of a `Link` header, when it stays on the advisories endpoint.
fn next_url(link: &str) -> Option<String> {
    link.split(',').find_map(|part| {
        let (target, params) = part.split_once(';')?;
        if !params.split(';').any(|p| p.trim() == "rel=\"next\"") {
            return None;
        }
        let url = target.trim().strip_prefix('<')?.strip_suffix('>')?;
        url.starts_with("https://api.github.com/advisories?")
            .then(|| url.to_string())
    })
}

fn time(data: &Value, key: &str) -> Option<Timestamp> {
    data.get(key)?.as_str()?.parse().ok()
}

/// Reads one stream; returns its new items, withdrawn IDs, and its new cursor.
async fn stream(
    http: &dyn SourceHttp,
    query: &str,
    cursor: Option<Timestamp>,
) -> Result<(Vec<RawItem>, Vec<String>, Option<Timestamp>), SourceError> {
    let mut items = Vec::new();
    let mut withdrawn = Vec::new();
    let mut newest = cursor;
    let mut url = format!("{BASE}{query}");
    'pages: for _ in 0..MAX_PAGES {
        let response = http
            .get(HttpRequest {
                url: url.clone(),
                headers: vec![
                    (
                        "Accept".to_string(),
                        "application/vnd.github+json".to_string(),
                    ),
                    ("X-GitHub-Api-Version".to_string(), "2022-11-28".to_string()),
                ],
            })
            .await?;
        if response.status != 200 {
            return Err(response_error(format!("HTTP {}", response.status)));
        }
        let page: Value = serde_json::from_slice(&response.body)
            .map_err(|e| response_error(format!("response is not JSON: {e}")))?;
        let advisories = page
            .as_array()
            .ok_or_else(|| response_error("response is not an array"))?;
        for advisory in advisories {
            let Some(id) = advisory.get("ghsa_id").and_then(Value::as_str) else {
                continue;
            };
            let updated = time(advisory, "updated_at");
            // Newest first: the first advisory the cursor already covers ends the stream.
            if let (Some(updated), Some(cursor)) = (updated, cursor)
                && updated <= cursor
            {
                break 'pages;
            }
            newest = newest.max(updated);
            if advisory.get("withdrawn_at").is_some_and(|w| !w.is_null()) {
                withdrawn.push(id.to_string());
            } else {
                items.push(RawItem {
                    id: id.to_string(),
                    data: advisory.clone(),
                });
            }
        }
        match response.header("link").and_then(next_url) {
            Some(next) if !advisories.is_empty() => url = next,
            _ => break,
        }
    }
    Ok((items, withdrawn, newest))
}

impl Source for GhsaSource {
    fn info(&self) -> &SourceInfo {
        &self.info
    }

    fn fetch<'a>(
        &'a self,
        http: &'a dyn SourceHttp,
        state: &'a mut SourceState,
    ) -> BoxFuture<'a, Result<FetchOutput, SourceError>> {
        Box::pin(async move {
            let mut items = Vec::new();
            let mut withdrawn = Vec::new();
            let mut cursors = Vec::new();
            for (name, query) in STREAMS {
                let key = format!("ghsa.{name}");
                let cursor = state.get(&key).and_then(|c| c.parse::<Timestamp>().ok());
                let (found, gone, newest) = stream(http, query, cursor).await?;
                items.extend(found);
                withdrawn.extend(gone);
                cursors.push((key, newest));
            }
            // Cursors move only when every stream succeeded.
            for (key, newest) in cursors {
                if let Some(newest) = newest {
                    state.insert(key, newest.to_string());
                }
            }
            let mut output = FetchOutput::items(items);
            output.withdrawn = withdrawn;
            Ok(output)
        })
    }

    fn normalize(&self, item: &RawItem) -> Result<NormalizedEvent, String> {
        normalize(&self.info.id, &item.data)
    }
}

fn text<'a>(data: &'a Value, key: &str) -> Option<&'a str> {
    data.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// The ranges and fixed version of one `vulnerable_version_range`, such as `>= 1.0, < 1.2.3`.
/// GitHub's operators map to OSV events; `>` has no equivalent and is stored as `introduced`,
/// which keeps one extra version in range rather than losing one.
fn range_events(range: &str) -> Vec<RangeEvent> {
    let mut events = Vec::new();
    for constraint in range.split(',') {
        let constraint = constraint.trim();
        let Some((op, version)) = constraint.split_once(char::is_whitespace) else {
            continue;
        };
        let version = version.trim().to_string();
        if version.is_empty() {
            continue;
        }
        match op {
            ">=" | ">" => events.push(RangeEvent::Introduced(version)),
            "<" => events.push(RangeEvent::Fixed(version)),
            "<=" => events.push(RangeEvent::LastAffected(version)),
            "=" => {
                events.push(RangeEvent::Introduced(version.clone()));
                events.push(RangeEvent::LastAffected(version));
            }
            _ => {}
        }
    }
    if !events.is_empty() && !matches!(events.first(), Some(RangeEvent::Introduced(_))) {
        events.insert(0, RangeEvent::Introduced("0".to_string()));
    }
    events
}

/// The packages of an advisory as purls, one entry per package.
fn affected(advisory: &Value) -> Vec<Affected> {
    let mut out: Vec<Affected> = Vec::new();
    let entries = advisory
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    for entry in entries {
        let Some(package) = entry.get("package") else {
            continue;
        };
        let (Some(ecosystem), Some(name)) = (text(package, "ecosystem"), text(package, "name"))
        else {
            continue;
        };
        let Some(purl) = ecosystem_purl(ecosystem, name) else {
            continue;
        };
        let index = match out
            .iter()
            .position(|a| a.component.purl.as_deref() == Some(purl.as_str()))
        {
            Some(index) => index,
            None if out.len() < MAX_AFFECTED => {
                out.push(Affected {
                    component: Component {
                        purl: Some(purl),
                        cpe: None,
                    },
                    ranges: Vec::new(),
                    fixed: Vec::new(),
                });
                out.len() - 1
            }
            None => continue,
        };
        let item = &mut out[index];
        if let Some(fixed) = text(entry, "first_patched_version")
            && !item.fixed.iter().any(|f| f == fixed)
        {
            item.fixed.push(fixed.to_string());
        }
        let events = text(entry, "vulnerable_version_range").map_or_else(Vec::new, range_events);
        if !events.is_empty() {
            let range = Range {
                kind: RangeType::Ecosystem,
                events,
            };
            if item.ranges.len() < MAX_RANGES && !item.ranges.contains(&range) {
                item.ranges.push(range);
            }
        }
    }
    out
}

/// The CVSS score of an advisory, newest version first; zero scores are GitHub's "none".
fn cvss(advisory: &Value) -> Option<Cvss> {
    let severities = advisory.get("cvss_severities");
    let candidates = [
        severities.and_then(|s| s.get("cvss_v4")),
        severities.and_then(|s| s.get("cvss_v3")),
        advisory.get("cvss"),
    ];
    for candidate in candidates.into_iter().flatten() {
        let score = candidate.get("score").and_then(Value::as_f64);
        let vector = text(candidate, "vector_string");
        let version = vector
            .and_then(|v| v.strip_prefix("CVSS:"))
            .and_then(|v| v.split('/').next());
        if let (Some(score), Some(vector), Some(version)) = (score, vector, version)
            && score > 0.0
        {
            return Some(Cvss {
                version: version.to_string(),
                score,
                vector: Some(vector.to_string()),
            });
        }
    }
    None
}

fn level(name: &str) -> Option<SeverityLevel> {
    match name {
        "critical" => Some(SeverityLevel::Critical),
        "high" => Some(SeverityLevel::High),
        "medium" => Some(SeverityLevel::Medium),
        "low" => Some(SeverityLevel::Low),
        _ => None,
    }
}

/// Maps one advisory to a normalized event; a pure function of the advisory.
pub fn normalize(source: &str, data: &Value) -> Result<NormalizedEvent, String> {
    let id = text(data, "ghsa_id").ok_or("advisory without ghsa_id")?;
    if !id.starts_with("GHSA-") {
        return Err(format!("`{id}` is not a GHSA ID"));
    }
    let malware = text(data, "type") == Some("malware");
    let summary = text(data, "summary");
    let description = text(data, "description").map(|d| {
        d.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(MAX_SUMMARY_CHARS)
            .collect::<String>()
    });
    let links: Vec<String> = data
        .get("references")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
        .filter(|u| !u.chars().any(char::is_whitespace))
        .take(MAX_LINKS)
        .map(str::to_string)
        .collect();
    Ok(NormalizedEvent {
        schema_version: SCHEMA_VERSION.to_string(),
        source: source.to_string(),
        source_item_id: id.to_string(),
        url: Some(text(data, "html_url").map_or_else(
            || format!("https://github.com/advisories/{id}"),
            str::to_string,
        )),
        title: summary.unwrap_or(id).to_string(),
        summary: description,
        published_at: time(data, "published_at"),
        updated_at: time(data, "updated_at"),
        kind: if malware {
            EventKind::MaliciousPackage
        } else {
            EventKind::Vulnerability
        },
        identifiers: Identifiers {
            ghsa: vec![id.to_string()],
            cve: text(data, "cve_id")
                .filter(|c| c.starts_with("CVE-"))
                .map(str::to_string)
                .into_iter()
                .collect(),
            ..Identifiers::default()
        },
        links,
        affected: affected(data),
        entities: cybersecurity_notify_bot_model::Entities::default(),
        severity: Severity {
            level: text(data, "severity").and_then(level),
            cvss: cvss(data),
            ..Severity::default()
        },
        breach: None,
        incident: None,
    })
}
