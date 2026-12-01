// SPDX-License-Identifier: MIT

//! The NVD CVE API 2.0: CVEs with their CVSS scores and CPE applicability.
//!
//! Each run asks for the CVEs modified since the cursor (`lastModStartDate` to `lastModEndDate`,
//! at most 120 days, NVD's limit) and pages through them 2000 at a time. The first run asks for
//! the last 7 days only, not for the whole database: the NVD holds about 250 000 CVEs, a backfill
//! would spend hours of the 5-requests-per-30-seconds budget and hundreds of megabytes, and
//! recency is also covered by the CVE List `deltaLog` feed and by the OSV mirror. When the cursor
//! is older than 120 days, or a window holds more CVEs than one run keeps in memory, the window
//! is cut and the next run continues from where this one stopped. Rejected CVEs are withdrawn.
//!
//! The API key is optional. The shared HTTP layer adds it as the `apiKey` header when the operator
//! provides it; this code never sees it.

use cybersecurity_notify_bot_core::ports::HttpRequest;
use cybersecurity_notify_bot_core::sources::{
    BoxFuture, FetchOutput, RawItem, Source, SourceError, SourceHttp, SourceInfo, SourceState,
};
use cybersecurity_notify_bot_model::{
    Affected, Component, Cvss, EventKind, Identifiers, NormalizedEvent, Range, RangeEvent,
    RangeType, SCHEMA_VERSION, Severity,
};
use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value};

/// The API endpoint.
pub const BASE: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
/// State key: the end of the last window fetched successfully.
const CURSOR: &str = "nvd.cursor";
/// CVEs per page, the API maximum.
const PAGE_SIZE: usize = 2000;
/// Most pages read per window; a larger window is cut in half.
const MAX_PAGES: usize = 10;
/// How far back the first run looks.
const FIRST_RUN: SignedDuration = SignedDuration::from_hours(7 * 24);
/// Longest window the API accepts.
const MAX_WINDOW: SignedDuration = SignedDuration::from_hours(120 * 24);
/// A window is never cut below this.
const MIN_WINDOW: SignedDuration = SignedDuration::from_secs(60);
const MAX_SUMMARY_CHARS: usize = 1000;
const MAX_TITLE_CHARS: usize = 140;
const MAX_LINKS: usize = 20;
/// Most components kept per CVE, and most ranges per component.
const MAX_AFFECTED: usize = 300;
const MAX_RANGES: usize = 100;

/// The NVD source.
pub struct NvdSource {
    info: SourceInfo,
}

/// The plugin's `plugin.toml`, the single source of truth for its [`SourceInfo`].
pub const MANIFEST: &str = include_str!("../plugin.toml");

impl NvdSource {
    /// Creates the source from its embedded manifest; a malformed manifest is an error.
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            info: SourceInfo::from_manifest("nvd-cves", MANIFEST, true)?,
        })
    }

    /// Fetches the CVEs modified since the cursor, as of `now`.
    pub async fn fetch_at(
        &self,
        http: &dyn SourceHttp,
        state: &mut SourceState,
        now: Timestamp,
    ) -> Result<FetchOutput, SourceError> {
        let now = whole_seconds(now)?;
        let start = match state.get(CURSOR).and_then(|c| c.parse::<Timestamp>().ok()) {
            Some(cursor) => whole_seconds(cursor)?,
            None => shift(now, -FIRST_RUN)?,
        };
        if start >= now {
            return Ok(FetchOutput::items(Vec::new()));
        }
        let mut end = now.min(shift(start, MAX_WINDOW)?);
        loop {
            match window(http, start, end).await? {
                Window::Done { items, withdrawn } => {
                    state.insert(CURSOR.to_string(), end.to_string());
                    let mut output = FetchOutput::items(items);
                    output.withdrawn = withdrawn;
                    return Ok(output);
                }
                Window::TooLarge => {
                    let half = end.duration_since(start) / 2;
                    if half < MIN_WINDOW {
                        return Err(SourceError::Response(
                            "too many CVEs modified within one minute".to_string(),
                        ));
                    }
                    end = shift(start, half)?;
                }
            }
        }
    }
}

impl Source for NvdSource {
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

fn whole_seconds(time: Timestamp) -> Result<Timestamp, SourceError> {
    Timestamp::from_second(time.as_second()).map_err(|e| response_error(e.to_string()))
}

fn shift(time: Timestamp, by: SignedDuration) -> Result<Timestamp, SourceError> {
    time.checked_add(by)
        .map_err(|e| response_error(e.to_string()))
}

/// The API's date parameter: ISO 8601 with milliseconds.
fn api_date(time: Timestamp) -> String {
    time.strftime("%Y-%m-%dT%H:%M:%S.000Z").to_string()
}

enum Window {
    Done {
        items: Vec<RawItem>,
        withdrawn: Vec<String>,
    },
    TooLarge,
}

/// Reads every page of the CVEs modified in `[start, end]`.
async fn window(
    http: &dyn SourceHttp,
    start: Timestamp,
    end: Timestamp,
) -> Result<Window, SourceError> {
    let mut items = Vec::new();
    let mut withdrawn = Vec::new();
    let mut index = 0usize;
    loop {
        let url = format!(
            "{BASE}?lastModStartDate={}&lastModEndDate={}&resultsPerPage={PAGE_SIZE}&startIndex={index}",
            api_date(start),
            api_date(end)
        );
        let response = http
            .get(HttpRequest {
                url,
                headers: Vec::new(),
            })
            .await?;
        if response.status != 200 {
            return Err(response_error(format!("HTTP {}", response.status)));
        }
        let page: Value = serde_json::from_slice(&response.body)
            .map_err(|e| response_error(format!("response is not JSON: {e}")))?;
        let total = page
            .get("totalResults")
            .and_then(Value::as_u64)
            .and_then(|t| usize::try_from(t).ok())
            .ok_or_else(|| response_error("response without totalResults"))?;
        if total > MAX_PAGES * PAGE_SIZE {
            return Ok(Window::TooLarge);
        }
        let vulnerabilities = page
            .get("vulnerabilities")
            .and_then(Value::as_array)
            .ok_or_else(|| response_error("response without vulnerabilities"))?;
        for entry in vulnerabilities {
            let Some(cve) = entry.get("cve") else {
                continue;
            };
            let Some(id) = cve.get("id").and_then(Value::as_str) else {
                continue;
            };
            if cve.get("vulnStatus").and_then(Value::as_str) == Some("Rejected") {
                withdrawn.push(id.to_string());
            } else {
                items.push(RawItem {
                    id: id.to_string(),
                    data: slim(cve),
                });
            }
        }
        index += vulnerabilities.len();
        if vulnerabilities.is_empty() || index >= total {
            return Ok(Window::Done { items, withdrawn });
        }
    }
}

/// Keeps only what `normalize` reads, so a window of thousands of CVEs stays small: the English
/// description, the CVSS metrics, the CPE applicability, and the reference URLs.
fn slim(cve: &Value) -> Value {
    let mut out = Map::new();
    for key in ["id", "published", "lastModified", "cisaExploitAdd"] {
        if let Some(value) = cve.get(key) {
            out.insert(key.to_string(), value.clone());
        }
    }
    let english: Vec<Value> = array(cve, "descriptions")
        .filter(|d| text(d, "lang") == Some("en"))
        .cloned()
        .collect();
    out.insert("descriptions".to_string(), Value::Array(english));
    if let Some(metrics) = cve.get("metrics").and_then(Value::as_object) {
        let cvss: Map<String, Value> = metrics
            .iter()
            .filter(|(k, _)| k.starts_with("cvssMetric"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        out.insert("metrics".to_string(), Value::Object(cvss));
    }
    if let Some(configurations) = cve.get("configurations") {
        out.insert("configurations".to_string(), configurations.clone());
    }
    let references: Vec<Value> = array(cve, "references")
        .filter_map(|r| text(r, "url"))
        .filter(|u| is_link(u))
        .take(MAX_LINKS)
        .map(|u| Value::String(u.to_string()))
        .collect();
    out.insert("references".to_string(), Value::Array(references));
    Value::Object(out)
}

fn text<'a>(data: &'a Value, key: &str) -> Option<&'a str> {
    data.get(key).and_then(Value::as_str)
}

fn array<'a>(data: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    data.get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn is_link(url: &str) -> bool {
    (url.starts_with("https://") || url.starts_with("http://"))
        && !url.chars().any(char::is_whitespace)
}

/// NVD times carry no zone and are UTC (`2024-10-01T19:15:09.793`).
fn nvd_time(text: &str) -> Option<Timestamp> {
    text.parse::<Timestamp>()
        .ok()
        .or_else(|| format!("{text}Z").parse::<Timestamp>().ok())
}

/// The newest CVSS version the CVE has, preferring NVD's own (primary) score over a CNA's.
fn cvss(metrics: &Value) -> Option<Cvss> {
    for key in [
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    ] {
        let list: Vec<&Value> = array(metrics, key).collect();
        let chosen = list
            .iter()
            .find(|m| text(m, "type") == Some("Primary"))
            .or_else(|| list.first());
        let Some(data) = chosen.and_then(|m| m.get("cvssData")) else {
            continue;
        };
        let score = data.get("baseScore").and_then(Value::as_f64);
        let version = text(data, "version");
        if let (Some(score), Some(version)) = (score, version) {
            return Some(Cvss {
                version: version.to_string(),
                score,
                vector: text(data, "vectorString").map(str::to_string),
            });
        }
    }
    None
}

/// Splits a CPE 2.3 formatted string on unescaped colons.
fn split_cpe(cpe: &str) -> Vec<String> {
    let mut parts = vec![String::new()];
    let mut escaped = false;
    for c in cpe.chars() {
        match (escaped, c) {
            (false, '\\') => {
                escaped = true;
                if let Some(last) = parts.last_mut() {
                    last.push(c);
                }
            }
            (false, ':') => parts.push(String::new()),
            _ => {
                escaped = false;
                if let Some(last) = parts.last_mut() {
                    last.push(c);
                }
            }
        }
    }
    parts
}

/// Removes the backslashes CPE puts before punctuation (`1\.2` is `1.2`).
fn unescape(version: &str) -> String {
    let mut out = String::with_capacity(version.len());
    let mut escaped = false;
    for c in version.chars() {
        if c == '\\' && !escaped {
            escaped = true;
        } else {
            escaped = false;
            out.push(c);
        }
    }
    out
}

/// One vulnerable CPE match as a component and its range, or `None` when it names no product
/// (`-` and `*` parts) or no version information that can be matched.
fn cpe_match(entry: &Value) -> Option<(String, Vec<RangeEvent>)> {
    if entry.get("vulnerable").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let parts = split_cpe(text(entry, "criteria")?);
    if parts.len() != 13 || parts[0] != "cpe" || parts[1] != "2.3" {
        return None;
    }
    let named = |part: &String| !part.is_empty() && part != "*" && part != "-";
    if !(named(&parts[2]) || parts[2] == "*") || !named(&parts[3]) || !named(&parts[4]) {
        return None;
    }
    // The component is the product alone: the version lives in the ranges, and the update,
    // edition, and target fields would make equal products look different.
    let component = format!(
        "cpe:2.3:{}:{}:{}:*:*:*:*:*:*:*:*",
        parts[2], parts[3], parts[4]
    );
    let bound = |key: &str| text(entry, key).map(unescape);
    let events = match parts[5].as_str() {
        // "Not applicable": no version to compare.
        "-" => return None,
        "*" => {
            // `versionStartExcluding` has no OSV equivalent; it is stored as the introduced
            // version, which keeps one extra version in range rather than losing one.
            let start = bound("versionStartIncluding")
                .or_else(|| bound("versionStartExcluding"))
                .unwrap_or_else(|| "0".to_string());
            let mut events = vec![RangeEvent::Introduced(start)];
            if let Some(end) = bound("versionEndExcluding") {
                events.push(RangeEvent::Fixed(end));
            } else if let Some(end) = bound("versionEndIncluding") {
                events.push(RangeEvent::LastAffected(end));
            }
            events
        }
        exact => {
            let version = unescape(exact);
            vec![
                RangeEvent::Introduced(version.clone()),
                RangeEvent::LastAffected(version),
            ]
        }
    };
    Some((component, events))
}

/// The vulnerable products of a CVE's configurations, one entry per product.
fn affected(configurations: &Value) -> Vec<Affected> {
    let mut out: Vec<Affected> = Vec::new();
    let nodes = configurations
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|c| array(c, "nodes"));
    for node in nodes {
        if node.get("negate").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        for entry in array(node, "cpeMatch") {
            let Some((component, events)) = cpe_match(entry) else {
                continue;
            };
            let index = match out
                .iter()
                .position(|a| a.component.cpe.as_deref() == Some(component.as_str()))
            {
                Some(index) => index,
                None if out.len() < MAX_AFFECTED => {
                    out.push(Affected {
                        component: Component {
                            purl: None,
                            cpe: Some(component),
                        },
                        ranges: Vec::new(),
                        fixed: Vec::new(),
                    });
                    out.len() - 1
                }
                None => continue,
            };
            let item = &mut out[index];
            for event in &events {
                if let RangeEvent::Fixed(version) = event
                    && !item.fixed.contains(version)
                {
                    item.fixed.push(version.clone());
                }
            }
            let range = Range {
                kind: RangeType::Cpe,
                events,
            };
            if item.ranges.len() < MAX_RANGES && !item.ranges.contains(&range) {
                item.ranges.push(range);
            }
        }
    }
    out
}

/// The first sentence of the description, as the headline after the CVE ID.
fn headline(description: &str) -> String {
    let flat = description.split_whitespace().collect::<Vec<_>>().join(" ");
    let sentence = flat
        .split_once(". ")
        .map_or(flat.as_str(), |(first, _)| first);
    let sentence = sentence.trim_end_matches('.');
    if sentence.chars().count() <= MAX_TITLE_CHARS {
        sentence.to_string()
    } else {
        let cut: String = sentence.chars().take(MAX_TITLE_CHARS - 1).collect();
        format!("{}…", cut.trim_end())
    }
}

/// Maps one (slimmed) NVD CVE to a normalized event; a pure function of the CVE.
pub fn normalize(source: &str, cve: &Value) -> Result<NormalizedEvent, String> {
    let id = text(cve, "id").ok_or("CVE without id")?;
    if !id.starts_with("CVE-") {
        return Err(format!("`{id}` is not a CVE ID"));
    }
    let description = array(cve, "descriptions")
        .find(|d| text(d, "lang") == Some("en"))
        .and_then(|d| text(d, "value"))
        .map(str::trim)
        .filter(|d| !d.is_empty());
    let title = match description {
        Some(description) => format!("{id}: {}", headline(description)),
        None => id.to_string(),
    };
    Ok(NormalizedEvent {
        schema_version: SCHEMA_VERSION.to_string(),
        source: source.to_string(),
        source_item_id: id.to_string(),
        url: Some(format!("https://nvd.nist.gov/vuln/detail/{id}")),
        title,
        summary: description.map(|d| d.chars().take(MAX_SUMMARY_CHARS).collect()),
        published_at: text(cve, "published").and_then(nvd_time),
        updated_at: text(cve, "lastModified").and_then(nvd_time),
        kind: EventKind::Vulnerability,
        identifiers: Identifiers {
            cve: vec![id.to_string()],
            ..Identifiers::default()
        },
        links: array(cve, "references")
            .filter_map(Value::as_str)
            .filter(|u| is_link(u))
            .take(MAX_LINKS)
            .map(str::to_string)
            .collect(),
        affected: cve.get("configurations").map_or_else(Vec::new, affected),
        entities: cybersecurity_notify_bot_model::Entities::default(),
        severity: Severity {
            // The level is derived from the score (matching-and-rules.md#severity-normalization).
            cvss: cve.get("metrics").and_then(cvss),
            // NVD adds `cisaExploitAdd` when the CVE is in CISA's Known Exploited catalog.
            exploited: cve.get("cisaExploitAdd").is_some_and(Value::is_string),
            ..Severity::default()
        },
        breach: None,
        incident: None,
    })
}
