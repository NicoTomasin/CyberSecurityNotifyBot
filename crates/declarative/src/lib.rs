// SPDX-License-Identifier: MIT

//! Declarative source engine for CyberSecurityNotifyBot (docs/architecture/plugin-runtimes.md#declarative-runtime).
//!
//! A declarative source is one TOML file in `content/feeds/`; no code. The engine fetches through
//! the shared HTTP client, uses conditional requests, and turns each feed entry into a raw item
//! that `normalize` maps to an event with the source's defaults and the identifiers found in its
//! text and link.

use cybersecurity_notify_bot_core::identifiers;
use cybersecurity_notify_bot_core::ports::HttpRequest;
use cybersecurity_notify_bot_core::sources::{
    BoxFuture, FetchOutput, RawItem, Source, SourceError, SourceHttp, SourceInfo, SourceState,
};
use cybersecurity_notify_bot_core::time::parse_duration;
use cybersecurity_notify_bot_model::{
    DeclarativeSource, Entities, EventKind, Identifiers, NormalizedEvent, RateLimit,
    SCHEMA_VERSION, Severity,
};
use jiff::Timestamp;
use regex::Regex;
use serde_json::json;

/// State keys for conditional requests.
const ETAG: &str = "http.etag";
const LAST_MODIFIED: &str = "http.last_modified";
/// Longest identifier kept from a pattern match, in bytes.
const MAX_MATCH_BYTES: usize = 200;
/// Most pattern identifiers kept per entry.
const MAX_PATTERN_IDS: usize = 20;
/// Longest summary kept from a feed entry.
const MAX_SUMMARY_CHARS: usize = 1000;

/// A declarative feed source (`rss` or `atom`).
pub struct FeedSource {
    definition: DeclarativeSource,
    /// The definition's `[[identifiers]]` patterns, compiled once, with their namespaces.
    patterns: Vec<(String, Regex)>,
    info: SourceInfo,
}

impl FeedSource {
    /// Builds a source from a validated definition.
    pub fn new(definition: DeclarativeSource) -> Result<Self, String> {
        let interval = parse_duration(&definition.interval)?;
        let host = url_host(&definition.url)
            .ok_or_else(|| format!("{}: url has no host", definition.id))?;
        let rate = definition
            .rate
            .as_deref()
            .map(RateLimit::parse)
            .transpose()
            .map_err(|e| format!("{}: {e}", definition.id))?;
        let patterns = definition
            .identifiers
            .iter()
            .map(|p| Ok((p.namespace.clone(), p.compile()?)))
            .collect::<Result<Vec<_>, String>>()
            .map_err(|e| format!("{}: {e}", definition.id))?;
        let info = SourceInfo {
            id: definition.id.clone(),
            name: definition.name.clone(),
            interval,
            mirror: false,
            ecosystems: Vec::new(),
            default_enabled: definition.default_enabled,
            structured: false,
            hosts: vec![host],
            secret: definition.secret.clone(),
            rate,
        };
        Ok(Self {
            definition,
            patterns,
            info,
        })
    }
}

fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let host = host.split(':').next()?;
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// Plain text from feed HTML: tags removed, common entities decoded, whitespace collapsed.
fn plain_text(html: &str) -> String {
    let mut text = String::with_capacity(html.len());
    let mut in_tag = false;
    for c in html.chars() {
        match c {
            '<' => in_tag = true,
            '>' if in_tag => {
                in_tag = false;
                text.push(' ');
            }
            _ if !in_tag => text.push(c),
            _ => {}
        }
    }
    let text = text
        .replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&");
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn http_link(link: Option<&str>) -> Option<String> {
    let link = link?.trim();
    let lower = link.to_ascii_lowercase();
    (lower.starts_with("https://") || lower.starts_with("http://")).then(|| link.to_string())
}

impl FeedSource {
    /// `<namespace>:<match>` for each match of the source's patterns, as published, in order of
    /// first appearance and without duplicates. Matches that are too long or contain whitespace
    /// are not identifiers and are dropped.
    fn pattern_identifiers(&self, text: &str) -> Vec<String> {
        let mut found: Vec<String> = Vec::new();
        for (namespace, regex) in &self.patterns {
            for m in regex.find_iter(text) {
                let value = m.as_str();
                if value.len() > MAX_MATCH_BYTES
                    || value.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    continue;
                }
                let id = format!("{namespace}:{value}");
                if !found.contains(&id) && found.len() < MAX_PATTERN_IDS {
                    found.push(id);
                }
            }
        }
        found
    }
}

impl Source for FeedSource {
    fn info(&self) -> &SourceInfo {
        &self.info
    }

    fn fetch<'a>(
        &'a self,
        http: &'a dyn SourceHttp,
        state: &'a mut SourceState,
    ) -> BoxFuture<'a, Result<FetchOutput, SourceError>> {
        Box::pin(async move {
            let mut headers = Vec::new();
            if let Some(etag) = state.get(ETAG) {
                headers.push(("If-None-Match".to_string(), etag.clone()));
            }
            if let Some(modified) = state.get(LAST_MODIFIED) {
                headers.push(("If-Modified-Since".to_string(), modified.clone()));
            }
            let response = http
                .get(HttpRequest {
                    url: self.definition.url.clone(),
                    headers,
                })
                .await?;
            if response.status == 304 {
                return Ok(FetchOutput::items(Vec::new()));
            }
            if response.status != 200 {
                return Err(SourceError::Response(format!("HTTP {}", response.status)));
            }
            let feed = feed_rs::parser::parse(response.body.as_slice())
                .map_err(|e| SourceError::Response(format!("not a feed: {e}")))?;
            for (key, header) in [(ETAG, "etag"), (LAST_MODIFIED, "last-modified")] {
                if let Some(value) = response.header(header) {
                    state.insert(key.to_string(), value.to_string());
                }
            }
            let items = feed
                .entries
                .into_iter()
                .map(|entry| {
                    let link = entry.links.first().map(|l| l.href.clone());
                    let summary = entry
                        .summary
                        .map(|s| s.content)
                        .or_else(|| entry.content.and_then(|c| c.body));
                    RawItem {
                        id: entry.id.clone(),
                        data: json!({
                            "id": entry.id,
                            "title": entry.title.map(|t| t.content),
                            "link": link,
                            "summary": summary,
                            "published": entry.published.map(|d| d.to_rfc3339()),
                            "updated": entry.updated.map(|d| d.to_rfc3339()),
                        }),
                    }
                })
                .collect();
            Ok(FetchOutput::items(items))
        })
    }

    fn normalize(&self, item: &RawItem) -> Result<NormalizedEvent, String> {
        let data = &item.data;
        let text = |key: &str| data.get(key).and_then(serde_json::Value::as_str);
        let id = text("id")
            .filter(|s| !s.trim().is_empty())
            .ok_or("entry without id")?;
        let title = plain_text(text("title").ok_or("entry without title")?);
        if title.is_empty() {
            return Err("entry with an empty title".to_string());
        }
        let url = http_link(text("link"));
        let full_summary = text("summary").map(plain_text).filter(|s| !s.is_empty());
        let summary = full_summary
            .as_deref()
            .map(|s| s.chars().take(MAX_SUMMARY_CHARS).collect::<String>());
        let time = |key: &str| text(key).and_then(|t| t.parse::<Timestamp>().ok());
        let searchable = format!(
            "{title} {} {}",
            summary.as_deref().unwrap_or_default(),
            url.as_deref().unwrap_or_default()
        );
        let (cve, ghsa) = identifiers::extract(&searchable);
        let pattern_text = format!(
            "{title} {} {}",
            full_summary.as_deref().unwrap_or_default(),
            url.as_deref().unwrap_or_default()
        );
        let other = self.pattern_identifiers(&pattern_text);
        let defaults = &self.definition.defaults;
        let mut entities = Entities::default();
        for entity in &defaults.entities {
            let list = match entity.split(':').next() {
                Some("tech") => &mut entities.technologies,
                Some("product") => &mut entities.products,
                Some("vendor") => &mut entities.vendors,
                _ => &mut entities.organizations,
            };
            list.push(entity.clone());
        }
        Ok(NormalizedEvent {
            schema_version: SCHEMA_VERSION.to_string(),
            source: self.info.id.clone(),
            source_item_id: id.trim().to_string(),
            links: url.clone().into_iter().collect(),
            url,
            title,
            summary,
            published_at: time("published"),
            updated_at: time("updated"),
            kind: defaults.kind.unwrap_or(EventKind::News),
            identifiers: Identifiers {
                cve,
                ghsa,
                osv: Vec::new(),
                other,
            },
            affected: Vec::new(),
            entities,
            severity: Severity {
                level: defaults.severity,
                ..Severity::default()
            },
            breach: None,
            incident: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cybersecurity_notify_bot_model::load_declarative_source;

    fn source_with_patterns() -> FeedSource {
        let text = "id = \"zdi-published\"\nname = \"ZDI\"\ntype = \"rss\"\n\
                    url = \"https://www.zerodayinitiative.com/rss/published/\"\ninterval = \"1h\"\n\
                    [[identifiers]]\nnamespace = \"zdi\"\npattern = 'ZDI-\\d{2}-\\d{3,5}'\n\
                    [[identifiers]]\nnamespace = \"zdi-can\"\npattern = 'ZDI-CAN-\\d+'\n";
        FeedSource::new(load_declarative_source("zdi-published", text).unwrap()).unwrap()
    }

    fn item(title: &str, summary: &str, link: &str) -> RawItem {
        RawItem {
            id: "1".to_string(),
            data: json!({"id": "1", "title": title, "summary": summary, "link": link}),
        }
    }

    #[test]
    fn namespaced_ids_come_from_title_summary_and_link() {
        let event = source_with_patterns()
            .normalize(&item(
                "ZDI-24-123: Example RCE",
                "<p>Also tracked as ZDI-CAN-9876 and ZDI-24-123 again; ZDI-24-4567.</p>",
                "https://www.zerodayinitiative.com/advisories/ZDI-24-999/",
            ))
            .unwrap();
        assert_eq!(
            event.identifiers.other,
            [
                "zdi:ZDI-24-123",
                "zdi:ZDI-24-4567",
                "zdi:ZDI-24-999",
                "zdi-can:ZDI-CAN-9876"
            ]
        );
    }

    #[test]
    fn non_matching_text_yields_no_namespaced_ids() {
        let event = source_with_patterns()
            .normalize(&item("zdi-24-123 and ZDI-1-2", "nothing here", ""))
            .unwrap();
        assert!(event.identifiers.other.is_empty());
        event.validate().unwrap();
    }

    #[test]
    fn namespaced_ids_pass_event_validation() {
        let event = source_with_patterns()
            .normalize(&item("ZDI-24-123", "", "https://example.com/a"))
            .unwrap();
        assert_eq!(event.identifiers.other, ["zdi:ZDI-24-123"]);
        event.validate().unwrap();
    }

    #[test]
    fn feed_html_becomes_plain_text() {
        assert_eq!(
            plain_text("<p>Fixes &amp; <b>CVE-2024-1234</b>&nbsp;now</p>"),
            "Fixes & CVE-2024-1234 now"
        );
    }

    #[test]
    fn only_http_links_are_kept() {
        assert_eq!(http_link(Some("javascript:alert(1)")), None);
        assert_eq!(
            http_link(Some(" https://nodejs.org/x ")),
            Some("https://nodejs.org/x".to_string())
        );
    }
}
