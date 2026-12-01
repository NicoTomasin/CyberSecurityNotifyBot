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
    DeclarativeSource, DeclarativeType, Entities, EventKind, Identifiers, NormalizedEvent,
    RateLimit, SCHEMA_VERSION, Severity,
};
use jiff::Timestamp;
use regex::Regex;
use serde_json::{Value, json};

mod json;

use json::{CompiledJson, Extracted};

/// State keys for conditional requests.
const ETAG: &str = "http.etag";
const LAST_MODIFIED: &str = "http.last_modified";
/// Longest identifier kept from a pattern match, in bytes.
const MAX_MATCH_BYTES: usize = 200;
/// Most pattern identifiers kept per entry.
const MAX_PATTERN_IDS: usize = 20;
/// Longest summary kept from a feed entry.
const MAX_SUMMARY_CHARS: usize = 1000;
/// Longest title kept from an entry.
const MAX_TITLE_CHARS: usize = 500;

/// A declarative source: a feed (`rss`, `atom`, `json-feed`) or a mapped JSON endpoint
/// (`json-api`).
pub struct FeedSource {
    definition: DeclarativeSource,
    /// The JSON mapping, for `json-feed` and `json-api`.
    json: Option<CompiledJson>,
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
        let json = match (definition.kind, &definition.json) {
            (DeclarativeType::JsonFeed, _) => Some(CompiledJson::json_feed()?),
            (DeclarativeType::JsonApi, Some(mapping)) => Some(CompiledJson::compile(mapping)?),
            (DeclarativeType::JsonApi, None) => {
                return Err(format!("{}: json-api needs a [json] table", definition.id));
            }
            _ => None,
        };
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
            json,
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
            let validators: Vec<(&str, String)> =
                [(ETAG, "etag"), (LAST_MODIFIED, "last-modified")]
                    .into_iter()
                    .filter_map(|(key, header)| Some((key, response.header(header)?.to_string())))
                    .collect();
            let items = if let Some(json) = &self.json {
                self.fetch_json(json, http, response.body).await?
            } else {
                feed_items(&response.body)?
            };
            for (key, value) in validators {
                state.insert(key.to_string(), value);
            }
            Ok(FetchOutput::items(items))
        })
    }

    fn normalize(&self, item: &RawItem) -> Result<NormalizedEvent, String> {
        if let Some(json) = &self.json {
            let id = json.item_id(&item.data).ok_or("item without id")?;
            return self.assemble(&id, json.extract(&item.data, &id));
        }
        let data = &item.data;
        let text = |key: &str| data.get(key).and_then(serde_json::Value::as_str);
        let time = |key: &str| text(key).and_then(|t| t.parse::<Timestamp>().ok());
        let id = text("id").ok_or("entry without id")?;
        self.assemble(
            id,
            Extracted {
                title: text("title").map(str::to_string),
                link: text("link").map(str::to_string),
                summary: text("summary").map(str::to_string),
                published: time("published"),
                updated: time("updated"),
                ..Extracted::default()
            },
        )
    }
}

/// Raw items from a feed body.
fn feed_items(body: &[u8]) -> Result<Vec<RawItem>, SourceError> {
    let feed = feed_rs::parser::parse(body)
        .map_err(|e| SourceError::Response(format!("not a feed: {e}")))?;
    Ok(feed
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
        .collect())
}

impl FeedSource {
    /// Raw items of a JSON source: the items of the first page (`first`, already fetched) and,
    /// when the mapping has `next`, of the following pages, up to `max_pages`. A next-page URL
    /// outside the source's declared host fails the fetch. Items sharing an ID collapse to the
    /// first; an item without an ID is kept so that `normalize` reports it as dropped.
    async fn fetch_json(
        &self,
        json: &CompiledJson,
        http: &dyn SourceHttp,
        first: Vec<u8>,
    ) -> Result<Vec<RawItem>, SourceError> {
        let mut items: Vec<RawItem> = Vec::new();
        let mut seen_ids = std::collections::HashSet::new();
        let mut visited = vec![self.definition.url.clone()];
        let mut body = first;
        for page in 0..json.max_pages {
            let doc: Value = serde_json::from_slice(&body)
                .map_err(|e| SourceError::Response(format!("not JSON: {e}")))?;
            for (n, value) in json.items.select(&doc).into_iter().enumerate() {
                let id = json.item_id(value);
                if let Some(id) = &id
                    && !seen_ids.insert(id.clone())
                {
                    continue;
                }
                items.push(RawItem {
                    id: id.unwrap_or_else(|| format!("<no id: page {page}, item {n}>")),
                    data: value.clone(),
                });
            }
            let next = json.next.as_ref().and_then(|path| {
                path.select(&doc)
                    .into_iter()
                    .find_map(|v| v.as_str().map(str::to_string))
            });
            let Some(next) = next else { break };
            if page + 1 == json.max_pages || visited.contains(&next) {
                break;
            }
            if !next.to_ascii_lowercase().starts_with("https://")
                || url_host(&next).as_ref() != self.info.hosts.first()
            {
                return Err(SourceError::Response(
                    "next page URL is not an https URL on the source's host".to_string(),
                ));
            }
            let response = http
                .get(HttpRequest {
                    url: next.clone(),
                    headers: Vec::new(),
                })
                .await?;
            if response.status != 200 {
                return Err(SourceError::Response(format!(
                    "HTTP {} on page {}",
                    response.status,
                    page + 2
                )));
            }
            visited.push(next);
            body = response.body;
        }
        Ok(items)
    }

    /// The event for one item's fields: text sanitized, links restricted to http(s), identifiers
    /// extracted, and the source's defaults applied.
    fn assemble(&self, id: &str, fields: Extracted) -> Result<NormalizedEvent, String> {
        let id = id.trim();
        if id.is_empty() {
            return Err("item without id".to_string());
        }
        let title: String = plain_text(fields.title.as_deref().ok_or("item without title")?)
            .chars()
            .take(MAX_TITLE_CHARS)
            .collect();
        if title.is_empty() {
            return Err("item with an empty title".to_string());
        }
        let url = http_link(fields.link.as_deref());
        let full_summary = fields
            .summary
            .as_deref()
            .map(plain_text)
            .filter(|s| !s.is_empty());
        let summary = full_summary
            .as_deref()
            .map(|s| s.chars().take(MAX_SUMMARY_CHARS).collect::<String>());
        let searchable = format!(
            "{} {title} {} {}",
            fields.id_text,
            summary.as_deref().unwrap_or_default(),
            url.as_deref().unwrap_or_default()
        );
        let (cve, ghsa) = identifiers::extract(&searchable);
        let pattern_text = format!(
            "{title} {} {}",
            full_summary.as_deref().unwrap_or_default(),
            url.as_deref().unwrap_or_default()
        );
        let mut other: Vec<String> = Vec::new();
        let mapped = fields.other.into_iter().filter(|id| {
            id.len() <= MAX_MATCH_BYTES + 100
                && !id.chars().any(|c| c.is_whitespace() || c.is_control())
        });
        for id in mapped.chain(self.pattern_identifiers(&pattern_text)) {
            if !other.contains(&id) && other.len() < MAX_PATTERN_IDS {
                other.push(id);
            }
        }
        let defaults = &self.definition.defaults;
        let kind = defaults.kind.unwrap_or(EventKind::News);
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
            source_item_id: id.to_string(),
            links: url.clone().into_iter().collect(),
            url,
            title,
            summary,
            published_at: fields.published,
            updated_at: fields.updated,
            kind,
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
            breach: fields.breach.filter(|_| kind == EventKind::Breach),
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
