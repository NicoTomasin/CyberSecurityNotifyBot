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
    DeclarativeSource, DeclarativeType, Entities, EventKind, IdentifierCase, Identifiers,
    NormalizedEvent, RateLimit, SCHEMA_VERSION, Severity,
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
    patterns: Vec<(String, Regex, IdentifierCase)>,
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
            .map(|p| Ok((p.namespace.clone(), p.compile()?, p.case)))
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
        for (namespace, regex, case) in &self.patterns {
            for m in regex.find_iter(text) {
                let value = case.apply(m.as_str());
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
///
/// The item ID is the entry ID when it is a valid `source_item_id`, else the entry link, else a
/// stable hash of the title and publication time. The link is the entry's first non-enclosure
/// link, else the entry ID when that is an http(s) URL. A date the feed parser could not read is
/// parsed again from the raw text with [`parse_lenient_date`].
fn feed_items(body: &[u8]) -> Result<Vec<RawItem>, SourceError> {
    let feed = feed_rs::parser::parse(body)
        .map_err(|e| SourceError::Response(format!("not a feed: {e}")))?;
    let fallback_dates = if feed
        .entries
        .iter()
        .any(|e| e.published.is_none() && e.updated.is_none())
    {
        lenient_dates(body, feed.entries.len())
    } else {
        Vec::new()
    };
    Ok(feed
        .entries
        .into_iter()
        .enumerate()
        .map(|(n, entry)| {
            let link = entry
                .links
                .iter()
                .find(|l| !matches!(l.rel.as_deref(), Some("enclosure" | "self" | "edit")))
                .map(|l| l.href.clone())
                .or_else(|| http_link(Some(&entry.id)));
            let fallback = fallback_dates.get(n).copied().flatten();
            let published = entry
                .published
                .map(|d| d.timestamp())
                .or_else(|| entry.updated.is_none().then_some(fallback).flatten());
            let published = published.and_then(|s| Timestamp::from_second(s).ok());
            let title = entry.title.map(|t| t.content);
            let id = source_item_id(&entry.id, link.as_deref(), title.as_deref(), published);
            let summary = entry
                .summary
                .map(|s| s.content)
                .or_else(|| entry.content.and_then(|c| c.body));
            RawItem {
                id: id.clone(),
                data: json!({
                    "id": id,
                    "title": title,
                    "link": link,
                    "summary": summary,
                    "published": published.map(|t| t.to_string()),
                    "updated": entry.updated.map(|d| d.to_rfc3339()),
                }),
            }
        })
        .collect())
}

/// Longest `source_item_id`, in bytes.
const MAX_ITEM_ID_BYTES: usize = 2048;

fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ITEM_ID_BYTES
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// The entry ID when it is usable as a `source_item_id`, else the link, else `h-<hash>` of the
/// title and publication time (FNV-1a, so it never changes between releases).
fn source_item_id(
    id: &str,
    link: Option<&str>,
    title: Option<&str>,
    published: Option<Timestamp>,
) -> String {
    let id = id.trim();
    if is_token(id) {
        return id.to_string();
    }
    if let Some(link) = link.map(str::trim).filter(|l| is_token(l)) {
        return link.to_string();
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let material = format!(
        "{}\u{1f}{}",
        title.unwrap_or_default().trim(),
        published.map_or_else(String::new, |t| t.to_string())
    );
    for byte in material.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("h-{hash:016x}")
}

/// The publication dates, as Unix seconds, of the entries of a feed whose dates the feed parser
/// rejected: the same body parsed again with only [`parse_lenient_date`], so entry `n` here is
/// entry `n` of the normal parse.
fn lenient_dates(body: &[u8], entries: usize) -> Vec<Option<i64>> {
    let parser = feed_rs::parser::Builder::new()
        .timestamp_parser(|raw| {
            let ts = parse_lenient_date(raw)?;
            chrono::DateTime::from_timestamp(ts.as_second(), 0)
        })
        .build();
    match parser.parse(body) {
        Ok(feed) if feed.entries.len() == entries => feed
            .entries
            .iter()
            .map(|e| e.published.or(e.updated).map(|d| d.timestamp()))
            .collect(),
        _ => Vec::new(),
    }
}

/// Named zones accepted in RFC 2822 dates, with their UTC offsets.
const ZONES: [(&str, &str); 10] = [
    ("UTC", "+0000"),
    ("GMT", "+0000"),
    ("CET", "+0100"),
    ("CEST", "+0200"),
    ("EST", "-0500"),
    ("EDT", "-0400"),
    ("CST", "-0600"),
    ("CDT", "-0500"),
    ("PST", "-0800"),
    ("PDT", "-0700"),
];

/// A date the feed parser did not understand: RFC 3339, RFC 2822 with a named zone (`CET`,
/// `CEST`, `EST`, `EDT`, `CST`, `CDT`, `PST`, `PDT`, `GMT`, `UTC`), or `YYYY-MM-DD HH:MM:SS[.f]`
/// taken as UTC.
fn parse_lenient_date(raw: &str) -> Option<Timestamp> {
    let raw = raw.trim();
    if let Ok(t) = raw.parse::<Timestamp>() {
        return Some(t);
    }
    if let Some((date, time)) = raw.split_once(' ')
        && date.len() == 10
        && let Ok(t) = format!("{date}T{}Z", time.trim()).parse::<Timestamp>()
    {
        return Some(t);
    }
    let (head, zone) = raw.rsplit_once(' ')?;
    let offset = ZONES
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(zone))?
        .1;
    jiff::fmt::rfc2822::parse(&format!("{head} {offset}"))
        .ok()
        .map(|z| z.timestamp())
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
        let defaults = &self.definition.defaults;
        let kind = defaults.kind.unwrap_or(EventKind::News);
        // Mapped fields are structured data and always explicit. IDs found in the entry's text
        // are explicit only when the entry's own identity (id, title, link) names exactly one of
        // that kind and the feed is not news; anything else is merely cited, and the correlator
        // derives the linked CVE and GHSA IDs from the stored text itself.
        let (mut cve, mut ghsa) = identifiers::extract(&fields.id_text);
        let identity_text = format!("{id} {title} {}", url.as_deref().unwrap_or_default());
        let defines = kind != EventKind::News;
        let (text_cve, text_ghsa) = identifiers::extract(&identity_text);
        if defines && cve.is_empty() && text_cve.len() == 1 {
            cve = text_cve;
        }
        if defines && ghsa.is_empty() && text_ghsa.len() == 1 {
            ghsa = text_ghsa;
        }
        let mut other: Vec<String> = Vec::new();
        let mapped = fields.other.into_iter().filter(|id| {
            id.len() <= MAX_MATCH_BYTES + 100
                && !id.chars().any(|c| c.is_whitespace() || c.is_control())
        });
        let namespace = |id: &str| id.split_once(':').map(|(ns, _)| ns.to_string());
        let in_identity = self.pattern_identifiers(&identity_text);
        let mut cited_pool = self.pattern_identifiers(full_summary.as_deref().unwrap_or_default());
        let mut explicit: Vec<String> = mapped.collect();
        for id in &in_identity {
            let same = in_identity
                .iter()
                .filter(|o| namespace(o) == namespace(id))
                .count();
            if defines && same == 1 {
                explicit.push(id.clone());
            } else {
                cited_pool.push(id.clone());
            }
        }
        for id in explicit {
            if !other.contains(&id) && other.len() < MAX_PATTERN_IDS {
                other.push(id);
            }
        }
        let mut cited: Vec<String> = Vec::new();
        for id in cited_pool {
            if !other.contains(&id) && !cited.contains(&id) && cited.len() < MAX_PATTERN_IDS {
                cited.push(id);
            }
        }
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
        for organization in &fields.organizations {
            if !entities.organizations.contains(organization) {
                entities.organizations.push(organization.clone());
            }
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
                cited,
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
                    [defaults]\nkind = \"vulnerability\"\n\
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
    fn a_single_namespaced_id_in_the_title_is_explicit_and_summary_only_ones_are_cited() {
        let event = source_with_patterns()
            .normalize(&item(
                "ZDI-24-123: Example RCE",
                "<p>Also tracked as ZDI-CAN-9876 and ZDI-24-123 again; ZDI-24-4567.</p>",
                "https://www.zerodayinitiative.com/advisories/",
            ))
            .unwrap();
        assert_eq!(event.identifiers.other, ["zdi:ZDI-24-123"]);
        assert_eq!(
            event.identifiers.cited,
            ["zdi:ZDI-24-4567", "zdi-can:ZDI-CAN-9876"]
        );
        event.validate().unwrap();
    }

    #[test]
    fn several_namespaced_ids_of_one_namespace_in_the_identity_are_all_cited() {
        let event = source_with_patterns()
            .normalize(&item(
                "ZDI-24-123: Example RCE",
                "",
                "https://www.zerodayinitiative.com/advisories/ZDI-24-999/",
            ))
            .unwrap();
        assert!(event.identifiers.other.is_empty());
        assert_eq!(
            event.identifiers.cited,
            ["zdi:ZDI-24-123", "zdi:ZDI-24-999"]
        );
        event.validate().unwrap();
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

#[cfg(test)]
mod identity_tests {
    use super::*;
    use cybersecurity_notify_bot_model::load_declarative_source;

    fn source(kind: &str) -> FeedSource {
        let text = format!(
            "id = \"feed\"\nname = \"Feed\"\ntype = \"rss\"\n\
             url = \"https://example.com/feed.xml\"\ninterval = \"1h\"\n\
             [defaults]\nkind = \"{kind}\"\n\
             [[identifiers]]\nnamespace = \"zdi\"\npattern = 'ZDI-\\d{{2}}-\\d{{3,5}}'\n"
        );
        FeedSource::new(load_declarative_source("feed", &text).unwrap()).unwrap()
    }

    fn normalize(kind: &str, title: &str, summary: &str, link: &str) -> NormalizedEvent {
        source(kind)
            .normalize(&RawItem {
                id: "1".to_string(),
                data: json!({"id": "1", "title": title, "summary": summary, "link": link}),
            })
            .unwrap()
    }

    #[test]
    fn one_cve_in_the_title_or_link_is_explicit() {
        let e = normalize("vulnerability", "CVE-2026-1001: RCE", "", "https://e.org/a");
        assert_eq!(e.identifiers.cve, ["CVE-2026-1001"]);
        let e = normalize("vulnerability", "Update", "", "https://e.org/CVE-2026-1001");
        assert_eq!(e.identifiers.cve, ["CVE-2026-1001"]);
    }

    #[test]
    fn cves_found_only_in_the_summary_are_not_explicit() {
        let e = normalize(
            "vulnerability",
            "Security update",
            "Fixes CVE-2026-1001.",
            "",
        );
        assert!(e.identifiers.cve.is_empty());
    }

    #[test]
    fn several_cves_in_the_title_are_not_explicit() {
        let e = normalize(
            "vulnerability",
            "Patch Tuesday fixes CVE-2026-1001, CVE-2026-1002",
            "",
            "",
        );
        assert!(e.identifiers.cve.is_empty());
    }

    #[test]
    fn a_title_and_link_naming_two_different_ghsas_are_not_explicit() {
        let e = normalize(
            "vulnerability",
            "GHSA-aaaa-bbbb-cccc",
            "",
            "https://github.com/advisories/GHSA-dddd-eeee-ffff",
        );
        assert!(e.identifiers.ghsa.is_empty());
        let e = normalize(
            "vulnerability",
            "GHSA-aaaa-bbbb-cccc",
            "",
            "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
        );
        assert_eq!(e.identifiers.ghsa, ["GHSA-aaaa-bbbb-cccc"]);
    }

    #[test]
    fn news_feeds_never_define_identifiers() {
        let e = normalize(
            "news",
            "CVE-2026-1001 and ZDI-24-123 explained",
            "",
            "https://e.org/CVE-2026-1001",
        );
        assert!(e.identifiers.cve.is_empty());
        assert!(e.identifiers.other.is_empty());
        assert_eq!(e.identifiers.cited, ["zdi:ZDI-24-123"]);
        e.validate().unwrap();
    }
}

#[cfg(test)]
mod feed_tests {
    use super::*;
    use cybersecurity_notify_bot_model::load_declarative_source;

    fn rss(items: &str) -> Vec<u8> {
        format!(
            "<?xml version=\"1.0\"?><rss version=\"2.0\"><channel><title>t</title>{items}</channel></rss>"
        )
        .into_bytes()
    }

    #[test]
    fn whitespace_guid_falls_back_to_the_link() {
        let body = rss("<item><title>SA-CORE-2026-001</title>\
            <link>https://www.drupal.org/sa-core-2026-001</link>\
            <guid isPermaLink=\"false\">3641220 at https://www.drupal.org</guid></item>");
        let items = feed_items(&body).unwrap();
        assert_eq!(items[0].id, "https://www.drupal.org/sa-core-2026-001");
    }

    #[test]
    fn whitespace_guid_without_link_falls_back_to_a_stable_hash() {
        let body = rss("<item><title>Advisory</title>\
            <pubDate>Wed, 18 Nov 2026 18:30:42 +0000</pubDate>\
            <guid isPermaLink=\"false\">a b</guid></item>");
        let first = feed_items(&body).unwrap();
        let second = feed_items(&body).unwrap();
        assert_eq!(first[0].id, second[0].id);
        assert!(first[0].id.starts_with("h-"));
        assert!(is_token(&first[0].id));
    }

    #[test]
    fn named_zone_and_space_separated_dates_are_parsed() {
        let body = rss("<item><title>a</title><link>https://e.org/a</link>\
            <pubDate>Wed, 18 Nov 2026 18:30:42 CET</pubDate></item>\
            <item><title>b</title><link>https://e.org/b</link>\
            <pubDate>2026-11-30 21:31:10.0</pubDate></item>\
            <item><title>c</title><link>https://e.org/c</link>\
            <pubDate>Wed, 18 Nov 2026 10:00:00 +0000</pubDate></item>");
        let items = feed_items(&body).unwrap();
        let published = |n: usize| items[n].data["published"].as_str().map(str::to_string);
        assert_eq!(published(0).as_deref(), Some("2026-11-18T17:30:42Z"));
        assert_eq!(published(1).as_deref(), Some("2026-11-30T21:31:10Z"));
        assert_eq!(published(2).as_deref(), Some("2026-11-18T10:00:00Z"));
    }

    #[test]
    fn lenient_date_zones() {
        let at = |s: &str| parse_lenient_date(s).map(|t| t.to_string());
        assert_eq!(
            at("Tue, 01 Dec 2026 12:00:00 PST").as_deref(),
            Some("2026-12-01T20:00:00Z")
        );
        assert_eq!(
            at("Tue, 01 Dec 2026 12:00:00 gmt").as_deref(),
            Some("2026-12-01T12:00:00Z")
        );
        assert_eq!(at("not a date"), None);
    }

    #[test]
    fn enclosure_only_entries_use_the_id_as_url() {
        let body = b"<?xml version=\"1.0\"?><feed xmlns=\"http://www.w3.org/2005/Atom\">\
            <title>t</title><id>x</id><updated>2026-01-01T00:00:00Z</updated>\
            <entry><id>http://php.net/releases/8_6_0.php</id><title>PHP 8.6.0</title>\
            <updated>2026-01-01T00:00:00Z</updated>\
            <link rel=\"enclosure\" href=\"/distributions/php-8.6.0.tar.gz\"/></entry></feed>";
        let items = feed_items(body).unwrap();
        assert_eq!(
            items[0].data["link"].as_str(),
            Some("http://php.net/releases/8_6_0.php")
        );
    }

    #[test]
    fn identifier_case_normalizes_matches() {
        let text = "id = \"cisa-ics\"\nname = \"ICS\"\ntype = \"rss\"\n\
                    url = \"https://www.cisa.gov/ics.xml\"\ninterval = \"1h\"\n\
                    [defaults]\nkind = \"vulnerability\"\n\
                    [[identifiers]]\nnamespace = \"icsa\"\ncase = \"upper\"\n\
                    pattern = '(?i)icsa-\\d{2}-\\d{3}-\\d{2}'\n";
        let source = FeedSource::new(load_declarative_source("cisa-ics", text).unwrap()).unwrap();
        let event = source
            .normalize(&RawItem {
                id: "1".into(),
                data: json!({"id": "1", "title": "t", "link": "https://www.cisa.gov/x/icsa-26-123-01"}),
            })
            .unwrap();
        assert_eq!(event.identifiers.other, ["icsa:ICSA-26-123-01"]);
    }
}
