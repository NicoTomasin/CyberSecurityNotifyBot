// SPDX-License-Identifier: MIT

//! The `json-feed` and `json-api` declarative types against inline fixtures shaped like the
//! planned sources (docs/architecture/plugin-runtimes.md#json-mapping).

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::sync::Mutex;

use cybersecurity_notify_bot_core::ports::{HttpError, HttpRequest, HttpResponse};
use cybersecurity_notify_bot_core::sources::{
    BoxFuture, Download, FetchOutput, RawItem, Source, SourceHttp, SourceState, normalize_items,
};
use cybersecurity_notify_bot_declarative::FeedSource;
use cybersecurity_notify_bot_model::{DataClass, EventKind, load_declarative_source};
use jiff::Timestamp;

/// Serves a fixed body per URL, recording the requests.
struct Fixed {
    bodies: BTreeMap<String, String>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl Fixed {
    fn new(bodies: &[(&str, &str)]) -> Self {
        Self {
            bodies: bodies
                .iter()
                .map(|(u, b)| (u.to_string(), b.to_string()))
                .collect(),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn urls(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.url.clone())
            .collect()
    }
}

impl SourceHttp for Fixed {
    fn download(&self, _: HttpRequest, _: u64) -> BoxFuture<'_, Result<Download, HttpError>> {
        Box::pin(async { Err(HttpError::Refused("not used".to_string())) })
    }

    fn get(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async move {
            let body = self.bodies.get(&request.url).cloned();
            self.requests.lock().unwrap().push(request);
            Ok(match body {
                Some(body) => HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: body.into_bytes(),
                },
                None => HttpResponse {
                    status: 404,
                    headers: Vec::new(),
                    body: Vec::new(),
                },
            })
        })
    }
}

fn source(id: &str, text: &str) -> FeedSource {
    FeedSource::new(load_declarative_source(id, text).unwrap()).unwrap()
}

fn items(output: FetchOutput) -> Vec<RawItem> {
    output.batches.flat_map(Result::unwrap).collect()
}

async fn run(
    source: &FeedSource,
    http: &Fixed,
) -> (Vec<cybersecurity_notify_bot_model::NormalizedEvent>, usize) {
    let mut state = SourceState::new();
    let raw = items(source.fetch(http, &mut state).await.unwrap());
    normalize_items(source, &raw)
}

const HIBP: &str = r#"[
  {"Name": "Adobe", "Title": "Adobe", "Domain": "adobe.com", "BreachDate": "2013-10-04",
   "AddedDate": "2013-12-04T00:00:00Z", "ModifiedDate": "2022-05-15T23:52:49Z",
   "PwnCount": 152445165,
   "Description": "In October 2013, <em>153 million</em> accounts were breached &amp; leaked.",
   "DataClasses": ["Email addresses", "Password hints", "Passwords", "Usernames"]},
  {"Name": "Gamey", "Title": "Gamey", "BreachDate": "2020-01-02", "AddedDate": "2020-02-01T10:00:00Z",
   "PwnCount": 10, "Description": "Small.", "DataClasses": ["Credit cards", "Dates of birth"]}
]"#;

const HIBP_TOML: &str = r#"
id = "hibp-breaches"
name = "Have I Been Pwned breaches"
type = "json-api"
url = "https://haveibeenpwned.com/api/v3/breaches"
interval = "6h"

[json]
items = "$[*]"
id = "$.Name"
title = "$.Title"
url_template = "https://haveibeenpwned.com/PwnedWebsites#{id}"
summary = "$.Description"
published = "$.AddedDate"
updated = "$.ModifiedDate"
breach_records = "$.PwnCount"
breach_data_classes = "$.DataClasses"
breach_occurred = "$.BreachDate"
organization = ["$.Domain", "$.Title"]
other = [{ namespace = "breach", prefix = "hibp:", path = "$.Name" }]

[defaults]
kind = "breach"
severity = "medium"
"#;

#[tokio::test]
async fn hibp_like_array_becomes_breach_events() {
    let source = source("hibp-breaches", HIBP_TOML);
    let http = Fixed::new(&[("https://haveibeenpwned.com/api/v3/breaches", HIBP)]);
    let (events, dropped) = run(&source, &http).await;
    assert_eq!((events.len(), dropped), (2, 0));
    let adobe = &events[0];
    assert_eq!(adobe.kind, EventKind::Breach);
    assert_eq!(adobe.source_item_id, "Adobe");
    assert_eq!(adobe.title, "Adobe");
    assert_eq!(adobe.identifiers.other, ["breach:hibp:Adobe"]);
    assert_eq!(
        adobe.url.as_deref(),
        Some("https://haveibeenpwned.com/PwnedWebsites#Adobe")
    );
    assert_eq!(
        adobe.summary.as_deref(),
        Some("In October 2013, 153 million accounts were breached & leaked.")
    );
    let breach = adobe.breach.as_ref().unwrap();
    assert_eq!(breach.records, Some(152_445_165));
    assert_eq!(
        breach.data_classes,
        [
            DataClass::Email,
            DataClass::Other,
            DataClass::Password,
            DataClass::Username
        ]
    );
    assert_eq!(
        breach.occurred_at,
        Some("2013-10-04T00:00:00Z".parse::<Timestamp>().unwrap())
    );
    assert_eq!(
        adobe.updated_at,
        Some("2022-05-15T23:52:49Z".parse::<Timestamp>().unwrap())
    );
    let gamey = events[1].breach.as_ref().unwrap();
    assert_eq!(
        gamey.data_classes,
        [DataClass::PaymentCard, DataClass::DateOfBirth]
    );
}

#[tokio::test]
async fn breach_organizations_are_free_form_entities_by_domain_and_title() {
    // taxonomy.md#free-form-organizations: the domain and the title, normalized; a breach
    // without a domain still has its title.
    let source = source("hibp-breaches", HIBP_TOML);
    let http = Fixed::new(&[("https://haveibeenpwned.com/api/v3/breaches", HIBP)]);
    let (events, _) = run(&source, &http).await;
    assert_eq!(
        events[0].entities.organizations,
        ["org:adobe.com", "org:adobe"]
    );
    assert_eq!(
        events[0].breach.as_ref().unwrap().organization.as_deref(),
        Some("org:adobe.com")
    );
    assert_eq!(events[1].entities.organizations, ["org:gamey"]);
    assert_eq!(
        events[1].breach.as_ref().unwrap().organization.as_deref(),
        Some("org:gamey")
    );
    for event in &events {
        event.validate().unwrap();
    }
}

const RANSOMWARE: &str = r#"[
  {"group": "interlock", "victim": "Batten & Shaw, Inc.", "domain": "www.battenshaw.com",
   "discovered": "2026-12-01T15:13:58.568310+00:00",
   "url": "https://www.ransomware.live/id/QmF0dGVu", "description": "never read"},
  {"group": "Deadlock", "victim": "Mandom (Malaysia) Sdn. Bhd", "domain": "",
   "discovered": "2026-12-01T10:00:00+00:00", "url": "https://www.ransomware.live/id/TWFuZG9t"}
]"#;

const RANSOMWARE_TOML: &str = r#"
id = "ransomwarelive-v2"
name = "ransomware.live recent victims"
type = "json-api"
url = "https://api.ransomware.live/v2/recentvictims"
interval = "30m"

[json]
items = "$[*]"
id = "$.url"
title_template = "{$.group} claims attack on {$.victim}"
url = "$.url"
published = "$.discovered"
organization = ["$.domain", "$.victim"]

[defaults]
kind = "attack"
"#;

#[tokio::test]
async fn ransomware_claims_become_attack_events_without_the_aggregators_text() {
    let source = source("ransomwarelive-v2", RANSOMWARE_TOML);
    let http = Fixed::new(&[("https://api.ransomware.live/v2/recentvictims", RANSOMWARE)]);
    let (events, dropped) = run(&source, &http).await;
    assert_eq!((events.len(), dropped), (2, 0));
    let first = &events[0];
    assert_eq!(first.kind, EventKind::Attack);
    assert_eq!(
        first.title,
        "interlock claims attack on Batten & Shaw, Inc."
    );
    assert_eq!(
        first.url.as_deref(),
        Some("https://www.ransomware.live/id/QmF0dGVu")
    );
    // Neither the aggregator's description nor anything leaked is read.
    assert_eq!(first.summary, None);
    assert_eq!(
        first.entities.organizations,
        ["org:battenshaw.com", "org:batten-shaw"]
    );
    assert_eq!(
        events[1].title,
        "Deadlock claims attack on Mandom (Malaysia) Sdn. Bhd"
    );
    assert_eq!(
        events[1].entities.organizations,
        ["org:mandom-malaysia-sdn-bhd"]
    );
    for event in &events {
        event.validate().unwrap();
    }
}

const DELTA_LOG: &str = r#"[
  {"fetchTime": "2026-11-30T12:00:00Z",
   "new": [{"cveId": "CVE-2026-1111", "cveOrgLink": "https://www.cve.org/CVERecord?id=CVE-2026-1111",
            "githubLink": "https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/1xxx/CVE-2026-1111.json",
            "dateUpdated": "2026-11-30T11:00:00.000Z"}],
   "updated": [{"cveId": "CVE-2026-0002", "cveOrgLink": "https://www.cve.org/CVERecord?id=CVE-2026-0002",
                "dateUpdated": "2026-11-30T10:00:00.000Z"},
               {"cveOrgLink": "https://www.cve.org/CVERecord?id=missing"}]},
  {"fetchTime": "2026-11-30T11:00:00Z",
   "new": [{"cveId": "CVE-2026-0002", "cveOrgLink": "https://www.cve.org/CVERecord?id=CVE-2026-0002",
            "dateUpdated": "2026-11-29T10:00:00Z"}],
   "updated": []}
]"#;

#[tokio::test]
async fn delta_log_like_nested_items_become_cve_events() {
    let text = r#"
id = "cve-delta"
name = "CVE List deltas"
type = "json-api"
url = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
interval = "1h"

[json]
items = ["$[*].updated[*]", "$[*].new[*]"]
id = "$.cveId"
title_template = "{id}"
url = "$.cveOrgLink"
updated = "$.dateUpdated"
cve = "$.cveId"

[defaults]
kind = "vulnerability"
"#;
    let source = source("cve-delta", text);
    let http = Fixed::new(&[(
        "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json",
        DELTA_LOG,
    )]);
    let mut state = SourceState::new();
    let raw = items(source.fetch(&http, &mut state).await.unwrap());
    // Two distinct IDs plus one item without an ID; the repeated CVE-2026-0002 collapses to the
    // first occurrence in path order, the `updated` entry.
    assert_eq!(raw.len(), 3);
    let (events, dropped) = normalize_items(&source, &raw);
    assert_eq!((events.len(), dropped), (2, 1));
    assert_eq!(events[1].identifiers.cve, ["CVE-2026-1111"]);
    assert_eq!(events[1].title, "CVE-2026-1111");
    assert_eq!(events[1].kind, EventKind::Vulnerability);
    assert_eq!(
        events[1].url.as_deref(),
        Some("https://www.cve.org/CVERecord?id=CVE-2026-1111")
    );
    assert_eq!(events[0].source_item_id, "CVE-2026-0002");
    assert_eq!(
        events[0].updated_at,
        Some("2026-11-30T10:00:00Z".parse::<Timestamp>().unwrap())
    );
}

const JSON_FEED: &str = r#"{
  "version": "https://jsonfeed.org/version/1.1",
  "title": "Kubernetes CVE feed",
  "items": [
    {"id": "CVE-2026-2222", "url": "https://github.com/kubernetes/kubernetes/issues/1",
     "title": "CVE-2026-2222: Example kubelet issue",
     "content_text": "A <b>flaw</b> in the kubelet. See GHSA-abcd-efgh-ijkl.",
     "date_published": "2026-11-20T08:00:00Z", "date_modified": "2026-11-21T09:30:00+00:00"},
    {"id": "second", "external_url": "https://example.com/ext", "title": "Second",
     "content_html": "<p>Hi</p>"},
    {"id": "evil", "url": "javascript:alert(1)", "title": "Evil"},
    {"id": "CVE-2026-3333", "summary": "Headline in the summary", "content_text": "Body"},
    {"title": "No id"}
  ]
}"#;

#[tokio::test]
async fn json_feed_items_become_events() {
    let text = r#"
id = "kubernetes-cve"
name = "Kubernetes CVE feed"
type = "json-feed"
url = "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json"
interval = "6h"

[defaults]
kind = "vulnerability"
entities = ["tech:kubernetes"]
"#;
    let source = source("kubernetes-cve", text);
    let http = Fixed::new(&[(
        "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json",
        JSON_FEED,
    )]);
    let (events, dropped) = run(&source, &http).await;
    assert_eq!((events.len(), dropped), (4, 1));
    assert_eq!(events[3].title, "Headline in the summary");
    assert_eq!(events[3].identifiers.cve, ["CVE-2026-3333"]);
    let first = &events[0];
    assert_eq!(first.source_item_id, "CVE-2026-2222");
    assert_eq!(first.identifiers.cve, ["CVE-2026-2222"]);
    // A GHSA ID only cited in the summary is not an identifier of the item.
    assert!(first.identifiers.ghsa.is_empty());
    assert_eq!(
        first.summary.as_deref(),
        Some("A flaw in the kubelet. See GHSA-abcd-efgh-ijkl.")
    );
    assert_eq!(first.entities.technologies, ["tech:kubernetes"]);
    assert_eq!(
        first.published_at,
        Some("2026-11-20T08:00:00Z".parse::<Timestamp>().unwrap())
    );
    assert_eq!(
        first.updated_at,
        Some("2026-11-21T09:30:00Z".parse::<Timestamp>().unwrap())
    );
    assert_eq!(events[1].url.as_deref(), Some("https://example.com/ext"));
    assert_eq!(events[1].summary.as_deref(), Some("Hi"));
    assert_eq!(events[2].url, None, "non-http links are dropped");
}

const PAGED_TOML: &str = r#"
id = "paged"
name = "Paged"
type = "json-api"
url = "https://api.example.com/v1/items"
interval = "1h"

[json]
items = "$.data[*]"
id = "$.id"
title = "$.name"
next = "$.links.next"
max_pages = 3
"#;

#[tokio::test]
async fn pagination_follows_next_up_to_the_page_cap() {
    let source = source("paged", PAGED_TOML);
    let page = |ids: &[u32], next: Option<&str>| {
        let data: Vec<String> = ids
            .iter()
            .map(|i| format!(r#"{{"id": {i}, "name": "Item {i}"}}"#))
            .collect();
        let next = next.map_or("null".to_string(), |n| format!("\"{n}\""));
        format!(
            r#"{{"data": [{}], "links": {{"next": {next}}}}}"#,
            data.join(",")
        )
    };
    let p1 = page(&[1, 2], Some("https://api.example.com/v1/items?page=2"));
    let p2 = page(&[3], Some("https://api.example.com/v1/items?page=3"));
    let p3 = page(&[4], Some("https://api.example.com/v1/items?page=4"));
    let http = Fixed::new(&[
        ("https://api.example.com/v1/items", &p1),
        ("https://api.example.com/v1/items?page=2", &p2),
        ("https://api.example.com/v1/items?page=3", &p3),
    ]);
    let (events, dropped) = run(&source, &http).await;
    assert_eq!((events.len(), dropped), (4, 0));
    assert_eq!(events[0].source_item_id, "1");
    assert_eq!(http.urls().len(), 3, "max_pages = 3 stops before page 4");
}

#[tokio::test]
async fn pagination_never_leaves_the_declared_host() {
    let source = source("paged", PAGED_TOML);
    for next in [
        "https://evil.example.net/v1/items?page=2",
        "http://api.example.com/v1/items?page=2",
        "https://api.example.com.evil.net/x",
        "https://user@evil.net/x",
    ] {
        let body =
            format!(r#"{{"data": [{{"id": 1, "name": "One"}}], "links": {{"next": "{next}"}}}}"#);
        let http = Fixed::new(&[("https://api.example.com/v1/items", &body)]);
        let mut state = SourceState::new();
        let result = source.fetch(&http, &mut state).await;
        assert!(result.is_err(), "{next}");
        assert_eq!(http.urls().len(), 1, "{next} was requested");
    }
}

#[tokio::test]
async fn a_repeated_next_url_ends_pagination() {
    let source = source("paged", PAGED_TOML);
    let body = r#"{"data": [{"id": 1, "name": "One"}], "links": {"next": "https://api.example.com/v1/items"}}"#;
    let http = Fixed::new(&[("https://api.example.com/v1/items", body)]);
    let (events, _) = run(&source, &http).await;
    assert_eq!(events.len(), 1);
    assert_eq!(http.urls().len(), 1);
}

#[tokio::test]
async fn a_non_json_body_fails_the_fetch() {
    let source = source("paged", PAGED_TOML);
    let http = Fixed::new(&[("https://api.example.com/v1/items", "<html>nope</html>")]);
    let mut state = SourceState::new();
    assert!(source.fetch(&http, &mut state).await.is_err());
}
