// SPDX-License-Identifier: MIT

//! The `VulnCheck` KEV source against hand-built fixtures (fixtures/README.md), through the same
//! `SecretHttp` the instance uses, so the test also covers where the API key goes. Expected
//! values were read by hand from the fixtures.

#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use cybersecurity_notify_bot_core::Secret;
use cybersecurity_notify_bot_core::ports::{HttpError, HttpRequest, HttpResponse};
use cybersecurity_notify_bot_core::secret_http::SecretHttp;
use cybersecurity_notify_bot_core::sources::{
    BoxFuture, Download, FetchOutput, RawItem, Source, SourceHttp, SourceState, normalize_items,
};
use cybersecurity_notify_bot_model::EventKind;
use cybersecurity_notify_bot_source_vulncheck_kev::{BACKUP_URL, VulncheckKevSource};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures");

/// Serves the fixtures and records every request it receives.
struct Fixtures {
    files: Vec<(String, String)>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl Fixtures {
    fn new() -> Self {
        let index = std::fs::read_to_string(format!("{FIXTURES}/index.json")).unwrap();
        let map: std::collections::BTreeMap<String, String> = serde_json::from_str(&index).unwrap();
        Self {
            files: map.into_iter().collect(),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn path(&self, request: HttpRequest) -> Result<String, HttpError> {
        let url = request.url.clone();
        self.requests.lock().unwrap().push(request);
        self.files
            .iter()
            .find(|(u, _)| *u == url)
            .map(|(_, f)| format!("{FIXTURES}/{f}"))
            .ok_or_else(|| HttpError::Refused(format!("no fixture for {url}")))
    }
}

impl SourceHttp for Fixtures {
    fn get(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async move {
            Ok(HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: std::fs::read(self.path(request)?).unwrap(),
            })
        })
    }

    fn download(&self, request: HttpRequest, _: u64) -> BoxFuture<'_, Result<Download, HttpError>> {
        Box::pin(async move {
            let file = std::fs::File::open(self.path(request)?).unwrap();
            let len = file.metadata().unwrap().len();
            Ok(Download {
                status: 200,
                headers: Vec::new(),
                file,
                len,
            })
        })
    }
}

/// The source behind the HTTP layer the instance builds for it.
fn secured(source: &VulncheckKevSource, fixtures: Arc<Fixtures>) -> SecretHttp {
    let info = source.info();
    let declared = info.secret.as_ref().unwrap();
    SecretHttp::new(
        fixtures,
        Secret::new("vc-test-key"),
        declared.placement.clone(),
        declared.target_hosts(&info.hosts).to_vec(),
    )
}

fn items(output: FetchOutput) -> Vec<RawItem> {
    output.batches.flat_map(Result::unwrap).collect()
}

#[tokio::test]
async fn the_backup_is_downloaded_and_every_cve_becomes_an_exploited_event() {
    let source = VulncheckKevSource::new().unwrap();
    let fixtures = Arc::new(Fixtures::new());
    let http = secured(&source, Arc::clone(&fixtures));
    let mut state = SourceState::new();
    let items = items(source.fetch(&http, &mut state).await.unwrap());
    let (events, dropped) = normalize_items(&source, &items);
    // Three records; the second lists two CVEs.
    assert_eq!((events.len(), dropped), (4, 0));
    let php = events
        .iter()
        .find(|e| e.source_item_id == "CVE-2024-4577")
        .unwrap();
    assert_eq!(php.kind, EventKind::Exploit);
    assert_eq!(php.identifiers.cve, ["CVE-2024-4577"]);
    assert!(php.severity.exploited && php.severity.exploit_available);
    assert_eq!(php.title, "PHP-CGI OS Command Injection Vulnerability");
    assert!(
        php.summary
            .as_deref()
            .unwrap()
            .ends_with("Known to be used in ransomware campaigns.")
    );
    assert_eq!(
        php.published_at.unwrap().to_string(),
        "2024-06-07T00:00:00Z"
    );
    assert_eq!(
        php.links,
        [
            "https://vulncheck.com/xdb/024996c990cc",
            "https://www.imperva.com/blog/imperva-protects-against-critical-php-vulnerability-cve-2024-4577/"
        ]
    );
    let second = events
        .iter()
        .find(|e| e.source_item_id == "CVE-2025-0002")
        .unwrap();
    assert!(second.severity.exploited && !second.severity.exploit_available);
    assert!(!second.summary.as_deref().unwrap().contains("ransomware"));
    // A record without name or description still produces an event.
    let bare = events
        .iter()
        .find(|e| e.source_item_id == "CVE-2025-0003")
        .unwrap();
    assert_eq!(bare.title, "CVE-2025-0003");
    assert_eq!(bare.summary, None);
}

#[tokio::test]
async fn the_key_goes_to_the_api_host_and_never_to_the_download_host() {
    let source = VulncheckKevSource::new().unwrap();
    let fixtures = Arc::new(Fixtures::new());
    let http = secured(&source, Arc::clone(&fixtures));
    let mut state = SourceState::new();
    items(source.fetch(&http, &mut state).await.unwrap());
    let requests = fixtures.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].url, BACKUP_URL);
    assert!(requests[0].headers.contains(&(
        "Authorization".to_string(),
        "Bearer vc-test-key".to_string()
    )));
    assert!(requests[1].url.starts_with("https://serve.vulncheck.com/"));
    assert!(
        requests[1]
            .headers
            .iter()
            .all(|(n, _)| !n.eq_ignore_ascii_case("authorization")),
        "the download host must not receive the key"
    );
}

#[tokio::test]
async fn an_unchanged_backup_is_not_downloaded_again() {
    let source = VulncheckKevSource::new().unwrap();
    let fixtures = Arc::new(Fixtures::new());
    let http = secured(&source, Arc::clone(&fixtures));
    let mut state = SourceState::new();
    assert_eq!(
        items(source.fetch(&http, &mut state).await.unwrap()).len(),
        4
    );
    fixtures.requests.lock().unwrap().clear();
    assert!(items(source.fetch(&http, &mut state).await.unwrap()).is_empty());
    let requests = fixtures.requests.lock().unwrap();
    assert_eq!(requests.len(), 1, "only the backup index is requested");
}
