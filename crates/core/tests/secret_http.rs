// SPDX-License-Identifier: MIT

//! Secret injection by the HTTP layer (docs/architecture/plugin-runtimes.md#source-secrets).

#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use cybersecurity_notify_bot_core::Secret;
use cybersecurity_notify_bot_core::ports::{HttpError, HttpRequest, HttpResponse};
use cybersecurity_notify_bot_core::secret_http::SecretHttp;
use cybersecurity_notify_bot_core::sources::{BoxFuture, Download, SourceHttp};
use cybersecurity_notify_bot_model::SecretPlacement;

const KEY: &str = "k3y/with space&more";

/// Records requests; fails with an error that quotes the URL it was given.
#[derive(Default)]
struct Recorder {
    seen: Mutex<Vec<HttpRequest>>,
    fail: bool,
}

impl SourceHttp for Recorder {
    fn get(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async move {
            let url = request.url.clone();
            self.seen.lock().unwrap().push(request);
            if self.fail {
                return Err(HttpError::Transport(format!("cannot reach {url}")));
            }
            Ok(HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: Vec::new(),
            })
        })
    }

    fn download(&self, _: HttpRequest, _: u64) -> BoxFuture<'_, Result<Download, HttpError>> {
        Box::pin(async { Err(HttpError::Refused("unused".to_string())) })
    }
}

fn request(url: &str) -> HttpRequest {
    HttpRequest {
        url: url.to_string(),
        headers: vec![("Accept".to_string(), "application/json".to_string())],
    }
}

fn wrap(inner: &Arc<Recorder>, placement: SecretPlacement) -> SecretHttp {
    SecretHttp::new(
        Arc::clone(inner) as Arc<dyn SourceHttp>,
        Secret::new(KEY),
        placement,
        vec!["api.example.com".to_string()],
    )
}

fn header(prefix: Option<&str>) -> SecretPlacement {
    SecretPlacement::Header {
        name: "Authorization".to_string(),
        prefix: prefix.map(str::to_string),
    }
}

fn query() -> SecretPlacement {
    SecretPlacement::Query {
        param: "key".to_string(),
    }
}

#[tokio::test]
async fn a_header_secret_is_added_with_its_prefix_and_replaces_the_sources_own() {
    let inner = Arc::new(Recorder::default());
    let http = wrap(&inner, header(Some("Bearer ")));
    let mut req = request("https://api.example.com/v1/items");
    req.headers
        .push(("authorization".to_string(), "forged".to_string()));
    http.get(req).await.unwrap();
    let seen = inner.seen.lock().unwrap();
    assert_eq!(seen[0].url, "https://api.example.com/v1/items");
    assert_eq!(
        seen[0].headers,
        vec![
            ("Accept".to_string(), "application/json".to_string()),
            ("Authorization".to_string(), format!("Bearer {KEY}")),
        ]
    );
}

#[tokio::test]
async fn a_query_secret_is_added_encoded_and_replaces_the_sources_own() {
    let inner = Arc::new(Recorder::default());
    let http = wrap(&inner, query());
    http.get(request("https://api.example.com/v1?page=2&key=forged"))
        .await
        .unwrap();
    let seen = inner.seen.lock().unwrap();
    let url = url::Url::parse(&seen[0].url).unwrap();
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("page".to_string(), "2".to_string()),
            ("key".to_string(), KEY.to_string())
        ]
    );
    assert!(!seen[0].url.contains("forged"));
}

#[tokio::test]
async fn hosts_outside_the_declared_list_get_nothing() {
    for placement in [header(None), query()] {
        let inner = Arc::new(Recorder::default());
        let http = wrap(&inner, placement);
        http.get(request("https://other.example.org/v1?a=1"))
            .await
            .unwrap();
        let seen = inner.seen.lock().unwrap();
        assert_eq!(seen[0], request("https://other.example.org/v1?a=1"));
    }
}

#[tokio::test]
async fn the_key_is_never_sent_over_plain_http() {
    let inner = Arc::new(Recorder::default());
    let http = wrap(&inner, header(None));
    let error = http
        .get(request("http://api.example.com/v1"))
        .await
        .unwrap_err();
    assert!(matches!(error, HttpError::Refused(_)), "{error:?}");
    assert!(inner.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_value_is_absent_from_errors_and_debug_output() {
    let inner = Arc::new(Recorder {
        fail: true,
        ..Recorder::default()
    });
    let http = wrap(&inner, query());
    let error = http
        .get(request("https://api.example.com/v1"))
        .await
        .unwrap_err();
    let text = format!("{error} {error:?} {http:?}");
    assert!(!text.contains("k3y"), "{text}");
    assert!(
        !text.contains("with%20space") && !text.contains("with+space"),
        "{text}"
    );
    assert!(text.contains("[redacted]"), "{text}");
}
