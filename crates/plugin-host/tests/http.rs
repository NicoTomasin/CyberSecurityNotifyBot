// SPDX-License-Identifier: MIT

//! The shared HTTP client against a local test server (docs/architecture/plugins.md#source-context,
//! docs/architecture/security.md#threats-and-mitigations). The server listens on loopback, so
//! these tests allow loopback; every other refused range stays refused.

#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use cybersecurity_notify_bot_core::Secret;
use cybersecurity_notify_bot_core::ports::{HttpError, HttpRequest};
use cybersecurity_notify_bot_core::secret_http::SecretHttp;
use cybersecurity_notify_bot_core::sources::SourceHttp;
use cybersecurity_notify_bot_model::SecretPlacement;
use cybersecurity_notify_bot_plugin_host::{HttpSettings, SharedHttpClient};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn client(max_bytes: usize) -> Arc<SharedHttpClient> {
    let mut settings = HttpSettings::new("0.0.0-test", "https://example.org/source");
    settings.allow_loopback = true;
    settings.retry_delay = Duration::ZERO;
    settings.min_interval_per_host = Duration::ZERO;
    settings.max_bytes = max_bytes;
    SharedHttpClient::new(settings).unwrap()
}

fn client_with(configure: impl FnOnce(&mut HttpSettings)) -> Arc<SharedHttpClient> {
    let mut settings = HttpSettings::new("0.0.0-test", "https://example.org/source");
    settings.allow_loopback = true;
    settings.retry_delay = Duration::ZERO;
    settings.min_interval_per_host = Duration::ZERO;
    configure(&mut settings);
    SharedHttpClient::new(settings).unwrap()
}

fn get(url: String) -> HttpRequest {
    HttpRequest {
        url,
        headers: Vec::new(),
    }
}

#[tokio::test]
async fn requests_carry_the_generic_user_agent_and_conditional_validators() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/feed"))
        .and(header(
            "user-agent",
            "cybersecurity-notify-bot/0.0.0-test (+https://example.org/source)",
        ))
        .and(header("if-none-match", "\"v1\""))
        .respond_with(ResponseTemplate::new(304))
        .expect(1)
        .mount(&server)
        .await;
    let http = client(1024).scoped(vec!["127.0.0.1".to_string()]);
    let mut request = get(format!("{}/feed", server.uri()));
    request
        .headers
        .push(("If-None-Match".to_string(), "\"v1\"".to_string()));
    let response = http.get(request).await.unwrap();
    assert_eq!(response.status, 304);
}

#[tokio::test]
async fn undeclared_hosts_are_refused_without_a_request() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    let http = client(1024).scoped(vec!["nodejs.org".to_string()]);
    let error = http
        .get(get(format!("{}/feed", server.uri())))
        .await
        .unwrap_err();
    assert!(
        matches!(error, HttpError::Refused(ref m) if m.contains("not declared")),
        "{error}"
    );
}

#[tokio::test]
async fn redirects_are_followed_only_to_declared_public_hosts() {
    let server = MockServer::start().await;
    for (from, to) in [
        ("/same", "/final"),
        ("/undeclared", "https://example.com/x"),
        ("/private", "http://10.0.0.1/x"),
        ("/metadata", "http://169.254.169.254/latest/meta-data/"),
        ("/scheme", "file:///etc/passwd"),
        ("/ftp", "ftp://127.0.0.1/x"),
    ] {
        Mock::given(path(from))
            .respond_with(ResponseTemplate::new(302).insert_header("location", to))
            .mount(&server)
            .await;
    }
    Mock::given(path("/final"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&server)
        .await;
    let http = client(1024).scoped(vec!["127.0.0.1".to_string()]);
    let ok = http
        .get(get(format!("{}/same", server.uri())))
        .await
        .unwrap();
    assert_eq!(ok.body, b"ok");
    for from in ["/undeclared", "/private", "/metadata", "/scheme", "/ftp"] {
        let error = http
            .get(get(format!("{}{from}", server.uri())))
            .await
            .unwrap_err();
        assert!(matches!(error, HttpError::Refused(_)), "{from}: {error}");
    }
}

#[tokio::test]
async fn private_addresses_are_refused_even_when_declared() {
    // A private address is refused before connecting, whatever the manifest declares.
    let mut settings = HttpSettings::new("0.0.0-test", "https://example.org/source");
    settings.retries = 0;
    let http = SharedHttpClient::new(settings)
        .unwrap()
        .scoped(vec!["127.0.0.1".to_string(), "10.0.0.1".to_string()]);
    for url in ["http://127.0.0.1:9/", "http://10.0.0.1/"] {
        let error = http.get(get(url.to_string())).await.unwrap_err();
        assert!(matches!(error, HttpError::Refused(_)), "{url}: {error}");
    }
}

#[tokio::test]
async fn responses_over_the_size_limit_are_refused() {
    let server = MockServer::start().await;
    Mock::given(path("/big"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; 2048]))
        .mount(&server)
        .await;
    let http = client(1024).scoped(vec!["127.0.0.1".to_string()]);
    let error = http
        .get(get(format!("{}/big", server.uri())))
        .await
        .unwrap_err();
    assert_eq!(error, HttpError::TooLarge(1024));
}

#[tokio::test]
async fn server_errors_are_retried() {
    let server = MockServer::start().await;
    Mock::given(path("/flaky"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(2)
        .mount(&server)
        .await;
    Mock::given(path("/flaky"))
        .respond_with(ResponseTemplate::new(200).set_body_string("recovered"))
        .mount(&server)
        .await;
    let http = client(1024).scoped(vec!["127.0.0.1".to_string()]);
    let response = http
        .get(get(format!("{}/flaky", server.uri())))
        .await
        .unwrap();
    assert_eq!(response.body, b"recovered");
}

#[tokio::test]
async fn a_secret_is_added_to_requests_through_the_scoped_client_and_never_leaks_in_errors() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/keyed"))
        .and(header("apikey", "s3cr3t-value"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let scoped: Arc<dyn SourceHttp> = Arc::new(client(1024).scoped(vec!["127.0.0.1".to_string()]));
    let http = SecretHttp::new(
        scoped,
        Secret::new("s3cr3t-value"),
        SecretPlacement::Header {
            name: "apiKey".to_string(),
            prefix: None,
        },
        vec!["127.0.0.1".to_string()],
    );
    let response = http
        .get(get(format!("{}/keyed", server.uri())))
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    // A redirect to an undeclared host is refused, and the error does not carry the value.
    let error = http
        .get(get("https://undeclared.example/x".to_string()))
        .await
        .unwrap_err();
    assert!(!format!("{error:?}").contains("s3cr3t"));
}

/// A host that answers `429` with `retry_after` once, then `200`.
async fn limited_once(server: &MockServer, retry_after: &str) {
    Mock::given(path("/limited"))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", retry_after))
        .up_to_n_times(1)
        .mount(server)
        .await;
    Mock::given(path("/limited"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(server)
        .await;
}

/// A client whose backoff would take an hour, so only `Retry-After` can make the retry quick.
fn slow_backoff_client() -> Arc<SharedHttpClient> {
    client_with(|s| s.retry_delay = Duration::from_hours(1))
}

#[tokio::test]
async fn retry_after_in_seconds_replaces_the_backoff() {
    let server = MockServer::start().await;
    limited_once(&server, "1").await;
    let http = slow_backoff_client().scoped(vec!["127.0.0.1".to_string()]);
    let started = std::time::Instant::now();
    let response = tokio::time::timeout(
        Duration::from_secs(20),
        http.get(get(format!("{}/limited", server.uri()))),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.body, b"ok");
    assert!(started.elapsed() >= Duration::from_secs(1), "waited");
}

#[tokio::test]
async fn retry_after_as_an_http_date_replaces_the_backoff() {
    let server = MockServer::start().await;
    let date = (jiff::Timestamp::now() + jiff::SignedDuration::from_secs(3))
        .to_zoned(jiff::tz::TimeZone::UTC)
        .strftime("%a, %d %b %Y %H:%M:%S GMT")
        .to_string();
    limited_once(&server, &date).await;
    let http = slow_backoff_client().scoped(vec!["127.0.0.1".to_string()]);
    let started = std::time::Instant::now();
    let response = tokio::time::timeout(
        Duration::from_secs(20),
        http.get(get(format!("{}/limited", server.uri()))),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.body, b"ok");
    // The date has whole-second resolution, so the wait is between 2 and 3 seconds.
    assert!(started.elapsed() >= Duration::from_secs(2), "waited");
}

#[tokio::test]
async fn a_retry_after_over_the_cap_ends_the_request_and_blocks_the_host() {
    let server = MockServer::start().await;
    Mock::given(path("/limited"))
        .respond_with(ResponseTemplate::new(503).insert_header("retry-after", "3600"))
        .expect(1)
        .mount(&server)
        .await;
    let shared = client_with(|s| s.max_retry_after = Duration::from_secs(2));
    let http = shared.scoped(vec!["127.0.0.1".to_string()]);
    let error = http
        .get(get(format!("{}/limited", server.uri())))
        .await
        .unwrap_err();
    assert_eq!(
        error,
        HttpError::RateLimited {
            retry_after: Some(Duration::from_secs(3600))
        }
    );
    // Another source on the same host is refused at once, without a request (`expect(1)` above).
    let other = shared.scoped(vec!["127.0.0.1".to_string()]);
    let started = std::time::Instant::now();
    let HttpError::RateLimited {
        retry_after: Some(remaining),
    } = other
        .get(get(format!("{}/other", server.uri())))
        .await
        .unwrap_err()
    else {
        panic!("expected a rate limit");
    };
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(remaining > Duration::from_secs(3500) && remaining <= Duration::from_secs(3600));
}

#[tokio::test]
async fn a_short_retry_after_holds_back_later_requests_to_the_host() {
    let server = MockServer::start().await;
    limited_once(&server, "1").await;
    let shared = client_with(|s| s.retries = 0);
    let http = shared.scoped(vec!["127.0.0.1".to_string()]);
    // With no retries left the request ends with the delay the host asked for.
    let error = http
        .get(get(format!("{}/limited", server.uri())))
        .await
        .unwrap_err();
    assert_eq!(
        error,
        HttpError::RateLimited {
            retry_after: Some(Duration::from_secs(1))
        }
    );
    let started = std::time::Instant::now();
    let response = http
        .get(get(format!("{}/limited", server.uri())))
        .await
        .unwrap();
    assert_eq!(response.body, b"ok");
    assert!(started.elapsed() >= Duration::from_millis(900), "waited");
}

#[tokio::test]
async fn declared_intervals_space_requests_and_the_strictest_wins() {
    let server = MockServer::start().await;
    Mock::given(path("/feed"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let shared = client(1024);
    let hosts = vec!["127.0.0.1".to_string()];
    shared.declare_interval(&hosts, Duration::from_millis(300));
    // A looser declaration from another source does not loosen the host.
    shared.declare_interval(&hosts, Duration::from_millis(50));
    let http = shared.scoped(hosts);
    let started = std::time::Instant::now();
    for _ in 0..3 {
        http.get(get(format!("{}/feed", server.uri())))
            .await
            .unwrap();
    }
    assert!(
        started.elapsed() >= Duration::from_millis(600),
        "three requests, two gaps of 300 ms: {:?}",
        started.elapsed()
    );
}
