// SPDX-License-Identifier: MIT

//! Adds a source's API key to its HTTP requests, so the source never holds the value
//! (docs/architecture/plugin-runtimes.md#source-secrets).

use std::fmt;
use std::sync::Arc;

use cybersecurity_notify_bot_model::SecretPlacement;
use url::Url;

use crate::Secret;
use crate::ports::{HttpError, HttpRequest, HttpResponse};
use crate::sources::{BoxFuture, Download, SourceHttp};

/// A [`SourceHttp`] that adds the secret to every request whose host is one of the source's
/// declared hosts, and removes the value from error messages.
pub struct SecretHttp {
    inner: Arc<dyn SourceHttp>,
    secret: Secret,
    placement: SecretPlacement,
    hosts: Vec<String>,
}

impl fmt::Debug for SecretHttp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretHttp")
            .field("secret", &self.secret)
            .field("placement", &self.placement)
            .field("hosts", &self.hosts)
            .finish_non_exhaustive()
    }
}

impl SecretHttp {
    /// Wraps `inner`; `hosts` are the only hosts that receive the secret.
    pub fn new(
        inner: Arc<dyn SourceHttp>,
        secret: Secret,
        placement: SecretPlacement,
        hosts: Vec<String>,
    ) -> Self {
        Self {
            inner,
            secret,
            placement,
            hosts,
        }
    }

    /// The request with the secret added. Requests to other hosts, and URLs that do not parse,
    /// pass unchanged (the inner client refuses them). The key travels over `https` only, except
    /// to loopback addresses, which only tests can reach.
    fn apply(&self, mut request: HttpRequest) -> Result<HttpRequest, HttpError> {
        let Ok(mut url) = Url::parse(&request.url) else {
            return Ok(request);
        };
        let Some(host) = url.host_str() else {
            return Ok(request);
        };
        if !self.hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
            return Ok(request);
        }
        let loopback = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
        if url.scheme() != "https" && !loopback {
            return Err(HttpError::Refused(format!(
                "the API key is sent over https only, not {}",
                url.scheme()
            )));
        }
        match &self.placement {
            SecretPlacement::Header { name, prefix } => {
                request
                    .headers
                    .retain(|(existing, _)| !existing.eq_ignore_ascii_case(name));
                let value = format!(
                    "{}{}",
                    prefix.as_deref().unwrap_or(""),
                    self.secret.expose()
                );
                request.headers.push((name.clone(), value));
            }
            SecretPlacement::Query { param } => {
                let kept: Vec<(String, String)> = url
                    .query_pairs()
                    .filter(|(k, _)| k != param)
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();
                url.set_query(None);
                {
                    let mut pairs = url.query_pairs_mut();
                    pairs.extend_pairs(kept);
                    pairs.append_pair(param, self.secret.expose());
                }
                request.url = url.into();
            }
        }
        Ok(request)
    }

    /// Replaces the secret, raw or percent-encoded, in an error message.
    fn scrub(&self, error: HttpError) -> HttpError {
        let value = self.secret.expose();
        if value.is_empty() {
            return error;
        }
        let encoded: String = url::form_urlencoded::byte_serialize(value.as_bytes()).collect();
        let clean = |text: String| {
            text.replace(value, "[redacted]")
                .replace(&encoded, "[redacted]")
        };
        match error {
            HttpError::Refused(text) => HttpError::Refused(clean(text)),
            HttpError::Transport(text) => HttpError::Transport(clean(text)),
            other => other,
        }
    }
}

impl SourceHttp for SecretHttp {
    fn get(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async move {
            let request = self.apply(request).map_err(|e| self.scrub(e))?;
            self.inner.get(request).await.map_err(|e| self.scrub(e))
        })
    }

    fn download(
        &self,
        request: HttpRequest,
        max_bytes: u64,
    ) -> BoxFuture<'_, Result<Download, HttpError>> {
        Box::pin(async move {
            let request = self.apply(request).map_err(|e| self.scrub(e))?;
            self.inner
                .download(request, max_bytes)
                .await
                .map_err(|e| self.scrub(e))
        })
    }
}
