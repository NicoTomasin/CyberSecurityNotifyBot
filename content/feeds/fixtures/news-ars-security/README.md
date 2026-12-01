# Fixture: news-ars-security

| File | Origin | Retrieved | Notes |
|---|---|---|---|
| `response-0.body` | `https://arstechnica.com/security/feed/`, recorded with `curl` (`plugin record` is not used for this fixture) | 2026-12-01 | Trimmed to the first 4 items of 20; full-content bodies (content:encoded) removed for size; the channel header is unchanged. |

`index.json` maps the feed URL to the recorded body for `plugin test news-ars-security`.
