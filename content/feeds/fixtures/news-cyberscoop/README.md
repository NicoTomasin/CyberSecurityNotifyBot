# Fixture: news-cyberscoop

| File | Origin | Retrieved | Notes |
|---|---|---|---|
| `response-0.body` | `https://cyberscoop.com/feed/`, recorded with `curl` (`plugin record` is not used for this fixture) | 2026-12-01 | Trimmed to the first 3 items of 10; full-content bodies (content:encoded) removed for size; the channel header is unchanged. |

`index.json` maps the feed URL to the recorded body for `plugin test news-cyberscoop`.
