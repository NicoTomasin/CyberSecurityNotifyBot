# Fixture: splunk-advisories

| File | Origin | Retrieved | Notes |
|---|---|---|---|
| `response-0.body` | `https://advisory.splunk.com/feed.xml`, recorded with `plugin record splunk-advisories` | 2026-12-01 | Trimmed to the first five items of 30; the feed header is unchanged. |

`index.json` maps the feed URL to the recorded body for `plugin test splunk-advisories`.
