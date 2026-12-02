# Fixture: aws-bulletins

| File | Origin | Retrieved | Notes |
|---|---|---|---|
| `response-0.body` | `https://aws.amazon.com/security/security-bulletins/rss/feed/`, recorded with `plugin record aws-bulletins` | 2026-12-01 | Trimmed to the first five items of 32; the feed header is unchanged. |

`index.json` maps the feed URL to the recorded body for `plugin test aws-bulletins`.
