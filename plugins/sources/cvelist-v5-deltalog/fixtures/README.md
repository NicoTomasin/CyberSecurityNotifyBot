# Fixture: cvelist-v5-deltalog

| File | Origin | Retrieved | Notes |
|---|---|---|---|
| `response-0.body` | `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json` (bulk downloads are not recorded by `plugin record`, so the file was fetched with an HTTP client and trimmed by hand) | 2026-12-01 | Trimmed from about 3,800 entries (24 MB) to the first 3, each limited to 2 `new` and 2 `updated` records. |

`index.json` maps the file URL to the recorded body for `plugin test cvelist-v5-deltalog`. The
source downloads the file, so `plugin test` serves it as a download.
