# Fixture: first-epss

| File | Origin | Retrieved | Notes |
|---|---|---|---|
| `response-0.body` | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` (redirects to `epss_scores-2026-12-01.csv.gz`) | 2026-12-01 | Gzip of the file's two header lines (`#model_version:v2026.06.15,score_date:2026-12-01T12:00:22Z` and `cve,epss,percentile`), its first three rows (CVE-1999-0001, CVE-1999-0002, CVE-1999-0003), and seven rows picked by CVE (CVE-2014-0160, CVE-2017-0144, CVE-2020-29583, CVE-2021-21315, CVE-2021-44228, CVE-2023-4863, CVE-2024-3094). Rows are unchanged; the full file has 416,103 rows. |

`index.json` maps the dataset URL to the body for `plugin test first-epss`.
