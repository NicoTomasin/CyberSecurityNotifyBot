# Fixtures: nvd-cves

Real CVE records of the NVD CVE API 2.0, retrieved on 2026-12-01 from
`https://services.nvd.nist.gov/rest/json/cves/2.0` (public domain US government data).

| File | Contents |
|---|---|
| `response-0.body` | First page: `CVE-2021-44228` (CVSS 3.1 and 2.0, CPE applicability, listed by CISA; its 20 configurations trimmed to the first 6) and `CVE-2026-63304` (CVSS 4.0 and 3.1, no configurations). |
| `response-1.body` | Second page: `CVE-2025-33851` (status `Rejected`, withdrawn by the source) and `CVE-2026-130488` (status `Received`, no metrics). |
| `index.json` | URL to file map for `plugin test nvd-cves`. |

The records are unchanged except where noted. The envelopes (`resultsPerPage`, `startIndex`,
`totalResults`) are synthetic: they describe a result of four CVEs in two pages of two, because a
real 7-day window holds thousands of CVEs; the live page size is 2000. `plugin test` matches the index
ignoring the `lastModStartDate` and `lastModEndDate` parameters, which change on every run.
