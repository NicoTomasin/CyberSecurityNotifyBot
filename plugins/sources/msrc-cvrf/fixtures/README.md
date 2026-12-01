# Fixtures: msrc-cvrf

Real responses of the MSRC CVRF API v3 (`Accept: application/json`), retrieved on 2026-12-01.

| File | Origin | Notes |
|---|---|---|
| `updates.json` | `https://api.msrc.microsoft.com/cvrf/v3.0/updates` | Trimmed from 218 documents to five: `2026-Nov`, `2026-Oct`, `2026-Sep`, and two the source must ignore (`2017-May-B`, `1999-Sep`, the Mariner release notes). Entries unchanged. |
| `cvrf-2026-Nov.json` | `https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Nov` | Trimmed from 21 MB and 2,664 vulnerabilities to four: CVE-2024-58407, CVE-2026-100081 (several CVSS scores), CVE-2026-103645 (no CVSS), CVE-2026-124194 (`Exploited:Yes`). `ProductTree` removed, and `ProductStatuses` and `Remediations` removed from each vulnerability; no other value changed. |
| `cvrf-2026-Oct.json` | `https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Oct` | Trimmed from 32 MB to three entries: CVE-2026-96951 (`Exploited:Yes`), CVE-2026-101899 (no CVSS), and ADV260001 (an advisory, not a CVE; the source skips it). Same fields removed. |
| `index.json` | | URL to file map for `plugin test msrc-cvrf`. |
