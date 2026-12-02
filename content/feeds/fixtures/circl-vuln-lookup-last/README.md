# Fixture: circl-vuln-lookup-last

| File | Origin | Retrieved | Notes |
|---|---|---|---|
| `response-0.body` | `https://vulnerability.circl.lu/api/vulnerability/last`, recorded with `plugin record circl-vuln-lookup-last` | 2026-12-01 | Trimmed from 30 records to five, one per record shape the endpoint mixes: `PYSEC-2025-19` (OSV record without summary), `CVE-2026-101717` (CVE record 5), `MAL-2026-5582` (OSV malware record), `DHI-zsyc-3d2f-nvjw-53pp` (OSV record with `upstream`), `RHSA-2026:99964` (CSAF document, without `product_tree` branches and with one vulnerability, one note, and one reference). The other records are unchanged. |

`index.json` maps the URL to the recorded body for `plugin test circl-vuln-lookup-last`.
