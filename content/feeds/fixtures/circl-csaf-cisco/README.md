# Fixture: circl-csaf-cisco

| File | Origin | Retrieved | Notes |
|---|---|---|---|
| `response-0.body` | `https://vulnerability.circl.lu/api/vulnerability/last/csaf_cisco/20`, recorded with `plugin record circl-csaf-cisco` | 2026-12-01 | Trimmed from 20 advisories to the first three (`cisco-sa-nov2026-java-rce-eCa6ss9z`, `cisco-sa-nginx-nov-2026-e8jska2s`, `cisco-sa-emudhra-info-ScS22A1r`), each without its `product_tree` (not read by the source). |

`index.json` maps the URL to the recorded body for `plugin test circl-csaf-cisco`.
