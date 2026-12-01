# Fixture: circl-csaf-siemens

| File | Origin | Retrieved | Notes |
|---|---|---|---|
| `response-0.body` | `https://vulnerability.circl.lu/api/vulnerability/last/csaf_siemens/20`, recorded with `plugin record circl-csaf-siemens` | 2026-12-01 | Trimmed from 20 advisories to the first three (`SSA-579716`, `SSA-272816`, `SSA-898633`), each without its `product_tree` (not read by the source). |

`index.json` maps the URL to the recorded body for `plugin test circl-csaf-siemens`.
