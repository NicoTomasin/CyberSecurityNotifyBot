# Fixtures: ghsa-global

Real advisories of the GitHub Advisory Database, retrieved on 2026-12-01 with `plugin record
ghsa-global` from `https://api.github.com/advisories` (CC-BY 4.0).

| File | Contents |
|---|---|
| `response-0.body` | First page of the reviewed stream, trimmed from 100 advisories to four with different ecosystems: `GHSA-cf2h-pxjq-68xw` (npm, CVSS 4.0), `GHSA-f858-585q-v7xp` (pip), `GHSA-phqw-pwxm-86gq` (maven, two ranges), `GHSA-499r-g7pc-vmp9` (composer). |
| `response-1.body` | Second page of the reviewed stream, trimmed to two: `GHSA-x8xr-mj9x-6h7w` (withdrawn) and `GHSA-crj3-q72p-ggqm` (npm, `<= 3.16.2`). It has no `link` header: the stream ends here. |
| `response-2.body` | First page of the malware stream (`type=malware`), trimmed to `GHSA-865g-m635-qjv6` (npm) and `GHSA-pjqr-2qfv-2m5c` (pip, nine single-version ranges). |
| `response-3.body` | Second page of the malware stream, trimmed to `GHSA-m485-9p6r-5cj9`; no `link` header. |
| `response-N.headers.json` | The `link` header the API sent with that page (`rel="next"`), as recorded. |
| `index.json` | URL to file map for `plugin test ghsa-global`. |

Advisories are unchanged. Pages were cut to a few advisories and the real pages 3 to 5 of each
stream were dropped, so the second recorded page of each stream is the last one here; the `link`
header of the pages that follow was removed with them.
