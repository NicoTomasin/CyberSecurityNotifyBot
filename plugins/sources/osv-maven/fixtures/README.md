# Fixtures: osv-maven

Real OSV records of the Maven ecosystem, retrieved on 2026-12-01 from the public bucket
`https://osv-vulnerabilities.storage.googleapis.com/Maven/<ID>.json` (OSV data is licensed per
record, mostly CC-BY 4.0). They are the three newest records of `Maven/modified_id.csv` that
are not withdrawn and name a Maven package with ranges.

| File | Contents |
|---|---|
| `all.zip` | Three records as `<ID>.json` entries, in the format of the bucket's `Maven/all.zip`: GHSA-crf3-v9rr-v7hj, GHSA-2rgg-r783-mrx4, GHSA-p83c-4wj9-p6w9. Trimmed from the full archive. |
| `modified_id.csv` | The lines of those three records in the bucket's `Maven/modified_id.csv` (their real `modified` times), newest first. |
| `entries/` | Single records served as `Maven/<ID>.json` for incremental runs. |
| `index.json` | URL to file map for `plugin test osv-maven`. |

The tests are in `plugins/sources/osv/tests/ecosystems.rs`; the code is in `plugins/sources/osv/`.
