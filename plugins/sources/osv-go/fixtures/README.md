# Fixtures: osv-go

Real OSV records of the Go ecosystem, retrieved on 2026-12-01 from the public bucket
`https://osv-vulnerabilities.storage.googleapis.com/Go/<ID>.json` (OSV data is licensed per
record, mostly CC-BY 4.0). They are the three newest records of `Go/modified_id.csv` that
are not withdrawn and name a Go package with ranges.

| File | Contents |
|---|---|
| `all.zip` | Three records as `<ID>.json` entries, in the format of the bucket's `Go/all.zip`: GO-2026-6608, GO-2026-6607, GO-2026-6611. Trimmed from the full archive. |
| `modified_id.csv` | The lines of those three records in the bucket's `Go/modified_id.csv` (their real `modified` times), newest first. |
| `entries/` | Single records served as `Go/<ID>.json` for incremental runs. |
| `index.json` | URL to file map for `plugin test osv-go`. |

The tests are in `plugins/sources/osv/tests/ecosystems.rs`; the code is in `plugins/sources/osv/`.
