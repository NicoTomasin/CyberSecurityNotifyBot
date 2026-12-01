# Fixtures: osv-rubygems

Real OSV records of the RubyGems ecosystem, retrieved on 2026-12-01 from the public bucket
`https://osv-vulnerabilities.storage.googleapis.com/RubyGems/<ID>.json` (OSV data is licensed per
record, mostly CC-BY 4.0). They are the three newest records of `RubyGems/modified_id.csv` that
are not withdrawn and name a RubyGems package with ranges.

| File | Contents |
|---|---|
| `all.zip` | Three records as `<ID>.json` entries, in the format of the bucket's `RubyGems/all.zip`: GHSA-3m6g-2423-7cp3, GHSA-frgf-8jr5-j2jv, MAL-2026-20686. Trimmed from the full archive. |
| `modified_id.csv` | The lines of those three records in the bucket's `RubyGems/modified_id.csv` (their real `modified` times), newest first. |
| `entries/` | Single records served as `RubyGems/<ID>.json` for incremental runs. |
| `index.json` | URL to file map for `plugin test osv-rubygems`. |

The tests are in `plugins/sources/osv/tests/ecosystems.rs`; the code is in `plugins/sources/osv/`.
