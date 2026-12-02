# Fixtures: osv-packagist

Real OSV records of the Packagist ecosystem, retrieved on 2026-12-01 from the public bucket
`https://osv-vulnerabilities.storage.googleapis.com/Packagist/<ID>.json` (OSV data is licensed per
record, mostly CC-BY 4.0). They are the three newest records of `Packagist/modified_id.csv` that
are not withdrawn and name a Packagist package with ranges.

| File | Contents |
|---|---|
| `all.zip` | Three records as `<ID>.json` entries, in the format of the bucket's `Packagist/all.zip`: GHSA-3q6c-wfxw-7hj6, DRUPAL-CORE-2026-019, GHSA-cp55-wmv6-wxpp. Trimmed from the full archive. |
| `modified_id.csv` | The lines of those three records in the bucket's `Packagist/modified_id.csv` (their real `modified` times), newest first. |
| `entries/` | Single records served as `Packagist/<ID>.json` for incremental runs. |
| `index.json` | URL to file map for `plugin test osv-packagist`. |

The tests are in `plugins/sources/osv/tests/ecosystems.rs`; the code is in `plugins/sources/osv/`.
