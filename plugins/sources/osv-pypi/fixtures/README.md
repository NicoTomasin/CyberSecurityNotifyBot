# Fixtures: osv-pypi

Real OSV records of the PyPI ecosystem, retrieved on 2026-12-01 from the public bucket
`https://osv-vulnerabilities.storage.googleapis.com/PyPI/<ID>.json` (OSV data is licensed per
record, mostly CC-BY 4.0). They are the three newest records of `PyPI/modified_id.csv` that
are not withdrawn and name a PyPI package with ranges.

| File | Contents |
|---|---|
| `all.zip` | Three records as `<ID>.json` entries, in the format of the bucket's `PyPI/all.zip`: PYSEC-2026-2946, GHSA-2vj2-hwgx-6f23, GHSA-8xwq-xv2x-853r. Trimmed from the full archive. |
| `modified_id.csv` | The lines of those three records in the bucket's `PyPI/modified_id.csv` (their real `modified` times), newest first. |
| `entries/` | Single records served as `PyPI/<ID>.json` for incremental runs. |
| `index.json` | URL to file map for `plugin test osv-pypi`. |

The tests are in `plugins/sources/osv/tests/ecosystems.rs`; the code is in `plugins/sources/osv/`.
