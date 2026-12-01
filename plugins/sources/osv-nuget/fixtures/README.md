# Fixtures: osv-nuget

Real OSV records of the NuGet ecosystem, retrieved on 2026-12-01 from the public bucket
`https://osv-vulnerabilities.storage.googleapis.com/NuGet/<ID>.json` (OSV data is licensed per
record, mostly CC-BY 4.0). They are the three newest records of `NuGet/modified_id.csv` that
are not withdrawn and name a NuGet package with ranges.

| File | Contents |
|---|---|
| `all.zip` | Three records as `<ID>.json` entries, in the format of the bucket's `NuGet/all.zip`: GHSA-5v8v-66v8-mwm7, GHSA-x6w4-f264-3vvr, GHSA-p32v-8v8j-j534. Trimmed from the full archive. |
| `modified_id.csv` | The lines of those three records in the bucket's `NuGet/modified_id.csv` (their real `modified` times), newest first. |
| `entries/` | Single records served as `NuGet/<ID>.json` for incremental runs. |
| `index.json` | URL to file map for `plugin test osv-nuget`. |

The tests are in `plugins/sources/osv/tests/ecosystems.rs`; the code is in `plugins/sources/osv/`.
