# Fixtures: vulncheck-kev

These fixtures are built by hand from VulnCheck's documented schema, not recorded: the backup
endpoint needs an API key and none was available when the plugin was written. Replace them with
a recording (`plugin record vulncheck-kev`, trimmed) once a key is at hand.

Sources of the shapes: the backup answer from `https://docs.vulncheck.com/api/v3/backup`
(`data[]` with `filename`, `sha256`, `date_added`, `url`, `url_ttl_minutes`, `url_expires`; the
pre-signed link is on `serve.vulncheck.com`) and the record fields from
`https://docs.vulncheck.com/community/vulncheck-kev/schema`. The ZIP holds one JSON array in
`vulncheck_known_exploited_vulnerabilities.json`, as described by a third-party write-up; the
real file name and array form are unverified.

| File | Contents |
|---|---|
| `backup.json` | The answer of `GET /v3/backup/vulncheck-kev`, with the `sha256` of `vulncheck-kev.zip` and a placeholder pre-signed link. |
| `vulncheck-kev.zip` | Three records. The first is the documentation's example (CVE-2024-4577). The other two are invented (`Example Vendor`, `Example Software`) to cover a record with two CVEs and a record without description or references; their CVE IDs are not real advisories. |
| `index.json` | URL to file map for `plugin test vulncheck-kev`. |
