# Fixtures: wordfence-production

`response-0.body` is built by hand from the documented shape of the Wordfence Intelligence feed,
not recorded: the v3 feed needs an API key and none was available when the plugin was written.
Replace it with a trimmed recording (`plugin record wordfence-production`) once a key is at hand.

The shape (an object keyed by vulnerability UUID; `id`, `title`, `software[]` with `type`,
`name`, `slug`, `affected_versions`, `patched`, `patched_versions`, `description`, `references`,
`cwe`, `cvss`, `cve`, `cve_link`, `researchers`, `published`, `updated`) comes from the public
v1 and v3 documentation (`https://www.wordfence.com/help/wordfence-intelligence/`), whose field
table could not be retrieved in full: the exact keys inside `affected_versions` (`from_version`,
`from_inclusive`, `to_version`, `to_inclusive`) are taken from third-party descriptions and are
unverified. The plugin falls back to the range's label when they are missing.

| File | Contents |
|---|---|
| `response-0.body` | Four invented records: a plugin (CVSS 6.4, CVE), a theme with a companion plugin (CVSS 9.8, unpatched), WordPress core without CVE or CVSS, and an old plugin record outside the 30-day window of the first run. UUIDs and CVE IDs (`CVE-2025-9000x`, `CVE-2023-90003`) are not real advisories. |
| `index.json` | URL to file map for `plugin test wordfence-production`. |
