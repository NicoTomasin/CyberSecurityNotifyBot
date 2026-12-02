# Sources catalog

Candidate sources for each category in [scope.md](scope.md). This is a working catalog, not a
commitment: every entry MUST be checked for terms of use, access method, rate limits, and data
quality before it is implemented. The project aims for as many sources as possible, using only
free access.

## Free access

> Status: `Decided`

- Built-in sources and exposure providers SHOULD use free access only: public pages (scraping),
  feeds, or free APIs. Free API keys are acceptable.
- Candidates are tried as long as possible and dropped when they turn out to require payment or
  another barrier that cannot be removed.

## Default enablement

> Status: `Decided`

- Coverage is "the more, the better": every built-in source that passes review is enabled by
  default (`default_enabled = true`).
- Admins can disable any source for their instance; subscribers can exclude sources with rules (see
  [../architecture/matching-and-rules.md](../architecture/matching-and-rules.md)).
- Noise is controlled by matching and rules, not by limiting sources: a story is only notified when
  it is relevant to a subscriber.

## Catalog rules

> Status: `Proposed`

- Sources that require an API key (even a free one) are disabled until the operator provides the
  key.
- Prefer structured data (APIs, data dumps, CSAF, OSV) over feeds, and feeds over scraping.
- Community and social sources get a low default severity and are never the sole basis for
  `critical`.
- Every source follows the acceptance criteria in
  [../community/contributing.md](../community/contributing.md) and the ethical boundaries in
  [vision.md](vision.md).

## Candidates

> Status: `Proposed`

Each table lists the access method, whether a key is needed (`none`, `optional key` for a higher
rate limit, `free key` for a free key that must be requested), and the likely runtime. Declarative
runtimes are named by source type (`rss`, `atom`, `json-feed`, `json-api`); see
[../architecture/plugin-runtimes.md](../architecture/plugin-runtimes.md).

### Vulnerability databases

| Candidate | Access | Key | Likely runtime |
|---|---|---|---|
| OSV (aggregates GitHub Advisory Database, PyPA, RustSec, Go vulnerability database, RubySec, and other ecosystem databases); implemented for npm, PyPI, crates.io, Go, RubyGems, Packagist, Maven, and NuGet | Per-ecosystem bulk dump | none | native |
| GitHub Advisory Database | REST API (global advisories, incremental by publish date) | optional key | native |
| NVD API 2.0 | REST API | optional key | native |
| CVE Program records (cvelistV5); implemented as `cvelist-v5-deltalog` | `deltaLog` JSON file, polled and diffed | none | native |
| EU Vulnerability Database (EUVD) | API or feed (to be checked) | none | native |
| CIRCL Vulnerability-Lookup | REST API: latest CVEs, CSAF advisories per publisher | optional key | native or `json-api` |
| VulnCheck KEV (extended KEV) | REST API | free key | `json-api` or native |
| cvefeed.io | RSS: latest, and high and critical only | none | `rss` |

### Distribution trackers

| Candidate | Access | Key | Likely runtime |
|---|---|---|---|
| Ubuntu Security Notices (USN) | RSS | none | `rss` |
| Debian Security Advisories (DSA) | RSS | none | `rss` |
| Red Hat and other CSAF publishers | CSAF feeds | none | native or WASM |
| Alpine secdb | JSON files | none | native or WASM |

### Exploitation signals

| Candidate | Access | Key | Likely runtime |
|---|---|---|---|
| CISA KEV | JSON file, polled and diffed | none | `json-api` or native |
| FIRST EPSS | Daily gzip CSV of every CVE score; an enricher, not a source (implemented as the native `first-epss` enricher) | none | enricher |
| Exploit-DB | RSS | none | `rss` |
| Zero Day Initiative (ZDI): published advisories | RSS | none | `rss` |
| Zero Day Initiative (ZDI): upcoming advisories (no details) | RSS | none | `rss` |
| CERT/CC Vulnerability Notes | Atom | none | `atom` |
| Metasploit module additions, nuclei-templates additions | Repository release or commit feeds (to be checked) | none | declarative or WASM |
| tl;drCVE (tldrcve.com) | RSS of curated, plain-English summaries of the most discussed CVEs, ranked by in-the-wild exploitation, KEV listing, and public exploit code | none | `rss` |

### Malicious packages

| Candidate | Access | Key | Likely runtime |
|---|---|---|---|
| OSV `MAL-` entries (OpenSSF malicious packages) | Part of the OSV dumps | none | native |
| Registry security announcements | Feeds or pages (to be checked) | none | declarative or WASM |

### Vendor advisories

| Candidate | Access | Key | Likely runtime |
|---|---|---|---|
| Microsoft Security Update Guide | RSS | none | `rss` |
| Microsoft MSRC CVRF (Patch Tuesday); implemented as `msrc-cvrf` | REST API | none | native |
| Cisco | RSS | none | `rss` |
| Palo Alto Networks | RSS | none | `rss` |
| Fortinet PSIRT | RSS | none | `rss` |
| Fortinet outbreak alerts | RSS | none | `rss` |
| SonicWall | RSS | none | `rss` |
| AWS security bulletins | RSS | none | `rss` |
| Splunk | RSS | none | `rss` |
| Tenable | RSS | none | `rss` |
| Ivanti, Citrix, VMware, Atlassian, Oracle, SAP, Siemens, Apple, Mozilla | PSIRT feeds or CSAF (to be checked) | none | declarative or WASM |

### National CERTs and government advisories

| Candidate | Access | Key | Likely runtime |
|---|---|---|---|
| CISA: all alerts and advisories | RSS | none | `rss` |
| CISA: ICS advisories | RSS | none | `rss` |
| CISA: weekly vulnerability bulletins | RSS | none | `rss` |
| NCSC (UK) | RSS | none | `rss` |
| CERT-EU | RSS | none | `rss` |
| ACSC (Australia) | RSS | none | `rss` |
| CCCS (Canada) | Atom | none | `atom` |
| MS-ISAC (CIS) | RSS | none | `rss` |
| CERT-Bund (CSAF), CERT-FR, JPCERT, other national CERTs | RSS or CSAF (to be checked) | none | declarative |

### Language and ecosystem advisories

| Candidate | Access | Key | Likely runtime |
|---|---|---|---|
| Packagist security advisories | REST API (incremental by update time) | none | `json-api` |
| Wordfence Intelligence (WordPress core, plugins, themes) | REST API | free key | `json-api` or native |
| WordPress.org security news | RSS | none | `rss` |
| Drupal: core advisories | RSS | none | `rss` |
| Drupal: contrib advisories | RSS | none | `rss` |
| Drupal: public service announcements | JSON file | none | `json-api` |
| Kubernetes official CVE feed | JSON Feed (an RSS variant of the same feed exists) | none | `json-feed` |
| Spring security advisories | Atom | none | `atom` |

### Security releases

| Candidate | Access | Key | Likely runtime |
|---|---|---|---|
| Node.js vulnerability reports | RSS | none | `rss` |
| React blog (includes server component advisories) | RSS | none | `rss` |
| PHP.net news and releases | Atom | none | `atom` |
| ruby-lang.org news | RSS | none | `rss` |
| OpenSSL releases | Atom | none | `atom` |
| Google Chrome releases (security fixes and zero-days) | Atom | none | `atom` |
| Python, Go, Rust, nginx, PostgreSQL | Project release feeds (to be checked) | none | declarative |

### Breaches

| Candidate | Access | Key | Likely runtime |
|---|---|---|---|
| Have I Been Pwned breach catalog (CC BY 4.0, attribution required) | REST API, unauthenticated catalog endpoints | none | `json-api` |
| Official breach notification portals, data breach reporting sites | Pages or feeds (to be checked) | none | WASM or declarative |

### Attacks and ransomware

Ransomware victim names from a public aggregator may be stored and notified, within the
[ethical boundaries](vision.md#ethical-boundaries).

| Candidate | Access | Key | Likely runtime |
|---|---|---|---|
| ransomware.live (public API v2 `recentvictims`, implemented as `ransomwarelive-v2`, every 30 minutes; the free tier allows 1 request per minute and is for non-commercial use; the PRO API needs a key) | REST API | none (PRO: free key) | `json-api` |
| Other public ransomware tracking aggregators | To be checked | none | declarative |

### News outlets

| Candidate | Access | Key | Likely runtime |
|---|---|---|---|
| BleepingComputer | RSS | none | `rss` |
| The Hacker News | RSS | none | `rss` |
| The Record | RSS | none | `rss` |
| SecurityWeek | RSS | none | `rss` |
| Dark Reading | RSS | none | `rss` |
| Help Net Security | RSS | none | `rss` |
| Security Affairs | RSS | none | `rss` |
| CyberScoop | RSS | none | `rss` |
| The Register (security) | Atom | none | `atom` |
| Ars Technica (security) | RSS | none | `rss` |
| Wired (security) | RSS | none | `rss` |
| Infosecurity Magazine | RSS | none | `rss` |
| Krebs on Security | RSS | none | `rss` |
| Schneier on Security | Atom | none | `atom` |
| Troy Hunt | RSS | none | `rss` |
| SANS Internet Storm Center | RSS | none | `rss` |

### Vendor research blogs

Research blogs map to the event kind `news`.

| Candidate | Access | Key | Likely runtime |
|---|---|---|---|
| Cisco Talos | RSS | none | `rss` |
| Unit 42 (Palo Alto Networks) | RSS | none | `rss` |
| Google Cloud Threat Intelligence | RSS | none | `rss` |
| Microsoft Security Blog | RSS | none | `rss` |
| Google Project Zero | RSS | none | `rss` |
| Securelist (Kaspersky) | RSS | none | `rss` |
| WeLiveSecurity (ESET) | RSS | none | `rss` |
| Check Point Research | RSS | none | `rss` |
| SentinelLabs | RSS | none | `rss` |
| Sophos Threat Research | RSS | none | `rss` |
| The DFIR Report | RSS | none | `rss` |
| Malwarebytes Labs | RSS | none | `rss` |

### Outages

| Candidate | Access | Key | Likely runtime |
|---|---|---|---|
| Status pages with standard JSON APIs or feeds (e.g. GitHub, Cloudflare, Atlassian, Slack), cloud provider status feeds | `statuspage` JSON or feeds | none | declarative (`statuspage`, `rss`) |

### Community signals

| Candidate | Access | Key | Likely runtime |
|---|---|---|---|
| Security subreddits, Mastodon hashtags and instances with feeds | Feeds | none | declarative |

### Exposure providers

| Candidate | Access | Key | Likely runtime |
|---|---|---|---|
| Free breach lookup APIs for email addresses and domains (e.g. XposedOrNot); paid-only lookup APIs are excluded | REST API | none or free key | native or WASM |

## Not implemented and why

> Status: `Proposed`

- **Per-component on-demand queries** (OSV query API, npm bulk advisories endpoint, PyPI JSON
  vulnerabilities, CIRCL search by vendor and product) are excluded. They would send inventory to a
  third party, which [../architecture/inventory.md](../architecture/inventory.md#inventory-stays-local)
  forbids.
- **Ecosystem advisory databases published as git repositories** (PyPA, RustSec, Go vulnerability
  database, RubySec) and per-ecosystem or per-framework GitHub Advisory queries are covered through
  the OSV mirror, which aggregates them. There is no git source type.
- **Duplicates.** The full CVE List v5 repository is covered by its `deltaLog`. VulnCheck NVD++
  duplicates the NVD API. The Exploit-DB CSV duplicates its RSS feed. The GitHub Advisory Database
  repository commit feed and the Have I Been Pwned latest breach endpoint duplicate the sources
  above. A per-repository GitHub releases Atom feed is a pattern for individual `content/feeds/`
  entries, not a source.
- **Feeds that cannot be polled by an automated client.** The Exploit-DB RSS feed answers
  automated requests with a 403 challenge, and the ACSC (Australia) site does not serve its feed to
  automated clients. Both stay candidates until an official machine-readable alternative exists.
- **CISA weekly vulnerability bulletins** are a single 26 MB feed of HTML tables per poll, which is
  disproportionate for a weekly summary of CVEs that the NVD and cvefeed.io sources already cover.
- **EPSS** is an enricher, not a source (see
  [../architecture/plugin-runtimes.md](../architecture/plugin-runtimes.md) and
  [../architecture/plugins.md](../architecture/plugins.md#enrichers)).
- **Threat intelligence indicator feeds** (abuse.ch ThreatFox, URLhaus, MalwareBazaar, Feodo
  Tracker; AlienVault OTX) are deferred: see [../open-questions.md](../open-questions.md).
