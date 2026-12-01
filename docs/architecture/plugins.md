# Plugins

Everything that connects CyberSecurityNotifyBot to the outside world is a plugin with a small, typed
contract: **sources** (where information comes from), **parsers** (which files the bot
understands), **enrichers** (what extra data stories get), **exposure providers** (how watched
identities are checked), and **platform plugins** (where messages go and commands come from).
Plugin authors write only the domain logic; the core provides scheduling, HTTP, state,
validation, sandboxing, and error handling. How plugins are executed (native, declarative, WASM)
is described in [plugin-runtimes.md](plugin-runtimes.md).

## Requirements

> Status: `Decided`

- Adding a new source MUST be easy.
- The community MUST be able to contribute plugins (news, feeds, APIs, scraping) via pull requests.
- Plugins MUST be writable in any language that compiles to a WebAssembly component.

## Plugin kinds

> Status: `Proposed`

| Kind | Input | Output | Runtimes |
|---|---|---|---|
| Source | Schedule tick, its own state | Raw items, then normalized events | native, declarative, WASM |
| Parser | One uploaded file (bytes, filename) | Components and technologies | native, WASM |
| Enricher | One changed story | Additional story fields | native, WASM |
| Exposure provider | One verified watched identity | Breach identifiers it appears in | native, WASM |
| Platform plugin | Rendered messages; platform events | Deliveries; commands, uploads, button actions | native |

## Sources

> Status: `Proposed`

- A source has two steps: `fetch` returns raw items; `normalize` turns one raw item into one
  normalized event (see [data-model.md](data-model.md)).
- `normalize` MUST be a pure function of one raw item.
- `normalize` output is validated against the event schema; invalid events are dropped and logged,
  and never crash the pipeline.
- `source_item_id` MUST be stable across fetches of the same item.
- Sources keep cursors in their persistent state and fetch incrementally.
- A source's first synchronization is a backfill (see [deduplication.md](deduplication.md)).
- Sources MUST respect the target site's terms and robots rules, use reasonable intervals, and
  follow the ethical boundaries in [../product/vision.md](../product/vision.md).
- Most feed sources need no code: see the declarative runtime in
  [plugin-runtimes.md](plugin-runtimes.md).
- Operators override a source in the instance config file with `[sources.<id>]`: `enabled`
  (replaces the source's `default_enabled`) and `interval` (replaces its schedule). An ID that
  matches no source stops the instance at startup.

Illustrative native contract:

```rust
pub trait Source: Send + Sync {
    fn id(&self) -> &str;
    async fn fetch(&self, ctx: &SourceContext) -> Result<Vec<RawItem>, SourceError>;
    fn normalize(&self, item: &RawItem) -> Result<NormalizedEvent, NormalizeError>;
}
```

### Source context

> Status: `Proposed`

Every runtime receives the same host services:

| Service | Provides |
|---|---|
| HTTP | Fetch with per-host rate limiting, conditional requests (ETag / If-Modified-Since), retries with backoff, timeouts, response size limits, SSRF protection, and a generic User-Agent `cybersecurity-notify-bot/<version> (+<canonical repository URL>)` (see [../product/licensing.md](../product/licensing.md)). Never includes subscriber or operator data. |
| State | Persistent per-plugin key/value store for cursors. |
| Parse helpers | RSS/Atom/JSON Feed parsing, HTML selection, JSON path queries, executed natively by the host. |
| Log | Structured logger scoped to the plugin. |
| Clock | Current time (injectable in tests). |
| Secrets | Values of the secrets the plugin declared (e.g. an API key), configured by the operator. |

HTTP defaults: one request per second per host, a 60-second timeout per request, responses up to
50 MB, two retries with exponential backoff after transport errors, timeouts, `429`, and `5xx`, at
most five redirects, each checked against the declared hosts and the SSRF rules. TLS uses rustls
with embedded web PKI roots.

Pacing and limits (`Proposed`):

- **Declared rate.** A source MAY declare `rate = "<requests>/<duration>"` (`5/30s`, `20/1m`; units
  `s`, `m`, `h`, `d`) for its hosts. Requests are spaced evenly, `duration / requests` apart. The
  spacing of a host is the longest of the default (one second) and the interval declared by every
  enabled source that uses the host, so a declared rate can only slow a host down.
- **`Retry-After`.** On `429` and `503` the client reads `Retry-After` (seconds or an HTTP date).
  A delay of up to 120 seconds replaces the exponential backoff of that retry. A longer delay, or
  a delay still requested after the last retry, ends the request with a rate-limited error that
  carries the delay. In both cases the host is blocked for that delay: other requests to it wait
  (up to 120 seconds) or fail at once with the same error, without reaching the host.
- **Scheduling.** A rate-limited run counts as a failure for health. The source runs again after
  the longer of its failure backoff and the requested delay, never later than the maximum backoff
  below.
- **Concurrency.** At most four source runs fetch at once; the others wait their turn. The first
  run of a source that is not a mirror starts after a stable spread (a hash of its ID, within the
  shorter of its interval and five minutes), so sources do not all fetch at startup.

The runner keeps each source's state in `source_state`: the source's own cursors, whether the first
synchronization (the backfill) finished, and health (last attempt, last success, last error,
consecutive failures, events ingested). A failed run keeps the previous cursors; the next attempt
waits one interval, doubled for each consecutive failure, up to one day.

## Parsers

> Status: `Proposed`

- Parsers receive file bytes and the filename only. They MUST NOT execute file content, perform
  network calls, access the filesystem, or keep state.
- Parsers MUST use safe parsing and respect size and complexity limits enforced by the core.
- Output is limited to components (purl or CPE, optional version), technologies, and the names of
  the project's direct dependencies when the file declares them (see [inventory.md: Upload
  flow](inventory.md#upload-flow)). Parsers MUST
  NOT emit project names, file paths, or other identifying metadata (see "Privacy" in
  [inventory.md](inventory.md)).
- Manifests with version ranges (`^1.2.0`) produce components without an exact version; lock
  files and SBOMs produce exact versions, including transitive dependencies.
- Detection is by filename first; an optional `detect(filename, content)` MAY disambiguate (e.g.
  CycloneDX vs SPDX JSON).

## Enrichers

> Status: `Decided`

- Enrichers run after correlation, on stories that are new or changed: the correlator asks every
  enabled enricher each time it rebuilds a story.
- They MAY only add or update the fields they declare (e.g. `severity.epss`,
  `severity.exploit_available`, entity tags); they MUST NOT delete data or change identifiers.
- Enrichers that need bulk data (e.g. the daily EPSS file) fetch it on their own schedule and
  answer from local state, never with one request per story. A scheduled enricher has an
  `interval`, shares the source scheduler (startup spread, failure backoff, `Retry-After`, the
  fetch concurrency limit, failure alerts) and its health appears in `/status` like a source's.
  `[sources.<id>]` overrides (`enabled`, `interval`) apply to it.
- A scheduled run downloads the dataset as a stream, writes it in batches to a local table, then
  updates the stories that carry matching identifiers. It never holds the whole dataset in memory.
  A failed run keeps the data already stored.
- **EPSS** (`first-epss`, native): one download per day of the FIRST gzip CSV
  (`https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`), conditional on the previous
  validators, stored as the latest `(score, percentile)` per CVE. A story with several CVEs takes the
  highest score. An EPSS change is never a material change: it triggers no update notice and does not
  change the severity level. It only moves the stored value, and a story whose score changed by 0.01
  or more (or had none) goes back to the matcher so `min_epss` rules see the new value; the delivery
  ledger still prevents a second notification of a story already sent. Backfilled stories get the
  value without being matched again.

## Exposure providers

> Status: `Proposed`

- Exposure providers receive one verified watched identity and return the breach identifiers it
  appears in. They handle personal data and therefore MUST declare exactly one provider host and
  MUST NOT have persistent state.
- Rules for identities are defined in [exposure-monitoring.md](exposure-monitoring.md).

## Platform plugins

> Status: `Proposed`

- A platform plugin MUST implement delivery and MAY implement interaction (commands, uploads,
  buttons). Its contract and the conversation layer are described in [platforms.md](platforms.md).
- The core MUST NOT contain platform-specific code outside platform plugins.

## Plugin manifest

> Status: `Proposed`

Every native and WASM plugin has a `plugin.toml`. Declarative sources are their own manifest (see
[plugin-runtimes.md](plugin-runtimes.md)).

```toml
id = "cisa-kev"
name = "CISA Known Exploited Vulnerabilities"
kind = "source"                              # source | parser | enricher | exposure-provider | platform
runtime = "wasm"                             # native | wasm
api = "cybersecurity-notify-bot:plugin/source@1.0.0"    # WIT world the plugin implements
version = "0.1.0"
license = "MIT"
interval = "1h"                              # sources and scheduled enrichers only
default_enabled = true
mirror = false                               # true for sources that mirror a whole database (exempt from retention)
ecosystems = []                              # mirrors only: purl types covered, e.g. ["npm"]
rate = "5/30s"                               # sources only, optional: request limit to the hosts

[secret]                                     # sources only, optional: the API key the HTTP layer adds
name = "EXAMPLE_API_KEY"                     # must also be listed in capabilities.secrets
header = "apiKey"

[capabilities]
hosts = ["www.cisa.gov"]                     # the only hosts the plugin may contact
secrets = ["EXAMPLE_API_KEY"]                # named secrets the operator must provide
state = true
```

- The manifest is what the instance reads: a native source embeds its `plugin.toml` in the binary
  and takes its schedule, mirror settings, hosts, `rate`, and `[secret]` from it, so nothing is
  declared twice. A manifest that does not load is a startup error.
- `rate` has the same form as in declarative sources
  ([source context](#source-context)). The `[secret]` table has one definition, in
  [plugin-runtimes.md](plugin-runtimes.md#source-secrets); here its `name` MUST also appear in
  `capabilities.secrets`.

- A mirror source MUST list the purl types it covers in `ecosystems`, and only mirrors list them;
  initial scans of entries of those types wait for its first synchronization (see
  [inventory.md](inventory.md#initial-scan-before-the-first-synchronization)).
- One manifest describes one plugin, and its `id` equals its directory name. Several plugins MAY
  share the code of one crate: the extra plugins are directories holding only a `plugin.toml` and
  `fixtures/`, and the crate embeds their manifests (the OSV mirrors, one source per ecosystem,
  see [inventory.md](inventory.md#inventory-stays-local)).
- A mirror runs only while some inventory has a component of one of its `ecosystems`, except for
  the ecosystems mirrored from the first start (the gate is described in
  [inventory.md](inventory.md#inventory-stays-local)).
- The core enforces capabilities; a plugin cannot reach a host or secret it did not declare.
- A plugin that requires a secret stays disabled until the operator provides it.
- An update that expands a plugin's capabilities is not activated until an admin approves it.

## Contribution and quality

> Status: `Proposed`

- Every code plugin ships **fixtures** (real, recorded responses or files) and tests that run
  `normalize`, `parse`, or `enrich` against them and validate the output schema. CI runs them for
  every runtime and language.
- Declarative sources are validated in CI against their schema and fetched in a scheduled CI job to
  detect breakage.
- `cybersecurity-notify-bot plugin test <id>` runs a plugin locally against fixtures or live data;
  `cybersecurity-notify-bot plugin record <id>` records new fixtures.
- Built-in plugins are reviewed via pull request before merge. The contribution workflow is in
  [../community/contributing.md](../community/contributing.md).

## External plugins

> Status: `Proposed`

- Plugins outside the repository are distributed as WASM components with their manifest, or
  through additional content registries (see [content-registry.md](content-registry.md)).
- External plugins MUST be enabled explicitly in the instance config; nothing is loaded
  automatically.
- Running third-party plugins is the operator's decision; docs MUST state clearly that capability
  sandboxing reduces but does not remove that risk.
