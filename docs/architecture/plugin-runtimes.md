# Plugin runtimes

A plugin runs in one of three runtimes: **native** (Rust, compiled into the binary),
**declarative** (a TOML file interpreted by the core, no code), or **WASM** (a WebAssembly
component written in any language, sandboxed inside the process). The runtime changes how a
plugin is built and isolated, not what it does: every runtime implements the same contracts
described in [plugins.md](plugins.md).

## Supported runtimes

> Status: `Decided`

- Plugins run only as native Rust code, declarative definitions, or WASM components.
- Arbitrary executables (subprocess plugins) and a push ingestion API are not supported.

## Choosing a runtime

> Status: `Proposed`

Systems outside the plugin model connect by exposing the canonical feed (see
[feed-protocol.md](feed-protocol.md)), which the instance pulls like any other source.

| Runtime | Use it for | Isolation | Who can write it |
|---|---|---|---|
| Declarative | Feeds, simple JSON APIs, simple static HTML pages, status pages, canonical feeds | Interpreted by the core; no code | Anyone; no programming needed |
| WASM | Anything that needs logic: complex APIs, scrapers, parsers, enrichers | Sandboxed: memory, CPU, and capability limits | Any language with WebAssembly component tooling |
| Native | High-volume core sources (bulk vulnerability databases), platform plugins, performance-critical parsers | None beyond Rust's memory safety; reviewed as core code | Rust contributors, in-repo only |

## Declarative runtime

> Status: `Proposed`

A declarative source is one TOML file in `content/feeds/`. Supported types:

| `type` | Input | Notes |
|---|---|---|
| `rss`, `atom`, `json-feed` | A feed URL | Entries become events; identifiers (CVE, GHSA, ...) and links are extracted from content. |
| `json-api` | A JSON endpoint | Field mapping with JSONPath; page or cursor pagination with a page limit. |
| `html` | A static HTML page | Field mapping with CSS selectors; no JavaScript execution. |
| `statuspage` | A status page base URL | Common status page JSON APIs and incident feeds; produces `outage` events. |
| `cybersecurity-notify-bot-feed` | A canonical feed URL | Federation and external systems (see [feed-protocol.md](feed-protocol.md)). |

```toml
# content/feeds/nodejs-security.toml
id = "nodejs-security"
name = "Node.js security releases"
type = "rss"
url = "https://nodejs.org/en/feed/vulnerability.xml"
interval = "30m"
default_enabled = true
rate = "5/30s"   # optional; request limit to the host (see plugins.md#source-context)

[defaults]
kind = "release"
entities = ["tech:node"]
severity = "high"
```

```toml
# content/feeds/example-vendor-advisories.toml
id = "example-vendor-advisories"
name = "Example vendor advisories"
type = "html"
url = "https://vendor.example/security/advisories"
interval = "2h"

[mapping]
items = "table.advisories tbody tr"
source_item_id = { selector = "td.id" }
title = { selector = "td.title" }
url = { selector = "td.title a", attribute = "href" }
published_at = { selector = "td.date", format = "%Y-%m-%d" }

[defaults]
kind = "vulnerability"
entities = ["vendor:example"]
```

- Feeds MAY declare advisory ID patterns, which become namespaced identifiers so reports of the
  same advisory from different feeds correlate into one story:

  ```toml
  [[identifiers]]
  namespace = "zdi"                  # lowercase letters, digits, `-`; see data-model.md#advisory-id-namespaces
  pattern = 'ZDI-\d{2}-\d{3,5}'      # Rust regex syntax
  case = "preserve"                  # optional: "preserve" (default), "upper", or "lower"
  ```

  A match in the entry's own identity (its id, title, or link) becomes `identifiers.other` entry
  `<namespace>:<match>` only under the [feed identifiers rule](#declarative-runtime); otherwise it
  becomes an `identifiers.cited` entry. `case` is applied (`preserve` keeps it as published; `upper` or `lower`
  normalizes publishers that write the same ID in different cases), deduplicated (at most 20 per entry; matches with
  whitespace or over 200 bytes are dropped). Loading rejects an invalid pattern, a pattern over 200
  characters or over the compiled-size limit, a pattern that can match the empty string, an
  invalid namespace, and the reserved namespaces `cve`, `ghsa`, `osv`, `url`, and `other`.
- **Feed identifiers:** (`rss`, `atom`, `json-feed`, and the title, summary, and link of
  `json-api`) A text-derived ID (CVE, GHSA, or a `[[identifiers]]` match) is explicit only when
  the entry's own identity (id, title, link) names exactly one distinct ID of that kind or
  namespace, and the source's default kind is not `news`. IDs found only in the summary, several
  distinct IDs of one kind in the identity (a roundup of CVEs), and every text-derived ID of a
  `news` source are merely cited: namespaced ones go to `identifiers.cited`, and the correlator
  derives CVE and GHSA ones from the stored text as linked identifiers. A feed post therefore
  joins a story but never defines or merges one. Mapped identifier fields of `json-api` and a
  `json-feed` `id` that is a CVE ID are structured data and always explicit.
- The core applies `defaults`, extracts identifiers and links from content, and tags entities
  through the taxonomy (see [taxonomy.md](taxonomy.md)).
- Implemented types: `rss`, `atom`, `json-feed`, and `json-api`. Entries become events with the
  source's `defaults`; `source_item_id` is the entry ID (`guid` in RSS, `id` in JSON Feed) when it
  is a valid `source_item_id` (no whitespace or control characters), else the entry link, else
  `h-<hash>` of the title and publication time; the event URL is the entry's first link that is
  not an enclosure, else the entry ID when that is an http(s) URL; and conditional requests (ETag, Last-Modified) avoid downloading
  unchanged feeds. Titles are plain text capped at 500 characters, summaries plain text capped at
  1000, and only `http` and `https` links are kept. When the feed parser cannot read an entry's
  publication date, the raw text is parsed again as RFC 3339, RFC 2822 with a named zone (`CET`,
  `CEST`, `EST`, `EDT`, `CST`, `CDT`, `PST`, `PDT`, `GMT`, `UTC`), or `YYYY-MM-DD HH:MM:SS[.f]`
  taken as UTC; a date that still fails is left empty. An entry without an ID or a title is dropped
  and reported.
- `json-feed` reads JSON Feed 1.1 (`items[]`): `id`, `title` (else `summary`), `url` (else
  `external_url`), `summary` (else `content_text`, else `content_html`), `date_published`, `date_modified`; an `id` that is a CVE ID also becomes a CVE identifier. It
  takes no `[json]` table.
- `json-api` requires a `[json]` table, described in [JSON mapping](#json-mapping). `html`,
  `statuspage`, and `cybersecurity-notify-bot-feed` are not implemented yet.
- Recorded fixtures of a declarative source live in `content/feeds/fixtures/<id>/`: the bodies
  written by `plugin record <id>`, an `index.json` mapping each URL to its body, and a provenance
  `README.md`.
- Declarative sources that need an API key declare it in a `[secret]` table (see
  [Source secrets](#source-secrets)).

## JSON mapping

> Status: `Proposed`

The `[json]` table of a `json-api` source maps a JSON response to events. The engine parses the
whole response into memory, so it is meant for responses of a few MB; large datasets use a native
source that streams them.

```toml
# content/feeds/example-breaches.toml (type = "json-api")
[json]
items = "$[*]"                                   # path(s) to the items; "$[*]" = top-level array
id = "$.Name"                                    # stable source_item_id
title = "$.Title"                                # or: title_template = "{id}"
url_template = "https://example.org/breach/{id}" # or: url = "$.Link"
summary = "$.Description"
published = "$.AddedDate"
updated = "$.ModifiedDate"
cve = "$.cve"                                    # string or array of strings
other = [{ namespace = "breach", prefix = "hibp:", path = "$.Name" }]  # -> breach:hibp:<Name>
breach_records = "$.PwnCount"                    # only with defaults.kind = "breach"
breach_data_classes = "$.DataClasses"
breach_occurred = "$.BreachDate"
next = "$.links.next"                            # optional pagination
max_pages = 5                                    # optional, 1 to 10, default 10

[defaults]
kind = "breach"
```

- **Paths** are a JSONPath subset: `$`, `.name`, `['name']`, `[0]`, `[*]`, `.*`. Filters, slices,
  recursive descent, and functions are rejected at load, as is a path over 200 characters or 16
  segments. A field that takes a path also takes a list of paths: the first that selects a usable
  value wins (`cve`, `ghsa`, and `other` collect every value; `items` concatenates). Item field
  paths are relative to the item (`$` is the item); `next` is relative to the response.
- **Required:** `items`, `id`, and one of `title` and `title_template`. `url` and `url_template`
  are exclusive. `url_template` has `{id}` as its only placeholder, percent-encoded, and MUST start
  with `http://` or `https://`. `title_template` has `{id}` and `{$.path}` placeholders, the latter
  replaced with the first usable value of that item path (`"{$.group} claims attack on
  {$.victim}"`); an item whose placeholder has no value is dropped and reported.
- **Values:** strings and numbers are accepted where text is expected (an integer `id` becomes
  its decimal text); anything else is ignored. Times are RFC 3339, `YYYY-MM-DD`, or a local
  date-time, read as UTC.
- **Stable IDs:** an item without an `id` is dropped and reported. Items that share an `id`
  within one fetch collapse to the first in path order, so list the paths whose entries carry the
  freshest data first (for example `["$[*].updated[*]", "$[*].new[*]"]` when a response lists `updated` before `new` entries).
- **Identifiers:** `cve` and `ghsa` values that are not valid IDs are ignored, and CVE and GHSA
  IDs in the title, summary, and link follow the [feed identifiers rule](#declarative-runtime). Each `other` entry becomes
  `<namespace>:<prefix><value>` under the `[[identifiers]]` namespace rules; values with
  whitespace or over 300 bytes are dropped; at most 20 `other` identifiers per item, mapped ones
  first.
- **Breach events:** `breach_*` fields are allowed only with `defaults.kind = "breach"`.
  `breach_records` is an integer or its decimal text. `breach_data_classes` names are matched,
  case-insensitively, against the provider's wording (for example `Email addresses` becomes
  `email`, `Password hashes` becomes `password-hash`) and the canonical kebab-case names; any
  other name becomes `other`.
- **Organizations:** `organization` takes one or more paths (a domain, a URL, or a name) and is
  allowed with `defaults.kind` `breach`, `attack`, or `outage`. Every usable value, at most four,
  becomes a [free-form `org:` entity](taxonomy.md#free-form-organizations) of the event, and the
  first one is also `breach.organization`. List the domain path before the name path.
  Example (Have I Been Pwned): `organization = ["$.Domain", "$.Title"]`.
- **Pagination:** when `next` selects a string, that URL is fetched next, up to `max_pages` pages
  per fetch. The URL MUST be `https` on the source's host; anything else fails the fetch. A
  repeated URL ends pagination. Conditional-request validators apply to the first page only.
  Cursors that are not URLs and per-item detail requests are not supported (use a plugin).
- Everything else about the response (size limit, timeouts, SSRF protection, rate limiting)
  is the shared client's.

## Source secrets

> Status: `Proposed`

A source that needs an API key declares it; it never receives the value. The HTTP layer adds the
value to every request the source makes to its declared hosts.

```toml
# content/feeds/example-keyed.toml
[secret]
name = "EXAMPLE_API_KEY"   # environment variable; UPPER_SNAKE_CASE, conventionally <PROVIDER>_API_KEY
required = false           # optional, default true
header = "apiKey"          # or: query = "key"
prefix = "Bearer "         # optional, header only (e.g. header = "Authorization")
```

- Exactly one of `header` and `query` is set. `prefix` applies to `header` only.
- The operator provides the value as `NAME` or `NAME_FILE`, never both
  ([configuration.md](../engineering/configuration.md#secrets-in-code)). A name that is an
  instance setting (`TELEGRAM_BOT_TOKEN`, `SECRET_KEY`, ...) or ends in `_FILE` is rejected.
- `required = true` (the default): while the value is missing the source is not scheduled and
  `/status` shows it as missing that secret. `required = false`: the source runs without the key
  (for example at a lower rate limit).
- The value is added only to requests whose host is one of the source's declared hosts (or, when
  a native or WASM source sets `hosts = [...]` in `[secret]`, one of those, which MUST be declared
  hosts too), replacing
  any header or query parameter of the same name, and only over `https`. It is never stored in
  source state, logged, shown in errors (a URL query secret included), or exposed in `Debug`
  output.
- `hosts` keeps the key from a host that is declared only to be fetched from: a source that
  follows a pre-signed download URL to a storage host lists its API host alone. Declarative
  sources have one host and cannot set it.
- Native and WASM sources write the same `[secret]` table in their `plugin.toml`, and list its name
  in `capabilities.secrets` ([plugins.md](plugins.md#plugin-manifest)).

## WASM runtime

> Status: `Decided` (WASM components are the polyglot mechanism) / `Proposed` (details)

- Plugins are WebAssembly components implementing one WIT world per plugin kind, published in
  `sdk/wit` (e.g. `cybersecurity-notify-bot:plugin/source@1.0.0`, `.../parser`, `.../enricher`,
  `.../exposure-provider`). WIT worlds define functions and host imports; events and other domain
  data cross the boundary as JSON validated against the canonical schema (see
  [data-model.md](data-model.md)).
- Any language with component model tooling can be used (for example Rust, Go, Python,
  JavaScript/TypeScript, C#, C/C++). The project maintains guest SDKs in `sdk/<language>/`,
  starting with Rust.
- Imports are host-mediated only: the source context services (see [plugins.md](plugins.md)),
  restricted to the capabilities in the manifest. No filesystem, sockets, environment variables,
  or subprocesses.
- Parser components get no network, state, or secret imports at all.
- Resource limits per call, configurable by the operator: memory (default 64 MiB), CPU through
  fuel or epoch interruption, wall-clock timeout (default 60 s for `fetch`, 5 s for `parse`, 1 s
  per `normalize` or `enrich` item), maximum output size and item count.
- A trap or limit violation fails that call only; repeated failures disable the plugin and notify
  admins (see [../operations/self-hosting.md](../operations/self-hosting.md)).
- Components are compiled ahead of time on first load and cached in the data directory;
  instances are pooled for repeated calls (see [performance.md](performance.md)).

Illustrative WIT:

```wit
package cybersecurity-notify-bot:plugin@1.0.0;

world source {
  import host-http;
  import host-state;
  import host-parse;
  import host-log;
  import host-clock;
  import host-secrets;

  /// Returns raw items as opaque byte strings.
  export fetch: func() -> result<list<list<u8>>, plugin-error>;
  /// Returns one normalized event as canonical JSON.
  export normalize: func(item: list<u8>) -> result<string, plugin-error>;
}
```

## Native runtime

> Status: `Proposed`

- Native plugins are Rust crates in `plugins/<kind>/<id>/`, compiled into the binary behind cargo
  features so builds can include only what they need.
- Native is reserved for in-repo plugins where the sandbox cost matters or long-lived connections
  are needed: bulk vulnerability databases, platform plugins, and parsers for very large files.
- Native plugins follow the same contracts, manifest, and capability declarations; the core
  enforces host and secret capabilities through the shared HTTP client and secret store.
- Native enrichers (for example `first-epss`) implement the enricher contract of
  [plugins.md](plugins.md#enrichers) and run on the source scheduler.

## Platform plugins and WASM

> Status: `Proposed`

Platform plugins are native only. They hold long-lived connections (gateways, WebSockets, long
polling) that the WASM runtime does not yet support well. WASM platform plugins are listed under
"Later" in [../roadmap.md](../roadmap.md).
