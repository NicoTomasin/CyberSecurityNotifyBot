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
  ```

  Each match in the title, summary, or link becomes `identifiers.other` entry
  `<namespace>:<match>`, case as published, deduplicated (at most 20 per entry; matches with
  whitespace or over 200 bytes are dropped). Loading rejects an invalid pattern, a pattern over 200
  characters or over the compiled-size limit, a pattern that can match the empty string, an
  invalid namespace, and the reserved namespaces `cve`, `ghsa`, `osv`, `url`, and `other`.
- The core applies `defaults`, extracts identifiers and links from content, and tags entities
  through the taxonomy (see [taxonomy.md](taxonomy.md)).
- Implemented types: `rss` and `atom`. Entries become events with the source's `defaults`; `source_item_id`
  is the entry ID (`guid` in RSS), the link is the event URL, and conditional requests (ETag,
  Last-Modified) avoid downloading unchanged feeds.
- Recorded fixtures of a declarative source live in `content/feeds/fixtures/<id>/`: the bodies
  written by `plugin record <id>`, an `index.json` mapping each URL to its body, and a provenance
  `README.md`.
- Declarative sources that need an API key declare it in a `[secret]` table (see
  [Source secrets](#source-secrets)).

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
- The value is added only to requests whose host is one of the source's declared hosts, replacing
  any header or query parameter of the same name, and only over `https`. It is never stored in
  source state, logged, shown in errors (a URL query secret included), or exposed in `Debug`
  output.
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

## Platform plugins and WASM

> Status: `Proposed`

Platform plugins are native only. They hold long-lived connections (gateways, WebSockets, long
polling) that the WASM runtime does not yet support well. WASM platform plugins are listed under
"Later" in [../roadmap.md](../roadmap.md).
