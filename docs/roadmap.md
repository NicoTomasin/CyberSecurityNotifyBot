# Roadmap

Where the project goes from here. The `0.x` releases cover JavaScript and TypeScript packages on
Telegram; what an instance does today is summarized in the
[README](../README.md#what-it-does-today). The full scope is organized as capability tracks that
progress in parallel. Unless a section says otherwise, roadmap contents are `Proposed`; reorder or
change them only with maintainer confirmation.

## Capability tracks (full scope)

Unordered. Each item links to the doc that defines it.

| Track | Items |
|---|---|
| Core pipeline | Correlation with all signals, backfill, enrichers, matcher with inverted indexes, queue and dispatcher, update notices ([architecture/overview.md](architecture/overview.md)). |
| Vulnerability coverage | Local OSV mirror, NVD, CVE records, EUVD, distribution trackers, local version evaluation for every ecosystem ([architecture/matching-and-rules.md](architecture/matching-and-rules.md)). |
| Exploitation signals | CISA KEV, EPSS enricher, public exploit sources, `exploited` and `exploit_available` handling. |
| Incident coverage | Breach sources, attack and ransomware reporting, status pages, organization taxonomy. |
| Plugin platform | Declarative engine (all types), WASM host with capabilities and limits, WIT worlds, guest SDKs (Rust first, then other languages), `plugin test` and `plugin record` ([architecture/plugin-runtimes.md](architecture/plugin-runtimes.md)). |
| Content | Content bundles, signing, registry updates, additional registries ([architecture/content-registry.md](architecture/content-registry.md)). |
| Inventory | Lock files of every OSV ecosystem (done), SBOM support, `yarn.lock` and other formats, manual entries, initial scans ([architecture/inventory.md](architecture/inventory.md)). |
| Taxonomy | Technologies, products, vendors, organizations; tagging with qualifiers ([architecture/taxonomy.md](architecture/taxonomy.md)). |
| Exposure monitoring | Identity verification, encryption, exposure providers ([architecture/exposure-monitoring.md](architecture/exposure-monitoring.md)). |
| Subscribers | Teams, endpoint linking, invites, open registration, multiple admins ([architecture/subscribers.md](architecture/subscribers.md)). |
| Platforms | Telegram; then email and webhook; then Slack, Discord, and WhatsApp; later Matrix, Mattermost, ntfy, Gotify, Signal ([architecture/platforms.md](architecture/platforms.md)). |
| Delivery | Per-severity modes, digests, and quiet hours (done), routing, inline actions, message splitting ([architecture/delivery.md](architecture/delivery.md)). |
| Web panel | HTTP server, login links, subscriber and admin pages, health and metrics ([architecture/web-panel.md](architecture/web-panel.md)). |
| Federation | Canonical feed publishing and consuming ([architecture/feed-protocol.md](architecture/feed-protocol.md)). |
| Operations | Backups, migrations with automatic backup, `/status`, source health, retention, release artifacts and signing ([operations/self-hosting.md](operations/self-hosting.md), [engineering/migrations.md](engineering/migrations.md), [engineering/releases.md](engineering/releases.md)). |
| Performance | Benchmarks, workload generator, budget checks in CI ([architecture/performance.md](architecture/performance.md)). |
| Community | Plugin authoring guides per language, contributor tooling, translations, governance as the team grows ([community/contributing.md](community/contributing.md)). |

## Later / maybe

- Optional LLM plugin (out of scope for the core; see [product/vision.md](product/vision.md)).
- WASM platform plugins, once the WASM runtime handles long-lived connections well.
- Periodic sync of manifests from a Git repository instead of manual uploads.
- Encrypted Matrix rooms and other platform extensions.
